//! A multiplexing MCP route in front of upstreams on different protocol
//! revisions (#877, #878, #879).
//!
//! Two MCP server stubs sit behind one route:
//!
//! - `old`, a strict 2025-06-18 server. It agrees to 2025-06-18 in
//!   `initialize`, issues a session, and refuses with `400` any later request
//!   without that session or with another `MCP-Protocol-Version` ("If the
//!   server receives a request with an invalid or unsupported
//!   `MCP-Protocol-Version`, it MUST respond with `400 Bad Request`"), and
//!   with `404` a session it has ended.
//! - `new`, a server that speaks only 2026-07-28. It has no `initialize` and
//!   no sessions, and refuses a request whose mirrored headers or `_meta`
//!   are missing or disagree with the body (`400`, `-32020` HeaderMismatch).
//!
//! Runs the real binary.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};

mod support;
use support::{listen_local, start_proxy, ProxyProcess};

const MODERN: &str = "2026-07-28";
const STRICT: &str = "2025-06-18";

/// A request a stub was sent.
#[derive(Debug, Clone)]
struct Seen {
    headers: BTreeMap<String, String>,
    body: Value,
}

impl Seen {
    fn method(&self) -> &str {
        self.body
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("")
    }
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }
}

/// What a stub has been sent, and the state of a strict stub's session.
#[derive(Default)]
struct Stub {
    seen: Mutex<Vec<Seen>>,
    /// Bumped by each `initialize`; the live session is `old-<generation>`.
    generation: AtomicU32,
    /// Whether `notifications/initialized` arrived for the live session.
    initialized: Mutex<bool>,
}

impl Stub {
    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
    fn calls(&self, method: &str) -> Vec<Seen> {
        self.seen()
            .into_iter()
            .filter(|s| s.method() == method)
            .collect()
    }
    fn clear(&self) {
        self.seen.lock().unwrap().clear();
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Strict2025,
    Only2026,
}

fn spawn_stub(listener: TcpListener, kind: Kind, stub: Arc<Stub>) {
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let stub = stub.clone();
            std::thread::spawn(move || serve(stream, kind, &stub));
        }
    });
}

fn serve(mut stream: TcpStream, kind: Kind, stub: &Stub) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    loop {
        let mut request_line = String::new();
        if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
            return;
        }
        let mut headers = BTreeMap::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
            if line == "\r\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        let length: usize = headers
            .get("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let mut body = vec![0; length];
        if reader.read_exact(&mut body).is_err() {
            return;
        }
        let seen = Seen {
            headers,
            body: serde_json::from_slice(&body).unwrap_or(Value::Null),
        };
        stub.seen.lock().unwrap().push(seen.clone());
        let (status, session, doc) = match kind {
            Kind::Strict2025 => strict_2025(&seen, stub),
            Kind::Only2026 => only_2026(&seen),
        };
        let body = doc.map(|d| d.to_string()).unwrap_or_default();
        let ct = if body.is_empty() {
            String::new()
        } else {
            "Content-Type: application/json\r\n".to_string()
        };
        let session = session
            .map(|s| format!("Mcp-Session-Id: {s}\r\n"))
            .unwrap_or_default();
        if write!(
            stream,
            "HTTP/1.1 {status} X\r\n{ct}{session}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .is_err()
        {
            return;
        }
    }
}

fn result(id: &Value, result: Value) -> Option<Value> {
    Some(json!({"jsonrpc":"2.0","id":id,"result":result}))
}

fn error(id: &Value, code: i64, message: &str) -> Option<Value> {
    Some(json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}}))
}

/// A strict 2025-06-18 server, refusing the way the TypeScript SDK does
/// (`400` with `-32000` and no modern error code).
fn strict_2025(seen: &Seen, stub: &Stub) -> (u16, Option<String>, Option<Value>) {
    let id = seen.body.get("id").cloned().unwrap_or(Value::Null);
    let live = format!("old-{}", stub.generation.load(Ordering::SeqCst));

    if seen.method() == "initialize" {
        let n = stub.generation.fetch_add(1, Ordering::SeqCst) + 1;
        *stub.initialized.lock().unwrap() = false;
        return (
            200,
            Some(format!("old-{n}")),
            result(
                &id,
                json!({"protocolVersion":STRICT,"capabilities":{"tools":{},"prompts":{}},
                    "serverInfo":{"name":"old","version":"1"}}),
            ),
        );
    }
    match seen.header("mcp-session-id") {
        None => {
            return (
                400,
                None,
                error(
                    &Value::Null,
                    -32000,
                    "Bad Request: No valid session ID provided",
                ),
            )
        }
        Some(s) if s != live => {
            return (404, None, error(&Value::Null, -32001, "Session not found"))
        }
        Some(_) => {}
    }
    if seen.header("mcp-protocol-version") != Some(STRICT) {
        return (
            400,
            None,
            error(
                &Value::Null,
                -32000,
                "Bad Request: Unsupported protocol version",
            ),
        );
    }
    if seen.method() == "notifications/initialized" {
        *stub.initialized.lock().unwrap() = true;
        return (202, None, None);
    }
    if seen.body.get("id").is_none() {
        return (202, None, None);
    }
    if !*stub.initialized.lock().unwrap() {
        return (400, None, error(&id, -32000, "Server not initialized"));
    }
    match seen.method() {
        "tools/list" => (200, None, result(&id, json!({"tools":[{"name":"lookup"}]}))),
        "prompts/list" => (
            200,
            None,
            result(&id, json!({"prompts":[{"name":"brief"}]})),
        ),
        "tools/call" => {
            let name = seen
                .body
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or("");
            if name == "expire" {
                // Ends the session: the next request carrying it gets 404.
                stub.generation.fetch_add(1, Ordering::SeqCst);
            }
            (
                200,
                None,
                result(
                    &id,
                    json!({"content":[{"type":"text","text":format!("old:{name}")}]}),
                ),
            )
        }
        _ => (200, None, error(&id, -32601, "Method not found")),
    }
}

/// A server that speaks only 2026-07-28: every request must carry its
/// metadata in `_meta` and mirror it in headers that match the body.
fn only_2026(seen: &Seen) -> (u16, Option<String>, Option<Value>) {
    let id = seen.body.get("id").cloned().unwrap_or(Value::Null);
    let method = seen.method();
    let meta = seen.body.pointer("/params/_meta");
    let body_version = meta
        .and_then(|m| m.get("io.modelcontextprotocol/protocolVersion"))
        .and_then(Value::as_str);
    let header_version = seen.header("mcp-protocol-version");

    if header_version.is_none() || seen.header("mcp-method").is_none() {
        return (400, None, error(&id, -32020, "required header missing"));
    }
    if header_version != Some(MODERN) {
        return (
            400,
            None,
            Some(json!({"jsonrpc":"2.0","id":id,"error":{"code":-32022,
                "message":"Unsupported protocol version",
                "data":{"supported":[MODERN],"requested":header_version}}})),
        );
    }
    if body_version != header_version {
        return (
            400,
            None,
            error(&id, -32020, "MCP-Protocol-Version mismatch"),
        );
    }
    if meta
        .and_then(|m| m.get("io.modelcontextprotocol/clientCapabilities"))
        .is_none()
    {
        return (400, None, error(&id, -32602, "clientCapabilities missing"));
    }
    if seen.header("mcp-method") != Some(method) {
        return (400, None, error(&id, -32020, "Mcp-Method mismatch"));
    }
    let name = seen.body.pointer("/params/name").and_then(Value::as_str);
    if matches!(method, "tools/call" | "prompts/get") && seen.header("mcp-name") != name {
        return (400, None, error(&id, -32020, "Mcp-Name mismatch"));
    }
    match method {
        "server/discover" => (
            200,
            None,
            result(
                &id,
                json!({"resultType":"complete","supportedVersions":[MODERN],
                    "capabilities":{"tools":{}},"ttlMs":0,"cacheScope":"public"}),
            ),
        ),
        "tools/list" => (
            200,
            None,
            result(
                &id,
                json!({"resultType":"complete","tools":[{"name":"forecast"}],
                    "ttlMs":300000,"cacheScope":"public"}),
            ),
        ),
        "tools/call" => (
            200,
            None,
            result(
                &id,
                json!({"resultType":"complete",
                    "content":[{"type":"text","text":format!("new:{}", name.unwrap_or(""))}]}),
            ),
        ),
        // No prompts, and no `initialize`: "If the server does not implement
        // the requested RPC method, it MUST respond with `404 Not Found`".
        _ => (404, None, error(&id, -32601, "Method not found")),
    }
}

struct Setup {
    port: u16,
    old: Arc<Stub>,
    new: Arc<Stub>,
    proxy: ProxyProcess,
    _dir: tempfile::TempDir,
}

fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let (old_listener, old_port) = listen_local();
    let (new_listener, new_port) = listen_local();
    let old = Arc::new(Stub::default());
    let new = Arc::new(Stub::default());
    spawn_stub(old_listener, Kind::Strict2025, old.clone());
    spawn_stub(new_listener, Kind::Only2026, new.clone());
    let config = |ports: &[u16]| {
        let port = ports[0];
        format!(
            r#"
system {{ worker-threads 2 }}
listeners {{
    listener "http" {{
        address "127.0.0.1:{port}"
        protocol "http"
    }}
}}
upstreams {{
    upstream "mcp-old" {{ target "127.0.0.1:{old_port}" }}
    upstream "mcp-new" {{ target "127.0.0.1:{new_port}" }}
}}
routes {{
    route "mcp" {{
        matches {{ path "/mcp" }}
        upstream "mcp-old"
        mcp {{
            session-key "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
            upstreams {{
                upstream "mcp-old" prefix="old" path="/mcp"
                upstream "mcp-new" prefix="new" path="/mcp"
            }}
        }}
    }}
}}
observability {{
    metrics {{ enabled #false }}
}}
"#
        )
    };
    let (proxy, ports) = start_proxy(dir.path(), 1, config);
    Setup {
        port: ports[0],
        old,
        new,
        proxy,
        _dir: dir,
    }
}

#[derive(Debug)]
struct Reply {
    status: u16,
    headers: BTreeMap<String, String>,
    doc: Value,
}

impl Reply {
    fn token(&self) -> String {
        self.headers
            .get("mcp-session-id")
            .cloned()
            .expect("the gateway hands out a session token")
    }
}

/// POSTs `body` to `/mcp` with the `version` header and the `extra` header
/// lines (each ending in CRLF).
fn send(port: u16, body: &str, version: &str, extra: &str) -> Reply {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    write!(
        stream,
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
         Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n\
         MCP-Protocol-Version: {version}\r\n{extra}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let raw = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    Reply {
        status,
        headers,
        doc: serde_json::from_str(body).unwrap_or(Value::Null),
    }
}

/// A request as a 2026-07-28 client sends it, with its `_meta`.
fn modern(id: u64, method: &str, params: Value) -> String {
    let mut params = params;
    params.as_object_mut().unwrap().insert(
        "_meta".into(),
        json!({
            "io.modelcontextprotocol/protocolVersion": MODERN,
            "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "1"},
            "io.modelcontextprotocol/clientCapabilities": {"elicitation": {}},
        }),
    );
    json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}).to_string()
}

/// The headers a 2026-07-28 client mirrors for `method` (and `name`), and
/// the gateway's token when there is one.
fn mirrored(method: &str, name: Option<&str>, token: Option<&str>) -> String {
    let mut h = format!("Mcp-Method: {method}\r\n");
    if let Some(n) = name {
        h.push_str(&format!("Mcp-Name: {n}\r\n"));
    }
    if let Some(t) = token {
        h.push_str(&format!("Mcp-Session-Id: {t}\r\n"));
    }
    h
}

fn names(reply: &Reply, field: &str) -> Vec<String> {
    reply.doc["result"][field]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|e| e["name"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// A new client's first `tools/list` lists both upstreams' tools: the
/// strict 2025-06-18 one is initialised first and then asked on the revision
/// it agreed to, with its session; the 2026-07-28 one is asked with the
/// request metadata in `_meta` and the mirrored headers, and never sent
/// `initialize`. The merged result carries the fields 2026-07-28 requires.
#[test]
fn a_first_listing_reaches_upstreams_on_both_generations() {
    let s = setup();
    let r = send(
        s.port,
        &modern(1, "tools/list", json!({})),
        MODERN,
        &mirrored("tools/list", None, None),
    );
    assert_eq!(r.status, 200, "{r:?}\n{}", s.proxy.output());
    let mut tools = names(&r, "tools");
    tools.sort();
    assert_eq!(
        tools,
        ["new.forecast", "old.lookup"],
        "{r:?}\n{}",
        s.proxy.output()
    );
    let result = &r.doc["result"];
    assert_eq!(result["resultType"], "complete");
    assert_eq!(result["ttlMs"], 0);
    assert_eq!(result["cacheScope"], "private");
    r.token();

    // The strict server: initialised without a version header, then asked on
    // 2025-06-18 with its session after the handshake completed.
    let init = &s.old.calls("initialize")[0];
    assert_eq!(init.header("mcp-protocol-version"), None, "{init:?}");
    let list = s
        .old
        .calls("tools/list")
        .into_iter()
        .last()
        .expect("listed");
    assert_eq!(
        list.header("mcp-protocol-version"),
        Some(STRICT),
        "{list:?}"
    );
    assert_eq!(list.header("mcp-session-id"), Some("old-1"), "{list:?}");
    assert_eq!(s.old.calls("notifications/initialized").len(), 1);

    // The 2026-07-28 server: discovered, never initialised, no session.
    assert!(s.new.calls("initialize").is_empty(), "{:?}", s.new.seen());
    assert_eq!(s.new.calls("server/discover").len(), 1);
    let list = &s.new.calls("tools/list")[0];
    assert_eq!(list.header("mcp-protocol-version"), Some(MODERN));
    assert_eq!(list.header("mcp-method"), Some("tools/list"));
    assert_eq!(list.header("mcp-session-id"), None);
    let meta = &list.body["params"]["_meta"];
    assert_eq!(meta["io.modelcontextprotocol/protocolVersion"], MODERN);
    assert_eq!(
        meta["io.modelcontextprotocol/clientCapabilities"],
        json!({})
    );
}

/// Tool calls through the token from a listing: to the strict server on the
/// revision it agreed to, with the client's header rewritten; to the
/// 2026-07-28 server with `Mcp-Name` naming the tool as that server knows it
/// and the client's own capabilities. A client on an earlier revision, which
/// sends no `_meta`, reaches the 2026-07-28 server too, declaring none.
#[test]
fn tool_calls_reach_upstreams_on_both_generations() {
    let s = setup();
    let r = send(
        s.port,
        &modern(1, "tools/list", json!({})),
        MODERN,
        &mirrored("tools/list", None, None),
    );
    let token = r.token();
    s.old.clear();
    s.new.clear();

    let r = send(
        s.port,
        &modern(2, "tools/call", json!({"name":"old.lookup","arguments":{}})),
        MODERN,
        &mirrored("tools/call", Some("old.lookup"), Some(&token)),
    );
    assert_eq!(r.status, 200, "{r:?}\n{}", s.proxy.output());
    assert_eq!(r.doc["result"]["content"][0]["text"], "old:lookup", "{r:?}");
    assert_eq!(r.doc["id"], 2);
    let call = &s.old.calls("tools/call")[0];
    assert_eq!(
        call.header("mcp-protocol-version"),
        Some(STRICT),
        "{call:?}"
    );
    assert_eq!(call.header("mcp-session-id"), Some("old-1"), "{call:?}");
    assert_eq!(call.header("mcp-name"), None, "{call:?}");
    assert!(
        s.old.calls("initialize").is_empty(),
        "the listing's session was reused"
    );

    let r = send(
        s.port,
        &modern(
            3,
            "tools/call",
            json!({"name":"new.forecast","arguments":{}}),
        ),
        MODERN,
        &mirrored("tools/call", Some("new.forecast"), Some(&token)),
    );
    assert_eq!(r.status, 200, "{r:?}\n{}", s.proxy.output());
    assert_eq!(
        r.doc["result"]["content"][0]["text"], "new:forecast",
        "{r:?}"
    );
    let call = &s.new.calls("tools/call")[0];
    assert_eq!(call.header("mcp-name"), Some("forecast"), "{call:?}");
    assert_eq!(call.header("mcp-method"), Some("tools/call"));
    assert_eq!(call.header("mcp-session-id"), None, "{call:?}");
    assert_eq!(
        call.body["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"],
        json!({"elicitation": {}})
    );

    // A 2025-11-25 client, no `_meta`, no mirrored headers.
    let legacy = json!({"jsonrpc":"2.0","id":4,"method":"tools/call",
        "params":{"name":"new.forecast","arguments":{}}})
    .to_string();
    let r = send(
        s.port,
        &legacy,
        "2025-11-25",
        &format!("Mcp-Session-Id: {token}\r\n"),
    );
    assert_eq!(r.status, 200, "{r:?}\n{}", s.proxy.output());
    assert_eq!(
        r.doc["result"]["content"][0]["text"], "new:forecast",
        "{r:?}"
    );
    let call = s.new.calls("tools/call").into_iter().last().unwrap();
    assert_eq!(
        call.header("mcp-protocol-version"),
        Some(MODERN),
        "{call:?}"
    );
    let meta = &call.body["params"]["_meta"];
    assert_eq!(meta["io.modelcontextprotocol/protocolVersion"], MODERN);
    assert_eq!(
        meta["io.modelcontextprotocol/clientCapabilities"],
        json!({})
    );
    assert!(s.new.calls("initialize").is_empty());
}

/// A tool call from a client that never listed initialises the strict
/// server itself (lazy initialisation) and is sent on the agreed revision.
#[test]
fn a_first_tool_call_initialises_a_strict_upstream() {
    let s = setup();
    let r = send(
        s.port,
        &modern(1, "tools/call", json!({"name":"old.lookup","arguments":{}})),
        MODERN,
        &mirrored("tools/call", Some("old.lookup"), None),
    );
    assert_eq!(r.status, 200, "{r:?}\n{}", s.proxy.output());
    assert_eq!(r.doc["result"]["content"][0]["text"], "old:lookup", "{r:?}");
    assert_eq!(s.old.calls("initialize").len(), 1);
    r.token();
    assert!(s.new.seen().is_empty(), "{:?}", s.new.seen());
}

/// When the strict server ends the session the token holds, the next
/// listing gets `404` from it, opens a new session and asks once more, and
/// the client is handed a token carrying the new session.
#[test]
fn a_listing_reopens_a_session_the_upstream_ended() {
    let s = setup();
    let r = send(
        s.port,
        &modern(1, "tools/list", json!({})),
        MODERN,
        &mirrored("tools/list", None, None),
    );
    let token = r.token();
    let r = send(
        s.port,
        &modern(2, "tools/call", json!({"name":"old.expire","arguments":{}})),
        MODERN,
        &mirrored("tools/call", Some("old.expire"), Some(&token)),
    );
    assert_eq!(r.status, 200, "{r:?}");
    let token = r.token();

    let r = send(
        s.port,
        &modern(3, "tools/list", json!({})),
        MODERN,
        &mirrored("tools/list", None, Some(&token)),
    );
    assert_eq!(r.status, 200, "{r:?}");
    let mut tools = names(&r, "tools");
    tools.sort();
    assert_eq!(
        tools,
        ["new.forecast", "old.lookup"],
        "{r:?}\n{}",
        s.proxy.output()
    );
    assert_eq!(s.old.calls("initialize").len(), 2, "{:?}", s.old.seen());
    let refreshed = r.token();
    assert_ne!(refreshed, token);

    // The refreshed token's session works without another handshake.
    let r = send(
        s.port,
        &modern(4, "tools/call", json!({"name":"old.lookup","arguments":{}})),
        MODERN,
        &mirrored("tools/call", Some("old.lookup"), Some(&refreshed)),
    );
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(r.doc["result"]["content"][0]["text"], "old:lookup", "{r:?}");
    assert_eq!(s.old.calls("initialize").len(), 2);
}

/// `prompts/list`: the strict server's prompts are listed; the 2026-07-28
/// server has none and answers `404` with `-32601`, which leaves it out
/// without a retry.
#[test]
fn a_prompt_listing_skips_an_upstream_without_prompts() {
    let s = setup();
    let r = send(
        s.port,
        &modern(1, "prompts/list", json!({})),
        MODERN,
        &mirrored("prompts/list", None, None),
    );
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(names(&r, "prompts"), ["old.brief"], "{r:?}");
    assert_eq!(s.new.calls("prompts/list").len(), 1);
    assert_eq!(s.new.calls("server/discover").len(), 1);
}
