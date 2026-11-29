//! MCP protocol features by route kind: what a plain MCP route (proxied to
//! one server) passes through, and what a route fronting several servers
//! (multiplexed, answered in part by the gateway) does with each feature.
//!
//! One test per row of the table in `crates/proxy/docs/mcp-protocol-features.md`
//! (#795). Runs the real binary against MCP server stubs.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

mod support;
use support::{listen_local, start_proxy, ProxyProcess};

/// A request an MCP server stub was sent.
#[derive(Debug, Clone)]
struct Seen {
    method: String,
    headers: BTreeMap<String, String>,
    body: String,
}

impl Seen {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }
    fn rpc_method(&self) -> Option<String> {
        self.json()
            .get("method")
            .and_then(Value::as_str)
            .map(str::to_string)
    }
}

type Log = Arc<Mutex<Vec<Seen>>>;

/// An MCP server stub. It records every request, and answers by method:
///
/// - `GET`: an SSE stream naming the `Last-Event-ID` it was sent, if any;
/// - `DELETE`: `200`;
/// - a notification or a client's JSON-RPC response: `202`;
/// - `initialize`: a result agreeing to 2025-11-25, and a session;
/// - `server/discover` on the multiplexed stubs (`a`, `b`): a `-32601` error
///   in a `200`, the way a 2025-11-25 server answers a method it does not
///   know, so the gateway speaks to them over `initialize`;
/// - `tools/call` of `progress`: an SSE stream with event ids, a progress
///   notification and the result;
/// - `tools/call` of `needs_input`: an `InputRequiredResult`, then on the
///   retry carrying `inputResponses` a result echoing them;
/// - `tools/call` of `hang`: an SSE stream with one progress notification
///   that never ends; when the connection closes, a `closed` entry is
///   recorded;
/// - `subscriptions/listen`: an SSE stream with the acknowledgement and a
///   list-changed notification;
/// - anything else: a result naming the stub and the method.
fn spawn_stub(listener: TcpListener, name: &'static str, log: Log) {
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let log = log.clone();
            std::thread::spawn(move || serve_connection(stream, name, log));
        }
    });
}

fn serve_connection(mut stream: TcpStream, name: &str, log: Log) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    loop {
        let mut request_line = String::new();
        if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
            return;
        }
        let method = request_line
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_string();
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
            method: method.clone(),
            headers: headers.clone(),
            body: String::from_utf8_lossy(&body).into_owned(),
        };
        log.lock().unwrap().push(seen.clone());
        let doc = seen.json();
        let id = doc.get("id").cloned().unwrap_or(Value::Null);
        let rpc = doc.get("method").and_then(Value::as_str).unwrap_or("");
        let tool = doc
            .pointer("/params/name")
            .and_then(Value::as_str)
            .unwrap_or("");

        let ok = match method.as_str() {
            "GET" => {
                let resumed = headers.get("last-event-id").cloned();
                let event = json!({"jsonrpc":"2.0","method":"notifications/message",
                    "params":{"stub":name,"resumedAfter":resumed}});
                sse(&mut stream, &[("ev-9", event)])
            }
            "DELETE" => respond(&mut stream, 200, None, ""),
            _ if rpc.is_empty() || doc.get("id").is_none() => respond(&mut stream, 202, None, ""),
            _ if rpc == "server/discover" && name != "plain" => json_reply(
                &mut stream,
                json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,
                    "message":"Method not found"}}),
            ),
            _ if rpc == "initialize" => json_reply(
                &mut stream,
                json!({"jsonrpc":"2.0","id":id,"result":{
                    "protocolVersion":"2025-11-25","capabilities":{"tools":{}},
                    "serverInfo":{"name":name,"version":"1"}}}),
            ),
            _ if rpc == "tools/call" && tool == "progress" => sse(
                &mut stream,
                &[
                    (
                        "ev-1",
                        json!({"jsonrpc":"2.0","method":"notifications/progress",
                            "params":{"progressToken":"p1","progress":1}}),
                    ),
                    (
                        "ev-2",
                        json!({"jsonrpc":"2.0","id":id,"result":{"resultType":"complete",
                            "content":[{"type":"text","text":"done"}]}}),
                    ),
                ],
            ),
            _ if rpc == "tools/call" && tool == "needs_input" => {
                let reply = match doc.pointer("/params/inputResponses") {
                    None => json!({"jsonrpc":"2.0","id":id,"result":{
                        "resultType":"input_required",
                        "inputRequests":{"who":{"method":"elicitation/create",
                            "params":{"mode":"form","message":"Name?",
                                "requestedSchema":{"type":"object"}}}},
                        "requestState":"state-from-stub"}}),
                    Some(answers) => json!({"jsonrpc":"2.0","id":id,"result":{
                        "resultType":"complete",
                        "content":[{"type":"text","text":format!(
                            "answers={answers} state={}",
                            doc.pointer("/params/requestState").unwrap_or(&Value::Null))}]}}),
                };
                json_reply(&mut stream, reply)
            }
            _ if rpc == "tools/call" && tool == "hang" => {
                let started = sse_start(&mut stream)
                    && sse_event(
                        &mut stream,
                        "ev-1",
                        &json!({"jsonrpc":"2.0","method":"notifications/progress",
                            "params":{"progressToken":"h","progress":1}}),
                    );
                if started {
                    // Wait for the peer to go away.
                    stream.set_read_timeout(Some(Duration::from_secs(20))).ok();
                    let mut buf = [0u8; 64];
                    let closed = matches!(stream.read(&mut buf), Ok(0) | Err(_));
                    if closed {
                        log.lock().unwrap().push(Seen {
                            method: "CLOSED".into(),
                            headers: BTreeMap::new(),
                            body: String::new(),
                        });
                    }
                }
                return;
            }
            _ if rpc == "subscriptions/listen" => sse(
                &mut stream,
                &[
                    (
                        "s-1",
                        json!({"jsonrpc":"2.0","method":"notifications/subscriptions/acknowledged",
                            "params":{"_meta":{"io.modelcontextprotocol/subscriptionId":id},
                                "notifications":{"toolsListChanged":true}}}),
                    ),
                    (
                        "s-2",
                        json!({"jsonrpc":"2.0","method":"notifications/tools/list_changed",
                            "params":{"_meta":{"io.modelcontextprotocol/subscriptionId":id}}}),
                    ),
                ],
            ),
            _ => json_reply(
                &mut stream,
                json!({"jsonrpc":"2.0","id":id,"result":{"stub":name,"method":rpc,
                    "tools":[{"name":"search"}]}}),
            ),
        };
        if !ok {
            return;
        }
    }
}

fn respond(stream: &mut TcpStream, status: u16, content_type: Option<&str>, body: &str) -> bool {
    let ct = content_type
        .map(|c| format!("Content-Type: {c}\r\n"))
        .unwrap_or_default();
    write!(
        stream,
        "HTTP/1.1 {status} X\r\n{ct}Mcp-Session-Id: stub-session\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .is_ok()
}

fn json_reply(stream: &mut TcpStream, doc: Value) -> bool {
    respond(stream, 200, Some("application/json"), &doc.to_string())
}

/// Starts an SSE response delimited by closing the connection.
fn sse_start(stream: &mut TcpStream) -> bool {
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\
         Mcp-Session-Id: stub-session\r\nConnection: close\r\n\r\n"
    )
    .is_ok()
}

fn sse_event(stream: &mut TcpStream, id: &str, doc: &Value) -> bool {
    let ok = write!(stream, "id: {id}\nevent: message\ndata: {doc}\n\n").is_ok();
    let _ = stream.flush();
    ok
}

/// A whole SSE response; the connection is closed after it.
fn sse(stream: &mut TcpStream, events: &[(&str, Value)]) -> bool {
    if sse_start(stream) {
        for (id, doc) in events {
            sse_event(stream, id, doc);
        }
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
    false
}

struct Setup {
    port: u16,
    plain: Log,
    a: Log,
    b: Log,
    proxy: ProxyProcess,
    _dir: tempfile::TempDir,
}

/// One proxy with a plain MCP route at `/plain` (one server) and a
/// multiplexing route at `/mcp` (servers under the prefixes `a` and `b`).
fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let (plain_listener, plain_port) = listen_local();
    let (a_listener, a_port) = listen_local();
    let (b_listener, b_port) = listen_local();
    let plain = Log::default();
    let a = Log::default();
    let b = Log::default();
    spawn_stub(plain_listener, "plain", plain.clone());
    spawn_stub(a_listener, "a", a.clone());
    spawn_stub(b_listener, "b", b.clone());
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
    upstream "plain" {{ target "127.0.0.1:{plain_port}" }}
    upstream "mcp-a" {{ target "127.0.0.1:{a_port}" }}
    upstream "mcp-b" {{ target "127.0.0.1:{b_port}" }}
}}
routes {{
    route "plain" {{
        matches {{ path "/plain" }}
        upstream "plain"
        mcp {{ }}
    }}
    route "mcp" {{
        matches {{ path "/mcp" }}
        upstream "mcp-a"
        mcp {{
            session-key "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
            upstreams {{
                upstream "mcp-a" prefix="a" path="/mcp"
                upstream "mcp-b" prefix="b" path="/mcp"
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
        plain,
        a,
        b,
        proxy,
        _dir: dir,
    }
}

const MODERN: &str = "2026-07-28";
const LEGACY: &str = "2025-11-25";

/// A response: status, lowercase headers, body (de-chunked when chunked).
#[derive(Debug)]
struct Reply {
    status: u16,
    headers: BTreeMap<String, String>,
    body: String,
}

impl Reply {
    /// The JSON-RPC document in the body, or in its last SSE `data:` line.
    fn doc(&self) -> Value {
        if let Ok(v) = serde_json::from_str(&self.body) {
            return v;
        }
        self.body
            .lines()
            .filter_map(|l| l.strip_prefix("data: "))
            .next_back()
            .and_then(|d| serde_json::from_str(d).ok())
            .unwrap_or(Value::Null)
    }
}

/// Sends `method path` with `body`, the protocol `version` header and the
/// `extra` header lines (each ending in CRLF), and reads the whole response.
fn send(port: u16, method: &str, path: &str, body: &str, version: &str, extra: &str) -> Reply {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
         Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n\
         MCP-Protocol-Version: {version}\r\n{extra}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    parse_reply(&raw)
}

fn parse_reply(raw: &[u8]) -> Reply {
    let raw = String::from_utf8_lossy(raw).into_owned();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let headers: BTreeMap<String, String> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let body = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.eq_ignore_ascii_case("chunked"))
    {
        dechunk(body)
    } else {
        body.to_string()
    };
    Reply {
        status,
        headers,
        body,
    }
}

fn dechunk(mut s: &str) -> String {
    let mut out = String::new();
    while let Some((size, rest)) = s.split_once("\r\n") {
        let Ok(n) = usize::from_str_radix(size.trim(), 16) else {
            break;
        };
        if n == 0 || rest.len() < n {
            out.push_str(&rest[..rest.len().min(n)]);
            break;
        }
        out.push_str(&rest[..n]);
        s = rest[n..].strip_prefix("\r\n").unwrap_or(&rest[n..]);
    }
    out
}

/// A JSON-RPC request with `_meta` as a 2026-07-28 client sends it.
fn request(id: u64, method: &str, params: Value) -> String {
    let mut params = params;
    if let Some(obj) = params.as_object_mut() {
        obj.insert(
            "_meta".into(),
            json!({
                "io.modelcontextprotocol/protocolVersion": MODERN,
                "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "1"},
                "io.modelcontextprotocol/clientCapabilities": {"elicitation": {}},
            }),
        );
    }
    json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}).to_string()
}

fn call(id: u64, tool: &str) -> String {
    request(id, "tools/call", json!({"name": tool, "arguments": {}}))
}

fn snapshot(log: &Log) -> Vec<Seen> {
    log.lock().unwrap().clone()
}

fn clear(setup: &Setup) {
    setup.plain.lock().unwrap().clear();
    setup.a.lock().unwrap().clear();
    setup.b.lock().unwrap().clear();
}

/// Waits up to ten seconds for `log` to hold an entry matching `want`.
fn wait_for(log: &Log, want: impl Fn(&Seen) -> bool) -> Option<Seen> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(s) = snapshot(log).into_iter().find(&want) {
            return Some(s);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Opens a session with upstream `a` through the gateway and returns the
/// gateway's token for it.
fn gateway_token(setup: &Setup) -> String {
    let r = send(setup.port, "POST", "/mcp", &call(1, "a.search"), MODERN, "");
    assert_eq!(r.status, 200, "{r:?}");
    r.headers
        .get("mcp-session-id")
        .cloned()
        .expect("the gateway hands out a session token")
}

// --- Streams: GET, Last-Event-ID, DELETE -------------------------------------

/// Plain route: a `GET` (2025-11-25 standalone stream, or resuming a broken
/// one with `Last-Event-ID`) reaches the server with the header and its
/// stream comes back. Multiplexed: `405` with `Allow: POST`, with or without
/// `Last-Event-ID`, and no upstream is contacted.
#[test]
fn a_get_stream_and_its_resumption() {
    let s = setup();
    let r = send(
        s.port,
        "GET",
        "/plain",
        "",
        LEGACY,
        "Last-Event-ID: ev-1\r\n",
    );
    assert_eq!(r.status, 200, "{r:?}\n{}", s.proxy.output());
    assert!(r.body.contains("\"resumedAfter\":\"ev-1\""), "{r:?}");
    let seen = snapshot(&s.plain);
    assert!(
        seen.iter().any(|x| x.method == "GET"
            && x.headers.get("last-event-id").map(String::as_str) == Some("ev-1")),
        "{seen:?}"
    );

    // Only a bodyless GET is exempt from the route's body policy: one
    // carrying something that is not JSON-RPC is still refused.
    let r = send(s.port, "GET", "/plain", "not json", LEGACY, "");
    assert_eq!(r.status, 403, "{r:?}");

    for extra in ["", "Last-Event-ID: ev-1\r\n"] {
        let r = send(s.port, "GET", "/mcp", "", LEGACY, extra);
        assert_eq!(r.status, 405, "{extra}: {r:?}");
        assert_eq!(r.headers.get("allow").map(String::as_str), Some("POST"));
    }
    assert!(snapshot(&s.a).is_empty() && snapshot(&s.b).is_empty());
}

/// Plain route: `DELETE` (2025-11-25 session termination) reaches the
/// server. Multiplexed: `405`.
#[test]
fn a_session_delete() {
    let s = setup();
    let r = send(
        s.port,
        "DELETE",
        "/plain",
        "",
        LEGACY,
        "Mcp-Session-Id: x\r\n",
    );
    assert_eq!(r.status, 200, "{r:?}\n{}", s.proxy.output());
    assert!(snapshot(&s.plain).iter().any(|x| x.method == "DELETE"));

    let r = send(
        s.port,
        "DELETE",
        "/mcp",
        "",
        LEGACY,
        "Mcp-Session-Id: x\r\n",
    );
    assert_eq!(r.status, 405, "{r:?}");
    assert_eq!(r.headers.get("allow").map(String::as_str), Some("POST"));
    assert!(snapshot(&s.a).is_empty() && snapshot(&s.b).is_empty());
}

// --- Client notifications and responses --------------------------------------

/// A client notification is accepted with `202` and no body on both routes;
/// the gateway keeps `notifications/initialized` to itself.
#[test]
fn a_client_notification() {
    let s = setup();
    let n = json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string();
    let r = send(s.port, "POST", "/plain", &n, LEGACY, "");
    assert_eq!(r.status, 202, "{r:?}");
    assert!(snapshot(&s.plain)
        .iter()
        .any(|x| x.rpc_method().as_deref() == Some("notifications/initialized")));

    let r = send(s.port, "POST", "/mcp", &n, LEGACY, "");
    assert_eq!(r.status, 202, "{r:?}");
    assert!(r.body.is_empty(), "{r:?}");
    assert!(snapshot(&s.a).is_empty() && snapshot(&s.b).is_empty());
}

/// `notifications/cancelled` (2025-11-25: "To cancel, the client SHOULD
/// explicitly send an MCP CancelledNotification") passes through a plain
/// route, and on a multiplexed route reaches every upstream the client holds
/// a session with, under that upstream's session -- and no other.
#[test]
fn a_cancellation_notification() {
    let s = setup();
    let cancel = json!({"jsonrpc":"2.0","method":"notifications/cancelled",
        "params":{"requestId":1,"reason":"user"}})
    .to_string();
    let r = send(s.port, "POST", "/plain", &cancel, LEGACY, "");
    assert_eq!(r.status, 202, "{r:?}");
    assert!(snapshot(&s.plain)
        .iter()
        .any(|x| x.rpc_method().as_deref() == Some("notifications/cancelled")));

    let token = gateway_token(&s);
    clear(&s);
    let r = send(
        s.port,
        "POST",
        "/mcp",
        &cancel,
        LEGACY,
        &format!("Mcp-Session-Id: {token}\r\n"),
    );
    assert_eq!(r.status, 202, "{r:?}");
    let got = wait_for(&s.a, |x| {
        x.rpc_method().as_deref() == Some("notifications/cancelled")
    })
    .expect("the cancellation reached the upstream holding the call");
    assert_eq!(got.json()["params"]["requestId"], 1);
    assert_eq!(
        got.headers.get("mcp-session-id").map(String::as_str),
        Some("stub-session")
    );
    std::thread::sleep(Duration::from_millis(300));
    assert!(snapshot(&s.b).is_empty(), "{:?}", snapshot(&s.b));
}

/// A client's JSON-RPC *response* (its answer to a server-initiated request,
/// 2025-11-25) passes through a plain route. A multiplexed route cannot tell
/// which upstream asked, and refuses it with `400` rather than dropping it.
#[test]
fn a_client_response_to_a_server_request() {
    let s = setup();
    let answer = json!({"jsonrpc":"2.0","id":"srv-1","result":{"roots":[]}}).to_string();
    let r = send(s.port, "POST", "/plain", &answer, LEGACY, "");
    assert_eq!(r.status, 202, "{r:?}");
    assert!(snapshot(&s.plain).iter().any(|x| x.body.contains("srv-1")));

    let r = send(s.port, "POST", "/mcp", &answer, LEGACY, "");
    assert_eq!(r.status, 400, "{r:?}");
    assert_eq!(r.doc()["error"]["code"], -32600, "{r:?}");
    assert!(r.doc()["id"].is_null(), "{r:?}");
    assert!(snapshot(&s.a).is_empty() && snapshot(&s.b).is_empty());
}

/// The gateway opens an upstream session declaring no client capabilities,
/// so a conforming upstream sends no sampling, elicitation or roots request,
/// and completes the handshake with `notifications/initialized`.
#[test]
fn the_gateway_declares_no_client_capabilities_upstream() {
    let s = setup();
    gateway_token(&s);
    let seen = snapshot(&s.a);
    let init = seen
        .iter()
        .find(|x| x.rpc_method().as_deref() == Some("initialize"))
        .expect("the upstream was initialised");
    assert_eq!(init.json()["params"]["capabilities"], json!({}));
    let methods: Vec<_> = seen.iter().filter_map(Seen::rpc_method).collect();
    let i = methods.iter().position(|m| m == "initialize").unwrap();
    let n = methods
        .iter()
        .position(|m| m == "notifications/initialized")
        .expect("the handshake was completed");
    let c = methods.iter().position(|m| m == "tools/call").unwrap();
    assert!(i < n && n < c, "{methods:?}");
}

// --- Streamed responses ------------------------------------------------------

/// A call answered with an SSE stream: progress notifications, event ids
/// and the result reach the client on both routes.
#[test]
fn progress_notifications_on_a_streamed_call() {
    let s = setup();
    for (path, tool) in [("/plain", "progress"), ("/mcp", "a.progress")] {
        let r = send(s.port, "POST", path, &call(5, tool), MODERN, "");
        assert_eq!(r.status, 200, "{path}: {r:?}");
        assert!(
            r.headers
                .get("content-type")
                .is_some_and(|c| c.starts_with("text/event-stream")),
            "{path}: {r:?}"
        );
        assert!(r.body.contains("notifications/progress"), "{path}: {r:?}");
        assert!(r.body.contains("id: ev-1"), "{path}: {r:?}");
        assert_eq!(r.doc()["id"], 5, "{path}: {r:?}");
        assert_eq!(r.doc()["result"]["content"][0]["text"], "done");
    }
}

/// On 2026-07-28 a client cancels by closing the call's stream ("Closing
/// the SSE response stream MUST be treated by the server as cancellation").
/// The close reaches the server on both routes.
#[test]
fn closing_a_streamed_call_reaches_the_server() {
    let s = setup();
    for (path, tool, log) in [("/plain", "hang", &s.plain), ("/mcp", "a.hang", &s.a)] {
        let mut stream = TcpStream::connect(("127.0.0.1", s.port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let body = call(9, tool);
        write!(
            stream,
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
             Accept: application/json, text/event-stream\r\nMCP-Protocol-Version: {MODERN}\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 1024];
        while !String::from_utf8_lossy(&got).contains("notifications/progress") {
            let n = stream.read(&mut buf).expect("the stream started");
            assert!(n > 0, "{path}: {}", String::from_utf8_lossy(&got));
            got.extend_from_slice(&buf[..n]);
        }
        drop(stream);
        assert!(
            wait_for(log, |x| x.method == "CLOSED").is_some(),
            "{path}: the server never saw the stream close"
        );
    }
}

// --- Server-to-client input (MRTR) --------------------------------------------

/// 2026-07-28 server-to-client input: an `InputRequiredResult` comes back
/// to the client, and the retry with `inputResponses` and `requestState`
/// reaches the same server unchanged -- on a multiplexed route, routed by the
/// tool's prefix like any call, with the client's `_meta` capabilities.
#[test]
fn input_required_results_and_their_retry() {
    let s = setup();
    for (path, tool, log) in [
        ("/plain", "needs_input", &s.plain),
        ("/mcp", "a.needs_input", &s.a),
    ] {
        let r = send(s.port, "POST", path, &call(1, tool), MODERN, "");
        assert_eq!(r.status, 200, "{path}: {r:?}");
        let result = &r.doc()["result"];
        assert_eq!(result["resultType"], "input_required", "{path}: {r:?}");
        assert_eq!(result["requestState"], "state-from-stub");

        let retry = request(
            2,
            "tools/call",
            json!({"name": tool, "arguments": {},
                "inputResponses": {"who": {"action": "accept", "content": {"name": "x"}}},
                "requestState": "state-from-stub"}),
        );
        let r = send(s.port, "POST", path, &retry, MODERN, "");
        assert_eq!(r.status, 200, "{path}: {r:?}");
        let text = r.doc()["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        assert!(
            text.contains("accept") && text.contains("state-from-stub"),
            "{path}: {r:?}"
        );
        let calls: Vec<Value> = snapshot(log)
            .iter()
            .filter(|x| x.rpc_method().as_deref() == Some("tools/call"))
            .map(Seen::json)
            .collect();
        assert_eq!(calls.len(), 2, "{path}: {calls:?}");
        for c in &calls {
            assert_eq!(c["params"]["name"], "needs_input", "{path}: {c}");
            assert_eq!(
                c["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"],
                json!({"elicitation": {}}),
                "{path}: {c}"
            );
        }
    }
    assert!(snapshot(&s.b).is_empty());
}

// --- Change notifications ----------------------------------------------------

/// `subscriptions/listen` (2026-07-28 change notifications) passes through a
/// plain route. A multiplexed route does not implement it: `-32601`, with
/// `404` for a 2026-07-28 request as that revision requires and `200` for an
/// earlier one.
#[test]
fn subscriptions_listen() {
    let s = setup();
    let listen = request(
        4,
        "subscriptions/listen",
        json!({"notifications": {"toolsListChanged": true}}),
    );
    let r = send(s.port, "POST", "/plain", &listen, MODERN, "");
    assert_eq!(r.status, 200, "{r:?}");
    assert!(
        r.body.contains("notifications/subscriptions/acknowledged"),
        "{r:?}"
    );
    assert!(r.body.contains("notifications/tools/list_changed"), "{r:?}");

    let r = send(s.port, "POST", "/mcp", &listen, MODERN, "");
    assert_eq!(r.status, 404, "{r:?}");
    assert_eq!(r.doc()["error"]["code"], -32601, "{r:?}");
    assert_eq!(r.doc()["id"], 4);

    let legacy =
        json!({"jsonrpc":"2.0","id":4,"method":"subscriptions/listen","params":{}}).to_string();
    let r = send(s.port, "POST", "/mcp", &legacy, LEGACY, "");
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(r.doc()["error"]["code"], -32601, "{r:?}");
    assert!(snapshot(&s.a).is_empty() && snapshot(&s.b).is_empty());
}

// --- Discovery, lifecycle, utilities -----------------------------------------

/// `server/discover` (2026-07-28: "Servers MUST implement") passes through a
/// plain route and is answered by the gateway on a multiplexed one.
#[test]
fn server_discover() {
    let s = setup();
    let discover = request(3, "server/discover", json!({}));
    let r = send(s.port, "POST", "/plain", &discover, MODERN, "");
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(r.doc()["result"]["stub"], "plain", "{r:?}");

    let r = send(s.port, "POST", "/mcp", &discover, MODERN, "");
    assert_eq!(r.status, 200, "{r:?}");
    let result = &r.doc()["result"];
    assert_eq!(result["resultType"], "complete", "{r:?}");
    let versions = result["supportedVersions"].as_array().expect("versions");
    assert_eq!(versions[0], MODERN);
    assert!(versions.contains(&json!(LEGACY)), "{r:?}");
    assert!(result["capabilities"].get("tools").is_some());
    assert!(result["capabilities"].get("prompts").is_some());
    assert!(result["capabilities"].get("resources").is_none());
    assert!(snapshot(&s.a).is_empty() && snapshot(&s.b).is_empty());
}

/// `initialize` passes through a plain route. The gateway answers it on a
/// multiplexed route with the client's own revision when it serves it, and
/// advertises no `listChanged`.
#[test]
fn initialize_and_version_negotiation() {
    let s = setup();
    let init = |v: &str| {
        json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{
            "protocolVersion":v,"capabilities":{"sampling":{}},
            "clientInfo":{"name":"t","version":"1"}}})
        .to_string()
    };
    let r = send(
        s.port,
        "POST",
        "/plain",
        &init("2025-06-18"),
        "2025-06-18",
        "",
    );
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(r.doc()["result"]["serverInfo"]["name"], "plain");

    for v in ["2025-03-26", "2025-06-18", LEGACY] {
        let r = send(s.port, "POST", "/mcp", &init(v), v, "");
        assert_eq!(r.status, 200, "{r:?}");
        let result = &r.doc()["result"];
        assert_eq!(result["protocolVersion"], v, "{r:?}");
        assert_eq!(result["serverInfo"]["name"], "zentinel-gateway");
        assert!(result["capabilities"]["tools"].get("listChanged").is_none());
    }
    // The client's capabilities stay with the gateway.
    assert!(snapshot(&s.a).is_empty() && snapshot(&s.b).is_empty());
}

/// `ping` (2025-11-25 and earlier) passes through a plain route and is
/// answered with an empty result by the gateway.
#[test]
fn ping() {
    let s = setup();
    let ping = json!({"jsonrpc":"2.0","id":"p","method":"ping"}).to_string();
    let r = send(s.port, "POST", "/plain", &ping, LEGACY, "");
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(r.doc()["result"]["method"], "ping");

    let r = send(s.port, "POST", "/mcp", &ping, LEGACY, "");
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(r.doc(), json!({"jsonrpc":"2.0","id":"p","result":{}}));
    assert!(snapshot(&s.a).is_empty() && snapshot(&s.b).is_empty());
}

/// Methods the gateway does not implement pass through a plain route and
/// are refused with `-32601` on a multiplexed one: `logging/setLevel`,
/// `completion/complete`, `resources/subscribe`.
#[test]
fn methods_the_gateway_does_not_implement() {
    let s = setup();
    for (method, params) in [
        ("logging/setLevel", json!({"level": "debug"})),
        (
            "completion/complete",
            json!({"ref": {"type": "ref/prompt", "name": "a.p"},
                "argument": {"name": "x", "value": "y"}}),
        ),
        ("resources/subscribe", json!({"uri": "file:///x"})),
    ] {
        let body = json!({"jsonrpc":"2.0","id":8,"method":method,"params":params}).to_string();
        let r = send(s.port, "POST", "/plain", &body, LEGACY, "");
        assert_eq!(r.status, 200, "{method}: {r:?}");
        assert_eq!(r.doc()["result"]["method"], method, "{method}: {r:?}");

        let r = send(s.port, "POST", "/mcp", &body, LEGACY, "");
        assert_eq!(r.status, 200, "{method}: {r:?}");
        assert_eq!(r.doc()["error"]["code"], -32601, "{method}: {r:?}");
        assert_eq!(r.doc()["id"], 8);
    }
    assert!(snapshot(&s.a).is_empty() && snapshot(&s.b).is_empty());
}
