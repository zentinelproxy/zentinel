//! Every MCP `tools/call`, `resources/read` and `prompts/get` gets one
//! `mcp_call` event in the audit log (#794): allowed or not, on a plain and on
//! a multiplexing route, with the caller of a route with `authorization`.
//! Arguments are left out unless the route asks for their size or digest,
//! and no session id or access token is ever written.
//!
//! Runs the real binary against MCP server stubs and a key set stub, and
//! reads the audit log it writes (`buffer-size 1`, so every event is on disk
//! as soon as it is written).

#![cfg(unix)]

mod support;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self as sig, KeyPair};
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use support::{listen_local, start_proxy, ProxyProcess};
use zentinel_agent_protocol::v2::server::AgentHandlerV2;
use zentinel_agent_protocol::v2::uds_server::UdsAgentServerV2;
use zentinel_agent_protocol::v2::AgentCapabilities;
use zentinel_agent_protocol::{
    AgentResponse, EventType, RequestBodyChunkEvent, RequestHeadersEvent,
};

const SESSION_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

/// The argument value every call sends, which must never be in the log.
const ARGUMENT: &str = "ARGUMENT-VALUE-NOT-FOR-THE-LOG";

/// The session id sent on plain routes, which must never be in the log.
const PLAIN_SESSION: &str = "plain-session-id-NOT-FOR-THE-LOG";

// === Keys and tokens (as in mcp_authorization_test.rs) ===

fn b64(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

/// Read `SEQUENCE { INTEGER n, INTEGER e }` (PKCS#1 RSAPublicKey).
fn rsa_components(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    fn read(der: &[u8], at: &mut usize) -> Vec<u8> {
        *at += 1; // tag
        let mut len = der[*at] as usize;
        *at += 1;
        if len & 0x80 != 0 {
            let n = len & 0x7f;
            len = 0;
            for _ in 0..n {
                len = (len << 8) | der[*at] as usize;
                *at += 1;
            }
        }
        let value = der[*at..*at + len].to_vec();
        *at += len;
        value
    }
    let seq = read(der, &mut 0);
    let mut at = 0;
    let n = read(&seq, &mut at);
    let e = read(&seq, &mut at);
    let strip = |v: Vec<u8>| v.into_iter().skip_while(|b| *b == 0).collect::<Vec<_>>();
    (strip(n), strip(e))
}

struct SigningKey {
    pair: sig::RsaKeyPair,
}

impl SigningKey {
    fn generate() -> Self {
        Self {
            pair: sig::RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap(),
        }
    }

    fn jwks(&self) -> String {
        let (n, e) = rsa_components(self.pair.public_key().as_ref());
        json!({"keys":[{"kty":"RSA","kid":"k1","use":"sig","alg":"RS256","n":b64(&n),"e":b64(&e)}]})
            .to_string()
    }

    fn sign(&self, claims: &Value) -> String {
        let header = json!({"alg":"RS256","typ":"at+jwt","kid":"k1"});
        let input = format!(
            "{}.{}",
            b64(header.to_string().as_bytes()),
            b64(claims.to_string().as_bytes())
        );
        let mut out = vec![0; self.pair.public_modulus_len()];
        self.pair
            .sign(
                &sig::RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                input.as_bytes(),
                &mut out,
            )
            .unwrap();
        format!("{input}.{}", b64(&out))
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

// === Stubs ===

/// A key set server answering every request with `body`.
fn serve_jwks(body: String) -> u16 {
    let (listener, port) = listen_local();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let body = body.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok() && line != "\r\n" && !line.is_empty() {
                    line.clear();
                }
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                     Connection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    port
}

/// An MCP server stub: answers every JSON-RPC request with a result and a
/// session, and records the bodies it is sent.
fn serve_mcp(listener: TcpListener) -> Arc<Mutex<Vec<String>>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let seen = Arc::clone(&record);
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                loop {
                    let mut length = 0usize;
                    let mut line = String::new();
                    let mut got = false;
                    while reader.read_line(&mut line).is_ok() && line != "\r\n" && !line.is_empty()
                    {
                        got = true;
                        if let Some((name, value)) = line.split_once(':') {
                            if name.eq_ignore_ascii_case("content-length") {
                                length = value.trim().parse().unwrap_or(0);
                            }
                        }
                        line.clear();
                    }
                    if !got {
                        return;
                    }
                    let mut body = vec![0; length];
                    if reader.read_exact(&mut body).is_err() {
                        return;
                    }
                    let body = String::from_utf8_lossy(&body).into_owned();
                    let id = serde_json::from_str::<Value>(&body)
                        .ok()
                        .and_then(|v| v.get("id").cloned())
                        .unwrap_or(Value::Null);
                    seen.lock().unwrap().push(body);
                    let reply =
                        json!({"jsonrpc":"2.0","id":id,"result":{"content":[]}}).to_string();
                    if write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                         Mcp-Session-Id: upstream-session\r\nContent-Length: {}\r\n\r\n{reply}",
                        reply.len()
                    )
                    .is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    seen
}

/// An agent that blocks a request body containing `block-me`.
struct Inspector;

#[async_trait::async_trait]
impl AgentHandlerV2 for Inspector {
    fn capabilities(&self) -> AgentCapabilities {
        AgentCapabilities::new("inspector", "Inspector", "0.1.0")
            .with_event(EventType::RequestHeaders)
            .with_event(EventType::RequestBodyChunk)
    }

    async fn on_request_headers(&self, _event: RequestHeadersEvent) -> AgentResponse {
        AgentResponse::default_allow()
    }

    async fn on_request_body_chunk(&self, event: RequestBodyChunkEvent) -> AgentResponse {
        let data = base64::engine::general_purpose::STANDARD
            .decode(&event.data)
            .unwrap_or_default();
        if String::from_utf8_lossy(&data).contains("block-me") {
            AgentResponse::block(403, None)
        } else {
            AgentResponse::default_allow()
        }
    }
}

// === The proxy ===

struct Setup {
    proxy: ProxyProcess,
    port: u16,
    key: SigningKey,
    issuer: String,
    audit_log: PathBuf,
    mux_a: Arc<Mutex<Vec<String>>>,
    _rt: tokio::runtime::Runtime,
    _dir: tempfile::TempDir,
}

/// Routes:
/// - `/plain`: a plain MCP route denying the tool `forbidden`, with a rate
///   limit of one call per second on each tool;
/// - `/size` and `/hash`: plain routes recording the size, or size and
///   digest, of the arguments;
/// - `/mux`: a multiplexing route over the prefixes `a` and `b`, denying
///   `b.secret`;
/// - `/authed`: a plain route with `authorization`;
/// - `/inspected`: a plain route whose body agent blocks `block-me`; the
///   agent also inspects `/mux`.
fn setup() -> Setup {
    let (plain_listener, _) = listen_local();
    let plain_port = plain_listener.local_addr().unwrap().port();
    serve_mcp(plain_listener);
    let (a_listener, a_port) = listen_local();
    let mux_a = serve_mcp(a_listener);
    let (b_listener, b_port) = listen_local();
    serve_mcp(b_listener);
    let key = SigningKey::generate();
    let jwks_port = serve_jwks(key.jwks());
    let issuer = format!("http://127.0.0.1:{jwks_port}");

    let dir = tempfile::tempdir().unwrap();
    let audit_log = dir.path().join("audit.log");
    let socket = dir.path().join("inspector.sock");
    let rt = tokio::runtime::Runtime::new().unwrap();
    let server = UdsAgentServerV2::new("inspector", socket.clone(), Box::new(Inspector));
    rt.spawn(async move {
        let _ = server.run().await;
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "the agent never listened");
        std::thread::sleep(Duration::from_millis(50));
    }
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
    upstream "mux-a" {{ target "127.0.0.1:{a_port}" }}
    upstream "mux-b" {{ target "127.0.0.1:{b_port}" }}
}}
agents {{
    agent "inspector" type="custom" {{
        unix-socket "{socket}"
        events "request_headers" "request_body"
        timeout-ms 2000
    }}
}}
filters {{
    filter "inspector" {{
        type "agent"
        agent "inspector"
        failure-mode "open"
    }}
    filter "per-tool" {{
        type "rate-limit"
        key "mcp-tool"
        max-rps 1
        burst 1
    }}
}}
routes {{
    route "plain" {{
        matches {{ path "/plain" }}
        upstream "plain"
        filters "per-tool"
        mcp {{
            require-validated-version #false
            tools {{ deny "forbidden" }}
        }}
    }}
    route "size" {{
        matches {{ path "/size" }}
        upstream "plain"
        mcp {{
            require-validated-version #false
            audit {{ arguments "size" }}
        }}
    }}
    route "hash" {{
        matches {{ path "/hash" }}
        upstream "plain"
        mcp {{
            require-validated-version #false
            audit {{ arguments "hash" }}
        }}
    }}
    route "inspected" {{
        matches {{ path "/inspected" }}
        upstream "plain"
        filters "inspector"
        mcp {{ require-validated-version #false }}
    }}
    route "mux" {{
        matches {{ path "/mux" }}
        upstream "mux-a"
        filters "inspector"
        mcp {{
            require-validated-version #false
            session-key "{SESSION_KEY}"
            tools {{ deny "b.secret" }}
            upstreams {{
                upstream "mux-a" prefix="a" path="/mcp"
                upstream "mux-b" prefix="b" path="/mcp"
            }}
        }}
    }}
    route "authed" {{
        matches {{ path "/authed" }}
        upstream "plain"
        mcp {{
            require-validated-version #false
            authorization {{
                resource "http://127.0.0.1:{port}/authed"
                authorization-server "{issuer}"
                jwks-uri "{issuer}/jwks.json"
            }}
        }}
    }}
}}
observability {{
    metrics {{ enabled #false }}
    logging {{
        audit-log {{
            file "{audit}"
            buffer-size 1
        }}
    }}
}}
"#,
            audit = audit_log.display(),
            socket = socket.display(),
        )
    };
    let (proxy, ports) = start_proxy(dir.path(), 1, config);
    Setup {
        proxy,
        port: ports[0],
        key,
        issuer,
        audit_log,
        mux_a,
        _rt: rt,
        _dir: dir,
    }
}

struct Response {
    status: u16,
    head: String,
    body: String,
}

impl Response {
    fn header(&self, name: &str) -> Option<String> {
        self.head.lines().find_map(|line| {
            let (n, v) = line.split_once(':')?;
            n.trim()
                .eq_ignore_ascii_case(name)
                .then(|| v.trim().to_string())
        })
    }
}

impl std::fmt::Debug for Response {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}\n{}", self.head, self.body)
    }
}

fn call(method: &str, name: &str) -> String {
    let field = if method == "resources/read" {
        "uri"
    } else {
        "name"
    };
    json!({"jsonrpc":"2.0","id":7,"method":method,
        "params":{field:name,"arguments":{"q":ARGUMENT,"n":1}}})
    .to_string()
}

fn tool_call(name: &str) -> String {
    call("tools/call", name)
}

/// The digest the proxy records for a session id.
fn session_ref(session: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"zentinel-mcp-session\0");
    hasher.update(session.as_bytes());
    hex::encode(&hasher.finalize()[..16])
}

impl Setup {
    /// POST `body` to `path` with the `extra` header lines.
    fn post(&self, path: &str, body: &str, extra: &str) -> Response {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        write!(
            stream,
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\
             Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n\
             {extra}Content-Length: {}\r\n\r\n{body}",
            body.len(),
            port = self.port,
        )
        .unwrap();
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw);
        let raw = String::from_utf8_lossy(&raw).into_owned();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
        Response {
            status: head
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            head: head.to_string(),
            body: body.to_string(),
        }
    }

    /// POST to a plain route, with the plain session id.
    fn post_plain(&self, path: &str, body: &str) -> Response {
        self.post(path, body, &format!("Mcp-Session-Id: {PLAIN_SESSION}\r\n"))
    }

    fn audit_text(&self) -> String {
        std::fs::read_to_string(&self.audit_log).unwrap_or_default()
    }

    /// Every `mcp_call` event written so far.
    fn mcp_events(&self) -> Vec<Value> {
        self.audit_text()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).expect("an audit line is JSON"))
            .filter(|event| event["event_type"] == "mcp_call")
            .collect()
    }

    /// The events for the call named `name`, once there are `n` of them.
    fn events_named(&self, name: &str, n: usize) -> Vec<Value> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let events: Vec<Value> = self
                .mcp_events()
                .into_iter()
                .filter(|e| e["mcp"]["name"] == name)
                .collect();
            if events.len() >= n {
                return events;
            }
            assert!(
                Instant::now() < deadline,
                "{n} event(s) for {name} were not written; the audit log:\n{}\n{}",
                self.audit_text(),
                self.proxy.output()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// The one event for the call named `name`.
    fn event_named(&self, name: &str) -> Value {
        let events = self.events_named(name, 1);
        // Give a second event, if one were coming, the time to arrive.
        std::thread::sleep(Duration::from_millis(200));
        let events_now = self.events_named(name, 1);
        assert_eq!(events_now.len(), 1, "one call, one event: {events_now:#?}");
        events.into_iter().next().unwrap()
    }

    fn token(&self) -> String {
        self.key.sign(&json!({
            "iss": self.issuer,
            "aud": format!("http://127.0.0.1:{}/authed", self.port),
            "sub": "alice",
            "client_id": "app-client",
            "scope": "mcp:call",
            "jti": "jti-NOT-FOR-THE-LOG",
            "iat": now(),
            "exp": now() + 600,
        }))
    }

    /// No secret of any call is anywhere in the audit log.
    fn assert_nothing_secret(&self, extra: &[&str]) {
        let text = self.audit_text();
        assert!(!text.is_empty());
        for secret in [
            ARGUMENT,
            PLAIN_SESSION,
            "upstream-session",
            "jti-NOT-FOR-THE-LOG",
        ]
        .iter()
        .chain(extra)
        {
            assert!(
                !text.contains(secret),
                "the audit log contains {secret:?}:\n{text}"
            );
        }
    }
}

fn assert_common(event: &Value, route: &str, path: &str) {
    assert_eq!(event["event_type"], "mcp_call", "{event:#}");
    assert_eq!(event["route_id"], route, "{event:#}");
    assert_eq!(event["path"], path, "{event:#}");
    assert_eq!(event["method"], "POST", "{event:#}");
    assert!(
        event["timestamp"].as_str().is_some_and(|t| !t.is_empty()),
        "{event:#}"
    );
    assert!(
        event["trace_id"].as_str().is_some_and(|t| !t.is_empty()),
        "{event:#}"
    );
    assert!(event["mcp"]["duration_ms"].is_u64(), "{event:#}");
}

// === Tests ===

/// An allowed call on a plain route: the names, the upstream and its target,
/// the statuses, the session as a digest, and nothing of the arguments.
/// Methods other than a call are not recorded.
#[test]
fn an_allowed_call_on_a_plain_route_is_recorded() {
    let s = setup();
    let r = s.post_plain("/plain", &tool_call("search"));
    assert_eq!(r.status, 200, "{r:?}");
    let event = s.event_named("search");
    assert_common(&event, "plain", "/plain");
    assert_eq!(
        event["trace_id"].as_str(),
        r.header("x-correlation-id").as_deref(),
        "{event:#}"
    );
    let mcp = &event["mcp"];
    assert_eq!(mcp["method"], "tools/call");
    assert_eq!(mcp["name"], "search");
    assert_eq!(mcp["upstream_name"], "search");
    assert_eq!(mcp["upstream"], "plain");
    assert!(
        mcp["target"]
            .as_str()
            .is_some_and(|t| t.starts_with("127.0.0.1:")),
        "{event:#}"
    );
    assert_eq!(mcp["decision"], "allowed");
    assert_eq!(event["action"], "allowed");
    assert_eq!(mcp["upstream_status"], 200);
    assert_eq!(event["status_code"], 200);
    assert_eq!(event["session_id"], session_ref(PLAIN_SESSION));
    assert!(mcp.get("arguments").is_none(), "{event:#}");
    assert!(mcp.get("caller").is_none(), "{event:#}");
    assert!(event.get("user_id").is_none(), "{event:#}");

    // `resources/read` and `prompts/get` are recorded too; a listing is not.
    let r = s.post_plain("/plain", &call("resources/read", "file:///notes.txt"));
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(
        s.event_named("file:///notes.txt")["mcp"]["method"],
        "resources/read"
    );
    let r = s.post_plain("/plain", &call("prompts/get", "greeting"));
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(s.event_named("greeting")["mcp"]["method"], "prompts/get");
    let r = s.post_plain(
        "/plain",
        &json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}).to_string(),
    );
    assert_eq!(r.status, 200, "{r:?}");
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        s.mcp_events()
            .iter()
            .all(|e| e["mcp"]["method"] != "tools/list"),
        "{:#?}",
        s.mcp_events()
    );

    s.assert_nothing_secret(&[]);
}

/// A `resources/read` is judged and recorded by its `uri`, which is what the
/// server reads. A `name` next to it changes neither, and a read that names no
/// resource does not get past the route's deny list.
#[test]
fn a_name_next_to_a_resource_uri_is_not_what_is_judged() {
    let s = setup();
    let read = |params: Value| {
        json!({"jsonrpc":"2.0","id":7,"method":"resources/read","params":params}).to_string()
    };
    let names = [json!("file:///allowed"), Value::Null, json!(7)];
    for (sent, name) in names.iter().enumerate() {
        let r = s.post_plain("/plain", &read(json!({"name":name,"uri":"forbidden"})));
        assert_eq!(r.status, 403, "{name}: {r:?}");
        let events = s.events_named("forbidden", sent + 1);
        assert_eq!(events[sent]["mcp"]["decision"], "denied", "{events:#?}");
    }
    let r = s.post_plain("/plain", &read(json!({"name":"file:///allowed"})));
    assert_eq!(r.status, 403, "{r:?}");

    // A stray `name` that the list refuses does not refuse the resource.
    let r = s.post_plain(
        "/plain",
        &read(json!({"name":"forbidden","uri":"file:///ok"})),
    );
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(s.event_named("file:///ok")["mcp"]["decision"], "allowed");
}

/// A call on a multiplexing route carries the name the client sent and the
/// name the upstream knows, and the upstream the prefix chose. The gateway's
/// session token, which carries the upstream sessions, is recorded only as
/// its digest.
#[test]
fn an_allowed_call_on_a_multiplexing_route_has_both_names() {
    let s = setup();
    let init = s.post(
        "/mux",
        &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string(),
        "",
    );
    assert_eq!(init.status, 200, "{init:?}");
    let token = init.header("mcp-session-id").expect("a gateway session");

    let r = s.post(
        "/mux",
        &tool_call("a.lookup"),
        &format!("Mcp-Session-Id: {token}\r\n"),
    );
    assert_eq!(r.status, 200, "{r:?}");
    assert!(
        s.mux_a
            .lock()
            .unwrap()
            .iter()
            .any(|b| b.contains("\"name\":\"lookup\"")),
        "the call did not reach the upstream"
    );
    let event = s.event_named("a.lookup");
    assert_common(&event, "mux", "/mux");
    let mcp = &event["mcp"];
    assert_eq!(mcp["method"], "tools/call");
    assert_eq!(mcp["upstream_name"], "lookup");
    assert_eq!(mcp["upstream"], "mux-a");
    assert!(
        mcp["target"]
            .as_str()
            .is_some_and(|t| t.starts_with("127.0.0.1:")),
        "{event:#}"
    );
    assert_eq!(mcp["decision"], "allowed");
    assert_eq!(mcp["upstream_status"], 200);
    assert_eq!(event["status_code"], 200);
    assert_eq!(event["session_id"], session_ref(&token));

    // A call the route's policy refuses is attributed to the upstream its
    // prefix names, under that upstream's name for it.
    let r = s.post(
        "/mux",
        &tool_call("b.secret"),
        &format!("Mcp-Session-Id: {token}\r\n"),
    );
    assert_eq!(r.status, 200, "a JSON-RPC error: {r:?}");
    let event = s.event_named("b.secret");
    let mcp = &event["mcp"];
    assert_eq!(mcp["decision"], "denied", "{event:#}");
    assert_eq!(mcp["upstream_name"], "secret", "{event:#}");
    assert_eq!(mcp["upstream"], "mux-b", "{event:#}");
    assert!(mcp.get("target").is_none(), "{event:#}");

    // A name with no upstream's prefix is answered by the gateway, and
    // recorded as unroutable.
    let r = s.post(
        "/mux",
        &tool_call("nowhere"),
        &format!("Mcp-Session-Id: {token}\r\n"),
    );
    assert_eq!(r.status, 200, "{r:?}");
    let event = s.event_named("nowhere");
    assert_eq!(event["mcp"]["decision"], "unroutable", "{event:#}");
    assert!(event["mcp"].get("upstream_name").is_none(), "{event:#}");
    assert!(event["mcp"].get("upstream").is_none(), "{event:#}");
    assert!(event["mcp"].get("upstream_status").is_none(), "{event:#}");

    s.assert_nothing_secret(&[&token]);
}

/// A call the route's tool policy refuses is recorded as denied, with why;
/// one over the per-tool rate limit as rate_limited. Neither reached the
/// upstream, so neither has an upstream status.
#[test]
fn denied_and_rate_limited_calls_are_recorded() {
    let s = setup();
    let r = s.post_plain("/plain", &tool_call("forbidden"));
    assert_eq!(r.status, 403, "{r:?}");
    let event = s.event_named("forbidden");
    assert_common(&event, "plain", "/plain");
    assert_eq!(event["mcp"]["decision"], "denied", "{event:#}");
    assert_eq!(event["action"], "denied", "{event:#}");
    assert_eq!(event["status_code"], 403, "{event:#}");
    assert!(
        event["mcp"]["reason"]
            .as_str()
            .is_some_and(|r| r.contains("forbidden")),
        "{event:#}"
    );
    assert!(event["mcp"].get("upstream_status").is_none(), "{event:#}");
    assert!(event["mcp"].get("target").is_none(), "{event:#}");

    let first = s.post_plain("/plain", &tool_call("limited"));
    assert_eq!(first.status, 200, "{first:?}");
    let second = s.post_plain("/plain", &tool_call("limited"));
    assert_eq!(second.status, 429, "{second:?}");
    let events = s.events_named("limited", 2);
    assert_eq!(events.len(), 2, "{events:#?}");
    let decisions: Vec<&str> = events
        .iter()
        .map(|e| e["mcp"]["decision"].as_str().unwrap())
        .collect();
    assert_eq!(decisions, ["allowed", "rate_limited"], "{events:#?}");
    assert_eq!(events[1]["status_code"], 429, "{events:#?}");
    assert!(
        events[1]["mcp"].get("upstream_status").is_none(),
        "{events:#?}"
    );

    s.assert_nothing_secret(&[]);
}

/// On a route with `authorization`, the caller of an accepted token is
/// recorded: its subject, client and issuer, never the token.
#[test]
fn the_caller_of_an_authorized_route_is_recorded() {
    let s = setup();
    let token = s.token();
    let auth = format!("Authorization: Bearer {token}\r\n");
    // The key set is fetched in the background.
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        let r = s.post("/authed", &tool_call("warmup"), &auth);
        if r.status == 200 {
            break;
        }
        assert!(Instant::now() < deadline, "never accepted: {r:?}");
        std::thread::sleep(Duration::from_millis(200));
    }

    let r = s.post("/authed", &tool_call("whoami"), &auth);
    assert_eq!(r.status, 200, "{r:?}");
    let event = s.event_named("whoami");
    assert_common(&event, "authed", "/authed");
    assert_eq!(
        event["mcp"]["caller"],
        json!({"subject": "alice", "client_id": "app-client", "issuer": s.issuer}),
        "{event:#}"
    );
    assert_eq!(event["user_id"], "alice", "{event:#}");

    // A request refused for its token is not attributed to a call: the body
    // is not read before the caller is authenticated.
    let r = s.post(
        "/authed",
        &tool_call("refused-for-its-token"),
        "Authorization: Bearer not-a-token\r\n",
    );
    assert_eq!(r.status, 401, "{r:?}");
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        s.mcp_events()
            .iter()
            .all(|e| e["mcp"]["name"] != "refused-for-its-token"),
        "{:#?}",
        s.mcp_events()
    );

    // The signature alone would do; the whole token is checked.
    let signature = token.rsplit('.').next().unwrap();
    s.assert_nothing_secret(&[&token, signature, "not-a-token"]);
}

/// Arguments are recorded only as a route asks: not at all by default, by
/// their size, or by their size and the SHA-256 of their canonical JSON.
#[test]
fn argument_size_and_digest_only_when_asked_for() {
    let s = setup();
    let canonical = format!(r#"{{"n":1,"q":"{ARGUMENT}"}}"#);

    let r = s.post_plain("/plain", &tool_call("default-args"));
    assert_eq!(r.status, 200, "{r:?}");
    let event = s.event_named("default-args");
    assert!(event["mcp"].get("arguments").is_none(), "{event:#}");

    let r = s.post_plain("/size", &tool_call("sized-args"));
    assert_eq!(r.status, 200, "{r:?}");
    let event = s.event_named("sized-args");
    assert_eq!(
        event["mcp"]["arguments"],
        json!({"size": canonical.len()}),
        "{event:#}"
    );

    // The same arguments in another key order and spacing hash the same.
    let reordered = format!(
        r#"{{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{{"arguments":{{ "q" : "{ARGUMENT}", "n" : 1 }},"name":"hashed-args"}}}}"#
    );
    let r = s.post_plain("/hash", &reordered);
    assert_eq!(r.status, 200, "{r:?}");
    let event = s.event_named("hashed-args");
    assert_eq!(
        event["mcp"]["arguments"],
        json!({
            "size": canonical.len(),
            "sha256": hex::encode(Sha256::digest(canonical.as_bytes())),
        }),
        "{event:#}"
    );

    s.assert_nothing_secret(&[]);
}

/// A call the route allowed and one of its body agents then refused is
/// recorded as refused by the agent, on a plain and on a multiplexing route.
#[test]
fn a_call_an_agent_refuses_is_recorded_as_such() {
    let s = setup();
    let blocked = |path: &str, name: &str| {
        let body = json!({"jsonrpc":"2.0","id":7,"method":"tools/call",
            "params":{"name":name,"arguments":{"q":"block-me"}}})
        .to_string();
        s.post_plain(path, &body)
    };
    // The agent connects in the background (`failure-mode "open"` lets
    // calls through until it has).
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let r = blocked("/inspected", "warmup-block");
        if r.status == 403 {
            break;
        }
        assert!(Instant::now() < deadline, "the agent never blocked: {r:?}");
        std::thread::sleep(Duration::from_millis(200));
    }

    let r = blocked("/inspected", "refused-by-agent");
    assert_eq!(r.status, 403, "{r:?}");
    let event = s.event_named("refused-by-agent");
    assert_common(&event, "inspected", "/inspected");
    assert_eq!(event["mcp"]["decision"], "agent_refused", "{event:#}");
    assert_eq!(event["status_code"], 403, "{event:#}");
    assert!(event["mcp"].get("target").is_none(), "{event:#}");

    let r = blocked("/mux", "a.refused-by-agent");
    assert_eq!(r.status, 403, "{r:?}");
    let event = s.event_named("a.refused-by-agent");
    assert_eq!(event["mcp"]["decision"], "agent_refused", "{event:#}");
    assert_eq!(
        event["mcp"]["upstream_name"], "refused-by-agent",
        "{event:#}"
    );
    assert!(
        !s.mux_a
            .lock()
            .unwrap()
            .iter()
            .any(|b| b.contains("block-me")),
        "the refused call reached the upstream"
    );
}
