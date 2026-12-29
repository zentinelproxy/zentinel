//! A tool call on a route that fronts several MCP servers gets the controls a
//! call on a plain MCP route gets: the route's body agents inspect it, and
//! rate limits keyed on the MCP tool apply. The call used to be rewritten and
//! forwarded before either ran.
//!
//! The route's header agents decide before the gateway answers a request
//! itself (`initialize`, a merged listing) or contacts an upstream for it:
//! an agent that refuses a request leaves the MCP servers untouched.
//!
//! Runs the real binary with a v2 agent and an MCP server stub.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zentinel_agent_protocol::v2::server::AgentHandlerV2;
use zentinel_agent_protocol::v2::uds_server::UdsAgentServerV2;
use zentinel_agent_protocol::v2::AgentCapabilities;
use zentinel_agent_protocol::{
    AgentResponse, EventType, RequestBodyChunkEvent, RequestHeadersEvent,
};

mod support;
use support::{listen_local, start_proxy, ProxyProcess};

/// An MCP server stub: answers `initialize` with a session, any other request
/// with a result, and records every request body it is sent.
fn spawn_mcp_server(listener: TcpListener, seen: Arc<Mutex<Vec<String>>>) {
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let seen = seen.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                loop {
                    let mut length = 0usize;
                    let mut line = String::new();
                    let mut got_request = false;
                    while reader.read_line(&mut line).is_ok() && line != "\r\n" && !line.is_empty()
                    {
                        got_request = true;
                        if let Some((name, value)) = line.split_once(':') {
                            if name.eq_ignore_ascii_case("content-length") {
                                length = value.trim().parse().unwrap_or(0);
                            }
                        }
                        line.clear();
                    }
                    if !got_request {
                        return;
                    }
                    let mut body = vec![0; length];
                    if reader.read_exact(&mut body).is_err() {
                        return;
                    }
                    let body = String::from_utf8_lossy(&body).into_owned();
                    let id = serde_json::from_str::<serde_json::Value>(&body)
                        .ok()
                        .and_then(|v| v.get("id").cloned())
                        .unwrap_or(serde_json::Value::Null);
                    let initialize = body.contains("\"initialize\"");
                    seen.lock().unwrap().push(body);
                    let reply = if initialize {
                        serde_json::json!({"jsonrpc":"2.0","id":id,"result":{
                            "protocolVersion":"2025-11-25","capabilities":{"tools":{}},
                            "serverInfo":{"name":"stub","version":"1"}}})
                    } else {
                        serde_json::json!({"jsonrpc":"2.0","id":id,"result":{
                            "content":[{"type":"text","text":"ok"}]}})
                    }
                    .to_string();
                    if write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                         Mcp-Session-Id: stub-session\r\nContent-Length: {}\r\n\r\n{reply}",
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
}

/// The body of a `tools/call` for `tool` with `argument`.
fn tool_call(tool: &str, argument: &str) -> String {
    serde_json::json!({
        "jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": {"name": tool, "arguments": {"q": argument}}
    })
    .to_string()
}

/// The body of a JSON-RPC request for `method`, without parameters.
fn rpc(method: &str) -> String {
    serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method}).to_string()
}

/// Status of a `tools/call` for `tool` with `argument`.
fn call_tool(port: u16, tool: &str, argument: &str) -> (u16, String) {
    send(port, "POST", &tool_call(tool, argument), "")
}

/// Status and raw response of a `method` request to `/mcp` with `body` and
/// the `extra` header lines (each ending in CRLF).
fn send(port: u16, method: &str, body: &str, extra: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        stream,
        "{method} /mcp HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
         Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n\
         MCP-Protocol-Version: 2026-07-28\r\n{extra}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let raw = String::from_utf8_lossy(&raw).into_owned();
    let status = raw
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, raw)
}

/// Blocks a request body containing `block-me`.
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
        use base64::Engine;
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

/// Refuses (401) a request without `X-Auth: let-me-in`, and counts the
/// request headers it is sent.
struct Auth {
    calls: Arc<AtomicUsize>,
}

const AUTH_HEADER: &str = "X-Auth: let-me-in\r\n";

#[async_trait::async_trait]
impl AgentHandlerV2 for Auth {
    fn capabilities(&self) -> AgentCapabilities {
        AgentCapabilities::new("inspector", "Auth", "0.1.0").with_event(EventType::RequestHeaders)
    }

    async fn on_request_headers(&self, event: RequestHeadersEvent) -> AgentResponse {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let authorised = event.headers.iter().any(|(name, values)| {
            name.eq_ignore_ascii_case("x-auth") && values.iter().any(|v| v == "let-me-in")
        });
        if authorised {
            AgentResponse::default_allow()
        } else {
            AgentResponse::block(401, Some("authentication required".to_string()))
        }
    }
}

struct Setup {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
    other_seen: Arc<Mutex<Vec<String>>>,
    _proxy: ProxyProcess,
    _rt: tokio::runtime::Runtime,
    _dir: tempfile::TempDir,
}

/// A route fronting two MCP servers under the prefixes `a` and `b` (a route
/// with one is a plain MCP route), with `filters`, and the `Inspector` agent.
fn setup(filters: &str, filter_blocks: &str) -> Setup {
    setup_with(filters, filter_blocks, Some(Box::new(Inspector)), "")
}

/// As [`setup`], with `agent` behind the `inspector` agent (none: nothing
/// listens on its socket), warmed up with a tool call carrying the `warm_up`
/// header lines. Without an agent there is no warm-up. What the warm-up sent
/// the MCP servers is forgotten.
fn setup_with(
    filters: &str,
    filter_blocks: &str,
    agent: Option<Box<dyn AgentHandlerV2>>,
    warm_up: &str,
) -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("inspector.sock");
    let rt = tokio::runtime::Runtime::new().unwrap();
    let warm = agent.is_some();
    if let Some(agent) = agent {
        let server = UdsAgentServerV2::new("inspector", socket.clone(), agent);
        rt.spawn(async move {
            let _ = server.run().await;
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        while !socket.exists() {
            assert!(Instant::now() < deadline, "the agent never listened");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    let (mcp_listener, mcp_port) = listen_local();
    let (other_listener, other_port) = listen_local();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let other_seen = Arc::new(Mutex::new(Vec::new()));
    spawn_mcp_server(mcp_listener, seen.clone());
    spawn_mcp_server(other_listener, other_seen.clone());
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
    upstream "mcp-a" {{
        target "127.0.0.1:{mcp_port}"
    }}
    upstream "mcp-b" {{
        target "127.0.0.1:{other_port}"
    }}
}}
agents {{
    agent "inspector" type="custom" {{
        unix-socket "{socket}"
        events "request_headers" "request_body"
        timeout-ms 2000
    }}
}}
filters {{
    {filter_blocks}
}}
routes {{
    route "mcp" {{
        matches {{ path "/mcp" }}
        upstream "mcp-a"
        filters {filters}
        mcp {{
            require-validated-version #false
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
"#,
            socket = socket.display()
        )
    };
    let (proxy, ports) = start_proxy(dir.path(), 1, config);
    let port = ports[0];
    // The agent connects in the background: wait until a call goes through.
    let deadline = Instant::now() + Duration::from_secs(10);
    if warm {
        loop {
            let (status, _) = send(port, "POST", &tool_call("a.warmup", "fine"), warm_up);
            if status == 200 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the route never answered 200: {status}"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    seen.lock().unwrap().clear();
    other_seen.lock().unwrap().clear();
    Setup {
        port,
        seen,
        other_seen,
        _proxy: proxy,
        _rt: rt,
        _dir: dir,
    }
}

const INSPECTOR: &str = r#"filter "inspector" {
        type "agent"
        agent "inspector"
        failure-mode "closed"
    }"#;

/// The route's body agent inspects the tool call: a call it blocks gets 403
/// and never reaches the MCP server; one it allows arrives with the tool
/// name the server knows.
#[test]
fn a_body_agent_inspects_a_multiplexed_tool_call() {
    let setup = setup("\"inspector\"", INSPECTOR);
    let (status, raw) = call_tool(setup.port, "a.search", "please block-me now");
    assert_eq!(status, 403, "{raw}");
    let seen = setup.seen.lock().unwrap().clone();
    assert!(
        !seen.iter().any(|b| b.contains("block-me")),
        "the blocked call reached the MCP server: {seen:?}"
    );

    let (status, raw) = call_tool(setup.port, "a.search", "harmless");
    assert_eq!(status, 200, "{raw}");
    let seen = setup.seen.lock().unwrap().clone();
    assert!(
        seen.iter()
            .any(|b| b.contains("harmless") && b.contains("\"name\":\"search\"")),
        "the allowed call did not reach the server under its own name: {seen:?}"
    );
}

/// A rate limit keyed on the MCP tool applies to a multiplexed tool call.
#[test]
fn a_per_tool_rate_limit_applies_to_a_multiplexed_tool_call() {
    let limit = r#"filter "per-tool" {
        type "rate-limit"
        key "mcp-tool"
        max-rps 1
        burst 1
    }"#;
    let setup = setup("\"per-tool\"", limit);
    // `setup` spent the warm-up tool's budget; this tool has its own.
    let (first, raw) = call_tool(setup.port, "a.expensive", "one");
    assert_eq!(first, 200, "{raw}");
    let (second, raw) = call_tool(setup.port, "a.expensive", "two");
    assert_eq!(second, 429, "{raw}");
    let seen = setup.seen.lock().unwrap().clone();
    assert!(
        !seen.iter().any(|b| b.contains("\"two\"")),
        "the rate-limited call reached the MCP server: {seen:?}"
    );
}

/// A multiplexing route serves no resources. A tool name next to the `uri` does
/// not turn a `resources/read` into a call that is routed by that name.
#[test]
fn a_resource_read_is_not_routed_by_a_name_next_to_its_uri() {
    let setup = setup("\"inspector\"", INSPECTOR);
    for params in [
        serde_json::json!({"name": "a.search", "uri": "docs://not-for-you"}),
        serde_json::json!({"uri": "docs://not-for-you"}),
    ] {
        let body = serde_json::json!({
            "jsonrpc": "2.0", "id": 7, "method": "resources/read", "params": params
        })
        .to_string();
        let (_, raw) = send(setup.port, "POST", &body, "");
        assert!(raw.contains("\"error\""), "{raw}");
    }
    let seen = setup.upstream_requests();
    assert!(
        !seen.iter().any(|b| b.contains("not-for-you")),
        "a resource request reached an MCP server: {seen:?}"
    );
}

impl Setup {
    /// Every request either MCP server has been sent.
    fn upstream_requests(&self) -> Vec<String> {
        let mut all = self.seen.lock().unwrap().clone();
        all.extend(self.other_seen.lock().unwrap().iter().cloned());
        all
    }
}

/// A header agent decides before the gateway answers a request itself or
/// contacts an upstream for it. Without the header it asks for, nothing on
/// the route reaches an MCP server: not `initialize`, not a listing (which
/// asks every upstream), not a tool call (whose upstream is initialised
/// first), not a notification, `GET` or `DELETE`. Each request is sent to the
/// agent exactly once, a proxied tool call included.
#[test]
fn a_header_agent_decides_before_the_multiplexing_route_answers() {
    let calls = Arc::new(AtomicUsize::new(0));
    let setup = setup_with(
        "\"inspector\"",
        INSPECTOR,
        Some(Box::new(Auth {
            calls: calls.clone(),
        })),
        AUTH_HEADER,
    );
    let notification =
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}).to_string();
    let refused = [
        ("POST", rpc("initialize")),
        ("POST", rpc("tools/list")),
        ("POST", rpc("prompts/list")),
        ("POST", tool_call("a.search", "anything")),
        ("POST", tool_call("b.search", "anything")),
        ("POST", notification),
        ("GET", String::new()),
        ("DELETE", String::new()),
    ];
    for (method, body) in &refused {
        calls.store(0, Ordering::SeqCst);
        let (status, raw) = send(setup.port, method, body, "");
        assert_eq!(status, 401, "{method} {body}: {raw}");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "{method} {body}: the agent was not asked exactly once"
        );
    }
    assert_eq!(
        setup.upstream_requests(),
        Vec::<String>::new(),
        "a refused request reached an MCP server"
    );

    // With the header, the gateway answers and the servers are asked.
    calls.store(0, Ordering::SeqCst);
    let (status, raw) = send(setup.port, "POST", &rpc("initialize"), AUTH_HEADER);
    assert_eq!(status, 200, "{raw}");
    assert!(raw.contains("zentinel-gateway"), "{raw}");
    let (status, raw) = send(setup.port, "POST", &rpc("tools/list"), AUTH_HEADER);
    assert_eq!(status, 200, "{raw}");
    assert!(
        setup
            .seen
            .lock()
            .unwrap()
            .iter()
            .any(|b| b.contains("tools/list"))
            && setup
                .other_seen
                .lock()
                .unwrap()
                .iter()
                .any(|b| b.contains("tools/list")),
        "the allowed listing was not asked of every upstream: {:?}",
        setup.upstream_requests()
    );
    let (status, raw) = send(
        setup.port,
        "POST",
        &tool_call("a.search", "allowed-call"),
        AUTH_HEADER,
    );
    assert_eq!(status, 200, "{raw}");
    assert!(
        setup
            .seen
            .lock()
            .unwrap()
            .iter()
            .any(|b| b.contains("allowed-call")),
        "the allowed call did not reach its server: {:?}",
        setup.upstream_requests()
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        3,
        "each allowed request is sent to the agent exactly once"
    );
}

/// A fail-closed agent that cannot be reached refuses the requests the
/// gateway would otherwise answer itself, and no MCP server is asked.
#[test]
fn a_dead_fail_closed_agent_refuses_multiplexed_requests() {
    let setup = setup_with("\"inspector\"", INSPECTOR, None, "");
    for body in [
        rpc("initialize"),
        rpc("tools/list"),
        tool_call("a.search", "x"),
    ] {
        let (status, raw) = send(setup.port, "POST", &body, "");
        assert!(status >= 500, "{body}: {raw}");
    }
    assert_eq!(
        setup.upstream_requests(),
        Vec::<String>::new(),
        "a refused request reached an MCP server"
    );
}
