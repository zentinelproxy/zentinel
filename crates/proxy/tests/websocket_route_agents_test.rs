//! WebSocket frames go to the route's agents, under the route's failure
//! mode (#586).
//!
//! Frames never reached an agent: `AgentV2::call_event` had no case for
//! them and answered every frame "Unsupported event type", a failed call
//! that the agent-level `failure-mode` then decided (open by default, so
//! every frame passed uninspected; closed closed every connection). And the
//! frame dispatch ignored the route: every loaded agent subscribed to
//! frames saw every route's.
//!
//! On a route whose agent subscribes to response bodies, no upgrade
//! succeeded: the proxy gave the 101 the `Connection: close` and chunked
//! framing it gives a response whose body agents inspect, and clients refuse
//! a 101 without `Connection: upgrade`.
//!
//! This runs the real binary against a WebSocket echo backend and in-test
//! v2 agents, and checks what the client gets back. Pingora's proxy loop can
//! end an upgraded connection right after the 101 (see
//! `websocket_undecodable_frames_test.rs`), so a connection that is pinged
//! first and ends before the pong is replaced, and reported.

#![cfg(unix)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::{Bytes, Message};

use zentinel_agent_protocol::v2::server::AgentHandlerV2;
use zentinel_agent_protocol::v2::uds_server::UdsAgentServerV2;
use zentinel_agent_protocol::v2::AgentCapabilities;
use zentinel_agent_protocol::{
    AgentResponse, EventType, HeaderOp, RequestHeadersEvent, ResponseBodyChunkEvent,
    ResponseHeadersEvent, WebSocketFrameEvent,
};

mod support;
use support::{start_proxy, ProxyProcess};

/// How many times in a row a connection is upgraded when the proxy ends it
/// right after the 101.
const UPGRADE_ATTEMPTS: usize = 5;

/// A WebSocket backend that echoes every text frame; its port.
async fn spawn_echo_backend() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                while let Some(Ok(message)) = ws.next().await {
                    if message.is_text() && ws.send(message).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

/// Drops client frames containing "secret"; counts the data frames it sees.
/// Control frames are allowed and not counted: each connection is checked
/// with a ping first.
struct Guard {
    frames: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl AgentHandlerV2 for Guard {
    fn capabilities(&self) -> AgentCapabilities {
        AgentCapabilities::new("guard", "Guard", "0.1.0")
            .with_event(EventType::RequestHeaders)
            .with_event(EventType::WebSocketFrame)
    }

    async fn on_request_headers(&self, _event: RequestHeadersEvent) -> AgentResponse {
        AgentResponse::default_allow()
    }

    async fn on_websocket_frame(&self, event: WebSocketFrameEvent) -> AgentResponse {
        use base64::Engine;
        if matches!(event.opcode.as_str(), "ping" | "pong" | "close") {
            return AgentResponse::websocket_allow();
        }
        self.frames.fetch_add(1, Ordering::SeqCst);
        let data = base64::engine::general_purpose::STANDARD
            .decode(&event.data)
            .unwrap_or_default();
        if event.client_to_server && String::from_utf8_lossy(&data).contains("secret") {
            AgentResponse::websocket_drop()
        } else {
            AgentResponse::websocket_allow()
        }
    }
}

/// Subscribes to response headers and bodies, as an agent that inspects
/// responses does; records the status of each response it sees, sets
/// `x-reader: seen` on it, and counts the body chunks.
struct Reader {
    statuses: Arc<Mutex<Vec<u16>>>,
    body_chunks: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl AgentHandlerV2 for Reader {
    fn capabilities(&self) -> AgentCapabilities {
        AgentCapabilities::new("reader", "Reader", "0.1.0")
            .with_event(EventType::ResponseHeaders)
            .with_event(EventType::ResponseBodyChunk)
    }

    async fn on_response_headers(&self, event: ResponseHeadersEvent) -> AgentResponse {
        self.statuses.lock().unwrap().push(event.status);
        AgentResponse::default_allow().add_response_header(HeaderOp::Set {
            name: "x-reader".to_string(),
            value: "seen".to_string(),
        })
    }

    async fn on_response_body_chunk(&self, _event: ResponseBodyChunkEvent) -> AgentResponse {
        self.body_chunks.fetch_add(1, Ordering::SeqCst);
        AgentResponse::default_allow()
    }
}

struct Setup {
    port: u16,
    guard_frames: Arc<AtomicUsize>,
    bystander_frames: Arc<AtomicUsize>,
    reader_statuses: Arc<Mutex<Vec<u16>>>,
    reader_body_chunks: Arc<AtomicUsize>,
    _proxy: ProxyProcess,
    _dir: tempfile::TempDir,
}

async fn start_agent(
    dir: &std::path::Path,
    name: &str,
    handler: Box<dyn AgentHandlerV2>,
) -> String {
    let socket = dir.join(format!("{name}.sock"));
    let server = UdsAgentServerV2::new(name, socket.clone(), handler);
    tokio::spawn(async move {
        let _ = server.run().await;
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "agent {name} never listened");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    socket.display().to_string()
}

async fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let guard_frames = Arc::new(AtomicUsize::new(0));
    let bystander_frames = Arc::new(AtomicUsize::new(0));
    let reader_statuses = Arc::new(Mutex::new(Vec::new()));
    let reader_body_chunks = Arc::new(AtomicUsize::new(0));
    let guard = start_agent(
        dir.path(),
        "guard",
        Box::new(Guard {
            frames: guard_frames.clone(),
        }),
    )
    .await;
    let bystander = start_agent(
        dir.path(),
        "bystander",
        Box::new(Guard {
            frames: bystander_frames.clone(),
        }),
    )
    .await;
    let reader = start_agent(
        dir.path(),
        "reader",
        Box::new(Reader {
            statuses: reader_statuses.clone(),
            body_chunks: reader_body_chunks.clone(),
        }),
    )
    .await;
    let down = dir.path().join("down.sock").display().to_string();

    let backend = spawn_echo_backend().await;

    // `guard` is on route "/guarded"; `bystander` subscribes to frames but
    // is on no route's filters, and closes nothing -- it only counts. `down`
    // is never reachable: its own failure-mode says open, its filter on
    // "/closed" says closed. `reader` subscribes to response bodies and is on
    // "/tunnel", which does not inspect frames, and on "/inspected", with
    // `guard`, which does.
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
    upstream "backend" {{
        target "127.0.0.1:{backend}"
    }}
}}
agents {{
    agent "guard" type="custom" {{
        unix-socket "{guard}"
        events "request_headers" "websocket_frame"
        timeout-ms 2000
    }}
    agent "bystander" type="custom" {{
        unix-socket "{bystander}"
        events "websocket_frame"
        timeout-ms 2000
    }}
    agent "down" type="custom" {{
        unix-socket "{down}"
        events "websocket_frame"
        timeout-ms 200
        connect-timeout-ms 200
    }}
    agent "reader" type="custom" {{
        unix-socket "{reader}"
        events "response_headers" "response_body"
        timeout-ms 2000
    }}
}}
filters {{
    filter "guard" {{
        type "agent"
        agent "guard"
        failure-mode "closed"
    }}
    filter "down" {{
        type "agent"
        agent "down"
        failure-mode "closed"
    }}
    filter "reader" {{
        type "agent"
        agent "reader"
        failure-mode "closed"
    }}
}}
routes {{
    route "guarded" {{
        matches {{ path-prefix "/guarded" }}
        upstream "backend"
        websocket #true
        websocket-inspection #true
        filters "guard"
    }}
    route "closed" {{
        matches {{ path-prefix "/closed" }}
        upstream "backend"
        websocket #true
        websocket-inspection #true
        filters "down"
    }}
    route "tunnel" {{
        matches {{ path-prefix "/tunnel" }}
        upstream "backend"
        websocket #true
        filters "reader"
    }}
    route "inspected" {{
        matches {{ path-prefix "/inspected" }}
        upstream "backend"
        websocket #true
        websocket-inspection #true
        filters "guard" "reader"
    }}
}}
observability {{
    metrics {{ enabled #false }}
}}
"#
        )
    };
    let (proxy, ports) = tokio::task::block_in_place(|| start_proxy(dir.path(), 1, config));
    let port = ports[0];
    Setup {
        port,
        guard_frames,
        bystander_frames,
        reader_statuses,
        reader_body_chunks,
        _proxy: proxy,
        _dir: dir,
    }
}

type Client =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn connect(port: u16, path: &str) -> Client {
    let url = format!("ws://127.0.0.1:{port}{path}");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match tokio_tungstenite::connect_async(&url).await {
            Ok((ws, _)) => return ws,
            Err(e) => {
                assert!(Instant::now() < deadline, "could not connect to {url}: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// Upgrades a connection to `path`, and checks with a ping that the proxy
/// keeps it. A connection that the proxy ends before the pong is replaced,
/// up to `UPGRADE_ATTEMPTS` times; one that cannot be made is tried again
/// for up to 10 seconds. A refused upgrade, or any other answer to the
/// ping, fails the test at once. Returns the connection, its 101, and how
/// many upgrades it took.
async fn upgrade(
    port: u16,
    path: &str,
) -> (
    Client,
    tokio_tungstenite::tungstenite::handshake::client::Response,
    usize,
) {
    use tokio_tungstenite::tungstenite::Error;
    let url = format!("ws://127.0.0.1:{port}{path}");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut upgrades = 0;
    while upgrades < UPGRADE_ATTEMPTS {
        let (mut ws, response) = match tokio_tungstenite::connect_async(&url).await {
            Ok(upgraded) => upgraded,
            Err(Error::Io(e)) if Instant::now() < deadline => {
                eprintln!("could not connect to {url}, trying again: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            Err(e) => panic!("the upgrade on {path} failed: {e}"),
        };
        upgrades += 1;
        match ws.send(Message::Ping(Bytes::new())).await {
            Err(e) if connection_ended(&e) => {}
            Err(e) => panic!("could not ping {path}: {e}"),
            Ok(()) => match tokio::time::timeout(Duration::from_secs(5), ws.next()).await {
                Ok(Some(Ok(Message::Pong(_)))) => return (ws, response, upgrades),
                Ok(None) => {}
                Ok(Some(Err(e))) if connection_ended(&e) => {}
                other => panic!("no pong on {path} after the upgrade: {other:?}"),
            },
        }
        eprintln!(
            "the proxy ended an upgraded connection to {path} before it answered \
             a ping (attempt {upgrades} of {UPGRADE_ATTEMPTS})"
        );
    }
    panic!("the proxy ended {UPGRADE_ATTEMPTS} upgraded connections to {path} in a row");
}

/// Whether the client library reports that the peer ended the connection
/// without a closing handshake.
fn connection_ended(e: &tokio_tungstenite::tungstenite::Error) -> bool {
    use std::io::ErrorKind;
    use tokio_tungstenite::tungstenite::error::ProtocolError;
    use tokio_tungstenite::tungstenite::Error;
    match e {
        Error::Protocol(ProtocolError::ResetWithoutClosingHandshake) => true,
        Error::Io(e) => matches!(
            e.kind(),
            ErrorKind::ConnectionReset
                | ErrorKind::ConnectionAborted
                | ErrorKind::BrokenPipe
                | ErrorKind::UnexpectedEof
        ),
        _ => false,
    }
}

/// The next message, or `None` if nothing arrives within `wait`.
async fn next_message(ws: &mut Client, wait: Duration) -> Option<Message> {
    tokio::time::timeout(wait, ws.next())
        .await
        .ok()
        .flatten()
        .and_then(|m| m.ok())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn frames_go_to_the_routes_agents_under_the_routes_failure_mode() {
    let setup = setup().await;

    // The route's agent inspects frames: it drops the one with "secret",
    // and the others are echoed.
    let (mut ws, _, _) = upgrade(setup.port, "/guarded").await;
    ws.send(Message::text("hello")).await.unwrap();
    let echoed = next_message(&mut ws, Duration::from_secs(5)).await;
    assert_eq!(echoed, Some(Message::text("hello")));

    ws.send(Message::text("my secret")).await.unwrap();
    ws.send(Message::text("after")).await.unwrap();
    let echoed = next_message(&mut ws, Duration::from_secs(5)).await;
    assert_eq!(
        echoed,
        Some(Message::text("after")),
        "the frame with \"secret\" must be dropped by the route's agent"
    );
    assert!(
        setup.guard_frames.load(Ordering::SeqCst) >= 3,
        "the route's agent saw {} frames",
        setup.guard_frames.load(Ordering::SeqCst)
    );
    assert_eq!(
        setup.bystander_frames.load(Ordering::SeqCst),
        0,
        "an agent on no route's filters must not see the route's frames"
    );
    let _ = ws.close(None).await;

    // A route whose agent cannot be reached follows its filter's
    // failure-mode "closed" -- not the agent's own, which is unset (and
    // was open by default): the first frame ends the connection. The proxy
    // drops it (a 1011 close frame is accepted too); it must neither echo
    // the frame nor keep the connection open.
    let mut ws = connect(setup.port, "/closed").await;
    ws.send(Message::text("hello")).await.unwrap();
    match tokio::time::timeout(Duration::from_secs(5), ws.next()).await {
        Err(_) => panic!("the connection stayed open after a fail-closed frame"),
        Ok(None) | Ok(Some(Err(_))) => {}
        Ok(Some(Ok(Message::Close(frame)))) => {
            if let Some(frame) = frame {
                assert_eq!(frame.code, CloseCode::Error, "{frame:?}");
            }
        }
        Ok(Some(Ok(other))) => panic!("expected the connection to end, got {other:?}"),
    }
}

/// A route whose agent subscribes to response bodies upgrades like any
/// other. A 101 has no body: it is passed on without the `Connection: close`
/// and chunked framing of a response whose body agents inspect. The agent
/// still sees the 101's headers, and its change to them applies. As before,
/// the frames are not sent to it as a body, and a route that inspects frames
/// still sends them to its frame agent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_route_whose_agent_reads_response_bodies_still_upgrades() {
    let setup = setup().await;

    let mut upgrades = 0;
    for path in ["/tunnel", "/inspected"] {
        let (mut ws, response, tries) = upgrade(setup.port, path).await;
        upgrades += tries;
        let headers = response.headers();
        assert!(
            headers.get("transfer-encoding").is_none(),
            "a 101 must not carry Transfer-Encoding ({path}): {headers:?}"
        );
        let connection_close = headers
            .get_all("connection")
            .iter()
            .flat_map(|value| value.to_str().unwrap_or_default().split(','))
            .any(|token| token.trim().eq_ignore_ascii_case("close"));
        assert!(
            !connection_close,
            "a 101 must not carry Connection: close ({path}): {headers:?}"
        );
        assert_eq!(
            headers.get("x-reader").map(|v| v.as_bytes()),
            Some(&b"seen"[..]),
            "the agent's change to the 101's headers must apply ({path}): {headers:?}"
        );
        ws.send(Message::text("hello")).await.unwrap();
        let echoed = next_message(&mut ws, Duration::from_secs(5)).await;
        assert_eq!(echoed, Some(Message::text("hello")), "{path}");
        let _ = ws.close(None).await;
    }

    assert_eq!(
        *setup.reader_statuses.lock().unwrap(),
        vec![101; upgrades],
        "the agent sees the headers of each 101"
    );
    assert_eq!(
        setup.reader_body_chunks.load(Ordering::SeqCst),
        0,
        "the frames must not be sent to the agent as a response body"
    );
    assert_eq!(
        setup.guard_frames.load(Ordering::SeqCst),
        2,
        "the frame agent on \"/inspected\" must still see \"hello\" and its echo"
    );
}

/// A configuration with one agent on `transport` that subscribes to frames,
/// used by a route that inspects them.
fn frame_agent_config(transport: &str) -> String {
    format!(
        r#"
system {{ worker-threads 1 }}
listeners {{ listener "http" {{ address "127.0.0.1:1"; protocol "http"; }} }}
upstreams {{ upstream "chat-backend" {{ target "127.0.0.1:2"; }} }}
agents {{
    agent "ws-filter" {{
        type "custom"
        {transport}
        events "websocket-frame"
        timeout-ms 100
    }}
}}
filters {{
    filter "ws-filter" {{
        type "agent"
        agent "ws-filter"
        failure-mode "closed"
    }}
}}
routes {{
    route "chat" {{
        matches {{ path-prefix "/chat"; }}
        upstream "chat-backend"
        websocket #true
        websocket-inspection #true
        filters "ws-filter"
    }}
}}
"#
    )
}

/// What `zentinel test` makes of `config`: whether it passed, and its output.
fn zentinel_test(config: &str) -> (bool, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("zentinel.kdl");
    std::fs::write(&path, config).unwrap();
    let output = support::output(
        std::process::Command::new(env!("CARGO_BIN_EXE_zentinel")).args([
            "test",
            "-c",
            path.to_str().unwrap(),
        ]),
    );
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), text)
}

/// The proxy sends no frames to a gRPC agent: every frame of the route would
/// be a failed call to the agent. The configuration is refused where it is
/// checked, instead of loading and failing at the first frame.
#[test]
fn test_rejects_a_grpc_agent_subscribed_to_websocket_frames() {
    let (passed, text) = zentinel_test(&frame_agent_config(
        r#"grpc address="http://127.0.0.1:50051""#,
    ));
    assert!(!passed, "`zentinel test` passed: {text}");
    assert!(text.contains("Agent 'ws-filter'"), "{text}");
    assert!(
        text.contains("does not send WebSocket frames over"),
        "{text}"
    );
}

#[test]
fn test_accepts_a_unix_socket_agent_subscribed_to_websocket_frames() {
    let (passed, text) = zentinel_test(&frame_agent_config(
        r#"unix-socket "/tmp/ws-filter-config-check.sock""#,
    ));
    assert!(passed, "`zentinel test` failed: {text}");
}
