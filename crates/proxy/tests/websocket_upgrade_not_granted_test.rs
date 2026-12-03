//! A request that asks for a WebSocket upgrade is an ordinary HTTP request
//! until the upstream answers it with a 101.
//!
//! On a route with `websocket #true`, the proxy treated every request with
//! `Upgrade: websocket` as a WebSocket connection from the start. The body
//! filters passed what came from the client and from the upstream on as the
//! connection's stream, and the checks that read the request body before an
//! upstream is chosen left it alone. A body the client sends before the 101,
//! and the response to a request the upstream does not upgrade, are bodies
//! like any other: they now go to the route's body agents and count towards
//! its `max-body-size`. Once the 101 is sent, the connection's data is
//! handled as before.
//!
//! Runs the binary with in-test agents, a backend that never upgrades, a
//! WebSocket echo backend, and a backend that answers with a 101 once it has
//! read the body.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::{Bytes, Message};

use zentinel_agent_protocol::v2::server::AgentHandlerV2;
use zentinel_agent_protocol::v2::uds_server::UdsAgentServerV2;
use zentinel_agent_protocol::v2::AgentCapabilities;
use zentinel_agent_protocol::{
    AgentResponse, BodyMutation, EventType, RequestBodyChunkEvent, RequestHeadersEvent,
    ResponseBodyChunkEvent,
};

mod support;
use support::{listen_local, start_proxy, ProxyProcess};

const MARKER: &str = "UPSTREAM-MARKER-NOT-UPGRADED";

/// How many upgrades a test makes before it gives up on a connection that
/// stays open.
const UPGRADE_ATTEMPTS: usize = 5;

type Client =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Reads a chunked body from `reader`.
fn read_chunked(reader: &mut impl BufRead) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let mut size = String::new();
        reader.read_line(&mut size).ok()?;
        let size = usize::from_str_radix(size.trim().split(';').next()?, 16).ok()?;
        let mut chunk = vec![0; size + 2];
        reader.read_exact(&mut chunk).ok()?;
        if size == 0 {
            return Some(body);
        }
        body.extend_from_slice(&chunk[..size]);
    }
}

/// The header lines of a message, up to the empty line, lowercased names.
fn read_head(reader: &mut impl BufRead) -> Option<(String, Vec<(String, String)>)> {
    let mut start = String::new();
    reader.read_line(&mut start).ok()?;
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).ok()?;
        if line == "\r\n" || line.is_empty() {
            return Some((start, headers));
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
}

/// The body that follows `headers`, framed by them.
fn read_body(reader: &mut impl BufRead, headers: &[(String, String)]) -> Option<Vec<u8>> {
    let header = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.to_ascii_lowercase())
    };
    if header("transfer-encoding").is_some_and(|v| v.contains("chunked")) {
        return read_chunked(reader);
    }
    let length = header("content-length").and_then(|v| v.parse().ok());
    match length {
        Some(length) => {
            let mut body = vec![0; length];
            reader.read_exact(&mut body).ok()?;
            Some(body)
        }
        None => {
            let mut body = Vec::new();
            let _ = reader.read_to_end(&mut body);
            Some(body)
        }
    }
}

/// A backend that answers every request with 200 and [`MARKER`], and
/// records the body of each.
fn spawn_backend(listener: TcpListener, seen: Arc<Mutex<Vec<String>>>) {
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let seen = seen.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let Some((_, headers)) = read_head(&mut reader) else {
                    return;
                };
                // A request without framing has no body.
                let framed = headers
                    .iter()
                    .any(|(n, _)| n == "content-length" || n == "transfer-encoding");
                let body = if framed {
                    match read_body(&mut reader, &headers) {
                        Some(body) => body,
                        None => return,
                    }
                } else {
                    Vec::new()
                };
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&body).into_owned());
                let body = format!("{MARKER}\n");
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
}

/// A backend that answers every request with a 101 once it has read its
/// body, then sends back whatever comes after the 101. Records each body.
fn spawn_switching_backend(listener: TcpListener, seen: Arc<Mutex<Vec<String>>>) {
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let seen = seen.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let Some((_, headers)) = read_head(&mut reader) else {
                    return;
                };
                let Some(body) = read_body(&mut reader, &headers) else {
                    return;
                };
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&body).into_owned());
                let switched = stream.write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                      Connection: Upgrade\r\n\r\n",
                );
                if switched.is_err() {
                    return;
                }
                let mut data = [0u8; 1024];
                while let Ok(n) = reader.read(&mut data) {
                    if n == 0 || stream.write_all(&data[..n]).is_err() {
                        return;
                    }
                }
            });
        }
    });
}

/// A WebSocket backend that echoes every text frame; its port.
async fn spawn_echo_backend() -> u16 {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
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

/// Sends `request` as written and returns the status and body of the
/// response.
fn send_raw(port: u16, request: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut reader = BufReader::new(stream);
    let Some((start, headers)) = read_head(&mut reader) else {
        return (0, String::new());
    };
    let status = start
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = read_body(&mut reader, &headers).unwrap_or_default();
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// A request for `path` that asks for a WebSocket upgrade and carries
/// `body`, framed by `Content-Length`.
fn upgrade_request_with_body(path: &str, body: &str) -> String {
    format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nConnection: upgrade\r\n\
         Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// A plain GET for `path`.
fn get(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
}

/// Sends `request`, and `after` once the 101 comes back; returns what comes
/// back after the 101, as long as `after`. `None` if the connection ends, or
/// nothing comes back, first.
fn upgrade_and_send(port: u16, request: &str, after: &[u8]) -> Option<Vec<u8>> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let (start, _) = read_head(&mut reader)?;
    if start.is_empty() {
        return None;
    }
    assert!(start.starts_with("HTTP/1.1 101"), "{start}");
    stream.write_all(after).ok()?;
    let mut echoed = vec![0; after.len()];
    reader.read_exact(&mut echoed).ok()?;
    Some(echoed)
}

/// Records the bodies it gets. Blocks the path `/probe-block` (to show it is
/// connected) and a request body containing `block-me`, and replaces
/// `replace-me` in a request body with `replaced!!`, which is as long.
struct Inspector {
    requests: Arc<Mutex<Vec<String>>>,
    responses: Arc<Mutex<Vec<String>>>,
}

fn decode(data: &str) -> String {
    use base64::Engine;
    let data = base64::engine::general_purpose::STANDARD
        .decode(data)
        .unwrap_or_default();
    String::from_utf8_lossy(&data).into_owned()
}

#[async_trait::async_trait]
impl AgentHandlerV2 for Inspector {
    fn capabilities(&self) -> AgentCapabilities {
        AgentCapabilities::new("inspector", "Inspector", "0.1.0")
            .with_event(EventType::RequestHeaders)
            .with_event(EventType::RequestBodyChunk)
            .with_event(EventType::ResponseBodyChunk)
    }

    async fn on_request_headers(&self, event: RequestHeadersEvent) -> AgentResponse {
        if event.uri.contains("probe-block") {
            AgentResponse::block(403, None)
        } else {
            AgentResponse::default_allow()
        }
    }

    async fn on_request_body_chunk(&self, event: RequestBodyChunkEvent) -> AgentResponse {
        let data = decode(&event.data);
        self.requests.lock().unwrap().push(data.clone());
        if data.contains("block-me") {
            AgentResponse::block(403, None)
        } else if data.contains("replace-me") {
            use base64::Engine;
            let replaced = data.replace("replace-me", "replaced!!");
            AgentResponse::default_allow().with_request_body_mutation(BodyMutation::replace(
                event.chunk_index,
                base64::engine::general_purpose::STANDARD.encode(replaced),
            ))
        } else {
            AgentResponse::default_allow()
        }
    }

    async fn on_response_body_chunk(&self, event: ResponseBodyChunkEvent) -> AgentResponse {
        self.responses.lock().unwrap().push(decode(&event.data));
        AgentResponse::default_allow()
    }
}

/// What an agent saw.
#[derive(Clone, Default)]
struct Seen {
    requests: Arc<Mutex<Vec<String>>>,
    responses: Arc<Mutex<Vec<String>>>,
}

impl Seen {
    fn request_bodies(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }

    fn response_bodies(&self) -> Vec<String> {
        self.responses.lock().unwrap().clone()
    }
}

struct Setup {
    port: u16,
    backend: Arc<Mutex<Vec<String>>>,
    /// The bodies the backend that answers with a 101 got.
    switching: Arc<Mutex<Vec<String>>>,
    /// Subscribes to request and response bodies, on `/plain/` and `/echo/`.
    bodies: Seen,
    /// Subscribes to request bodies, on `/first/` and `/echo-first/`, in
    /// `request-body-mode "inspect-first"`.
    first: Seen,
    /// Subscribes to request bodies, on `/switch/`.
    requests: Seen,
    /// Subscribes to request bodies, on `/echo-stream/`, in
    /// `request-body-mode "stream"`.
    streaming: Seen,
    rt: tokio::runtime::Runtime,
    _proxy: ProxyProcess,
    _dir: tempfile::TempDir,
}

fn start_agent(rt: &tokio::runtime::Runtime, dir: &std::path::Path, name: &str) -> (String, Seen) {
    let socket = dir.join(format!("{name}.sock"));
    let seen = Seen::default();
    let server = UdsAgentServerV2::new(
        name,
        socket.clone(),
        Box::new(Inspector {
            requests: seen.requests.clone(),
            responses: seen.responses.clone(),
        }),
    );
    rt.spawn(async move {
        let _ = server.run().await;
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "agent {name} never listened");
        std::thread::sleep(Duration::from_millis(50));
    }
    (socket.display().to_string(), seen)
}

fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (bodies_socket, bodies) = start_agent(&rt, dir.path(), "bodies");
    let (first_socket, first) = start_agent(&rt, dir.path(), "first");
    let (requests_socket, requests) = start_agent(&rt, dir.path(), "requests");
    let (streaming_socket, streaming) = start_agent(&rt, dir.path(), "streaming");

    let (backend_listener, backend_port) = listen_local();
    let backend = Arc::new(Mutex::new(Vec::new()));
    spawn_backend(backend_listener, backend.clone());
    let (switching_listener, switching_port) = listen_local();
    let switching = Arc::new(Mutex::new(Vec::new()));
    spawn_switching_backend(switching_listener, switching.clone());
    let echo_port = rt.block_on(spawn_echo_backend());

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
    upstream "plain" {{
        target "127.0.0.1:{backend_port}"
    }}
    upstream "echo" {{
        target "127.0.0.1:{echo_port}"
    }}
    upstream "switching" {{
        target "127.0.0.1:{switching_port}"
    }}
}}
agents {{
    agent "bodies" type="custom" {{
        unix-socket "{bodies_socket}"
        events "request_headers" "request_body" "response_body"
        timeout-ms 2000
        failure-mode "closed"
    }}
    agent "first" type="custom" {{
        unix-socket "{first_socket}"
        events "request_headers" "request_body"
        request-body-mode "inspect-first"
        timeout-ms 2000
        failure-mode "closed"
    }}
    agent "requests" type="custom" {{
        unix-socket "{requests_socket}"
        events "request_headers" "request_body"
        timeout-ms 2000
        failure-mode "closed"
    }}
    agent "streaming" type="custom" {{
        unix-socket "{streaming_socket}"
        events "request_headers" "request_body"
        request-body-mode "stream"
        timeout-ms 2000
        failure-mode "closed"
    }}
}}
filters {{
    filter "bodies" {{
        type "agent"
        agent "bodies"
        failure-mode "closed"
    }}
    filter "first" {{
        type "agent"
        agent "first"
        failure-mode "closed"
    }}
    filter "requests" {{
        type "agent"
        agent "requests"
        failure-mode "closed"
    }}
    filter "streaming" {{
        type "agent"
        agent "streaming"
        failure-mode "closed"
    }}
}}
routes {{
    route "plain" {{
        matches {{ path-prefix "/plain/" }}
        upstream "plain"
        websocket #true
        filters "bodies"
        policies {{
            failure-mode "closed"
            max-body-size 64
        }}
    }}
    route "first" {{
        matches {{ path-prefix "/first/" }}
        upstream "plain"
        websocket #true
        filters "first"
        policies {{ failure-mode "closed"; }}
    }}
    route "echo" {{
        matches {{ path-prefix "/echo/" }}
        upstream "echo"
        websocket #true
        filters "bodies"
        policies {{ failure-mode "closed"; }}
    }}
    route "echo-stream" {{
        matches {{ path-prefix "/echo-stream/" }}
        upstream "echo"
        websocket #true
        filters "streaming"
        policies {{ failure-mode "closed"; }}
    }}
    route "echo-first" {{
        matches {{ path-prefix "/echo-first/" }}
        upstream "echo"
        websocket #true
        filters "first"
        policies {{ failure-mode "closed"; }}
    }}
    route "switch" {{
        matches {{ path-prefix "/switch/" }}
        upstream "switching"
        websocket #true
        filters "requests"
        policies {{ failure-mode "closed"; }}
    }}
}}
observability {{
    metrics {{ enabled #false }}
}}
"#
        )
    };
    let (proxy, ports) = start_proxy(dir.path(), 1, config);
    let port = ports[0];
    // Wait until every agent is connected and consulted.
    let deadline = Instant::now() + Duration::from_secs(10);
    for route in [
        "plain",
        "first",
        "echo",
        "echo-stream",
        "echo-first",
        "switch",
    ] {
        loop {
            let (status, _) = send_raw(port, &get(&format!("/{route}/probe-block")));
            if status == 403 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the agent on /{route}/ was never consulted: {status}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    Setup {
        port,
        backend,
        switching,
        bodies,
        first,
        requests,
        streaming,
        rt,
        _proxy: proxy,
        _dir: dir,
    }
}

impl Setup {
    fn backend_saw(&self, what: &str) -> bool {
        self.backend
            .lock()
            .unwrap()
            .iter()
            .any(|b| b.contains(what))
    }

    fn switching_backend_got(&self) -> Vec<String> {
        self.switching.lock().unwrap().clone()
    }
}

/// Upgrades a connection to `path`, and checks it with a ping. Pingora's
/// proxy loop can end an upgraded connection right after the 101; such a
/// connection is reported and replaced.
async fn upgrade(port: u16, path: &str) -> Client {
    let url = format!("ws://127.0.0.1:{port}{path}");
    for attempt in 1..=UPGRADE_ATTEMPTS {
        let (mut ws, _) = match tokio_tungstenite::connect_async(&url).await {
            Ok(upgraded) => upgraded,
            Err(e) => panic!("the upgrade on {path} failed: {e}"),
        };
        match ws.send(Message::Ping(Bytes::new())).await {
            Err(e) if connection_ended(&e) => {}
            Err(e) => panic!("could not ping {path}: {e}"),
            Ok(()) => match tokio::time::timeout(Duration::from_secs(5), ws.next()).await {
                Ok(Some(Ok(Message::Pong(_)))) => return ws,
                Ok(None) => {}
                Ok(Some(Err(e))) if connection_ended(&e) => {}
                other => panic!("no pong on {path} after the upgrade: {other:?}"),
            },
        }
        eprintln!(
            "the proxy ended an upgraded connection to {path} before it answered \
             a ping (attempt {attempt} of {UPGRADE_ATTEMPTS})"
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

/// The body of a request the upstream does not upgrade goes to the route's
/// body agents, and their decision on it is enforced.
#[test]
fn a_body_sent_with_an_upgrade_request_goes_to_the_body_agents() {
    let setup = setup();
    let (status, body) = send_raw(
        setup.port,
        &upgrade_request_with_body("/plain/upload", "{\"do\":\"block-me\"}"),
    );
    assert_eq!(status, 403, "{body}");
    assert!(!setup.backend_saw("block-me"));

    let (status, body) = send_raw(
        setup.port,
        &upgrade_request_with_body("/plain/upload", "{\"do\":\"fine-body\"}"),
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains(MARKER), "{body}");
    assert!(setup.backend_saw("{\"do\":\"fine-body\"}"));
    let requests = setup.bodies.request_bodies();
    assert!(
        requests.iter().any(|b| b.contains("fine-body")),
        "{requests:?}"
    );
}

/// An `inspect-first` agent decides on the body of a request that asks for
/// an upgrade before an upstream is chosen, as on any other request.
#[test]
fn an_inspect_first_agent_decides_on_the_body_of_an_upgrade_request() {
    let setup = setup();
    let (status, body) = send_raw(
        setup.port,
        &upgrade_request_with_body("/first/upload", "{\"do\":\"block-me\"}"),
    );
    assert_eq!(status, 403, "{body}");
    assert!(!setup.backend_saw("block-me"));
    let requests = setup.first.request_bodies();
    assert!(
        requests.iter().any(|b| b.contains("block-me")),
        "{requests:?}"
    );
}

/// A chunked body sent with an upgrade request counts towards the route's
/// `max-body-size` (64 bytes).
#[test]
fn a_body_sent_with_an_upgrade_request_counts_towards_the_body_size_limit() {
    let setup = setup();
    let body = format!("too-long-{}", "x".repeat(200));
    let request = format!(
        "POST /plain/upload HTTP/1.1\r\nHost: localhost\r\nConnection: upgrade\r\n\
         Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Transfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
        body.len()
    );
    let (status, response) = send_raw(setup.port, &request);
    assert_eq!(status, 413, "{response}");
    assert!(!setup.backend_saw("too-long"));
}

/// The response to an upgrade request the upstream answers without a 101
/// goes to the route's response body agents.
#[test]
fn the_response_to_an_upgrade_the_upstream_does_not_grant_goes_to_the_body_agents() {
    let setup = setup();
    let request = "GET /plain/refused HTTP/1.1\r\nHost: localhost\r\nConnection: upgrade\r\n\
         Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    let (status, body) = send_raw(setup.port, request);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains(MARKER), "{body}");
    let responses = setup.bodies.response_bodies();
    assert!(
        responses.iter().any(|b| b.contains(MARKER)),
        "{responses:?}"
    );
}

/// Once the upgrade is made, frames pass on to the upstream and back, past
/// the body agents, whichever `request-body-mode` they use: buffered (the
/// default), streamed, or read whole before an upstream is chosen. The agent
/// on `/echo/` also subscribes to response bodies, and gets no frames from
/// the upstream either.
#[test]
fn an_upgraded_connection_passes_frames_past_the_body_agents() {
    let setup = setup();
    setup.rt.block_on(async {
        for path in ["/echo/socket", "/echo-stream/socket", "/echo-first/socket"] {
            let mut ws = upgrade(setup.port, path).await;
            let text = format!("block-me over {path}");
            ws.send(Message::text(text.clone())).await.unwrap();
            let echoed = tokio::time::timeout(Duration::from_secs(5), ws.next())
                .await
                .unwrap_or_else(|_| panic!("no echo on {path}"));
            match echoed {
                Some(Ok(Message::Text(echoed))) => assert_eq!(echoed.as_str(), text),
                other => panic!("no echo on {path}: {other:?}"),
            }
            let _ = ws.close(None).await;
        }
    });
    for (name, seen) in [
        ("bodies", &setup.bodies),
        ("streaming", &setup.streaming),
        ("first", &setup.first),
    ] {
        // A client masks its frames, so any data at all would be a frame.
        let requests = seen.request_bodies();
        assert!(
            requests.iter().all(|b| b.is_empty()),
            "agent {name} got frames as a request body: {requests:?}"
        );
    }
    let responses = setup.bodies.response_bodies();
    assert!(
        responses.iter().all(|b| b.is_empty()),
        "agent bodies got frames as a response body: {responses:?}"
    );
}

/// An upgrade request with a body that the upstream answers with a 101: the
/// body goes to the body agents first, and the upstream is sent the body as
/// an agent replaced it. What the client sends after the 101 is the
/// connection's data: it reaches the upstream as sent, and no agent gets it
/// as a body.
#[test]
fn after_the_101_to_a_request_with_a_body_the_connections_data_passes() {
    let setup = setup();
    let request = upgrade_request_with_body("/switch/socket", "{\"do\":\"replace-me\"}");
    let after = b"data after the 101";
    let mut echoed = None;
    for attempt in 1..=UPGRADE_ATTEMPTS {
        echoed = upgrade_and_send(setup.port, &request, after);
        if echoed.is_some() {
            break;
        }
        eprintln!(
            "the connection to /switch/socket ended before the data sent after the \
             101 came back (attempt {attempt} of {UPGRADE_ATTEMPTS})"
        );
    }
    assert_eq!(
        echoed.as_deref(),
        Some(&after[..]),
        "the data sent after the 101 did not come back"
    );
    let got = setup.switching_backend_got();
    assert!(
        got.iter().all(|b| b == "{\"do\":\"replaced!!\"}"),
        "{got:?}"
    );
    let requests = setup.requests.request_bodies();
    assert!(
        requests.iter().any(|b| b.contains("replace-me")),
        "{requests:?}"
    );
    assert!(
        !requests.iter().any(|b| b.contains("data after the 101")),
        "{requests:?}"
    );
}
