//! An agent that drops or replaces a body it was sent whole (`buffer` and
//! `inspect-first` body modes), on the request and on the response.
//!
//! The same rules apply as in `stream` mode: a drop sends no body, a
//! replacement is base64 decoded, and a replacement that cannot be applied
//! (not valid base64; another length when the request declared its
//! `Content-Length` and the upstream already has it) follows the filter's
//! failure mode. Runs the real binary with a v2 agent and a backend that
//! records the bodies it gets.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zentinel_agent_protocol::v2::server::AgentHandlerV2;
use zentinel_agent_protocol::v2::uds_server::UdsAgentServerV2;
use zentinel_agent_protocol::v2::AgentCapabilities;
use zentinel_agent_protocol::{
    AgentResponse, BodyMutation, EventType, RequestBodyChunkEvent, RequestHeadersEvent,
    ResponseBodyChunkEvent,
};

mod support;
use support::{listen_local, start_proxy, ProxyProcess};

const MARKER: &str = "UPSTREAM-MARKER";

/// The response body the backend sends for a request to `path`.
fn response_body(path: &str) -> String {
    if path.contains("/resp-drop") {
        "SECRET-dropme\n".to_string()
    } else if path.contains("/resp-garble") {
        "SECRET-garble\n".to_string()
    } else {
        format!("{MARKER}\n")
    }
}

/// A backend recording each request body it gets, and answering with
/// [`response_body`].
fn spawn_backend(listener: TcpListener, seen: Arc<Mutex<Vec<String>>>) {
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let seen = seen.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request_line = String::new();
                if reader.read_line(&mut request_line).is_err() {
                    return;
                }
                let mut length = 0usize;
                let mut chunked = false;
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok() && line != "\r\n" && !line.is_empty() {
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") {
                            length = value.trim().parse().unwrap_or(0);
                        }
                        if name.eq_ignore_ascii_case("transfer-encoding")
                            && value.to_ascii_lowercase().contains("chunked")
                        {
                            chunked = true;
                        }
                    }
                    line.clear();
                }
                let body = if chunked {
                    let mut body = Vec::new();
                    loop {
                        let mut size = String::new();
                        if reader.read_line(&mut size).is_err() {
                            return;
                        }
                        let Ok(size) = usize::from_str_radix(size.trim(), 16) else {
                            return;
                        };
                        let mut chunk = vec![0; size + 2];
                        if reader.read_exact(&mut chunk).is_err() {
                            return;
                        }
                        if size == 0 {
                            break;
                        }
                        body.extend_from_slice(&chunk[..size]);
                    }
                    body
                } else {
                    let mut body = vec![0; length];
                    if reader.read_exact(&mut body).is_err() {
                        return;
                    }
                    body
                };
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&body).into_owned());
                let body = response_body(&request_line);
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
}

fn read_response(mut stream: TcpStream) -> (u16, String) {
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

fn connect(port: u16) -> TcpStream {
    let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
}

/// Status and raw response of a request with `body` and its
/// `Content-Length`.
fn send(port: u16, method: &str, path: &str, body: &str) -> (u16, String) {
    let mut stream = connect(port);
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    read_response(stream)
}

/// Status and raw response of a `POST` whose body is sent chunked, so it
/// declares no length.
fn send_chunked(port: u16, path: &str, body: &str) -> (u16, String) {
    let mut stream = connect(port);
    write!(
        stream,
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
         Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n\
         {:x}\r\n{body}\r\n0\r\n\r\n",
        body.len()
    )
    .unwrap();
    read_response(stream)
}

/// On the request body: replaces `secret` with `XXXXXX` (same length),
/// `lengthen` with a longer text, drops a body with `dropme`, and answers
/// `garble` with a replacement that is not base64. On the response body:
/// drops one with `dropme`, and answers `garble` with a replacement that is
/// not base64.
struct Redactor;

fn chunk_text(data: &str) -> String {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(data)
        .unwrap_or_default();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[async_trait::async_trait]
impl AgentHandlerV2 for Redactor {
    fn capabilities(&self) -> AgentCapabilities {
        AgentCapabilities::new("redactor", "Redactor", "0.1.0")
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
        use base64::Engine;
        let engine = base64::engine::general_purpose::STANDARD;
        let data = chunk_text(&event.data);
        let mutation = if data.contains("garble") {
            BodyMutation::replace(event.chunk_index, "!!! not base64 !!!".to_string())
        } else if data.contains("dropme") {
            BodyMutation::drop_chunk(event.chunk_index)
        } else if data.contains("lengthen") {
            let longer = data.replace("lengthen", "lengthened-by-the-agent");
            BodyMutation::replace(event.chunk_index, engine.encode(longer))
        } else if data.contains("secret") {
            let redacted = data.replace("secret", "XXXXXX");
            BodyMutation::replace(event.chunk_index, engine.encode(redacted))
        } else {
            return AgentResponse::default_allow();
        };
        AgentResponse::default_allow().with_request_body_mutation(mutation)
    }

    async fn on_response_body_chunk(&self, event: ResponseBodyChunkEvent) -> AgentResponse {
        let data = chunk_text(&event.data);
        let mutation = if data.contains("dropme") {
            BodyMutation::drop_chunk(event.chunk_index)
        } else if data.contains("garble") {
            BodyMutation::replace(event.chunk_index, "%%% not base64 %%%".to_string())
        } else {
            return AgentResponse::default_allow();
        };
        AgentResponse::default_allow().with_response_body_mutation(mutation)
    }
}

struct Setup {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
    _proxy: ProxyProcess,
    _rt: tokio::runtime::Runtime,
    _dir: tempfile::TempDir,
}

impl Setup {
    fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

/// The proxy with the agent in `request_body_mode`, its filter failing
/// `failure_mode`.
fn setup(request_body_mode: &str, failure_mode: &str) -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("redactor.sock");
    let rt = tokio::runtime::Runtime::new().unwrap();
    let server = UdsAgentServerV2::new("redactor", socket.clone(), Box::new(Redactor));
    rt.spawn(async move {
        let _ = server.run().await;
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "the agent never listened");
        std::thread::sleep(Duration::from_millis(50));
    }

    let (backend_listener, backend) = listen_local();
    let seen = Arc::new(Mutex::new(Vec::new()));
    spawn_backend(backend_listener, seen.clone());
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
    agent "redactor" type="custom" {{
        unix-socket "{socket}"
        events "request_headers" "request_body" "response_body"
        request-body-mode "{request_body_mode}"
        timeout-ms 2000
    }}
}}
filters {{
    filter "redactor" {{
        type "agent"
        agent "redactor"
        failure-mode "{failure_mode}"
    }}
}}
routes {{
    route "all" {{
        matches {{ path-prefix "/" }}
        upstream "backend"
        filters "redactor"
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
    // Wait until the agent is connected and consulted.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (blocked, _) = send(port, "GET", "/probe-block", "");
        let (fine, raw) = send(port, "GET", "/fine", "");
        if blocked == 403 && fine == 200 && raw.contains(MARKER) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the agent was never consulted: {blocked} {fine}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    seen.lock().unwrap().clear();
    Setup {
        port,
        seen,
        _proxy: proxy,
        _rt: rt,
        _dir: dir,
    }
}

// --- Response side (`response-body-mode` buffer, the default) ---

/// A drop sends the client none of the body, and a replacement that is not
/// base64 aborts the response under a `closed` filter: neither forwards the
/// body as the upstream sent it.
#[test]
fn a_dropped_or_unusable_response_body_does_not_reach_the_client() {
    let setup = setup("buffer", "closed");
    let (status, drop) = send(setup.port, "GET", "/resp-drop", "");
    assert_eq!(status, 200, "{drop}");
    assert!(
        !drop.contains("SECRET"),
        "dropped body was forwarded: {drop}"
    );
    let (_, garble) = send(setup.port, "GET", "/resp-garble", "");
    assert!(
        !garble.contains("SECRET"),
        "an unusable replacement forwarded the body (closed): {garble}"
    );
    // The proxy goes on serving.
    let (status, fine) = send(setup.port, "GET", "/fine", "");
    assert_eq!(status, 200, "{fine}");
    assert!(fine.contains(MARKER), "{fine}");
}

/// Under an `open` filter, a replacement that is not base64 lets the body
/// through as the upstream sent it.
#[test]
fn an_unusable_response_replacement_forwards_the_body_when_open() {
    let setup = setup("buffer", "open");
    let (status, garble) = send(setup.port, "GET", "/resp-garble", "");
    assert_eq!(status, 200, "{garble}");
    assert!(garble.contains("SECRET-garble"), "{garble}");
    // A drop applies whatever the failure mode.
    let (_, drop) = send(setup.port, "GET", "/resp-drop", "");
    assert!(!drop.contains("SECRET"), "{drop}");
}

// --- Request side, buffer mode: the upstream has the headers already ---

/// A replacement of the same length reaches the upstream byte for byte.
#[test]
fn a_buffered_replacement_of_the_same_length_reaches_the_upstream() {
    let setup = setup("buffer", "closed");
    let (status, raw) = send(setup.port, "POST", "/upload", "{\"token\":\"secret\"}");
    assert_eq!(status, 200, "{raw}");
    let seen = setup.seen();
    assert_eq!(seen, ["{\"token\":\"XXXXXX\"}"], "{seen:?}");
}

/// A chunked body declares no length: a longer replacement and a drop both
/// reach the upstream as they are.
#[test]
fn a_buffered_replacement_or_drop_of_a_chunked_body_reaches_the_upstream() {
    let setup = setup("buffer", "closed");
    let (status, raw) = send_chunked(setup.port, "/upload", "{\"word\":\"lengthen\"}");
    assert_eq!(status, 200, "{raw}");
    let (status, raw) = send_chunked(setup.port, "/upload", "{\"word\":\"dropme\"}");
    assert_eq!(status, 200, "{raw}");
    let seen = setup.seen();
    assert_eq!(
        seen,
        ["{\"word\":\"lengthened-by-the-agent\"}", ""],
        "{seen:?}"
    );
}

/// With a declared `Content-Length` the upstream already has, a replacement
/// of another length or a drop cannot be applied, and nor can a replacement
/// that is not base64: a `closed` filter refuses the request, and the
/// original body does not reach the upstream.
#[test]
fn an_unusable_buffered_replacement_fails_closed() {
    let setup = setup("buffer", "closed");
    for body in [
        "{\"word\":\"lengthen\"}",
        "{\"word\":\"dropme\"}",
        "{\"word\":\"garble\"}",
    ] {
        let (status, raw) = send(setup.port, "POST", "/upload", body);
        assert_eq!(status, 503, "{body}: {raw}");
    }
    let seen = setup.seen();
    assert!(
        !seen
            .iter()
            .any(|b| b.contains("lengthen") || b.contains("dropme") || b.contains("garble")),
        "{seen:?}"
    );
}

/// The same under an `open` filter: the body goes on as the client sent it.
#[test]
fn an_unusable_buffered_replacement_forwards_the_original_when_open() {
    let setup = setup("buffer", "open");
    for body in ["{\"word\":\"lengthen\"}", "{\"word\":\"garble\"}"] {
        let (status, raw) = send(setup.port, "POST", "/upload", body);
        assert_eq!(status, 200, "{body}: {raw}");
    }
    let seen = setup.seen();
    assert_eq!(
        seen,
        ["{\"word\":\"lengthen\"}", "{\"word\":\"garble\"}"],
        "{seen:?}"
    );
}

// --- Request side, inspect-first: nothing has gone upstream yet ---

/// Decided before the upstream is contacted, a replacement of another length
/// and a drop are sent with their own `Content-Length`.
#[test]
fn an_inspect_first_replacement_is_sent_with_its_own_length() {
    let setup = setup("inspect-first", "closed");
    let (status, raw) = send(setup.port, "POST", "/upload", "{\"word\":\"lengthen\"}");
    assert_eq!(status, 200, "{raw}");
    let (status, raw) = send(setup.port, "POST", "/upload", "{\"word\":\"dropme\"}");
    assert_eq!(status, 200, "{raw}");
    let (status, raw) = send(setup.port, "POST", "/upload", "{\"word\":\"garble\"}");
    assert_eq!(status, 503, "{raw}");
    let seen = setup.seen();
    assert_eq!(
        seen,
        ["{\"word\":\"lengthened-by-the-agent\"}", ""],
        "{seen:?}"
    );
}
