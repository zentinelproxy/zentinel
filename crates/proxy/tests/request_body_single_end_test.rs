//! A chunked request body that ends with nothing left to forward is ended
//! once: the upstream is sent one terminating chunk.
//!
//! The body filter holds a chunk back, or drops it, by leaving an empty one
//! in its place. At the end of the body Pingora wrote that empty chunk, which
//! on HTTP/1.1 is a terminating chunk, and then the terminating chunk itself.
//! The second one is outside the request.
//!
//! Runs the real binary with an in-test v2 agent and a backend that keeps the
//! bytes it is sent after the request's header.

#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::{Duration, Instant};

use zentinel_agent_protocol::v2::server::AgentHandlerV2;
use zentinel_agent_protocol::v2::uds_server::UdsAgentServerV2;
use zentinel_agent_protocol::v2::AgentCapabilities;
use zentinel_agent_protocol::{AgentResponse, BodyMutation, EventType, RequestBodyChunkEvent};

mod support;
use support::{listen_local, start_proxy, ProxyProcess};

const END: &str = "0\r\n\r\n";

/// Allows every chunk, or drops every chunk. It asks for more until the last
/// one, so it is sent the end of a chunked body in `stream` mode.
struct Agent {
    drops: bool,
}

#[async_trait::async_trait]
impl AgentHandlerV2 for Agent {
    fn capabilities(&self) -> AgentCapabilities {
        AgentCapabilities::new("ender", "Ender", "0.1.0").with_event(EventType::RequestBodyChunk)
    }

    async fn on_request_body_chunk(&self, event: RequestBodyChunkEvent) -> AgentResponse {
        let response = AgentResponse::default_allow().set_needs_more(!event.is_last);
        if self.drops {
            response.with_request_body_mutation(BodyMutation::drop_chunk(event.chunk_index))
        } else {
            response
        }
    }
}

/// Sends on what each request's body looked like on the wire, up to a pause
/// after its end, so that bytes past the end are seen.
fn spawn_backend(listener: TcpListener, bodies: Sender<String>) {
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let bodies = bodies.clone();
            std::thread::spawn(move || {
                let mut raw = Vec::new();
                let mut buf = [0; 4096];
                stream
                    .set_read_timeout(Some(Duration::from_secs(4)))
                    .unwrap();
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => raw.extend_from_slice(&buf[..n]),
                    }
                    let text = String::from_utf8_lossy(&raw);
                    if text
                        .split_once("\r\n\r\n")
                        .is_some_and(|(_, body)| body.ends_with(END))
                    {
                        // Whatever else comes now is past the end.
                        stream
                            .set_read_timeout(Some(Duration::from_millis(300)))
                            .unwrap();
                    }
                }
                let text = String::from_utf8_lossy(&raw);
                if let Some((_, body)) = text.split_once("\r\n\r\n") {
                    let _ = bodies.send(body.to_string());
                }
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n",
                );
            });
        }
    });
}

struct Setup {
    port: u16,
    bodies: Receiver<String>,
    _proxy: ProxyProcess,
    _rt: tokio::runtime::Runtime,
    _dir: tempfile::TempDir,
}

fn setup(mode: &str, drops: bool) -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("ender.sock");
    let rt = tokio::runtime::Runtime::new().unwrap();
    let server = UdsAgentServerV2::new("ender", socket.clone(), Box::new(Agent { drops }));
    rt.spawn(async move {
        let _ = server.run().await;
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "the agent never listened");
        std::thread::sleep(Duration::from_millis(50));
    }

    let (listener, backend) = listen_local();
    let (tx, bodies) = channel();
    spawn_backend(listener, tx);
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
    agent "ender" type="custom" {{
        unix-socket "{socket}"
        events "request_body"
        request-body-mode "{mode}"
        timeout-ms 2000
    }}
}}
filters {{
    filter "ender" {{
        type "agent"
        agent "ender"
        failure-mode "closed"
    }}
}}
waf {{
    mode "off"
    body-inspection {{
        inspect-request-body #true
    }}
}}
routes {{
    route "all" {{
        matches {{ path-prefix "/" }}
        upstream "backend"
        filters "ender"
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
    let setup = Setup {
        port: ports[0],
        bodies,
        _proxy: proxy,
        _rt: rt,
        _dir: dir,
    };
    // A `closed` filter refuses a body until its agent is connected.
    let deadline = Instant::now() + Duration::from_secs(10);
    while setup.post("4\r\nwarm\r\n").0 != 200 {
        assert!(Instant::now() < deadline, "the agent never connected");
        std::thread::sleep(Duration::from_millis(100));
    }
    while setup.bodies.try_recv().is_ok() {}
    setup
}

impl Setup {
    /// A chunked `POST` of `chunks`, with the end in a write of its own: the
    /// status, and the body as the backend was sent it.
    fn post(&self, chunks: &str) -> (u16, Option<String>) {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        stream.set_nodelay(true).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        let head = format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
             Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{chunks}"
        );
        stream.write_all(head.as_bytes()).unwrap();
        std::thread::sleep(Duration::from_millis(120));
        // The proxy may have refused the request and closed already.
        let _ = stream.write_all(END.as_bytes());
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw);
        let status = String::from_utf8_lossy(&raw)
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        (status, self.bodies.try_recv().ok())
    }

    fn assert_upstream_gets(&self, chunks: &str, expected: &str) {
        let (status, body) = self.post(chunks);
        assert_eq!(body.as_deref(), Some(expected), "sent {chunks:?}");
        assert_eq!(status, 200, "sent {chunks:?}");
    }
}

/// A chunked body with no data in it, and one with data, in every mode.
#[test]
fn an_allowed_chunked_body_is_ended_once() {
    for mode in ["buffer", "hybrid", "stream", "inspect-first"] {
        println!("{mode}");
        let setup = setup(mode, false);
        // `inspect-first` has read the body before the upstream is contacted,
        // and sends a request without one on as such, not chunked.
        if mode != "inspect-first" {
            setup.assert_upstream_gets("", END);
        }
        setup.assert_upstream_gets("5\r\nhello\r\n", "5\r\nhello\r\n0\r\n\r\n");
    }
}

/// A body whose every chunk the agent drops reaches the upstream as an empty
/// one, ended once.
#[test]
fn a_dropped_chunked_body_is_ended_once() {
    for mode in ["buffer", "hybrid", "stream", "inspect-first"] {
        println!("{mode}");
        let setup = setup(mode, true);
        setup.assert_upstream_gets("5\r\nhello\r\n", END);
    }
}
