//! In `request-body-mode "stream"` a body agent is told when the request body
//! is over: the last `RequestBodyChunk` event has `is_last` set.
//!
//! A chunked body ends with a call that carries no data of its own, and that
//! call used to reach the agents only when the last answer had asked for
//! more (`needs_more`). An agent that decides on the last chunk (a filter
//! that reads the whole body when it is told it is whole) was never given the
//! chance to, and the request went through.
//!
//! The agent now gets an empty last chunk when the body ends that way, once
//! it has been sent a chunk of the body. A body whose last data chunk already
//! carried `is_last` (`Content-Length`) gets no further chunk, and a request
//! with no body, or none the agents were sent, gets no body event at all.
//!
//! Runs the real binary with in-test v2 agents and a backend that records
//! the bodies it gets.

#![cfg(unix)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zentinel_agent_protocol::v2::server::AgentHandlerV2;
use zentinel_agent_protocol::v2::uds_server::UdsAgentServerV2;
use zentinel_agent_protocol::v2::AgentCapabilities;
use zentinel_agent_protocol::{AgentResponse, EventType, RequestBodyChunkEvent};

mod support;
use support::{listen_local, start_proxy, ProxyProcess};

/// One body event as the agent got it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    len: usize,
    is_last: bool,
    chunk_index: u32,
}

type Events = Arc<Mutex<Vec<Seen>>>;

/// What the backend read for a path: the bytes of body, and whether the body
/// was framed to its end.
type Bodies = Arc<Mutex<HashMap<String, (usize, bool)>>>;

#[derive(Clone, Copy)]
enum Behavior {
    /// Refuses (403) on the chunk with `is_last`, allows the others.
    RefuseOnLast,
    /// Asks for more on every chunk but the last, and allows that one.
    AskForMore,
    /// Allows every chunk.
    Allow,
}

struct Agent {
    events: Events,
    behavior: Behavior,
    /// How long it takes to answer a chunk.
    delay: Duration,
}

#[async_trait::async_trait]
impl AgentHandlerV2 for Agent {
    fn capabilities(&self) -> AgentCapabilities {
        AgentCapabilities::new("ender", "Ender", "0.1.0").with_event(EventType::RequestBodyChunk)
    }

    async fn on_request_body_chunk(&self, event: RequestBodyChunkEvent) -> AgentResponse {
        use base64::Engine;
        let data = base64::engine::general_purpose::STANDARD
            .decode(&event.data)
            .unwrap_or_default();
        self.events.lock().unwrap().push(Seen {
            len: data.len(),
            is_last: event.is_last,
            chunk_index: event.chunk_index,
        });
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        match self.behavior {
            Behavior::RefuseOnLast if event.is_last => AgentResponse::block(403, None),
            Behavior::AskForMore => AgentResponse::default_allow().set_needs_more(!event.is_last),
            _ => AgentResponse::default_allow(),
        }
    }
}

fn spawn_backend(listener: TcpListener, bodies: Bodies) {
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let bodies = bodies.clone();
            std::thread::spawn(move || {
                stream
                    .set_read_timeout(Some(Duration::from_secs(4)))
                    .unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request_line = String::new();
                if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
                    return;
                }
                let path = request_line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("")
                    .to_string();
                let (mut length, mut chunked) = (0usize, false);
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok() && line != "\r\n" && !line.is_empty() {
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") {
                            length = value.trim().parse().unwrap_or(0);
                        } else if name.eq_ignore_ascii_case("transfer-encoding") {
                            chunked = value.to_ascii_lowercase().contains("chunked");
                        }
                    }
                    line.clear();
                }
                let (mut got, mut complete) = (0usize, false);
                if chunked {
                    loop {
                        let mut size_line = String::new();
                        if reader.read_line(&mut size_line).unwrap_or(0) == 0 {
                            break;
                        }
                        let Ok(size) = usize::from_str_radix(size_line.trim(), 16) else {
                            break;
                        };
                        if size == 0 {
                            complete = true;
                            break;
                        }
                        let mut chunk = vec![0; size];
                        if reader.read_exact(&mut chunk).is_err() {
                            break;
                        }
                        got += size;
                        let mut crlf = [0; 2];
                        let _ = reader.read_exact(&mut crlf);
                    }
                } else {
                    let mut buf = vec![0; length];
                    while got < length {
                        match reader.read(&mut buf[got..]) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => got += n,
                        }
                    }
                    complete = got == length;
                }
                bodies.lock().unwrap().insert(path, (got, complete));
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n",
                );
            });
        }
    });
}

/// How the client frames the body.
#[derive(Clone, Copy)]
enum Frame {
    /// Two data chunks, then the terminator, each in a write of its own.
    ChunkedInTwo,
    /// One data chunk, then the terminator in a write of its own.
    ChunkedInOne,
    /// A chunked body with no data chunk at all.
    ChunkedEmpty,
    /// `Content-Length`, head and body in one write.
    LengthInOneWrite,
    /// `Content-Length`, the second half of the body in a write of its own.
    LengthInTwoWrites,
}

fn chunk(data: &[u8]) -> Vec<u8> {
    let mut out = format!("{:x}\r\n", data.len()).into_bytes();
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
    out
}

/// A `POST` of `body`; the status. The writes are paused between, so the
/// proxy reads each as its own piece.
fn post(port: u16, path: &str, body: &[u8], frame: Frame) -> u16 {
    post_typed(port, path, "application/json", body, frame)
}

/// [`post`] with a `Content-Type` of its own.
fn post_typed(port: u16, path: &str, content_type: &str, body: &[u8], frame: Frame) -> u16 {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_nodelay(true).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let chunked_head = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
         Content-Type: {content_type}\r\nTransfer-Encoding: chunked\r\n\r\n"
    )
    .into_bytes();
    let length_head = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
         Content-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    let (first, second) = body.split_at(body.len() / 2);
    let end = b"0\r\n\r\n".to_vec();
    let writes: Vec<Vec<u8>> = match frame {
        Frame::ChunkedInTwo => vec![chunked_head, chunk(first), chunk(second), end],
        Frame::ChunkedInOne => vec![chunked_head, chunk(body), end],
        Frame::ChunkedEmpty => vec![chunked_head, end],
        Frame::LengthInOneWrite => {
            let mut all = length_head;
            all.extend_from_slice(body);
            vec![all]
        }
        Frame::LengthInTwoWrites => {
            let mut head = length_head;
            head.extend_from_slice(first);
            vec![head, second.to_vec()]
        }
    };
    for (i, write) in writes.iter().enumerate() {
        if i > 0 {
            std::thread::sleep(Duration::from_millis(120));
        }
        // The proxy may answer and close before the body is all written.
        if stream.write_all(write).is_err() {
            break;
        }
        let _ = stream.flush();
    }
    status_of(&mut stream)
}

fn get(port: u16, path: &str) -> u16 {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    status_of(&mut stream)
}

fn status_of(stream: &mut TcpStream) -> u16 {
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    String::from_utf8_lossy(&raw)
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

struct Setup {
    port: u16,
    events: Events,
    bodies: Bodies,
    _proxy: ProxyProcess,
    _rt: tokio::runtime::Runtime,
    _dir: tempfile::TempDir,
}

/// The proxy with a `stream` agent. `time_budget_ms` is the agent's
/// `body-agent-time-ms`.
fn setup(
    behavior: Behavior,
    failure_mode: &str,
    delay: Duration,
    time_budget_ms: Option<u64>,
) -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("ender.sock");
    let rt = tokio::runtime::Runtime::new().unwrap();
    let events: Events = Arc::default();
    let server = UdsAgentServerV2::new(
        "ender",
        socket.clone(),
        Box::new(Agent {
            events: events.clone(),
            behavior,
            delay,
        }),
    );
    rt.spawn(async move {
        let _ = server.run().await;
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "the agent never listened");
        std::thread::sleep(Duration::from_millis(50));
    }

    let (backend_listener, backend) = listen_local();
    let bodies: Bodies = Arc::default();
    spawn_backend(backend_listener, bodies.clone());
    let budget = time_budget_ms
        .map(|ms| format!("body-agent-time-ms {ms}"))
        .unwrap_or_default();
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
        request-body-mode "stream"
        timeout-ms 2000
        {budget}
    }}
}}
filters {{
    filter "ender" {{
        type "agent"
        agent "ender"
        failure-mode "{failure_mode}"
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
    let port = ports[0];
    // Wait until the agent is connected and consulted.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let status = post(port, "/warm", b"warm-up", Frame::LengthInOneWrite);
        if !events.lock().unwrap().is_empty() {
            let _ = status;
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the agent was never consulted ({status})"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    events.lock().unwrap().clear();
    Setup {
        port,
        events,
        bodies,
        _proxy: proxy,
        _rt: rt,
        _dir: dir,
    }
}

impl Setup {
    fn events(&self) -> Vec<Seen> {
        self.events.lock().unwrap().clone()
    }

    fn clear(&self) {
        self.events.lock().unwrap().clear();
    }

    /// What the upstream read of the body of `path`, once it has recorded it.
    fn upstream(&self, path: &str) -> Option<(usize, bool)> {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            if let Some(v) = self.bodies.lock().unwrap().get(path) {
                return Some(*v);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

const BODY: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";

/// The chunks are numbered from 0 without a gap, the data adds up to the
/// body, and only the final chunk is the last one.
fn assert_ended_once(events: &[Seen], body_len: usize) {
    assert!(!events.is_empty(), "the agent was sent nothing");
    for (i, event) in events.iter().enumerate() {
        assert_eq!(event.chunk_index, i as u32, "{events:?}");
        assert_eq!(event.is_last, i == events.len() - 1, "{events:?}");
    }
    let total: usize = events.iter().map(|e| e.len).sum();
    assert_eq!(total, body_len, "{events:?}");
}

/// An agent that decides on the last chunk is sent it for a chunked body, so
/// its refusal reaches the client; the body does not reach the upstream
/// whole.
#[test]
fn a_chunked_body_is_ended_for_an_agent_that_decides_on_the_last_chunk() {
    let setup = setup(Behavior::RefuseOnLast, "closed", Duration::ZERO, None);
    for (name, frame) in [
        ("in-two", Frame::ChunkedInTwo),
        ("in-one", Frame::ChunkedInOne),
    ] {
        setup.clear();
        let path = format!("/chunked-{name}");
        let status = post(setup.port, &path, BODY, frame);
        assert_eq!(status, 403, "{name}");
        let events = setup.events();
        assert_ended_once(&events, BODY.len());
        let last = events.last().unwrap();
        assert_eq!(
            last.len, 0,
            "{name}: the end is a chunk of its own: {events:?}"
        );
        let (_, complete) = setup.upstream(&path).expect("the upstream saw the request");
        assert!(
            !complete,
            "{name}: the upstream was sent the end of a refused body"
        );
    }
}

/// With `Content-Length` the last data chunk carries `is_last`, and no
/// empty chunk follows it.
#[test]
fn a_content_length_body_is_ended_once() {
    let setup = setup(Behavior::RefuseOnLast, "closed", Duration::ZERO, None);
    for (name, frame) in [
        ("one-write", Frame::LengthInOneWrite),
        ("two-writes", Frame::LengthInTwoWrites),
    ] {
        setup.clear();
        let status = post(setup.port, &format!("/length-{name}"), BODY, frame);
        assert_eq!(status, 403, "{name}");
        let events = setup.events();
        assert_ended_once(&events, BODY.len());
        assert!(
            events.iter().all(|e| e.len > 0),
            "{name}: an empty chunk was added: {events:?}"
        );
    }
}

/// A request with no body is not sent to the body agents, nor is a chunked
/// body with no data in it, nor a body of a content type the route does not
/// send to them.
#[test]
fn a_request_with_no_body_gets_no_body_event() {
    let setup = setup(Behavior::RefuseOnLast, "closed", Duration::ZERO, None);
    assert_eq!(get(setup.port, "/no-body"), 200);
    assert_eq!(setup.events(), vec![]);

    let status = post(setup.port, "/empty-chunked", b"", Frame::ChunkedEmpty);
    assert_eq!(status, 200);
    assert_eq!(setup.events(), vec![]);

    let status = post_typed(
        setup.port,
        "/not-inspected",
        "image/png",
        BODY,
        Frame::ChunkedInTwo,
    );
    assert_eq!(status, 200);
    assert_eq!(setup.events(), vec![]);
}

/// An agent that asks for more on every chunk but the last gets the end
/// once: the empty last chunk is not added a second time.
#[test]
fn an_agent_that_asks_for_more_is_sent_the_end_once() {
    let setup = setup(Behavior::AskForMore, "closed", Duration::ZERO, None);
    for (name, frame) in [
        ("in-two", Frame::ChunkedInTwo),
        ("in-one", Frame::ChunkedInOne),
    ] {
        setup.clear();
        let path = format!("/more-{name}");
        let status = post(setup.port, &path, BODY, frame);
        assert_eq!(status, 200, "{name}");
        assert_ended_once(&setup.events(), BODY.len());
        assert_eq!(
            setup.upstream(&path),
            Some((BODY.len(), true)),
            "{name}: the body goes upstream whole"
        );
    }
}

/// An agent that allows every chunk is also sent the end of a chunked body,
/// and the body goes upstream whole.
#[test]
fn an_allowed_chunked_body_is_forwarded_whole() {
    let setup = setup(Behavior::Allow, "closed", Duration::ZERO, None);
    let status = post(setup.port, "/allowed", BODY, Frame::ChunkedInTwo);
    assert_eq!(status, 200);
    assert_ended_once(&setup.events(), BODY.len());
    assert_eq!(setup.upstream("/allowed"), Some((BODY.len(), true)));
}

/// `body-agent-time-ms` applies to the last chunk as to any other. The agent
/// takes 300 ms per chunk and has 500 ms: the two data chunks use it up.
/// A filter that fails `open` goes on without the agents, which are not sent
/// the end; the body still goes upstream whole.
#[test]
fn the_end_is_not_sent_once_the_agent_time_is_spent_and_the_filter_is_open() {
    let setup = setup(
        Behavior::Allow,
        "open",
        Duration::from_millis(300),
        Some(500),
    );
    let status = post(setup.port, "/time-open", BODY, Frame::ChunkedInTwo);
    assert_eq!(status, 200);
    let events = setup.events();
    assert_eq!(events.len(), 2, "{events:?}");
    assert!(events.iter().all(|e| !e.is_last), "{events:?}");
    assert_eq!(setup.upstream("/time-open"), Some((BODY.len(), true)));
}

/// The same with a filter that fails `closed`: the spent agent time refuses
/// the request at the end, as it does at any later chunk.
#[test]
fn the_end_is_refused_once_the_agent_time_is_spent_and_the_filter_is_closed() {
    let setup = setup(
        Behavior::Allow,
        "closed",
        Duration::from_millis(300),
        Some(500),
    );
    let status = post(setup.port, "/time-closed", BODY, Frame::ChunkedInTwo);
    assert_eq!(status, 504);
    let events = setup.events();
    assert_eq!(events.len(), 2, "{events:?}");
    assert!(events.iter().all(|e| !e.is_last), "{events:?}");
}
