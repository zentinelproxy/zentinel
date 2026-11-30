//! An agent's `response-body-mode` decides how it gets the response body
//! (#835).
//!
//! The mode was parsed and then ignored: every response body was buffered
//! (up to the agents' largest `max-response-body-bytes`) and sent to the
//! agents as one chunk. This runs the real binary against a local backend
//! and an in-test v2 agent and checks that, in `stream` mode:
//!
//! - the agent gets the body as it arrives, in order, `chunk_index`
//!   counting up and `is_last` on the final chunk, and an allowed body
//!   reaches the client unchanged;
//! - a block on the first chunk, before the response header went out,
//!   answers the block response; a block after it aborts the response: the
//!   chunks before the blocked one arrive, the blocked one and the rest do
//!   not, and the chunked body is left incomplete;
//! - a chunk can be dropped or replaced, with data of another length;
//! - a timed-out chunk call follows the filter's failure mode;
//! - `hybrid:<bytes>` sends the first bytes as one chunk, then streams;
//! - a buffered agent on the same route still gets the whole body as one
//!   chunk (the most conservative mode wins, as on the request side);
//! - a 20 MB body streams in many chunks, none of them the whole body.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zentinel_agent_protocol::v2::server::AgentHandlerV2;
use zentinel_agent_protocol::v2::uds_server::UdsAgentServerV2;
use zentinel_agent_protocol::v2::AgentCapabilities;
use zentinel_agent_protocol::{AgentResponse, BodyMutation, EventType, ResponseBodyChunkEvent};

mod support;
use support::{listen_local, start_proxy, ProxyProcess};

/// The size of the large body.
const LARGE: usize = 20 * 1024 * 1024;

/// The byte at `i` of the large body.
fn large_byte(i: usize) -> u8 {
    b'a' + (i % 26) as u8
}

/// The chunks of a backend path, sent one by one with a pause between them,
/// so the proxy reads each on its own.
fn chunks_for(request_line: &str) -> Option<Vec<&'static str>> {
    let chunks = if request_line.contains("/mid-block") {
        vec!["alpha-1\n", "block-me-2\n", "after-3\n"]
    } else if request_line.contains("/redact") {
        vec!["public-1\n", "secret-2\n", "dropme-3\n", "tail-4\n"]
    } else if request_line.contains("/slow") {
        vec!["fast-1\n", "slow-2\n", "fast-3\n"]
    } else if request_line.contains("/chunks") {
        vec!["alpha-1\n", "bravo-2\n", "charlie-3\n"]
    } else {
        return None;
    };
    Some(chunks)
}

/// A backend answering:
///
/// - the paths of [`chunks_for`] with a chunked body in those chunks;
/// - `/…/cl-block`: a Content-Length body the agent blocks, written with
///   the header in one go;
/// - `/…/large`: [`LARGE`] bytes with a Content-Length, in 64 KiB writes;
/// - anything else: `fine\n`.
fn spawn_backend(listener: TcpListener) {
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request_line = String::new();
                if reader.read_line(&mut request_line).is_err() {
                    return;
                }
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok() && line != "\r\n" && !line.is_empty() {
                    line.clear();
                }
                if let Some(chunks) = chunks_for(&request_line) {
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                    );
                    for chunk in chunks {
                        let _ = write!(stream, "{:x}\r\n{chunk}\r\n", chunk.len());
                        let _ = stream.flush();
                        std::thread::sleep(Duration::from_millis(150));
                    }
                    let _ = stream.write_all(b"0\r\n\r\n");
                    return;
                }
                if request_line.contains("/large") {
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {LARGE}\r\nConnection: close\r\n\r\n"
                    );
                    let body: Vec<u8> = (0..LARGE).map(large_byte).collect();
                    for piece in body.chunks(64 * 1024) {
                        if stream.write_all(piece).is_err() {
                            return;
                        }
                    }
                    return;
                }
                let body = if request_line.contains("/cl-block") {
                    "head block-me tail\n"
                } else {
                    "fine\n"
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
}

#[derive(Debug)]
struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    /// The body as received, still chunk-encoded if it was.
    raw_body: Vec<u8>,
}

impl Response {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn chunked(&self) -> bool {
        self.header("transfer-encoding")
            .is_some_and(|te| te.eq_ignore_ascii_case("chunked"))
    }

    /// The body with its chunked framing taken off, as far as it arrived,
    /// and whether it arrived whole (the last chunk, or all of its
    /// Content-Length).
    fn decoded(&self) -> (Vec<u8>, bool) {
        if !self.chunked() {
            let complete = match self.header("content-length") {
                Some(len) => self.raw_body.len() == len.parse::<usize>().unwrap(),
                None => true,
            };
            return (self.raw_body.clone(), complete);
        }
        let mut body = Vec::new();
        let mut rest = &self.raw_body[..];
        loop {
            let Some(end) = rest.windows(2).position(|w| w == b"\r\n") else {
                return (body, false);
            };
            let size_line = String::from_utf8_lossy(&rest[..end]);
            let Ok(size) = usize::from_str_radix(size_line.split(';').next().unwrap().trim(), 16)
            else {
                return (body, false);
            };
            rest = &rest[end + 2..];
            if size == 0 {
                return (body, rest.starts_with(b"\r\n"));
            }
            if rest.len() < size + 2 {
                body.extend_from_slice(&rest[..rest.len().min(size)]);
                return (body, false);
            }
            body.extend_from_slice(&rest[..size]);
            rest = &rest[size + 2..];
        }
    }

    fn body(&self) -> String {
        String::from_utf8_lossy(&self.decoded().0).into_owned()
    }

    fn complete(&self) -> bool {
        self.decoded().1
    }
}

/// Send a GET over HTTP/1.1 and read until the proxy closes the connection.
fn get(port: u16, path: &str) -> Response {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = Vec::new();
    // A reset ends the read with an error; what arrived before it counts.
    let _ = stream.read_to_end(&mut raw);
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let raw_body = raw.get(split + 4..).unwrap_or_default().to_vec();
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    Response {
        status,
        headers,
        raw_body,
    }
}

/// One response body chunk as the agent received it.
#[derive(Debug, Clone)]
struct Seen {
    data: Vec<u8>,
    chunk_index: u32,
    is_last: bool,
}

impl Seen {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.data).into_owned()
    }
}

/// Records every response body chunk it gets and decides on it by its
/// content: blocks `block-me`, replaces `secret` with a longer text, drops
/// `dropme`, takes longer than the routes' timeouts on `slow`, and allows
/// anything else.
struct Inspector {
    chunks: Arc<Mutex<Vec<Seen>>>,
}

const REDACTED: &str = "[REDACTED, and longer than the original]\n";

#[async_trait::async_trait]
impl AgentHandlerV2 for Inspector {
    fn capabilities(&self) -> AgentCapabilities {
        AgentCapabilities::new("inspector", "Inspector", "0.1.0")
            .with_event(EventType::ResponseBodyChunk)
    }

    async fn on_response_body_chunk(&self, event: ResponseBodyChunkEvent) -> AgentResponse {
        use base64::Engine;
        let engine = base64::engine::general_purpose::STANDARD;
        let data = engine.decode(&event.data).unwrap_or_default();
        let seen = Seen {
            data,
            chunk_index: event.chunk_index,
            is_last: event.is_last,
        };
        let text = seen.text();
        self.chunks.lock().unwrap().push(seen);
        if text.contains("block-me") {
            AgentResponse::block(403, Some("BLOCKED-ON-RESPONSE-CHUNK".to_string()))
        } else if text.contains("secret") {
            AgentResponse::default_allow().with_response_body_mutation(BodyMutation::replace(
                event.chunk_index,
                engine.encode(REDACTED),
            ))
        } else if text.contains("dropme") {
            AgentResponse::default_allow()
                .with_response_body_mutation(BodyMutation::drop_chunk(event.chunk_index))
        } else if text.contains("slow") {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            AgentResponse::default_allow()
        } else {
            AgentResponse::default_allow()
        }
    }
}

fn config(port: u16, backend: u16, socket: &std::path::Path) -> String {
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
    agent "streamer" type="custom" {{
        unix-socket "{socket}"
        events "response_body"
        response-body-mode "stream"
        max-response-body-bytes 33554432
        timeout-ms 3000
    }}
    agent "hybrid" type="custom" {{
        unix-socket "{socket}"
        events "response_body"
        response-body-mode "hybrid:12"
        timeout-ms 3000
    }}
    agent "buffered" type="custom" {{
        unix-socket "{socket}"
        events "response_body"
        response-body-mode "buffer"
        timeout-ms 3000
    }}
}}
filters {{
    filter "stream" {{
        type "agent"
        agent "streamer"
        failure-mode "closed"
    }}
    filter "stream-timeout-open" {{
        type "agent"
        agent "streamer"
        timeout-ms 300
        failure-mode "open"
    }}
    filter "stream-timeout-closed" {{
        type "agent"
        agent "streamer"
        timeout-ms 300
        failure-mode "closed"
    }}
    filter "hybrid" {{
        type "agent"
        agent "hybrid"
        failure-mode "closed"
    }}
    filter "buffered" {{
        type "agent"
        agent "buffered"
        failure-mode "closed"
    }}
}}
routes {{
    route "stream" {{
        matches {{ path-prefix "/stream" }}
        upstream "backend"
        filters "stream"
    }}
    route "timeout-open" {{
        matches {{ path-prefix "/timeout-open" }}
        upstream "backend"
        filters "stream-timeout-open"
    }}
    route "timeout-closed" {{
        matches {{ path-prefix "/timeout-closed" }}
        upstream "backend"
        filters "stream-timeout-closed"
    }}
    route "hybrid" {{
        matches {{ path-prefix "/hybrid" }}
        upstream "backend"
        filters "hybrid"
    }}
    route "mixed" {{
        matches {{ path-prefix "/mixed" }}
        upstream "backend"
        filters "buffered" "stream"
    }}
}}
observability {{
    metrics {{ enabled #false }}
}}
"#,
        socket = socket.display(),
    )
}

struct Setup {
    port: u16,
    chunks: Arc<Mutex<Vec<Seen>>>,
    _proxy: ProxyProcess,
    _rt: tokio::runtime::Runtime,
    _dir: tempfile::TempDir,
}

impl Setup {
    /// GET `path` and return the response with the chunks the agent saw
    /// for it.
    fn get(&self, path: &str) -> (Response, Vec<Seen>) {
        self.chunks.lock().unwrap().clear();
        let resp = get(self.port, path);
        // A timed-out call is still answered by the agent, later.
        std::thread::sleep(Duration::from_millis(50));
        (resp, self.chunks.lock().unwrap().clone())
    }
}

fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("inspector.sock");
    let rt = tokio::runtime::Runtime::new().unwrap();
    let chunks = Arc::new(Mutex::new(Vec::new()));
    let server = UdsAgentServerV2::new(
        "inspector",
        socket.clone(),
        Box::new(Inspector {
            chunks: chunks.clone(),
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

    let (listener, backend) = listen_local();
    spawn_backend(listener);
    let (proxy, ports) = start_proxy(dir.path(), 1, |ports| config(ports[0], backend, &socket));
    let setup = Setup {
        port: ports[0],
        chunks,
        _proxy: proxy,
        _rt: rt,
        _dir: dir,
    };

    // Wait until the agent is connected and consulted.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (resp, seen) = setup.get("/stream/fine");
        if resp.status == 200 && resp.body() == "fine\n" && !seen.is_empty() {
            break;
        }
        assert!(Instant::now() < deadline, "never served: {resp:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
    setup
}

/// The chunks are numbered from 0 without a gap, and only the final one is
/// the last.
fn assert_in_order(seen: &[Seen]) {
    assert!(!seen.is_empty());
    for (i, chunk) in seen.iter().enumerate() {
        assert_eq!(chunk.chunk_index, i as u32, "{seen:?}");
        assert_eq!(chunk.is_last, i == seen.len() - 1, "{seen:?}");
    }
}

#[test]
fn chunks_arrive_in_order_and_an_allowed_body_passes_unchanged() {
    let setup = setup();
    let (resp, seen) = setup.get("/stream/chunks");
    assert_eq!(resp.status, 200, "{resp:?}");
    assert!(resp.complete(), "{resp:?}");
    assert_eq!(resp.body(), "alpha-1\nbravo-2\ncharlie-3\n");

    assert_in_order(&seen);
    let data: Vec<String> = seen.iter().map(Seen::text).collect();
    assert_eq!(data.concat(), "alpha-1\nbravo-2\ncharlie-3\n", "{seen:?}");
    // Each upstream chunk is its own event (the end may come as an empty
    // final chunk of its own).
    let non_empty: Vec<&String> = data.iter().filter(|d| !d.is_empty()).collect();
    assert_eq!(
        non_empty,
        ["alpha-1\n", "bravo-2\n", "charlie-3\n"],
        "{seen:?}"
    );
}

#[test]
fn a_block_before_the_header_answers_the_block_and_after_it_aborts() {
    let setup = setup();

    // The header and the whole body arrive in one go: the body is usually
    // decided on before the header goes out, and the block response then
    // replaces the response. Should the header have gone out first, the
    // response is aborted as below. Either way none of the body arrives.
    let (resp, seen) = setup.get("/stream/cl-block");
    assert!(
        seen.iter().any(|s| s.text().contains("block-me")),
        "{seen:?}"
    );
    assert!(!resp.body().contains("block-me"), "{resp:?}");
    if resp.status == 200 {
        assert!(!resp.complete(), "{resp:?}");
    } else {
        assert_eq!(resp.status, 403, "{resp:?}");
        assert_eq!(resp.body(), "BLOCKED-ON-RESPONSE-CHUNK", "{resp:?}");
    }

    // The block comes on the second chunk, after the header and the first
    // chunk went out: the response is aborted. The client keeps what it
    // got, and gets neither the blocked chunk nor anything after it.
    let (resp, seen) = setup.get("/stream/mid-block");
    assert_eq!(resp.status, 200, "{resp:?}");
    assert!(resp.chunked(), "{resp:?}");
    let body = resp.body();
    assert_eq!(body, "alpha-1\n", "{resp:?}");
    assert!(!resp.complete(), "the abort must be detectable: {resp:?}");
    // The agent was not asked about the rest.
    assert!(!seen.iter().any(|s| s.text().contains("after")), "{seen:?}");
}

#[test]
fn chunks_can_be_replaced_with_another_length_or_dropped() {
    let setup = setup();
    let (resp, seen) = setup.get("/stream/redact");
    assert_eq!(resp.status, 200, "{resp:?}");
    assert!(resp.complete(), "{resp:?}");
    assert_eq!(resp.body(), format!("public-1\n{REDACTED}tail-4\n"));
    // The agent saw the original chunks.
    assert!(seen.iter().any(|s| s.text() == "secret-2\n"), "{seen:?}");
    assert!(seen.iter().any(|s| s.text() == "dropme-3\n"), "{seen:?}");
    assert_in_order(&seen);
}

#[test]
fn a_timed_out_chunk_follows_the_filters_failure_mode() {
    let setup = setup();

    // open: the agent is skipped for that chunk, which goes on as it is.
    let (resp, _) = setup.get("/timeout-open/slow");
    assert_eq!(resp.status, 200, "{resp:?}");
    assert!(resp.complete(), "{resp:?}");
    assert_eq!(resp.body(), "fast-1\nslow-2\nfast-3\n");
    // Let the agent finish the call that timed out: it answers calls on a
    // connection one at a time, and the next request's first chunk would
    // time out behind it.
    std::thread::sleep(Duration::from_millis(1600));

    // closed: a 504 decision, after the header and the first chunk went
    // out -- the response is aborted there.
    let (resp, _) = setup.get("/timeout-closed/slow");
    assert_eq!(resp.status, 200, "{resp:?}");
    assert_eq!(resp.body(), "fast-1\n", "{resp:?}");
    assert!(!resp.complete(), "{resp:?}");
}

#[test]
fn hybrid_sends_the_first_bytes_as_one_chunk_then_streams() {
    let setup = setup();
    let (resp, seen) = setup.get("/hybrid/chunks");
    assert_eq!(resp.status, 200, "{resp:?}");
    assert!(resp.complete(), "{resp:?}");
    assert_eq!(resp.body(), "alpha-1\nbravo-2\ncharlie-3\n");

    assert_in_order(&seen);
    // Held back until the 12-byte threshold was reached: the first two
    // upstream chunks, as one.
    assert_eq!(seen[0].text(), "alpha-1\nbravo-2\n", "{seen:?}");
    assert_eq!(seen[1].text(), "charlie-3\n", "{seen:?}");
}

#[test]
fn a_buffered_agent_on_the_route_still_gets_the_whole_body() {
    let setup = setup();
    // One body goes to all of a route's agents in one mode, the most
    // conservative: `buffer` wins over `stream`, and both agents get the
    // whole body as one chunk.
    let (resp, seen) = setup.get("/mixed/chunks");
    assert_eq!(resp.status, 200, "{resp:?}");
    assert!(resp.complete(), "{resp:?}");
    assert_eq!(resp.body(), "alpha-1\nbravo-2\ncharlie-3\n");
    assert_eq!(seen.len(), 2, "{seen:?}");
    for chunk in &seen {
        assert_eq!(chunk.text(), "alpha-1\nbravo-2\ncharlie-3\n", "{seen:?}");
        assert_eq!(chunk.chunk_index, 0, "{seen:?}");
        assert!(chunk.is_last, "{seen:?}");
    }
}

#[test]
fn a_large_body_streams_in_many_chunks() {
    let setup = setup();
    let (resp, seen) = setup.get("/stream/large");
    assert_eq!(resp.status, 200, "status {}", resp.status);
    let (body, complete) = resp.decoded();
    assert!(complete, "{} of {LARGE} bytes", body.len());
    assert_eq!(body.len(), LARGE);
    assert!(
        body.iter().enumerate().all(|(i, b)| *b == large_byte(i)),
        "the body arrived changed"
    );

    assert_in_order(&seen);
    let total: usize = seen.iter().map(|s| s.data.len()).sum();
    assert_eq!(total, LARGE);
    let largest = seen.iter().map(|s| s.data.len()).max().unwrap();
    assert!(
        largest <= 1024 * 1024,
        "one event carried {largest} bytes of the body"
    );
    assert!(
        seen.len() >= 20,
        "only {} chunks for {LARGE} bytes",
        seen.len()
    );
}
