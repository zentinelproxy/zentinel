//! A retry is judged as the first attempt was.
//!
//! When a request is sent to an upstream again, Pingora replays its body from
//! the start. What the first attempt had counted and held was kept, and the
//! replay was added to it: the body counted twice against `max-body-size`,
//! the body agents were sent a cut body or the same one twice, a part held
//! for them went upstream twice, and the policy of an MCP route read the call
//! twice over (#1044).
//!
//! Runs the real binary against a backend that closes the connection of the
//! first request to a path without answering, and answers the next, with
//! in-test v2 agents that record the body events they are sent.

#![cfg(unix)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zentinel_agent_protocol::v2::server::AgentHandlerV2;
use zentinel_agent_protocol::v2::uds_server::UdsAgentServerV2;
use zentinel_agent_protocol::v2::AgentCapabilities;
use zentinel_agent_protocol::{AgentResponse, BodyMutation, EventType, RequestBodyChunkEvent};

mod support;
use support::{listen_local, start_proxy, ProxyProcess};

/// The `max-inspection-bytes` the proxy runs with, and the threshold of the
/// `hybrid` agent.
const INSPECTION_LIMIT: usize = 1000;

/// One body event an agent was sent.
#[derive(Debug, Clone, PartialEq)]
struct Event {
    index: u32,
    is_last: bool,
    data: String,
}

fn event(index: u32, is_last: bool, data: &str) -> Event {
    Event {
        index,
        is_last,
        data: data.to_string(),
    }
}

type Events = Arc<Mutex<Vec<Event>>>;

/// The body of every request the backend got, by path. A request whose
/// connection it closed before reading the body is recorded as `None`.
type Requests = Arc<Mutex<HashMap<String, Vec<Option<String>>>>>;

/// Closes the first request to a path under `/…/drop-head` once it has the
/// headers, and to one under `/…/drop-body` once it has the body. Answers
/// everything else with 200.
fn spawn_backend(listener: TcpListener, requests: Requests) {
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let requests = requests.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    return;
                }
                let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
                let mut length = 0usize;
                loop {
                    line.clear();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") {
                            length = value.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let first = !requests.lock().unwrap().contains_key(&path);
                let record = |body: Option<String>| {
                    let mut requests = requests.lock().unwrap();
                    requests.entry(path.clone()).or_default().push(body);
                };
                if first && path.contains("/drop-head") {
                    record(None);
                    return;
                }
                let mut body = Vec::new();
                let _ = reader.take(length as u64).read_to_end(&mut body);
                record(Some(String::from_utf8_lossy(&body).into_owned()));
                if first && path.contains("/drop-body") {
                    return;
                }
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n",
                );
            });
        }
    });
}

/// Records the body events it is sent, and replaces `secret` in them.
struct Recorder {
    events: Events,
}

#[async_trait::async_trait]
impl AgentHandlerV2 for Recorder {
    fn capabilities(&self) -> AgentCapabilities {
        AgentCapabilities::new("recorder", "Recorder", "0.1.0")
            .with_event(EventType::RequestBodyChunk)
    }

    async fn on_request_body_chunk(&self, event: RequestBodyChunkEvent) -> AgentResponse {
        use base64::Engine;
        let engine = base64::engine::general_purpose::STANDARD;
        let data = engine.decode(&event.data).unwrap_or_default();
        let data = String::from_utf8_lossy(&data).into_owned();
        self.events.lock().unwrap().push(Event {
            index: event.chunk_index,
            is_last: event.is_last,
            data: data.clone(),
        });
        if data.contains("secret") {
            return AgentResponse::default_allow().with_request_body_mutation(
                BodyMutation::replace(
                    event.chunk_index,
                    engine.encode(data.replace("secret", "XXXXXX")),
                ),
            );
        }
        AgentResponse::default_allow()
    }
}

struct Setup {
    port: u16,
    requests: Requests,
    events: HashMap<&'static str, Events>,
    _proxy: ProxyProcess,
    _rt: tokio::runtime::Runtime,
    _dir: tempfile::TempDir,
}

impl Setup {
    /// The bodies the backend got for `path`, one per attempt.
    fn attempts(&self, path: &str) -> Vec<Option<String>> {
        let requests = self.requests.lock().unwrap();
        requests.get(path).cloned().unwrap_or_default()
    }

    fn events(&self, agent: &str) -> Vec<Event> {
        self.events[agent].lock().unwrap().clone()
    }

    /// Sends a request with its body in one piece and returns the status.
    fn send(&self, method: &str, path: &str, body: &str) -> u16 {
        send(self.port, method, path, "", &[body], || {})
    }
}

/// Sends a request, calling `between` before each piece of the body after the
/// first, and returns the status.
fn send(
    port: u16,
    method: &str,
    path: &str,
    headers: &str,
    pieces: &[&str],
    between: impl Fn(),
) -> u16 {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let length: usize = pieces.iter().map(|p| p.len()).sum();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{headers}\
         Content-Type: application/json\r\nContent-Length: {length}\r\n\r\n{}",
        pieces[0]
    );
    let _ = stream.write_all(head.as_bytes());
    for piece in &pieces[1..] {
        between();
        let _ = stream.write_all(piece.as_bytes());
    }
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    String::from_utf8_lossy(&raw)
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mut events = HashMap::new();
    let (mut agents, mut filters, mut routes) = (String::new(), String::new(), String::new());
    for (name, mode) in [
        ("buffer", "buffer".to_string()),
        ("stream", "stream".to_string()),
        ("hybrid", format!("hybrid:{INSPECTION_LIMIT}")),
    ] {
        let socket = dir.path().join(format!("{name}.sock"));
        let seen: Events = Arc::default();
        let server = UdsAgentServerV2::new(
            name,
            socket.clone(),
            Box::new(Recorder {
                events: seen.clone(),
            }),
        );
        rt.spawn(async move {
            let _ = server.run().await;
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        while !socket.exists() {
            assert!(Instant::now() < deadline, "the {name} agent never listened");
            std::thread::sleep(Duration::from_millis(50));
        }
        events.insert(name, seen);
        agents.push_str(&format!(
            r#"
    agent "{name}" type="custom" {{
        unix-socket "{}"
        events "request_body"
        request-body-mode "{mode}"
        timeout-ms 2000
    }}"#,
            socket.display()
        ));
        filters.push_str(&format!(
            r#"
    filter "{name}" {{
        type "agent"
        agent "{name}"
        failure-mode "closed"
    }}"#
        ));
        routes.push_str(&format!(
            r#"
    route "{name}" {{
        matches {{ path-prefix "/{name}" }}
        upstream "backend"
        filters "{name}"
    }}"#
        ));
    }

    let (backend, backend_port) = listen_local();
    let requests: Requests = Arc::default();
    spawn_backend(backend, requests.clone());
    let (proxy, ports) = start_proxy(dir.path(), 1, |ports| {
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
        target "127.0.0.1:{backend_port}"
    }}
}}
agents {{{agents}
}}
filters {{{filters}
}}
waf {{
    mode "off"
    body-inspection {{
        max-inspection-bytes {INSPECTION_LIMIT}
    }}
}}
routes {{{routes}
    route "limited" {{
        matches {{ path-prefix "/limited" }}
        upstream "backend"
        policies {{ max-body-size 300 }}
    }}
    route "mcp" {{
        matches {{ path-prefix "/mcp" }}
        upstream "backend"
        retry-policy {{
            backoff "1ms"
            max-backoff "1ms"
            retry-non-idempotent #true
        }}
        mcp {{
            tools {{ allow "get_weather" }}
        }}
    }}
}}
observability {{
    metrics {{ enabled #false }}
}}
"#
        )
    });
    let setup = Setup {
        port: ports[0],
        requests,
        events,
        _proxy: proxy,
        _rt: rt,
        _dir: dir,
    };
    // Wait until every agent is connected and consulted, then forget that.
    let deadline = Instant::now() + Duration::from_secs(10);
    for (name, seen) in &setup.events {
        while setup.send("PUT", &format!("/{name}/warmup"), "hello") != 200
            || seen.lock().unwrap().is_empty()
        {
            assert!(
                Instant::now() < deadline,
                "the {name} agent was never consulted"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        seen.lock().unwrap().clear();
    }
    setup
}

/// Sends a body whose second half comes only after the first attempt has
/// failed, and returns the status.
fn send_in_two_halves(setup: &Setup, path: &str, halves: [&str; 2]) -> u16 {
    send(setup.port, "PUT", path, "", &halves, || {
        let deadline = Instant::now() + Duration::from_secs(10);
        while setup.attempts(path).is_empty() {
            assert!(Instant::now() < deadline, "no attempt reached the backend");
            std::thread::sleep(Duration::from_millis(10));
        }
        // Until the proxy has replayed the first half.
        std::thread::sleep(Duration::from_millis(500));
    })
}

/// A body within `max-body-size` but longer than half of it was answered with
/// 413 on the retry.
#[test]
fn a_retried_body_counts_once_against_the_body_limit() {
    let setup = setup();
    for length in [150, 151, 300] {
        let path = format!("/limited/drop-body/{length}");
        let body = "a".repeat(length);
        assert_eq!(setup.send("PUT", &path, &body), 200, "{length} bytes");
        assert_eq!(
            setup.attempts(&path),
            [Some(body.clone()), Some(body)],
            "{length} bytes"
        );
    }
    assert_eq!(setup.send("PUT", "/limited/over", &"a".repeat(301)), 413);
}

/// In buffer mode the agents decide on the whole body, once. They were sent
/// the first 250 bytes of a 750 byte body as if that were the body.
#[test]
fn buffered_agents_are_not_asked_again_about_a_body_they_decided_on() {
    let setup = setup();
    let path = "/buffer/drop-body";
    let body = "a".repeat(750);
    assert_eq!(setup.send("PUT", path, &body), 200);
    assert_eq!(setup.events("buffer"), [event(0, true, &body)]);
    assert_eq!(setup.attempts(path), [Some(body.clone()), Some(body)]);
}

/// What an agent replaced stays replaced on the retry, in every mode.
#[test]
fn a_retry_sends_what_the_agent_made_of_the_body() {
    let setup = setup();
    for mode in ["buffer", "stream", "hybrid"] {
        let path = format!("/{mode}/drop-body");
        assert_eq!(setup.send("PUT", &path, "a secret body"), 200, "{mode}");
        let replaced = Some("a XXXXXX body".to_string());
        assert_eq!(
            setup.attempts(&path),
            [replaced.clone(), replaced],
            "{mode}"
        );
    }
}

/// In stream mode the agents see the replay, as a body that starts again.
#[test]
fn streaming_agents_are_sent_the_replay_from_its_start() {
    let setup = setup();
    assert_eq!(setup.send("PUT", "/stream/drop-body", "hello"), 200);
    let seen = setup.events("stream");
    let starts = seen.iter().filter(|e| e.index == 0).count();
    assert_eq!(starts, 2, "{seen:?}");
    let data: String = seen.iter().map(|e| e.data.as_str()).collect();
    assert_eq!(data, "hellohello", "{seen:?}");
}

/// The first attempt fails while a part of the body is held for the agents.
/// That part was held a second time on the retry, so the agents and the
/// upstream got it twice.
#[test]
fn a_part_held_when_the_first_attempt_failed_is_sent_once() {
    let setup = setup();
    let halves = ["a".repeat(300), "b".repeat(300)];
    let whole = halves.concat();
    for mode in ["buffer", "hybrid"] {
        let path = format!("/{mode}/drop-head");
        let status = send_in_two_halves(&setup, &path, [&halves[0], &halves[1]]);
        assert_eq!(setup.events(mode), [event(0, true, &whole)], "{mode}");
        assert_eq!(setup.attempts(&path), [None, Some(whole.clone())], "{mode}");
        assert_eq!(status, 200, "{mode}");
    }
}

/// The policy of an MCP route read the call twice over on the retry, which is
/// no JSON-RPC call, and refused with 403 what it had allowed.
#[test]
fn an_mcp_call_the_policy_allowed_is_allowed_on_the_retry() {
    let setup = setup();
    let call = |tool: &str| {
        format!(r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{tool}"}}}}"#)
    };
    let send_call = |path: &str, tool: &str| {
        let headers = format!(
            "Accept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2026-07-28\r\n\
             Mcp-Method: tools/call\r\nMcp-Name: {tool}\r\n"
        );
        send(setup.port, "POST", path, &headers, &[&call(tool)], || {})
    };
    let body = Some(call("get_weather"));
    assert_eq!(send_call("/mcp/drop-body", "get_weather"), 200);
    assert_eq!(setup.attempts("/mcp/drop-body"), [body.clone(), body]);
    assert_eq!(send_call("/mcp/other", "execute_sql"), 403);
}
