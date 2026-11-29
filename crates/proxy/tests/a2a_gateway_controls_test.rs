//! An `a2a` route gets the gateway controls an `mcp` route has: a refused
//! method is answered as a JSON-RPC error and never forwarded, rate limits can
//! be keyed on the method, calls are counted per method and decision, and the
//! agent card is served rewritten to the route's policy. The streaming
//! methods are policed and limited when the stream starts, and are held to
//! the upstream read timeout per read, not for the whole stream.
//!
//! Runs the real binary against an A2A agent stub.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

mod support;
use support::{listen_local, start_proxy, ProxyProcess};

/// An A2A agent stub. Serves its card at the well-known path, answers
/// `SendStreamingMessage` and `SubscribeToTask` with three events a second
/// and a half apart (three and a half seconds apart when the body says
/// `"slow"`), and any other call with a result. Records
/// `"<METHOD> <path> <body>"` for every request it is sent.
fn spawn_agent(listener: TcpListener, seen: Arc<Mutex<Vec<String>>>) {
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let seen = seen.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request_line = String::new();
                if reader.read_line(&mut request_line).is_err() || request_line.is_empty() {
                    return;
                }
                let mut length = 0usize;
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok() && line != "\r\n" && !line.is_empty() {
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") {
                            length = value.trim().parse().unwrap_or(0);
                        }
                    }
                    line.clear();
                }
                let mut body = vec![0; length];
                if reader.read_exact(&mut body).is_err() {
                    return;
                }
                let body = String::from_utf8_lossy(&body).into_owned();
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or_default().to_string();
                let path = parts.next().unwrap_or_default().to_string();
                seen.lock().unwrap().push(format!("{method} {path} {body}"));

                if path == "/.well-known/agent-card.json" {
                    let card = serde_json::json!({
                        "name": "stub",
                        "version": "1",
                        "supportedInterfaces": [
                            {"url": format!("http://127.0.0.1:{port}/"), "protocolBinding": "JSONRPC",
                             "protocolVersion": "1.0"},
                            {"url": "grpc://127.0.0.1:1", "protocolBinding": "GRPC",
                             "protocolVersion": "1.0"}
                        ],
                        "capabilities": {"streaming": true, "pushNotifications": true},
                        "skills": [{"id": "echo", "name": "Echo"}]
                    })
                    .to_string();
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{card}",
                        card.len()
                    );
                    return;
                }

                let id = serde_json::from_str::<serde_json::Value>(&body)
                    .ok()
                    .and_then(|v| v.get("id").cloned())
                    .unwrap_or(serde_json::Value::Null);
                if body.contains("\"SendStreamingMessage\"") || body.contains("\"SubscribeToTask\"")
                {
                    let gap = if body.contains("\"slow\"") {
                        3500
                    } else {
                        1500
                    };
                    if write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
                         Connection: close\r\n\r\n"
                    )
                    .is_err()
                    {
                        return;
                    }
                    for n in 0..3 {
                        if n > 0 {
                            std::thread::sleep(Duration::from_millis(gap));
                        }
                        let event = serde_json::json!({"jsonrpc":"2.0","id":id,
                            "result":{"statusUpdate":{"n":n}}});
                        if write!(stream, "data: {event}\n\n").is_err() {
                            return;
                        }
                        let _ = stream.flush();
                    }
                    return;
                }
                let reply =
                    serde_json::json!({"jsonrpc":"2.0","id":id,"result":{"ok":true}}).to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                );
            });
        }
    });
}

/// Send one request; return the status and the whole raw response.
fn send(port: u16, request: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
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

/// Call an A2A method with JSON-RPC id 42.
fn call(port: u16, method: &str) -> (u16, String) {
    call_at(
        port,
        "/",
        method,
        serde_json::json!({"message": {"role": "ROLE_USER", "parts": [{"text": "hi"}]}}),
    )
}

/// Call an A2A method at `path` with `params` and JSON-RPC id 42.
fn call_at(port: u16, path: &str, method: &str, params: serde_json::Value) -> (u16, String) {
    let body = serde_json::json!({
        "jsonrpc": "2.0", "id": 42, "method": method, "params": params
    })
    .to_string();
    send(
        port,
        &format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
             Content-Type: application/json\r\nA2A-Version: 1.0\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    )
}

/// The JSON document at the end of a response, de-chunked if need be.
fn json_body(raw: &str) -> serde_json::Value {
    let body = raw
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .unwrap_or_default();
    let start = body.find('{').unwrap_or(0);
    let end = body.rfind('}').map(|i| i + 1).unwrap_or(body.len());
    serde_json::from_str(&body[start..end]).unwrap_or_else(|e| panic!("{e}: {raw}"))
}

struct Setup {
    port: u16,
    metrics_port: u16,
    seen: Arc<Mutex<Vec<String>>>,
    _proxy: ProxyProcess,
    _dir: tempfile::TempDir,
}

impl Setup {
    /// What the agent was sent for `method`.
    fn forwarded(&self, method: &str) -> usize {
        let needle = format!("\"method\":\"{method}\"");
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|b| b.contains(&needle))
            .count()
    }

    /// The `zentinel_a2a_calls_total` sample for `method` and `decision`.
    fn calls(&self, method: &str, decision: &str) -> u64 {
        let (status, raw) = send(
            self.metrics_port,
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(status, 200, "{raw}");
        raw.lines()
            .filter(|l| l.starts_with("zentinel_a2a_calls_total{"))
            .find(|l| {
                l.contains(&format!("method=\"{method}\""))
                    && l.contains(&format!("decision=\"{decision}\""))
                    && l.contains("route=\"agent\"")
            })
            .and_then(|l| l.rsplit(' ').next())
            .and_then(|n| n.parse().ok())
            .unwrap_or(0)
    }
}

/// An `a2a` route in front of the stub: `CancelTask` and push-notification
/// configuration refused, one call per second per method, the card's
/// JSON-RPC URL pointed at the gateway, and a 2-second read timeout. Under
/// `/read-only`, a route refusing both streaming methods. The listener's
/// request timeout is one second, shorter than any stream the stub sends.
fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let (agent_listener, agent_port) = listen_local();
    let seen = Arc::new(Mutex::new(Vec::new()));
    spawn_agent(agent_listener, seen.clone());
    let config = |ports: &[u16]| {
        let (port, metrics_port) = (ports[0], ports[1]);
        format!(
            r#"
system {{ worker-threads 2 }}
listeners {{
    listener "http" {{
        address "127.0.0.1:{port}"
        protocol "http"
        request-timeout-secs 1
    }}
}}
upstreams {{
    upstream "agent" {{
        target "127.0.0.1:{agent_port}"
    }}
}}
filters {{
    filter "per-method" {{
        type "rate-limit"
        key "a2a-method"
        max-rps 1
        burst 1
    }}
}}
routes {{
    route "read-only" {{
        matches {{ path-prefix "/read-only" }}
        upstream "agent"
        a2a {{
            methods {{
                deny "SendStreamingMessage" "SubscribeToTask"
            }}
        }}
    }}
    route "agent" {{
        matches {{ path-prefix "/" }}
        upstream "agent"
        filters "per-method"
        policies {{ timeout-secs 2 }}
        a2a {{
            agent-card-url "https://gw.example.com/a2a"
            methods {{
                deny "CancelTask" "CreateTaskPushNotificationConfig"
            }}
        }}
    }}
}}
observability {{
    metrics {{
        enabled #true
        address "127.0.0.1:{metrics_port}"
        path "/metrics"
    }}
}}
"#
        )
    };
    let (proxy, ports) = start_proxy(dir.path(), 2, config);
    let (port, metrics_port) = (ports[0], ports[1]);
    Setup {
        port,
        metrics_port,
        seen,
        _proxy: proxy,
        _dir: dir,
    }
}

/// A refused method gets a JSON-RPC error carrying the request's id, and the
/// agent never sees the call. Counted as denied under its own method.
#[test]
fn a_denied_method_is_refused_as_a_jsonrpc_error_and_not_forwarded() {
    let setup = setup();
    let (status, raw) = call(setup.port, "CancelTask");
    assert_eq!(status, 403, "{raw}");
    let doc = json_body(&raw);
    assert_eq!(doc["jsonrpc"], "2.0", "{raw}");
    assert_eq!(doc["id"], 42, "the id must be echoed with its type: {raw}");
    assert_eq!(doc["error"]["code"], -32600, "{raw}");
    assert!(
        doc["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("CancelTask"),
        "{raw}"
    );
    assert_eq!(
        setup.forwarded("CancelTask"),
        0,
        "the refused call was forwarded"
    );
    assert_eq!(setup.calls("CancelTask", "denied"), 1);

    // A permitted method still goes through.
    let (status, raw) = call(setup.port, "GetTask");
    assert_eq!(status, 200, "{raw}");
    assert_eq!(setup.forwarded("GetTask"), 1);
    assert_eq!(setup.calls("GetTask", "allowed"), 1);
}

/// A limit keyed on the method refuses the second call of one method, as a
/// JSON-RPC error, without spending another method's quota.
#[test]
fn a_per_method_rate_limit_refuses_the_second_call() {
    let setup = setup();
    let (first, raw) = call(setup.port, "SendMessage");
    assert_eq!(first, 200, "{raw}");
    let (second, raw) = call(setup.port, "SendMessage");
    assert_eq!(second, 429, "{raw}");
    let doc = json_body(&raw);
    assert_eq!(doc["id"], 42, "{raw}");
    assert!(doc["error"]["code"].is_i64(), "{raw}");
    assert_eq!(
        setup.forwarded("SendMessage"),
        1,
        "the rate-limited call reached the agent"
    );

    let (other, raw) = call(setup.port, "GetTask");
    assert_eq!(other, 200, "another method has its own quota: {raw}");

    assert_eq!(setup.calls("SendMessage", "allowed"), 1);
    assert_eq!(setup.calls("SendMessage", "rate_limited"), 1);
    assert_eq!(setup.calls("GetTask", "allowed"), 1);
}

/// The card is served (it is not a JSON-RPC call and must not be judged as
/// one), with the capability the route refuses turned off and the JSON-RPC
/// interface pointed at the gateway.
#[test]
fn the_agent_card_is_served_rewritten_to_the_routes_policy() {
    let setup = setup();
    let (status, raw) = send(
        setup.port,
        "GET /.well-known/agent-card.json HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200, "{raw}");
    let card = json_body(&raw);
    assert_eq!(card["capabilities"]["pushNotifications"], false, "{raw}");
    assert_eq!(card["capabilities"]["streaming"], true, "{raw}");
    assert_eq!(
        card["supportedInterfaces"][0]["url"], "https://gw.example.com/a2a",
        "{raw}"
    );
    assert_eq!(
        card["supportedInterfaces"][1]["url"], "grpc://127.0.0.1:1",
        "{raw}"
    );
}

/// A streaming call is policed and limited on its request like any other, and
/// once let through is not cut by the read timeout while events keep coming:
/// the stub's stream lasts three seconds against a two-second timeout.
#[test]
fn limits_apply_to_a_stream_and_the_timeout_is_per_read() {
    let setup = setup();
    let port = setup.port;
    let stream = std::thread::spawn(move || call(port, "SendStreamingMessage"));

    // While the first stream is open, a second one is over the limit.
    std::thread::sleep(Duration::from_millis(500));
    let (status, raw) = call(setup.port, "SendStreamingMessage");
    assert_eq!(status, 429, "{raw}");

    let (status, raw) = stream.join().unwrap();
    assert_eq!(status, 200, "{raw}");
    assert_eq!(
        raw.matches("statusUpdate").count(),
        3,
        "the stream was cut short: {raw}"
    );
    assert_eq!(setup.forwarded("SendStreamingMessage"), 1);
    assert_eq!(setup.calls("SendStreamingMessage", "rate_limited"), 1);
}

/// `SubscribeToTask`, the other streaming method, is limited at stream start
/// in the same way, and a route that refuses the streaming methods refuses
/// them before a stream is opened: a JSON-RPC error, nothing forwarded.
#[test]
fn subscribing_is_limited_and_policed_when_the_stream_starts() {
    let setup = setup();
    let port = setup.port;
    let params = serde_json::json!({"id": "task-1"});
    let first = {
        let params = params.clone();
        std::thread::spawn(move || call_at(port, "/", "SubscribeToTask", params))
    };
    std::thread::sleep(Duration::from_millis(500));
    let (status, raw) = call_at(setup.port, "/", "SubscribeToTask", params.clone());
    assert_eq!(status, 429, "{raw}");
    assert_eq!(json_body(&raw)["id"], 42, "{raw}");

    let (status, raw) = first.join().unwrap();
    assert_eq!(status, 200, "{raw}");
    assert_eq!(raw.matches("statusUpdate").count(), 3, "{raw}");
    assert_eq!(setup.calls("SubscribeToTask", "rate_limited"), 1);

    for method in ["SendStreamingMessage", "SubscribeToTask"] {
        let (status, raw) = call_at(setup.port, "/read-only/", method, params.clone());
        assert_eq!(status, 403, "{method}: {raw}");
        let doc = json_body(&raw);
        assert_eq!(doc["error"]["code"], -32600, "{method}: {raw}");
        assert!(
            !raw.contains("text/event-stream"),
            "{method}: a refused call must not open a stream: {raw}"
        );
    }
    assert_eq!(
        setup.forwarded("SubscribeToTask"),
        1,
        "only the first, permitted subscription reaches the agent"
    );
    assert_eq!(setup.forwarded("SendStreamingMessage"), 0);
}

/// A stream whose agent stays silent for longer than the read timeout is
/// closed: the client keeps the events it already had, and the stream ends
/// when the timeout runs out rather than when the agent next speaks.
#[test]
fn a_stream_silent_for_longer_than_the_read_timeout_is_closed() {
    let setup = setup();
    let started = std::time::Instant::now();
    let (status, raw) = call_at(
        setup.port,
        "/",
        "SubscribeToTask",
        serde_json::json!({"id": "task-1", "metadata": {"pace": "slow"}}),
    );
    let elapsed = started.elapsed();
    assert_eq!(status, 200, "the stream had started: {raw}");
    assert_eq!(
        raw.matches("statusUpdate").count(),
        1,
        "only the event sent before the silence arrives: {raw}"
    );
    assert!(
        elapsed < Duration::from_millis(3400),
        "the stream should end at the 2 s read timeout, not when the agent \
         speaks again at 3.5 s; took {elapsed:?}"
    );
}

/// The listener's one-second request timeout, which the streams above outlive,
/// is in force: a client that sends half a request body and then nothing is
/// cut off. It bounds reading the request, not how long the response may
/// stream.
#[test]
fn the_listener_request_timeout_bounds_the_request_not_the_stream() {
    let setup = setup();
    let mut stream = TcpStream::connect(("127.0.0.1", setup.port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .write_all(
            b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
              Content-Length: 100\r\n\r\n{\"jsonrpc\":",
        )
        .unwrap();
    let started = std::time::Instant::now();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "a stalled request should be cut at the 1 s request timeout; took {:?}",
        started.elapsed()
    );
    assert_eq!(setup.forwarded(""), 0, "nothing reaches the agent");
}
