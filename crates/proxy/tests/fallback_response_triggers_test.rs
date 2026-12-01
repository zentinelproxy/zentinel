//! A route's fallback takes a request whose attempt at the primary upstream
//! failed: the connection could not be made (`on-connection-error`, on by
//! default), or the primary answered with a status listed in
//! `on-error-codes` (#890). Both used to be parsed and never applied, so a
//! fallback configured for them never fired.
//!
//! The request is sent again only while that is safe: its body can be
//! replayed, the route's `max-attempts` and the fallback's own bound allow
//! another attempt, and none of the primary's response has reached the
//! client. The primary's failure counts once against its circuit breaker.
//! `on-latency-threshold-ms` is reported as not applied, and a slow primary
//! still answers.
//!
//! A primary with no target to select (its circuit breaker open) sends the
//! request to the fallback too (`on-health-failure`, #899), a hop after a
//! failed attempt passes over a `skip-if-unhealthy` fallback with no healthy
//! target, and a trigger that finds no fallback left counts
//! `zentinel_fallback_exhausted_total` once.
//!
//! Runs the real binary against in-test backends.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod support;
use support::{listen_local, ProxyProcess};

/// What a backend does with each request it reads.
#[derive(Clone, Copy)]
enum Mode {
    /// Read the whole request and answer with this status, the backend's
    /// name as the body.
    Status(u16),
    /// Read the whole request, wait, then answer 200.
    Slow(Duration),
    /// Read the whole request, send a 200 header announcing more body than
    /// follows, a few bytes of it, and close the connection.
    CutOff,
}

/// A backend serving on a port of its own.
struct Backend {
    port: u16,
    /// Requests it read.
    received: Arc<AtomicUsize>,
    /// The bodies of those requests, in order.
    bodies: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Backend {
    fn received(&self) -> usize {
        self.received.load(Ordering::SeqCst)
    }

    fn last_body(&self) -> Vec<u8> {
        self.bodies
            .lock()
            .unwrap()
            .last()
            .cloned()
            .unwrap_or_default()
    }
}

/// Reads a request header and returns its `Content-Length`.
fn read_head(reader: &mut BufReader<TcpStream>) -> Option<usize> {
    let mut line = String::new();
    if reader.read_line(&mut line).unwrap_or(0) == 0 {
        return None;
    }
    let mut content_length = 0usize;
    loop {
        line.clear();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return None;
        }
        if line == "\r\n" {
            return Some(content_length);
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
    }
}

fn spawn_backend(name: &'static str, mode: Mode) -> Backend {
    let (listener, port) = listen_local();
    let received = Arc::new(AtomicUsize::new(0));
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let (counter, kept) = (received.clone(), bodies.clone());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let (counter, kept) = (counter.clone(), kept.clone());
            std::thread::spawn(move || {
                stream
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                let mut out = stream.try_clone().unwrap();
                let mut reader = BufReader::new(stream);
                while let Some(content_length) = read_head(&mut reader) {
                    let mut body = vec![0u8; content_length];
                    if reader.read_exact(&mut body).is_err() {
                        return;
                    }
                    counter.fetch_add(1, Ordering::SeqCst);
                    kept.lock().unwrap().push(body);
                    match mode {
                        Mode::Status(status) => {
                            let _ = write!(
                                out,
                                "HTTP/1.1 {status} Whatever\r\nContent-Length: {}\r\n\r\n{name}",
                                name.len()
                            );
                        }
                        Mode::Slow(delay) => {
                            std::thread::sleep(delay);
                            let _ = write!(
                                out,
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{name}",
                                name.len()
                            );
                        }
                        Mode::CutOff => {
                            let _ = out.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\npartial",
                            );
                            let _ = out.flush();
                            std::thread::sleep(Duration::from_millis(100));
                            return;
                        }
                    }
                }
            });
        }
    });
    Backend {
        port,
        received,
        bodies,
    }
}

/// A port nothing listens on: connecting to it is refused.
fn refused_port() -> u16 {
    let (listener, port) = listen_local();
    drop(listener);
    port
}

struct Proxy {
    process: ProxyProcess,
    port: u16,
    metrics_port: u16,
}

impl Proxy {
    fn start(dir: &Path, make_config: impl Fn(u16, u16) -> String) -> Proxy {
        let (process, ports) =
            support::start_proxy(dir, 2, |ports| make_config(ports[0], ports[1]));
        Proxy {
            process,
            port: ports[0],
            metrics_port: ports[1],
        }
    }

    fn log(&self) -> String {
        self.process.output()
    }

    fn wait_for_log(&self, text: &str) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !self.log().contains(text) {
            assert!(
                Instant::now() < deadline,
                "the log never said {text:?}; log:\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// The metrics page.
    fn metrics(&self) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", self.metrics_port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        write!(
            stream,
            "GET /metrics HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw);
        let raw = String::from_utf8_lossy(&raw).into_owned();
        assert!(
            raw.starts_with("HTTP/1.1 200"),
            "the metrics answer was {:?}; log:\n{}",
            raw.lines().next(),
            self.log()
        );
        raw
    }
}

/// The answer to one request.
#[derive(Debug)]
struct Answer {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn body(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

fn send(port: u16, method: &str, body: &[u8]) -> Answer {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let head = format!(
        "{method} /item HTTP/1.1\r\nHost: a.example\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let body = raw.get(split + 4..).unwrap_or_default().to_vec();
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
        .collect();
    Answer {
        status,
        headers,
        body,
    }
}

/// What a test changes in the configuration.
struct Setup<'a> {
    primary: u16,
    standby: u16,
    /// A second fallback, after `standby`.
    spare: Option<u16>,
    /// The `triggers` block's contents.
    triggers: &'a str,
    /// More of the `fallback` block (`max-attempts`).
    fallback_extra: &'a str,
    /// More of the `fallback-upstream "standby"` block (`model-mapping`).
    standby_extra: &'a str,
    /// More of the `upstream "standby"` block (`health-check`).
    standby_upstream_extra: &'a str,
    /// More of the route (`retry-policy`).
    route_extra: &'a str,
    /// The primary's circuit breaker's `failure-threshold`.
    breaker_threshold: u32,
}

impl Default for Setup<'_> {
    fn default() -> Self {
        Setup {
            primary: 0,
            standby: 0,
            spare: None,
            triggers: "",
            fallback_extra: "",
            standby_extra: "",
            standby_upstream_extra: "",
            route_extra: "",
            breaker_threshold: 1000,
        }
    }
}

fn config(port: u16, metrics_port: u16, s: &Setup) -> String {
    let spare_upstream = s
        .spare
        .map(|p| format!(r#"upstream "spare" {{ target "127.0.0.1:{p}" }}"#))
        .unwrap_or_default();
    let spare_fallback = if s.spare.is_some() {
        r#"fallback-upstream "spare" { }"#
    } else {
        ""
    };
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
    upstream "primary" {{
        target "127.0.0.1:{primary}"
        circuit-breaker {{
            failure-threshold {threshold}
            success-threshold 1
            timeout-seconds 300
        }}
    }}
    upstream "standby" {{
        target "127.0.0.1:{standby}"
        {standby_upstream_extra}
    }}
    {spare_upstream}
}}
routes {{
    route "all" {{
        matches {{ path-prefix "/" }}
        upstream "primary"
        {route_extra}
        fallback {{
            {fallback_extra}
            triggers {{
                {triggers}
            }}
            fallback-upstream "standby" {{
                {standby_extra}
            }}
            {spare_fallback}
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
"#,
        primary = s.primary,
        standby = s.standby,
        threshold = s.breaker_threshold,
        route_extra = s.route_extra,
        fallback_extra = s.fallback_extra,
        triggers = s.triggers,
        standby_extra = s.standby_extra,
        standby_upstream_extra = s.standby_upstream_extra,
    )
}

fn start(dir: &Path, setup: &Setup) -> Proxy {
    Proxy::start(dir, |port, metrics_port| config(port, metrics_port, setup))
}

/// The value of the fallback attempts counter for `reason`, 0 if none.
fn fallback_attempts(proxy: &Proxy, reason: &str) -> u64 {
    let label = format!("reason=\"{reason}\"");
    proxy
        .metrics()
        .lines()
        .filter(|l| l.starts_with("zentinel_fallback_attempts_total{") && l.contains(&label))
        .filter_map(|l| l.rsplit(' ').next()?.parse::<f64>().ok())
        .map(|v| v as u64)
        .sum()
}

/// The value of the fallback exhausted counter, 0 if none.
fn fallback_exhausted(proxy: &Proxy) -> u64 {
    proxy
        .metrics()
        .lines()
        .filter(|l| l.starts_with("zentinel_fallback_exhausted_total{"))
        .filter_map(|l| l.rsplit(' ').next()?.parse::<f64>().ok())
        .map(|v| v as u64)
        .sum()
}

#[test]
fn a_primary_that_refuses_the_connection_is_replaced_by_the_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let standby = spawn_backend("standby", Mode::Status(200));
    let proxy = start(
        dir.path(),
        &Setup {
            primary: refused_port(),
            standby: standby.port,
            // `on-connection-error` is on by default.
            ..Setup::default()
        },
    );

    let answer = send(proxy.port, "GET", b"");
    assert_eq!(
        (answer.status, answer.body().as_str()),
        (200, "standby"),
        "log:\n{}",
        proxy.log()
    );
    assert_eq!(answer.header("x-fallback-used"), Some("true"));
    assert_eq!(answer.header("x-fallback-upstream"), Some("standby"));
    assert!(
        answer
            .header("x-fallback-reason")
            .is_some_and(|r| r.starts_with("connection_error")),
        "{:?}",
        answer.headers
    );

    // Nothing reached the primary, so a POST goes too, with its body.
    let answer = send(proxy.port, "POST", br#"{"n":1}"#);
    assert_eq!(answer.status, 200, "log:\n{}", proxy.log());
    assert_eq!(standby.last_body(), br#"{"n":1}"#);

    assert_eq!(fallback_attempts(&proxy, "connection_error"), 2);
}

#[test]
fn on_connection_error_false_keeps_the_request_on_the_primary() {
    let dir = tempfile::tempdir().unwrap();
    let standby = spawn_backend("standby", Mode::Status(200));
    let proxy = start(
        dir.path(),
        &Setup {
            primary: refused_port(),
            standby: standby.port,
            triggers: "on-connection-error #false",
            ..Setup::default()
        },
    );

    let answer = send(proxy.port, "GET", b"");
    assert_eq!(answer.status, 503, "log:\n{}", proxy.log());
    assert_eq!(answer.header("x-fallback-used"), None);
    assert_eq!(standby.received(), 0);
}

#[test]
fn a_status_listed_in_on_error_codes_sends_the_request_to_the_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let primary = spawn_backend("primary", Mode::Status(503));
    let standby = spawn_backend("standby", Mode::Status(200));
    let proxy = start(
        dir.path(),
        &Setup {
            primary: primary.port,
            standby: standby.port,
            triggers: "on-error-codes 429 503",
            ..Setup::default()
        },
    );

    let answer = send(proxy.port, "GET", b"");
    assert_eq!(
        (answer.status, answer.body().as_str()),
        (200, "standby"),
        "log:\n{}",
        proxy.log()
    );
    assert_eq!(answer.header("x-fallback-reason"), Some("error_code_503"));
    assert_eq!((primary.received(), standby.received()), (1, 1));

    // The operator listed the status as one the primary did not serve the
    // request with, so a POST whose body fits the retry buffer goes too, and
    // the fallback is sent the same body.
    let body = vec![b'x'; 10_000];
    let answer = send(proxy.port, "POST", &body);
    assert_eq!(answer.status, 200, "log:\n{}", proxy.log());
    assert_eq!((primary.received(), standby.received()), (2, 2));
    assert_eq!(standby.last_body(), body);

    assert_eq!(fallback_attempts(&proxy, "error_code"), 2);
}

#[test]
fn a_status_not_listed_is_passed_through() {
    let dir = tempfile::tempdir().unwrap();
    let primary = spawn_backend("primary", Mode::Status(500));
    let standby = spawn_backend("standby", Mode::Status(200));
    let proxy = start(
        dir.path(),
        &Setup {
            primary: primary.port,
            standby: standby.port,
            triggers: "on-error-codes 503",
            ..Setup::default()
        },
    );

    let answer = send(proxy.port, "GET", b"");
    assert_eq!(
        (answer.status, answer.body().as_str()),
        (500, "primary"),
        "log:\n{}",
        proxy.log()
    );
    assert_eq!(answer.header("x-fallback-used"), None);
    assert_eq!(standby.received(), 0);
}

/// A body larger than the retry buffer (64 KiB) cannot be sent a second
/// time: the primary's answer is the client's.
#[test]
fn a_post_whose_body_cannot_be_replayed_does_not_fall_back() {
    let dir = tempfile::tempdir().unwrap();
    let primary = spawn_backend("primary", Mode::Status(503));
    let standby = spawn_backend("standby", Mode::Status(200));
    let proxy = start(
        dir.path(),
        &Setup {
            primary: primary.port,
            standby: standby.port,
            triggers: "on-error-codes 503",
            ..Setup::default()
        },
    );

    let answer = send(proxy.port, "POST", &vec![b'x'; 200 * 1024]);
    assert_eq!(
        (answer.status, answer.body().as_str()),
        (503, "primary"),
        "log:\n{}",
        proxy.log()
    );
    assert_eq!(standby.received(), 0);
    proxy.wait_for_log("Not falling back: the request cannot be sent again");
}

/// Each hop is an attempt: the route's `max-attempts` stops the chain, and
/// so does the fallback's own `max-attempts`. Without either, the chain ends
/// with its last upstream, never going back to one it tried.
#[test]
fn the_fallback_chain_is_bounded() {
    // The route's `max-attempts 2`: the primary and `standby`, not `spare`.
    {
        let dir = tempfile::tempdir().unwrap();
        let primary = spawn_backend("primary", Mode::Status(503));
        let standby = spawn_backend("standby", Mode::Status(503));
        let spare = spawn_backend("spare", Mode::Status(200));
        let proxy = start(
            dir.path(),
            &Setup {
                primary: primary.port,
                standby: standby.port,
                spare: Some(spare.port),
                triggers: "on-error-codes 503",
                route_extra: r#"retry-policy {
                    max-attempts 2
                    backoff "1ms"
                    max-backoff "1ms"
                }"#,
                ..Setup::default()
            },
        );
        let answer = send(proxy.port, "GET", b"");
        assert_eq!(
            (answer.status, answer.body().as_str()),
            (503, "standby"),
            "log:\n{}",
            proxy.log()
        );
        assert_eq!(
            (primary.received(), standby.received(), spare.received()),
            (1, 1, 0)
        );
    }

    // The fallback's `max-attempts 1`: one hop.
    {
        let dir = tempfile::tempdir().unwrap();
        let primary = spawn_backend("primary", Mode::Status(503));
        let standby = spawn_backend("standby", Mode::Status(503));
        let spare = spawn_backend("spare", Mode::Status(200));
        let proxy = start(
            dir.path(),
            &Setup {
                primary: primary.port,
                standby: standby.port,
                spare: Some(spare.port),
                triggers: "on-error-codes 503",
                fallback_extra: "max-attempts 1",
                ..Setup::default()
            },
        );
        let answer = send(proxy.port, "GET", b"");
        assert_eq!(answer.status, 503, "log:\n{}", proxy.log());
        assert_eq!(
            (primary.received(), standby.received(), spare.received()),
            (1, 1, 0)
        );
    }

    // No bound but the chain: primary, standby, spare, each once.
    {
        let dir = tempfile::tempdir().unwrap();
        let primary = spawn_backend("primary", Mode::Status(503));
        let standby = spawn_backend("standby", Mode::Status(503));
        let spare = spawn_backend("spare", Mode::Status(503));
        let proxy = start(
            dir.path(),
            &Setup {
                primary: primary.port,
                standby: standby.port,
                spare: Some(spare.port),
                triggers: "on-error-codes 503",
                ..Setup::default()
            },
        );
        let answer = send(proxy.port, "GET", b"");
        assert_eq!(
            (answer.status, answer.body().as_str()),
            (503, "spare"),
            "log:\n{}",
            proxy.log()
        );
        assert_eq!(
            (primary.received(), standby.received(), spare.received()),
            (1, 1, 1)
        );
    }
}

/// The primary's failure counts once against its circuit breaker: with a
/// threshold of 2 the breaker opens on the second failed request, not the
/// first.
#[test]
fn the_primary_breaker_counts_each_failure_once() {
    for (label, error_codes) in [("error status", true), ("refused connection", false)] {
        let dir = tempfile::tempdir().unwrap();
        let primary = spawn_backend("primary", Mode::Status(503));
        let standby = spawn_backend("standby", Mode::Status(200));
        let proxy = start(
            dir.path(),
            &Setup {
                primary: if error_codes {
                    primary.port
                } else {
                    refused_port()
                },
                standby: standby.port,
                triggers: if error_codes {
                    "on-error-codes 503"
                } else {
                    ""
                },
                breaker_threshold: 2,
                ..Setup::default()
            },
        );

        let answer = send(proxy.port, "GET", b"");
        assert_eq!(answer.status, 200, "{label}; log:\n{}", proxy.log());
        // The failure is reported off the request path: give it time to land
        // before checking that it did not open the breaker.
        std::thread::sleep(Duration::from_millis(500));
        assert!(
            !proxy.log().contains("Circuit breaker opened"),
            "{label}: one failure opened a breaker with a threshold of 2; log:\n{}",
            proxy.log()
        );

        let answer = send(proxy.port, "GET", b"");
        assert_eq!(answer.status, 200, "{label}; log:\n{}", proxy.log());
        proxy.wait_for_log("Circuit breaker opened");
    }
}

/// A fallback with a `model-mapping` is sent the mapped model when the
/// primary's answer sends the request there: the body the client sent is
/// rewritten again for the fallback.
#[test]
fn a_fallback_after_an_error_status_keeps_the_model_mapping() {
    let dir = tempfile::tempdir().unwrap();
    let primary = spawn_backend("primary", Mode::Status(503));
    let standby = spawn_backend("standby", Mode::Status(200));
    let proxy = start(
        dir.path(),
        &Setup {
            primary: primary.port,
            standby: standby.port,
            triggers: "on-error-codes 503",
            standby_extra: r#"model-mapping {
                    "gpt-4" "claude-3-opus"
                }"#,
            ..Setup::default()
        },
    );

    let body = br#"{"model":"gpt-4","messages":[{"role":"user","content":"hi"}]}"#;
    let answer = send(proxy.port, "POST", body);
    assert_eq!(answer.status, 200, "log:\n{}", proxy.log());
    assert_eq!(
        answer.header("x-model-mapping"),
        Some("gpt-4 -> claude-3-opus")
    );
    assert_eq!(primary.last_body(), body);
    let sent: serde_json::Value = serde_json::from_slice(&standby.last_body()).unwrap();
    assert_eq!(sent["model"], "claude-3-opus", "{sent}");
    assert_eq!(sent["messages"][0]["content"], "hi");
}

/// Once the primary's response has started to reach the client, the request
/// is not sent anywhere else, even when the primary's connection then fails.
#[test]
fn a_response_already_on_its_way_is_never_retried_on_the_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let primary = spawn_backend("primary", Mode::CutOff);
    let standby = spawn_backend("standby", Mode::Status(200));
    let proxy = start(
        dir.path(),
        &Setup {
            primary: primary.port,
            standby: standby.port,
            triggers: "on-error-codes 502 503",
            ..Setup::default()
        },
    );

    let answer = send(proxy.port, "GET", b"");
    assert_eq!(answer.status, 200, "log:\n{}", proxy.log());
    assert!(answer.body().starts_with("partial"), "{}", answer.body());
    assert_eq!(answer.header("x-fallback-used"), None);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(standby.received(), 0, "log:\n{}", proxy.log());
}

/// `on-latency-threshold-ms` is reported as not applied: a slow primary still
/// answers the request.
#[test]
fn a_latency_threshold_is_reported_and_does_not_fall_back() {
    let dir = tempfile::tempdir().unwrap();
    let primary = spawn_backend("primary", Mode::Slow(Duration::from_millis(600)));
    let standby = spawn_backend("standby", Mode::Status(200));
    let proxy = start(
        dir.path(),
        &Setup {
            primary: primary.port,
            standby: standby.port,
            triggers: "on-latency-threshold-ms 100",
            ..Setup::default()
        },
    );
    proxy.wait_for_log("'on-latency-threshold-ms' in 'triggers' is not applied");

    let answer = send(proxy.port, "GET", b"");
    assert_eq!(
        (answer.status, answer.body().as_str()),
        (200, "primary"),
        "log:\n{}",
        proxy.log()
    );
    assert_eq!(standby.received(), 0);
}

/// A primary whose circuit breaker is open has no target to select: the
/// request goes to the fallback (`on-health-failure`, on by default) without
/// contacting the primary, instead of being refused.
#[test]
fn a_primary_with_its_breaker_open_is_passed_over_for_the_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let primary = spawn_backend("primary", Mode::Status(503));
    let standby = spawn_backend("standby", Mode::Status(200));
    let proxy = start(
        dir.path(),
        &Setup {
            primary: primary.port,
            standby: standby.port,
            triggers: "on-error-codes 503",
            breaker_threshold: 1,
            ..Setup::default()
        },
    );

    // The primary's 503 opens its breaker; the standby answers.
    let answer = send(proxy.port, "GET", b"");
    assert_eq!(answer.status, 200, "log:\n{}", proxy.log());
    proxy.wait_for_log("Circuit breaker opened");

    let answer = send(proxy.port, "POST", br#"{"n":2}"#);
    assert_eq!(
        (answer.status, answer.body().as_str()),
        (200, "standby"),
        "log:\n{}",
        proxy.log()
    );
    assert_eq!(
        answer.header("x-fallback-reason"),
        Some("no_healthy_target")
    );
    assert_eq!((primary.received(), standby.received()), (1, 2));
    assert_eq!(standby.last_body(), br#"{"n":2}"#);
    assert_eq!(fallback_attempts(&proxy, "no_healthy_target"), 1);
    assert_eq!(fallback_exhausted(&proxy), 0);
}

/// With `on-health-failure #false`, a primary whose breaker is open is not
/// passed over: the request is refused, as before.
#[test]
fn on_health_failure_false_keeps_a_primary_with_its_breaker_open() {
    let dir = tempfile::tempdir().unwrap();
    let primary = spawn_backend("primary", Mode::Status(503));
    let standby = spawn_backend("standby", Mode::Status(200));
    let proxy = start(
        dir.path(),
        &Setup {
            primary: primary.port,
            standby: standby.port,
            triggers: "on-health-failure #false\n on-error-codes 503",
            breaker_threshold: 1,
            ..Setup::default()
        },
    );

    let answer = send(proxy.port, "GET", b"");
    assert_eq!(answer.status, 200, "log:\n{}", proxy.log());
    proxy.wait_for_log("Circuit breaker opened");

    // No target to select and no fallback to take: 503.
    let answer = send(proxy.port, "GET", b"");
    assert_eq!(answer.status, 503, "{answer:?}; log:\n{}", proxy.log());
    assert_eq!(answer.header("x-fallback-used"), None);
    assert_eq!((primary.received(), standby.received()), (1, 1));
}

/// A hop after a failed attempt passes over a fallback marked
/// `skip-if-unhealthy` whose targets fail their health check: the request
/// goes to the next one, and the skipped one does not use up the fallback's
/// `max-attempts`.
#[test]
fn a_hop_after_a_failed_attempt_skips_an_unhealthy_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let primary = spawn_backend("primary", Mode::Status(503));
    let spare = spawn_backend("spare", Mode::Status(200));
    let proxy = start(
        dir.path(),
        &Setup {
            primary: primary.port,
            // Nothing listens: the TCP health check fails.
            standby: refused_port(),
            spare: Some(spare.port),
            triggers: "on-error-codes 503",
            fallback_extra: "max-attempts 1",
            standby_extra: "skip-if-unhealthy #true",
            standby_upstream_extra: r#"health-check {
                type "tcp"
                interval-secs 1
                timeout-secs 1
                healthy-threshold 1
                unhealthy-threshold 1
            }"#,
            ..Setup::default()
        },
    );

    // Until the standby's first check fails, it is not known unhealthy.
    let deadline = Instant::now() + Duration::from_secs(20);
    let answer = loop {
        let answer = send(proxy.port, "GET", b"");
        if answer.status == 200 || Instant::now() >= deadline {
            break answer;
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    assert_eq!(
        (answer.status, answer.body().as_str()),
        (200, "spare"),
        "log:\n{}",
        proxy.log()
    );
    assert_eq!(answer.header("x-fallback-upstream"), Some("spare"));
    assert_eq!(answer.header("x-fallback-reason"), Some("error_code_503"));
}

/// A trigger that fires with no fallback left counts
/// `zentinel_fallback_exhausted_total`, once for the request.
#[test]
fn the_exhausted_counter_is_counted_once_when_the_last_fallback_fails() {
    let dir = tempfile::tempdir().unwrap();
    let primary = spawn_backend("primary", Mode::Status(503));
    let standby = spawn_backend("standby", Mode::Status(503));
    let proxy = start(
        dir.path(),
        &Setup {
            primary: primary.port,
            standby: standby.port,
            triggers: "on-error-codes 503",
            ..Setup::default()
        },
    );

    let answer = send(proxy.port, "GET", b"");
    assert_eq!(
        (answer.status, answer.body().as_str()),
        (503, "standby"),
        "log:\n{}",
        proxy.log()
    );
    assert_eq!((primary.received(), standby.received()), (1, 1));
    assert_eq!(fallback_exhausted(&proxy), 1);

    // One hop, from the primary to the standby.
    assert_eq!(fallback_attempts(&proxy, "error_code"), 1);
}
