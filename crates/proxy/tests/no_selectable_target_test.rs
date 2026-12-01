//! A request to an upstream with no target to select, on a route without a
//! fallback, is answered 503 Service Unavailable.
//!
//! With every target's circuit breaker open, peer selection ended with a
//! generic upstream error rather than "no healthy upstream", and the client
//! got a 500 Internal Server Error for an upstream that is only unavailable
//! for now.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

mod support;
use support::{listen_local, start_proxy, ProxyProcess};

const BREAKER_OPENED_LOG: &str = "Circuit breaker opened";
const BACKEND_FAILURE_BODY: &str = "backend-failed";

/// A backend answering `500` to every request, counting them.
struct Backend {
    port: u16,
    received: Arc<AtomicUsize>,
}

impl Backend {
    fn received(&self) -> usize {
        self.received.load(Ordering::SeqCst)
    }
}

fn spawn_failing_backend() -> Backend {
    let (listener, port) = listen_local();
    let received = Arc::new(AtomicUsize::new(0));
    let counter = received.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let counter = counter.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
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
                let mut body = vec![0; length];
                if reader.read_exact(&mut body).is_err() {
                    return;
                }
                counter.fetch_add(1, Ordering::SeqCst);
                let _ = write!(
                    stream,
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{BACKEND_FAILURE_BODY}",
                    BACKEND_FAILURE_BODY.len()
                );
            });
        }
    });
    Backend { port, received }
}

fn config(port: u16, backend: u16) -> String {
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
        circuit-breaker {{
            failure-threshold 1
            success-threshold 1
            timeout-seconds 300
        }}
    }}
}}
routes {{
    route "all" {{
        matches {{ path-prefix "/" }}
        upstream "backend"
    }}
}}
"#
    )
}

struct Answer {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// A POST, which the proxy sends only once: one request, one failure.
fn post(port: u16) -> Answer {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        stream,
        "POST / HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\
         Content-Length: 2\r\n\r\n{{}}"
    )
    .unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let raw = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((raw.as_str(), ""));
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
        body: body.to_string(),
    }
}

fn wait_for_log(proxy: &ProxyProcess, needle: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !proxy.output().contains(needle) {
        assert!(
            Instant::now() < deadline,
            "`{needle}` was not logged; log:\n{}",
            proxy.output()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn start(dir: &Path, backend: u16) -> (ProxyProcess, u16) {
    let (process, ports) = start_proxy(dir, 1, |ports| config(ports[0], backend));
    (process, ports[0])
}

#[test]
fn every_breaker_open_without_a_fallback_is_503() {
    let dir = tempfile::tempdir().unwrap();
    let backend = spawn_failing_backend();
    let (proxy, port) = start(dir.path(), backend.port);

    // The backend's 500 passes through and opens the target's breaker.
    let answer = post(port);
    assert_eq!(
        (answer.status, answer.body.as_str()),
        (500, BACKEND_FAILURE_BODY),
        "log:\n{}",
        proxy.output()
    );
    wait_for_log(&proxy, BREAKER_OPENED_LOG);

    // No target is left to select: 503, in the proxy's own error format.
    let answer = post(port);
    assert_eq!(answer.status, 503, "log:\n{}", proxy.output());
    let body: serde_json::Value = serde_json::from_str(&answer.body)
        .unwrap_or_else(|e| panic!("not a JSON error body ({e}): {:?}", answer.body));
    assert_eq!(body["error"], "503 Service Unavailable");
    assert!(
        body["trace_id"].as_str().is_some_and(|t| !t.is_empty()),
        "{body}"
    );
    assert!(
        answer
            .header("content-type")
            .is_some_and(|t| t.starts_with("application/json")),
        "content-type {:?}",
        answer.header("content-type")
    );
    assert_eq!(backend.received(), 1, "the request reached the backend");
}
