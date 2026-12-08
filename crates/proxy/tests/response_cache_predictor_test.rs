//! A response the cache refused for its size is remembered, end to end against
//! the real binary (#953).
//!
//! With a route's cache on, `HEAD`, `Range` and conditional requests are
//! fetched from the upstream as plain `GET`s so that the response can be
//! stored. A response longer than the route's `max-size-bytes` is not stored,
//! so the proxy remembers the key: later requests for it skip the cache and go
//! upstream as the client sent them.
//!
//! The backend records, for every request it receives, the method, the
//! `Range` and `If-None-Match` fields as they arrived, and how many body bytes
//! it sent. It records before it answers, so a client that has read a response
//! can rely on the log including its own request. Nothing waits a fixed time:
//! a reload is waited for through a route it adds (answering means the new
//! routes are live, and the route cache settings are registered before they go
//! live), and a response that is stored is polled for with requests, against a
//! deadline.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod support;
use support::{listen_local, start_proxy, ProxyProcess};

/// How long to wait for a reload to be applied, or for a response to be stored.
const DEADLINE: Duration = Duration::from_secs(30);

/// The `max-size-bytes` of the route `limited` at the start.
const LIMIT: usize = 1024;

/// The length of the responses the backend refuses to be cached: over [`LIMIT`].
const LONG: usize = 2048;

/// The validator of every response of the backend, except the `mutable` ones.
const ETAG: &str = "\"v1\"";

/// The validator of a `mutable` response of `len` bytes.
fn mutable_etag(len: usize) -> String {
    format!("\"mutable-{len}\"")
}

// ---------------------------------------------------------------------------
// Backend
// ---------------------------------------------------------------------------

/// The body of `len` bytes that the backend sends, so a client can tell that
/// it received all of it, in order.
fn body_of(len: usize) -> Vec<u8> {
    (0..len).map(|i| b'a' + (i % 26) as u8).collect()
}

/// A request as the backend received it, and what it sent back.
#[derive(Debug, Clone)]
struct Seen {
    method: String,
    range: Option<String>,
    if_none_match: Option<String>,
    /// How many bytes of body the backend wrote.
    body_sent: usize,
}

/// An HTTP backend that logs its requests.
///
/// `/<route>/<kind>-<n>` answers, for a `GET`, a `HEAD`, a `Range` request
/// (`bytes=<first>-<last>`) and a request with `If-None-Match`:
///
/// - `length`: `n` bytes.
/// - `nostore`: `n` bytes, with `Cache-Control: no-store`.
/// - `starrange`: `n` bytes, and a `206` that gives no complete length
///   (`Content-Range: bytes <first>-<last>/*`).
/// - `vary`: `n` bytes for a request with `X-Variant: big`, 100 for any other,
///   with `Vary: X-Variant`.
/// - `ignoring`: `n` bytes, and no support for `Range` or `If-None-Match`:
///   both are ignored, and the answer is a `200` with the whole body.
/// - `mutable`: as many bytes as [`Backend::set_length`] says, with the status
///   [`Backend::set_status`] says (`200` at first), whatever the request.
#[derive(Clone)]
struct Backend {
    seen: Arc<Mutex<Vec<Seen>>>,
    mutable_len: Arc<AtomicUsize>,
    mutable_status: Arc<AtomicU16>,
}

impl Backend {
    /// Serve on `listener`, which stays open from the moment it was bound.
    fn spawn(listener: TcpListener) -> Self {
        let backend = Backend {
            seen: Arc::new(Mutex::new(Vec::new())),
            mutable_len: Arc::new(AtomicUsize::new(0)),
            mutable_status: Arc::new(AtomicU16::new(200)),
        };
        let handle = backend.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let handle = handle.clone();
                std::thread::spawn(move || handle.serve(stream));
            }
        });
        backend
    }

    /// Set the length of the `mutable` responses.
    fn set_length(&self, len: usize) {
        self.mutable_len.store(len, Ordering::SeqCst);
    }

    /// Set the status of the `mutable` responses.
    fn set_status(&self, status: u16) {
        self.mutable_status.store(status, Ordering::SeqCst);
    }

    /// How many requests the backend has received.
    fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    /// The requests the backend received after the first `start`.
    fn seen_from(&self, start: usize) -> Vec<Seen> {
        self.seen.lock().unwrap()[start..].to_vec()
    }

    fn serve(&self, mut stream: TcpStream) {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() {
            return;
        }
        let mut parts = line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let path = parts.next().unwrap_or("/").to_string();
        let (mut range, mut if_none_match, mut variant) = (None, None, None);
        loop {
            line.clear();
            if reader.read_line(&mut line).is_ok_and(|n| n == 0) || line == "\r\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                let value = Some(value.trim().to_string());
                match name.trim().to_ascii_lowercase().as_str() {
                    "range" => range = value,
                    "if-none-match" => if_none_match = value,
                    "x-variant" => variant = value,
                    _ => {}
                }
            }
        }

        // `/<route>/<kind>-<n>`
        let (kind, n) = path
            .rsplit('/')
            .next()
            .and_then(|last| last.split_once('-'))
            .and_then(|(kind, n)| Some((kind, n.parse::<usize>().ok()?)))
            .unwrap_or(("unknown", 0));
        let total = match kind {
            "length" | "nostore" | "starrange" | "ignoring" => n,
            "vary" if variant.as_deref() == Some("big") => n,
            "vary" => 100,
            "mutable" => self.mutable_len.load(Ordering::SeqCst),
            _ => 0,
        };
        let etag = match kind {
            "mutable" => mutable_etag(total),
            _ => ETAG.to_string(),
        };
        let mut fields = format!("ETag: {etag}\r\nAccept-Ranges: bytes\r\n");
        match kind {
            "nostore" => fields.push_str("Cache-Control: no-store\r\n"),
            "vary" => fields.push_str("Vary: X-Variant\r\n"),
            _ => {}
        }

        // An upstream that does not support `Range` and `If-None-Match` still
        // receives them, and answers as it would to a plain request.
        let supported = kind != "ignoring";
        let honored_range = range.as_deref().filter(|_| supported);
        let honored_if_none_match = if_none_match.as_deref().filter(|_| supported);
        let status = if kind == "mutable" {
            self.mutable_status.load(Ordering::SeqCst)
        } else {
            200
        };

        let whole = body_of(total);
        let (head, body): (String, &[u8]) = if status != 200 {
            let reason = match status {
                404 => "Not Found",
                503 => "Service Unavailable",
                _ => "Other",
            };
            (
                format!(
                    "HTTP/1.1 {status} {reason}\r\n{fields}Content-Length: {total}\r\nConnection: close\r\n\r\n"
                ),
                if method == "HEAD" { &[] } else { &whole },
            )
        } else if honored_if_none_match == Some(etag.as_str()) {
            (
                format!("HTTP/1.1 304 Not Modified\r\n{fields}Connection: close\r\n\r\n"),
                &[],
            )
        } else if method == "HEAD" {
            (
                format!(
                    "HTTP/1.1 200 OK\r\n{fields}Content-Length: {total}\r\nConnection: close\r\n\r\n"
                ),
                &[],
            )
        } else if let Some((first, last)) = honored_range.and_then(|r| parse_range(r, total)) {
            let complete = if kind == "starrange" {
                "*".to_string()
            } else {
                total.to_string()
            };
            (
                format!(
                    "HTTP/1.1 206 Partial Content\r\n{fields}Content-Range: bytes {first}-{last}/{complete}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    last - first + 1
                ),
                &whole[first..=last],
            )
        } else {
            (
                format!(
                    "HTTP/1.1 200 OK\r\n{fields}Content-Length: {total}\r\nConnection: close\r\n\r\n"
                ),
                &whole,
            )
        };

        // Log before answering, so a client that has read the response can
        // rely on the log including its own request.
        self.seen.lock().unwrap().push(Seen {
            method,
            range,
            if_none_match,
            body_sent: body.len(),
        });
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(body);
    }
}

/// `bytes=<first>-<last>` of a response `total` bytes long, as the inclusive
/// range to send.
fn parse_range(value: &str, total: usize) -> Option<(usize, usize)> {
    let (first, last) = value.strip_prefix("bytes=")?.split_once('-')?;
    let first: usize = first.parse().ok()?;
    let last: usize = last.parse().ok()?;
    (first <= last && first < total).then(|| (first, last.min(total - 1)))
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// A response: the status, the head (names and values in lower case), the
/// body.
struct Reply {
    status: u16,
    head: String,
    body: Vec<u8>,
}

impl Reply {
    /// The value of the header `name` (lower case), if there is one.
    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().skip(1).find_map(|line| {
            let (field, value) = line.split_once(':')?;
            (field == name).then(|| value.trim())
        })
    }
}

/// Send one request with `Connection: close`; returns the response. The host is
/// `cache.example`, unless `extra` has a `Host`.
fn request(port: u16, method: &str, path: &str, extra: &[(&str, &str)]) -> Reply {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let mut request = format!("{method} {path} HTTP/1.1\r\nConnection: close\r\n");
    if !extra.iter().any(|(name, _)| *name == "Host") {
        request.push_str("Host: cache.example\r\n");
    }
    for (name, value) in extra {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);

    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("{method} {path} got no response head"));
    let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|status| status.parse().ok())
        .unwrap_or(0);
    Reply {
        status,
        head,
        body: raw[split + 4..].to_vec(),
    }
}

// ---------------------------------------------------------------------------
// Proxy
// ---------------------------------------------------------------------------

struct Proxy {
    process: ProxyProcess,
    port: u16,
    backend_port: u16,
    backend: Backend,
    // Held so the configuration file outlives the process.
    dir: tempfile::TempDir,
    generation: u32,
    /// The rest of the settings of the route's `cache` block.
    cache_extra: &'static str,
}

impl Proxy {
    /// Start the proxy with the route `limited`, cached, with `max-size-bytes`
    /// set to `limit`, and a backend of its own.
    fn start(limit: usize) -> Self {
        Self::start_with(limit, "default-ttl-secs 60")
    }

    /// [`Proxy::start`], with `cache_extra` as the rest of the route's `cache`
    /// block.
    fn start_with(limit: usize, cache_extra: &'static str) -> Self {
        let (listener, backend_port) = listen_local();
        let backend = Backend::spawn(listener);
        let dir = tempfile::tempdir().unwrap();
        let (process, ports) = start_proxy(dir.path(), 1, |ports| {
            config(ports[0], backend_port, 0, limit, cache_extra)
        });
        Proxy {
            process,
            port: ports[0],
            backend_port,
            backend,
            dir,
            generation: 0,
            cache_extra,
        }
    }

    /// Rewrite the configuration with `max-size-bytes` set to `limit` and
    /// SIGHUP, then wait until the route that only this reload adds,
    /// `/ready-<generation>`, answers.
    fn reload(&mut self, limit: usize) {
        self.generation += 1;
        let path = self.dir.path().join("zentinel.kdl");
        let new_config = config(
            self.port,
            self.backend_port,
            self.generation,
            limit,
            self.cache_extra,
        );
        std::fs::write(&path, new_config).unwrap();
        // SAFETY: plain kill(2) on our own child's pid.
        assert_eq!(
            unsafe { libc::kill(self.process.child().id() as libc::pid_t, libc::SIGHUP) },
            0
        );
        let ready = format!("/ready-{}", self.generation);
        let deadline = Instant::now() + DEADLINE;
        while self.request("GET", &ready, &[]).status != 200 {
            assert!(
                Instant::now() < deadline,
                "the reload was never applied: {ready} does not answer"
            );
            std::thread::yield_now();
        }
    }

    fn request(&self, method: &str, path: &str, extra: &[(&str, &str)]) -> Reply {
        request(self.port, method, path, extra)
    }

    /// The value of the counter `family` for `route`; with `reason`, the one
    /// with that `reason` label.
    fn metric(&self, family: &str, route: &str, reason: Option<&str>) -> u64 {
        String::from_utf8(self.request("GET", "/_metrics", &[]).body)
            .expect("the metrics are text")
            .lines()
            .filter(|line| line.starts_with(&format!("{family}{{")))
            .filter(|line| line.contains(&format!("route=\"{route}\"")))
            .filter(|line| reason.is_none_or(|r| line.contains(&format!("reason=\"{r}\""))))
            .filter_map(|line| line.rsplit(' ').next()?.parse::<f64>().ok())
            .sum::<f64>() as u64
    }

    /// Responses counted as too large, and requests counted as skipping the
    /// cache for a key remembered as too large, on the route `limited`.
    fn counts(&self) -> (u64, u64) {
        self.counts_of("limited")
    }

    /// [`Proxy::counts`], on `route`.
    fn counts_of(&self, route: &str) -> (u64, u64) {
        (
            self.metric("zentinel_cache_not_stored_total", route, Some("too_large")),
            self.metric("zentinel_cache_too_large_predicted_total", route, None),
        )
    }

    /// `GET path`: the response must be the whole `len` bytes, and the one
    /// request that reaches the backend a plain `GET`. It is not stored, and
    /// the key is remembered afterwards.
    fn learn(&self, path: &str, len: usize) {
        let before = self.backend.count();
        let counts = self.counts();
        let reply = self.request("GET", path, &[]);
        assert_eq!(reply.status, 200, "GET {path}");
        assert!(reply.body == body_of(len), "GET {path}: the body differs");
        let seen = self.backend.seen_from(before);
        assert_eq!(seen.len(), 1, "GET {path}: one request reaches the backend");
        assert_eq!(seen[0].method, "GET");
        assert_eq!(seen[0].range, None);
        assert_eq!(seen[0].body_sent, len);
        assert_eq!(
            self.counts(),
            (counts.0 + 1, counts.1),
            "the refusal is counted as too large, and not as predicted"
        );
    }

    /// Send `method path` with `extra`, and return the reply with the one
    /// request it made to the backend.
    fn exchange(&self, method: &str, path: &str, extra: &[(&str, &str)]) -> (Reply, Seen) {
        let before = self.backend.count();
        let reply = self.request(method, path, extra);
        let mut seen = self.backend.seen_from(before);
        assert_eq!(seen.len(), 1, "{method} {path}: one request to the backend");
        (reply, seen.remove(0))
    }

    /// Request `path` until one request is answered without reaching the
    /// backend. Every response must be the whole body of `len` bytes.
    fn wait_until_stored(&self, path: &str, len: usize) {
        self.wait_until_stored_as(path, 200, len);
    }

    /// [`Proxy::wait_until_stored`] for a response with `status`.
    fn wait_until_stored_as(&self, path: &str, status: u16, len: usize) {
        let expected = body_of(len);
        let deadline = Instant::now() + DEADLINE;
        loop {
            let before = self.backend.count();
            let reply = self.request("GET", path, &[]);
            assert_eq!(reply.status, status, "GET {path}");
            assert!(reply.body == expected, "GET {path}: the body differs");
            if self.backend.count() == before {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "{path} was never served from the cache"
            );
            std::thread::yield_now();
        }
    }
}

/// The configuration: the route `limited` for `/limited/`, cached, the route
/// `other` for the same paths on the host `other.example`, cached alike, the
/// route `/_metrics`, and the route `/ready-<generation>` that a reload adds so that
/// the test can tell when it has been applied.
fn config(listen: u16, backend: u16, generation: u32, limit: usize, cache_extra: &str) -> String {
    format!(
        r#"
system {{ worker-threads 2 }}
listeners {{
    listener "http" {{
        address "127.0.0.1:{listen}"
        protocol "http"
    }}
}}
cache {{
    status-header #true
}}
routes {{
    route "ready-{generation}" {{
        matches {{ path "/ready-{generation}" }}
        builtin-handler "health"
    }}
    route "metrics" {{
        priority "high"
        matches {{ path "/_metrics" }}
        builtin-handler "metrics"
    }}
    route "limited" {{
        matches {{ path-prefix "/limited/" }}
        upstream "backend"
        cache {{
            enabled #true
            max-size-bytes {limit}
            {cache_extra}
        }}
    }}
    route "other" {{
        priority "high"
        matches {{
            host "other.example"
            path-prefix "/limited/"
        }}
        upstream "backend"
        cache {{
            enabled #true
            max-size-bytes {limit}
            {cache_extra}
        }}
    }}
}}
upstreams {{
    upstream "backend" {{
        target "127.0.0.1:{backend}"
    }}
}}
observability {{
    metrics {{ enabled #false }}
}}
"#
    )
}

// ---------------------------------------------------------------------------
// Requests after a refusal go upstream as the client sent them
// ---------------------------------------------------------------------------

#[test]
fn a_206_without_a_complete_length_keeps_the_key_remembered() {
    // The part is under the limit, and the response does not say how long the
    // whole is, so nothing shows that it shrank.
    let proxy = Proxy::start(LIMIT);
    let path = format!("/limited/starrange-{LONG}");
    proxy.learn(&path, LONG);

    for request in 1..=3u64 {
        let (reply, seen) = proxy.exchange("GET", &path, &[("Range", "bytes=0-9")]);
        assert_eq!(reply.status, 206);
        assert_eq!(reply.header("content-range"), Some("bytes 0-9/*"));
        assert_eq!(
            seen.range.as_deref(),
            Some("bytes=0-9"),
            "request {request}"
        );
        assert_eq!(proxy.counts(), (1, request));
    }
    let (_, seen) = proxy.exchange("HEAD", &path, &[]);
    assert_eq!(seen.method, "HEAD");
}

#[test]
fn head_range_and_conditional_requests_in_a_row_all_go_upstream_as_sent() {
    // After a refusal, each of these goes to the backend as the client sent
    // it, and the backend sends no more than it is asked for. The first two
    // are range requests in a row: a `206` has the `Content-Length` of the
    // part, under the limit, and must not be taken for the length of the
    // response and drop the key. The next request would then be a plain `GET`.
    let proxy = Proxy::start(LIMIT);
    let path = format!("/limited/length-{LONG}");
    proxy.learn(&path, LONG);

    /// What the client sends: the method, a range (first and last byte) or
    /// `If-None-Match`; and the status it gets.
    type Case = (&'static str, Option<(usize, usize)>, bool, u16);
    let requests: [Case; 6] = [
        ("GET", Some((0, 9)), false, 206),
        ("GET", Some((10, 19)), false, 206),
        ("HEAD", None, false, 200),
        ("GET", None, true, 304),
        ("GET", Some((LONG - 48, LONG - 1)), false, 206),
        ("HEAD", None, false, 200),
    ];
    for (n, (method, range, conditional, status)) in requests.into_iter().enumerate() {
        let range_field = range.map(|(first, last)| format!("bytes={first}-{last}"));
        let mut extra = Vec::new();
        if let Some(range_field) = &range_field {
            extra.push(("Range", range_field.as_str()));
        }
        if conditional {
            extra.push(("If-None-Match", ETAG));
        }
        let what = format!("{method} {extra:?}");
        let (reply, seen) = proxy.exchange(method, &path, &extra);

        assert_eq!(reply.status, status, "{what}");
        assert_eq!(seen.method, method, "{what}");
        assert_eq!(seen.range, range_field, "{what}");
        assert_eq!(
            seen.if_none_match.as_deref(),
            conditional.then_some(ETAG),
            "{what}"
        );
        assert_eq!(
            reply.header("cache-status"),
            Some("zentinel; fwd=bypass; detail=too-large"),
            "{what}: the response says the cache was skipped for the size"
        );
        match range {
            Some((first, last)) => {
                let expected = format!("bytes {first}-{last}/{LONG}");
                assert_eq!(reply.header("content-range"), Some(expected.as_str()));
                assert!(reply.body == body_of(LONG)[first..=last], "{what}");
                assert_eq!(seen.body_sent, last - first + 1, "{what}");
            }
            None => {
                assert!(reply.body.is_empty(), "{what}");
                assert_eq!(seen.body_sent, 0, "{what}: no body leaves the backend");
            }
        }
        if method == "HEAD" {
            assert_eq!(reply.header("content-length"), Some("2048"));
        }
        assert_eq!(proxy.counts(), (1, n as u64 + 1), "{what}");
    }
}

#[test]
fn an_upstream_that_ignores_range_and_conditions_answers_as_it_would_to_the_client() {
    // The request goes upstream as sent, so what the client gets is what the
    // upstream says: a `200` with the whole body, not the `206` or `304` the
    // cache would have made. The key stays remembered.
    let proxy = Proxy::start(LIMIT);
    let path = format!("/limited/ignoring-{LONG}");
    proxy.learn(&path, LONG);

    let (reply, seen) = proxy.exchange("GET", &path, &[("Range", "bytes=0-9")]);
    assert_eq!(seen.range.as_deref(), Some("bytes=0-9"));
    assert_eq!(reply.status, 200);
    assert_eq!(reply.header("content-range"), None);
    assert!(reply.body == body_of(LONG));
    assert_eq!(seen.body_sent, LONG);
    assert_eq!(proxy.counts(), (1, 1));

    let (reply, seen) = proxy.exchange("GET", &path, &[("If-None-Match", ETAG)]);
    assert_eq!(seen.if_none_match.as_deref(), Some(ETAG));
    assert_eq!(reply.status, 200);
    assert!(reply.body == body_of(LONG));
    assert_eq!(proxy.counts(), (1, 2));

    let (_, seen) = proxy.exchange("HEAD", &path, &[]);
    assert_eq!(seen.method, "HEAD", "the key is still remembered");
    assert_eq!(proxy.counts(), (1, 3));
}

// ---------------------------------------------------------------------------
// A key is dropped when the response is no longer too large
// ---------------------------------------------------------------------------

/// On `proxy`, learn `/limited/mutable-0` at [`LONG`] bytes, shrink it under the
/// limit, send `method` with `extra` (which skips the cache, and shows the new
/// length), then check that the next `GET` is stored.
fn shrink_then(proxy: Proxy, method: &str, extra: &[(&str, &str)]) {
    let path = "/limited/mutable-0";
    proxy.backend.set_length(LONG);
    proxy.learn(path, LONG);

    proxy.backend.set_length(100);
    let (_, seen) = proxy.exchange(method, path, extra);
    assert_eq!(
        seen.method, method,
        "the request still goes upstream as sent"
    );
    let (too_large, predicted) = proxy.counts();
    assert_eq!((too_large, predicted), (1, 1));

    // The key was dropped: the next GET is a plain miss and is stored.
    proxy.wait_until_stored(path, 100);
    assert_eq!(
        proxy.counts(),
        (1, 1),
        "nothing more was skipped or refused"
    );
}

#[test]
fn a_get_for_a_response_that_shrank_is_stored() {
    let proxy = Proxy::start(LIMIT);
    let path = "/limited/mutable-0";
    proxy.backend.set_length(LONG);
    proxy.learn(path, LONG);

    proxy.backend.set_length(100);
    // This GET skips the cache, sees a length within the limit, and is stored.
    let (reply, seen) = proxy.exchange("GET", path, &[]);
    assert_eq!(seen.method, "GET");
    assert!(reply.body == body_of(100));
    assert_eq!(
        reply.header("cache-status"),
        Some("zentinel; fwd=miss"),
        "it is stored, so the cache says it missed, not that it was skipped"
    );
    assert_eq!(proxy.counts(), (1, 1));
    proxy.wait_until_stored(path, 100);
    assert_eq!(proxy.counts(), (1, 1));
}

#[test]
fn a_head_that_shows_the_response_shrank_drops_the_key() {
    shrink_then(Proxy::start(LIMIT), "HEAD", &[]);
}

#[test]
fn a_range_response_that_shows_the_response_shrank_drops_the_key() {
    // The complete length of the `206` is 100.
    shrink_then(Proxy::start(LIMIT), "GET", &[("Range", "bytes=0-9")]);
}

#[test]
fn a_range_response_drops_the_key_on_a_route_that_does_not_cache_206() {
    // The `206` is part of a `200`, which the route caches.
    let proxy = Proxy::start_with(LIMIT, "default-ttl-secs 60\n cacheable-status-codes 200");
    shrink_then(proxy, "GET", &[("Range", "bytes=0-9")]);
}

#[test]
fn a_response_that_stays_too_long_keeps_the_key_remembered() {
    let proxy = Proxy::start(LIMIT);
    let path = "/limited/mutable-0";
    proxy.backend.set_length(LONG);
    proxy.learn(path, LONG);
    // Still over the limit, though shorter.
    proxy.backend.set_length(LIMIT + 1);
    for request in 1..=2u64 {
        let (reply, seen) = proxy.exchange("GET", path, &[]);
        assert_eq!(seen.method, "GET");
        assert!(reply.body == body_of(LIMIT + 1));
        assert_eq!(proxy.counts(), (1, request));
    }
}

#[test]
fn a_small_response_with_another_cacheable_status_drops_the_key() {
    // The URL used to answer with a long `200` and now answers `404`, a status
    // the route caches. Its `Content-Length` is within the limit, so the key is
    // dropped, and the next request stores the `404`. A `503` is not cached, so
    // it leaves the key remembered.
    let proxy = Proxy::start(LIMIT);
    let path = "/limited/mutable-0";
    proxy.backend.set_length(LONG);
    proxy.learn(path, LONG);

    proxy.backend.set_status(503);
    proxy.backend.set_length(10);
    for request in 1..=2u64 {
        let (reply, seen) = proxy.exchange("GET", path, &[]);
        assert_eq!(reply.status, 503);
        assert_eq!(seen.method, "GET");
        assert_eq!(proxy.counts(), (1, request));
    }

    proxy.backend.set_status(404);
    proxy.backend.set_length(50);
    let (reply, seen) = proxy.exchange("GET", path, &[]);
    assert_eq!(reply.status, 404);
    assert_eq!(seen.method, "GET");
    assert_eq!(proxy.counts(), (1, 3));

    // Not skipped any more, and stored: served from the cache afterwards.
    proxy.wait_until_stored_as(path, 404, 50);
    assert_eq!(proxy.counts(), (1, 3));
}

// ---------------------------------------------------------------------------
// The memory is tied to the limit
// ---------------------------------------------------------------------------

#[test]
fn a_reload_that_raises_max_size_bytes_lets_the_response_be_stored_at_once() {
    let mut proxy = Proxy::start(LIMIT);
    let path = format!("/limited/length-{LONG}");
    proxy.learn(&path, LONG);
    proxy.exchange("HEAD", &path, &[]);
    assert_eq!(proxy.counts(), (1, 1));

    proxy.reload(LONG);

    // The first request after the reload does not skip the cache: it is
    // fetched as a plain GET and stored.
    let before = proxy.backend.count();
    let reply = proxy.request("GET", &path, &[]);
    assert_eq!(reply.status, 200);
    assert!(reply.body == body_of(LONG));
    let seen = proxy.backend.seen_from(before);
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].method, "GET");
    assert_eq!(proxy.counts(), (1, 1), "neither refused nor skipped");
    proxy.wait_until_stored(&path, LONG);
    assert_eq!(proxy.counts(), (1, 1));
}

#[test]
fn a_reload_that_raises_max_size_bytes_but_not_over_the_length_refuses_again() {
    let mut proxy = Proxy::start(LIMIT);
    let path = format!("/limited/length-{LONG}");
    proxy.learn(&path, LONG);

    proxy.reload(LONG - 1);
    // Fetched once more, refused under the new limit and remembered under it.
    proxy.learn(&path, LONG);
    let (_, seen) = proxy.exchange("HEAD", &path, &[]);
    assert_eq!(seen.method, "HEAD");
    assert_eq!(proxy.counts(), (2, 1));
}

#[test]
fn reloads_that_keep_or_lower_max_size_bytes_drop_nothing() {
    let mut proxy = Proxy::start(LIMIT);
    let path = format!("/limited/length-{LONG}");
    proxy.learn(&path, LONG);

    proxy.reload(LIMIT);
    let (_, seen) = proxy.exchange("HEAD", &path, &[]);
    assert_eq!(seen.method, "HEAD", "after a reload that changed nothing");

    proxy.reload(LIMIT / 2);
    let (_, seen) = proxy.exchange("HEAD", &path, &[]);
    assert_eq!(seen.method, "HEAD", "after a reload that lowered the limit");

    // Back at the limit it was refused under: still remembered.
    proxy.reload(LIMIT);
    let (_, seen) = proxy.exchange("HEAD", &path, &[]);
    assert_eq!(seen.method, "HEAD", "after the limit is back");
    assert_eq!(proxy.counts(), (1, 3));
}

#[test]
fn a_response_stored_under_a_raised_limit_drops_the_key() {
    // Refused under the first limit. Under a higher one it is stored, and is
    // small by then, so the first limit must not bring the refusal back.
    let mut proxy = Proxy::start(LIMIT);
    let path = "/limited/mutable-0";
    proxy.backend.set_length(LONG);
    proxy.learn(path, LONG);

    proxy.reload(LONG);
    proxy.backend.set_length(100);
    proxy.wait_until_stored(path, 100);

    proxy.reload(LIMIT);
    let before = proxy.backend.count();
    assert!(proxy.request("GET", path, &[]).body == body_of(100));
    assert_eq!(proxy.backend.count(), before, "served from the cache");
    assert_eq!(proxy.counts(), (1, 0));
}

// ---------------------------------------------------------------------------
// A key is remembered for its route and host
// ---------------------------------------------------------------------------

#[test]
fn a_refusal_on_one_host_or_route_does_not_make_another_skip_the_cache() {
    let proxy = Proxy::start(LIMIT);
    let path = format!("/limited/length-{LONG}");
    proxy.learn(&path, LONG);

    // The same path on another host of the route, and on another route: the
    // cache handles the request, and fetches it as a plain GET.
    for (host, route, counts) in [
        ("second.example", "limited", (2, 0)),
        ("other.example", "other", (1, 0)),
    ] {
        let (_, seen) = proxy.exchange("HEAD", &path, &[("Host", host)]);
        assert_eq!(seen.method, "GET", "{host}: not skipped");
        assert_eq!(proxy.counts_of(route), counts, "{host}");
    }

    // Each is remembered by now.
    for (host, route, counts) in [
        ("cache.example", "limited", (2, 1)),
        ("second.example", "limited", (2, 2)),
        ("other.example", "other", (1, 1)),
    ] {
        let (_, seen) = proxy.exchange("HEAD", &path, &[("Host", host)]);
        assert_eq!(seen.method, "HEAD", "{host}: skipped");
        assert_eq!(proxy.counts_of(route), counts, "{host}");
    }
}

// ---------------------------------------------------------------------------
// Only a refusal for the size is remembered
// ---------------------------------------------------------------------------

#[test]
fn a_response_refused_with_no_store_is_not_remembered() {
    let proxy = Proxy::start(LIMIT);
    let path = format!("/limited/nostore-{LONG}");
    // Not stored, and not over the limit as far as the cache is concerned: the
    // `no-store` is decided first.
    assert_eq!(proxy.request("GET", &path, &[]).status, 200);
    assert_eq!(proxy.counts(), (0, 0));

    // So the next requests are not skipped: the cache fetches a plain GET for
    // each of them, as it does for any request it handles.
    for (method, extra) in [
        ("HEAD", vec![]),
        ("GET", vec![("Range", "bytes=0-9")]),
        ("GET", vec![("If-None-Match", ETAG)]),
    ] {
        let (_, seen) = proxy.exchange(method, &path, &extra);
        assert_eq!(seen.method, "GET", "{method} {extra:?}");
        assert_eq!(seen.range, None, "{method} {extra:?}");
        assert_eq!(seen.if_none_match, None, "{method} {extra:?}");
    }
    assert_eq!(proxy.counts(), (0, 0));
}

#[test]
fn a_response_with_vary_is_not_remembered_and_its_small_variant_keeps_being_served() {
    let proxy = Proxy::start(LIMIT);
    let path = format!("/limited/vary-{LONG}");
    let small = [("X-Variant", "small")];
    let big = [("X-Variant", "big")];

    // The small variant is stored.
    let reply = proxy.request("GET", &path, &small);
    assert_eq!(reply.status, 200);
    assert!(reply.body == body_of(100));
    let deadline = Instant::now() + DEADLINE;
    loop {
        let before = proxy.backend.count();
        assert!(proxy.request("GET", &path, &small).body == body_of(100));
        if proxy.backend.count() == before {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the small variant was never stored"
        );
        std::thread::yield_now();
    }

    // The large variant is refused: counted as too large, and not remembered.
    let (reply, seen) = proxy.exchange("GET", &path, &big);
    assert!(reply.body == body_of(LONG));
    assert_eq!(seen.method, "GET");
    assert_eq!(proxy.counts(), (1, 0));
    // So a HEAD for it is fetched as a plain GET, as before.
    let (_, seen) = proxy.exchange("HEAD", &path, &big);
    assert_eq!(seen.method, "GET");
    assert_eq!(proxy.counts(), (2, 0));

    // The small variant is still served from the cache.
    let before = proxy.backend.count();
    let reply = proxy.request("GET", &path, &small);
    assert!(reply.body == body_of(100));
    assert_eq!(proxy.backend.count(), before, "served from the cache");
    assert_eq!(proxy.counts(), (2, 0), "no request skipped the cache");
}

// ---------------------------------------------------------------------------
// A stored response that is revalidated
// ---------------------------------------------------------------------------

/// The rest of the `cache` block for a response that is stale after a second,
/// and not served stale.
const SHORT_LIVED: &str =
    "default-ttl-secs 1\n stale-while-revalidate-secs 0\n stale-if-error-secs 0";

/// `GET path` until the backend is asked, which is once the stored copy is
/// stale: only the clock ends its lifetime. Returns the reply to that request,
/// and what the backend saw.
fn get_until_stale(proxy: &Proxy, path: &str) -> (Reply, Seen) {
    let deadline = Instant::now() + DEADLINE;
    loop {
        let before = proxy.backend.count();
        let reply = proxy.request("GET", path, &[]);
        assert_eq!(reply.status, 200);
        if let Some(seen) = proxy.backend.seen_from(before).pop() {
            return (reply, seen);
        }
        assert!(Instant::now() < deadline, "the copy never went stale");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_stored_response_revalidated_under_a_lowered_limit_is_not_remembered() {
    // The response is stored under a limit that it fits. A reload lowers the
    // limit below its length. Once the stored copy is stale, each request
    // revalidates it: the upstream answers `304` without a body, and the copy
    // is served. Were the refusal remembered, each would cost the whole body.
    let mut proxy = Proxy::start_with(LONG * 2, SHORT_LIVED);
    let path = format!("/limited/length-{LONG}");
    proxy.wait_until_stored(&path, LONG);

    proxy.reload(LIMIT);

    let (reply, seen) = get_until_stale(&proxy, &path);
    assert!(reply.body == body_of(LONG), "the copy is served whole");
    assert_eq!(seen.method, "GET");
    assert_eq!(seen.if_none_match.as_deref(), Some(ETAG));
    assert_eq!(seen.body_sent, 0, "a 304: no body from the upstream");
    assert_eq!(proxy.counts(), (1, 0), "refused under the new limit");

    let requests = [
        ("GET", None, 200, LONG),
        ("GET", Some(("Range", "bytes=0-9")), 206, 10),
        ("HEAD", None, 200, 0),
        ("GET", None, 200, LONG),
    ];
    for (n, (method, range, status, len)) in requests.into_iter().enumerate() {
        let what = format!("{method} {range:?}, request {n}");
        let (reply, seen) = proxy.exchange(method, &path, range.as_slice());
        assert_eq!(reply.status, status, "{what}");
        assert!(reply.body == body_of(len), "{what}");
        assert_eq!(seen.if_none_match.as_deref(), Some(ETAG), "{what}");
        assert_eq!(seen.body_sent, 0, "{what}: a 304 again");
        assert_eq!(proxy.counts(), (n as u64 + 2, 0), "{what}: not skipped");
    }

    // The limit is raised above the length: the copy is revalidated once more,
    // and nothing is refused.
    let refused = proxy.counts().0;
    proxy.reload(LONG * 2);
    let (reply, seen) = proxy.exchange("GET", &path, &[]);
    assert!(reply.body == body_of(LONG));
    assert_eq!(seen.if_none_match.as_deref(), Some(ETAG));
    assert_eq!(seen.body_sent, 0);
    assert_eq!(proxy.counts(), (refused, 0));
}

#[test]
fn a_stored_response_replaced_by_one_over_the_limit_is_remembered() {
    // A small response is stored, and grows over the limit. Once the stored
    // copy is stale, the upstream answers the revalidation with the new
    // response, which is refused. The old copy stays in the storage, so if the
    // refusal were not remembered, each later `HEAD` or `Range` request would
    // be sent as a `GET` that revalidates it, and fetch the whole new body.
    let proxy = Proxy::start_with(LIMIT, SHORT_LIVED);
    let path = "/limited/mutable-0";
    proxy.backend.set_length(100);
    proxy.wait_until_stored(path, 100);

    proxy.backend.set_length(LONG);
    let (reply, seen) = get_until_stale(&proxy, path);
    assert!(reply.body == body_of(LONG), "the new response");
    assert_eq!(
        seen.if_none_match,
        Some(mutable_etag(100)),
        "a revalidation"
    );
    assert_eq!(seen.body_sent, LONG);
    assert_eq!(proxy.counts(), (1, 0));

    let (reply, seen) = proxy.exchange("GET", path, &[("Range", "bytes=0-9")]);
    assert_eq!(reply.status, 206);
    assert_eq!(seen.range.as_deref(), Some("bytes=0-9"));
    assert_eq!(seen.if_none_match, None);
    assert_eq!(seen.body_sent, 10, "the part, not the whole body");
    let (_, seen) = proxy.exchange("HEAD", path, &[]);
    assert_eq!(seen.method, "HEAD");
    assert_eq!(proxy.counts(), (1, 2));
}
