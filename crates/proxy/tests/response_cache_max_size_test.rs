//! A route's `cache { max-size-bytes N }` limits the responses it stores, end
//! to end against the real binary.
//!
//! A response whose `Content-Length` is larger than the limit is sent to the
//! client and not stored, and counted in `zentinel_cache_not_stored_total` as
//! `too_large`. The key is remembered, so the requests for it after that skip
//! the cache and are counted in `zentinel_cache_too_large_predicted_total`
//! instead (see `response_cache_predictor_test`). A response exactly at the
//! limit is stored. A response with no `Content-Length`, a chunked one, is not
//! counted and is stored.
//!
//! The backend answers `/<route>/length-<n>` with an `n`-byte body and a
//! `Content-Length`, and `/<route>/chunked-<n>` with an `n`-byte chunked body,
//! and counts the requests each path received. A response counts as stored
//! when a repeated request is answered without a new request reaching the
//! backend, and as not stored when every repeated request reaches it. A stored
//! response is polled for against a deadline, because the store may land a
//! moment after the first response; nothing waits a fixed time for it.

#![cfg(unix)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod support;
use support::{listen_local, start_proxy, ProxyProcess};

/// How long to wait for a response to appear in the cache.
const DEADLINE: Duration = Duration::from_secs(30);

/// The `max-size-bytes` of the route `limited`.
const LIMIT: usize = 1024;

/// The limit of a route without `max-size-bytes`: 10 MiB.
const DEFAULT_LIMIT: usize = 10 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Backend
// ---------------------------------------------------------------------------

/// The body of `len` bytes that the backend sends, so a client can tell that
/// it received all of it, in order.
fn body_of(len: usize) -> Vec<u8> {
    (0..len).map(|i| b'a' + (i % 26) as u8).collect()
}

/// An HTTP backend that records how many requests each path received.
#[derive(Clone)]
struct Backend {
    hits: Arc<Mutex<HashMap<String, usize>>>,
}

impl Backend {
    /// Serve on `listener`, which stays open from the moment it was bound.
    fn spawn(listener: TcpListener) -> Self {
        let backend = Backend {
            hits: Arc::new(Mutex::new(HashMap::new())),
        };
        let hits = Arc::clone(&backend.hits);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let hits = Arc::clone(&hits);
                std::thread::spawn(move || serve(stream, &hits));
            }
        });
        backend
    }

    fn hits(&self, path: &str) -> usize {
        self.hits.lock().unwrap().get(path).copied().unwrap_or(0)
    }
}

fn serve(mut stream: TcpStream, hits: &Mutex<HashMap<String, usize>>) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return;
    }
    let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
    loop {
        line.clear();
        if reader.read_line(&mut line).is_ok_and(|n| n == 0) || line == "\r\n" {
            break;
        }
    }
    // Count before answering, so a client that has read the response can
    // rely on the count including its own request.
    *hits.lock().unwrap().entry(path.clone()).or_insert(0) += 1;

    // `/<route>/<kind>-<len>`
    let (kind, len) = path
        .rsplit('/')
        .next()
        .and_then(|last| last.split_once('-'))
        .and_then(|(kind, len)| Some((kind, len.parse::<usize>().ok()?)))
        .unwrap_or(("unknown", 0));
    let body = body_of(len);
    match kind {
        "length" => {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&body);
        }
        "chunked" => {
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            );
            for chunk in body.chunks(512) {
                let _ = stream.write_all(format!("{:x}\r\n", chunk.len()).as_bytes());
                let _ = stream.write_all(chunk);
                let _ = stream.write_all(b"\r\n");
            }
            let _ = stream.write_all(b"0\r\n\r\n");
        }
        _ => {
            let _ = stream.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Proxy
// ---------------------------------------------------------------------------

struct Proxy {
    port: u16,
    backend: Backend,
    // Held so the config outlives the process, which is killed on drop.
    _process: ProxyProcess,
    _dir: tempfile::TempDir,
}

/// Start a backend and a proxy with two cached routes: `limited`, for
/// `/limited/`, with `max-size-bytes` set to [`LIMIT`], and `default`, for
/// everything else, without it.
fn start() -> Proxy {
    let (listener, backend_port) = listen_local();
    let backend = Backend::spawn(listener);
    let dir = tempfile::tempdir().unwrap();
    let (process, ports) = start_proxy(dir.path(), 1, |ports| {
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
routes {{
    route "metrics" {{
        priority "high"
        matches {{ path "/_metrics" }}
        builtin-handler "metrics"
    }}
    route "limited" {{
        priority "high"
        matches {{ path-prefix "/limited/" }}
        upstream "backend"
        cache {{
            enabled #true
            default-ttl-secs 60
            max-size-bytes {LIMIT}
        }}
    }}
    route "default" {{
        matches {{ path-prefix "/" }}
        upstream "backend"
        cache {{
            enabled #true
            default-ttl-secs 60
        }}
    }}
}}
upstreams {{
    upstream "backend" {{
        target "127.0.0.1:{backend_port}"
    }}
}}
observability {{
    metrics {{ enabled #false }}
}}
"#
        )
    });
    Proxy {
        port: ports[0],
        backend,
        _process: process,
        _dir: dir,
    }
}

/// How many responses the proxy has counted as not stored for being too
/// large, on `route`, from its metrics route.
fn too_large_total(proxy: &Proxy, route: &str) -> u64 {
    counter_total(
        proxy,
        route,
        "zentinel_cache_not_stored_total{",
        "too_large",
    )
}

/// How many requests the proxy has counted as skipping the cache for a key
/// remembered as too large, on `route`.
fn predicted_total(proxy: &Proxy, route: &str) -> u64 {
    counter_total(
        proxy,
        route,
        "zentinel_cache_too_large_predicted_total{",
        "",
    )
}

/// The counters of one family on `route` whose line has `label`, summed.
fn counter_total(proxy: &Proxy, route: &str, family: &str, label: &str) -> u64 {
    String::from_utf8(get(proxy, "/_metrics"))
        .expect("the metrics are text")
        .lines()
        .filter(|line| line.starts_with(family))
        .filter(|line| line.contains(label))
        .filter(|line| line.contains(&format!("route=\"{route}\"")))
        .filter_map(|line| line.rsplit(' ').next()?.parse::<f64>().ok())
        .sum::<f64>() as u64
}

/// The route that answers `path`, `/<route>/...`.
fn route_of(path: &str) -> &str {
    path.split('/').nth(1).expect("a path with a route")
}

/// GET `path`; returns the body, with a chunked one decoded.
fn get(proxy: &Proxy, path: &str) -> Vec<u8> {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: cache.example\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);

    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("GET {path} got no response head"));
    let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    assert!(
        head.starts_with("http/1.1 200"),
        "GET {path} did not answer 200: {head}"
    );
    let body = &raw[split + 4..];
    if head.contains("transfer-encoding: chunked") {
        decode_chunked(body)
    } else {
        body.to_vec()
    }
}

fn decode_chunked(mut data: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    loop {
        let end = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .expect("a chunk size line");
        let size_line = std::str::from_utf8(&data[..end]).expect("a chunk size line in ASCII");
        let size = usize::from_str_radix(size_line.split(';').next().unwrap().trim(), 16)
            .expect("a chunk size in hex");
        data = &data[end + 2..];
        if size == 0 {
            return body;
        }
        body.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

/// Request `path` until one request is answered without reaching the backend.
/// Every response must be the whole body of `len` bytes.
fn assert_stored(proxy: &Proxy, path: &str, len: usize) {
    let expected = body_of(len);
    let route = route_of(path);
    let too_large_before = too_large_total(proxy, route);
    let predicted_before = predicted_total(proxy, route);
    let deadline = Instant::now() + DEADLINE;
    loop {
        let before = proxy.backend.hits(path);
        assert!(get(proxy, path) == expected, "{path}: the body differs");
        if proxy.backend.hits(path) == before {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "{path} was never served from the cache"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    // Once stored, it stays served from the cache.
    let hits = proxy.backend.hits(path);
    assert!(get(proxy, path) == expected, "{path}: the body differs");
    assert_eq!(
        proxy.backend.hits(path),
        hits,
        "{path} was stored, then a request reached the backend again"
    );
    // A stored response is not counted as left out for its size, and its key
    // is not remembered.
    assert_eq!(
        too_large_total(proxy, route),
        too_large_before,
        "{path} was stored, and counted as too large"
    );
    assert_eq!(
        predicted_total(proxy, route),
        predicted_before,
        "{path} was stored, and its requests skipped the cache"
    );
}

/// Request `path` three times; every request must reach the backend and be
/// answered with the whole body of `len` bytes, so no response from an earlier
/// request was stored and served. Each one is counted once: the first, which
/// the cache refuses, as too large; the next ones, which skip the cache for the
/// key it remembered, as predicted.
fn assert_not_stored(proxy: &Proxy, path: &str, len: usize) {
    let expected = body_of(len);
    let route = route_of(path);
    for request in 1..=3 {
        let before = proxy.backend.hits(path);
        let too_large_before = too_large_total(proxy, route);
        let predicted_before = predicted_total(proxy, route);
        assert!(
            get(proxy, path) == expected,
            "request {request} to {path}: the body differs"
        );
        assert_eq!(
            proxy.backend.hits(path),
            before + 1,
            "request {request} to {path} was served from the cache"
        );
        let (too_large, predicted) = if request == 1 { (1, 0) } else { (0, 1) };
        assert_eq!(
            too_large_total(proxy, route),
            too_large_before + too_large,
            "request {request} to {path}: counted as too large"
        );
        assert_eq!(
            predicted_total(proxy, route),
            predicted_before + predicted,
            "request {request} to {path}: counted as predicted"
        );
    }
}

// ---------------------------------------------------------------------------
// A route with `max-size-bytes`
// ---------------------------------------------------------------------------

#[test]
fn a_response_longer_than_max_size_bytes_is_not_cached() {
    let proxy = start();
    assert_not_stored(&proxy, "/limited/length-2048", 2048);
}

#[test]
fn a_response_one_byte_over_max_size_bytes_is_not_cached() {
    let proxy = start();
    assert_not_stored(&proxy, &format!("/limited/length-{}", LIMIT + 1), LIMIT + 1);
}

#[test]
fn a_response_exactly_max_size_bytes_long_is_cached() {
    let proxy = start();
    assert_stored(&proxy, &format!("/limited/length-{LIMIT}"), LIMIT);
}

#[test]
fn a_response_shorter_than_max_size_bytes_is_cached() {
    let proxy = start();
    assert_stored(&proxy, "/limited/length-100", 100);
}

#[test]
fn a_chunked_response_without_content_length_is_cached_whatever_its_length() {
    let proxy = start();
    assert_stored(&proxy, "/limited/chunked-2048", 2048);
}

// ---------------------------------------------------------------------------
// A route without `max-size-bytes`
// ---------------------------------------------------------------------------

#[test]
fn without_max_size_bytes_a_small_response_is_cached() {
    let proxy = start();
    assert_stored(&proxy, "/default/length-2048", 2048);
}

#[test]
fn without_max_size_bytes_the_limit_is_10_mib() {
    let proxy = start();
    assert_stored(
        &proxy,
        &format!("/default/length-{DEFAULT_LIMIT}"),
        DEFAULT_LIMIT,
    );
    assert_not_stored(
        &proxy,
        &format!("/default/length-{}", DEFAULT_LIMIT + 1),
        DEFAULT_LIMIT + 1,
    );
}
