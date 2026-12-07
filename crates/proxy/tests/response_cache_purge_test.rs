//! Purging the response cache, end to end against the real binary.
//!
//! A `cache-purge` route is asked to purge a URL: the path and the query of
//! its request. The next request for a matching entry that was stored before
//! the purge goes to the upstream; an entry stored after it, such as the one
//! fetched because of the purge, is served from the cache again. The upstreams
//! here are plain listeners on `127.0.0.1` that count the requests they
//! receive, so a cache hit shows up as a request that never reached them.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod support;
use support::{listen_local, start_proxy, ProxyProcess};

/// A request as the upstream received it.
#[derive(Debug, Clone)]
struct Seen {
    method: String,
    /// Whether it carried `If-None-Match`, as a revalidation does.
    conditional: bool,
}

/// An upstream that answers every request with `"<target> #<n>"`, where `n`
/// counts the requests it has received, and a `max-age` the proxy honors.
///
/// With `validators`, the response also has an `ETag`, and a request with
/// that `ETag` in `If-None-Match` is answered `304`.
struct Backend {
    port: u16,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Backend {
    fn start(validators: bool) -> Backend {
        let (listener, port) = listen_local();
        let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
        let recorded = Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let recorded = Arc::clone(&recorded);
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut request_line = String::new();
                    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
                        return;
                    }
                    let mut parts = request_line.split_whitespace();
                    let method = parts.next().unwrap_or_default().to_string();
                    let target = parts.next().unwrap_or_default().to_string();
                    let mut conditional = false;
                    let mut line = String::new();
                    while reader.read_line(&mut line).is_ok() && line != "\r\n" && !line.is_empty()
                    {
                        if let Some((n, v)) = line.split_once(':') {
                            if n.trim().eq_ignore_ascii_case("if-none-match") {
                                conditional = v.trim() == "\"v1\"";
                            }
                        }
                        line.clear();
                    }
                    let n = {
                        let mut recorded = recorded.lock().unwrap();
                        recorded.push(Seen {
                            method: method.clone(),
                            conditional,
                        });
                        recorded.len()
                    };
                    if validators && conditional {
                        let _ = write!(
                            stream,
                            "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\
                             Cache-Control: max-age=3600\r\nConnection: close\r\n\r\n"
                        );
                        return;
                    }
                    let body = format!("{target} #{n}");
                    let etag = if validators { "ETag: \"v1\"\r\n" } else { "" };
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n{etag}\
                         Cache-Control: max-age=3600\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    if method != "HEAD" {
                        let _ = stream.write_all(body.as_bytes());
                    }
                });
            }
        });
        Backend { port, seen }
    }

    /// How many requests have reached this upstream.
    fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    /// The requests this upstream has received, in order.
    fn requests(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

/// The proxy process, and the directory holding its config (kept alive).
struct Proxy(
    #[allow(dead_code)] ProxyProcess,
    #[allow(dead_code)] tempfile::TempDir,
);

/// Start the proxy with a route that caches everything it receives from the
/// upstream and a route that answers `PURGE` with the cache purge handler.
fn start(backend: &Backend) -> (u16, Proxy) {
    let dir = tempfile::tempdir().unwrap();
    let upstream_port = backend.port;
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
        target "127.0.0.1:{upstream_port}"
    }}
}}
routes {{
    route "metrics" {{
        priority "high"
        matches {{ path "/_metrics" }}
        builtin-handler "metrics"
    }}
    route "purge" {{
        priority "critical"
        matches {{
            path-prefix "/"
            method "PURGE"
        }}
        builtin-handler "cache-purge"
    }}
    route "site" {{
        matches {{
            path-prefix "/"
        }}
        upstream "backend"
        cache {{
            enabled #true
            default-ttl-secs 3600
        }}
    }}
}}
observability {{
    metrics {{ enabled #false }}
}}
"#
        )
    };
    let (proxy, ports) = start_proxy(dir.path(), 1, config);
    (ports[0], Proxy(proxy, dir))
}

/// Send one request; returns the status and the body.
fn request(port: u16, method: &str, host: &str, target: &str, extra: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        stream,
        "{method} {target} HTTP/1.1\r\nHost: {host}\r\n{extra}Connection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let raw = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, body.to_string())
}

fn get(port: u16, target: &str) -> String {
    let (status, body) = request(port, "GET", "example.com", target, "");
    assert_eq!(status, 200, "GET {target}");
    body
}

/// Purge `target` (a path and an optional query); returns the response body.
fn purge(port: u16, target: &str) -> String {
    let (status, body) = request(port, "PURGE", "example.com", target, "");
    assert_eq!(status, 200, "PURGE {target}: {body}");
    body
}

/// Purge the entries `target` matches as a glob; returns the response body.
fn purge_wildcard(port: u16, target: &str) -> String {
    let (status, body) = request(
        port,
        "PURGE",
        "example.com",
        target,
        "X-Purge-Wildcard: true\r\n",
    );
    assert_eq!(status, 200, "PURGE {target}: {body}");
    body
}

/// The value of the counter `name` with the label `label="value"`, from the
/// proxy's metrics route.
fn counter(port: u16, name: &str, label: &str, value: &str) -> u64 {
    let (status, metrics) = request(port, "GET", "example.com", "/_metrics", "");
    assert_eq!(status, 200, "GET /_metrics");
    metrics
        .lines()
        .filter(|line| line.starts_with(&format!("{name}{{")))
        .filter(|line| line.contains(&format!("{label}=\"{value}\"")))
        .filter_map(|line| line.rsplit(' ').next()?.parse::<f64>().ok())
        .sum::<f64>() as u64
}

/// Repeat a request until one is answered without reaching `backend`, that is,
/// from the cache, and return that response's body.
///
/// A response is written to the cache while it streams to the client, so a
/// request sent right after the first one can still be a miss. Asking again
/// until the upstream is no longer reached waits for the entry to be complete
/// without a fixed delay, and gives up after five seconds.
fn until_cached(port: u16, backend: &Backend, method: &str, host: &str, target: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let before = backend.count();
        let (status, body) = request(port, method, host, target, "");
        assert_eq!(status, 200, "{method} {host}{target}");
        if backend.count() == before {
            return body;
        }
        assert!(
            Instant::now() < deadline,
            "{method} {host}{target} was never served from the cache"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn cached(port: u16, backend: &Backend, target: &str) -> String {
    until_cached(port, backend, "GET", "example.com", target)
}

/// Assert that a request for `target` is answered by the upstream, with a
/// response that is not `old`, and return the new body.
fn assert_refetched(port: u16, backend: &Backend, target: &str, old: &str) -> String {
    let before = backend.count();
    let body = get(port, target);
    assert_eq!(
        backend.count(),
        before + 1,
        "GET {target} was served from the cache after its purge"
    );
    assert_ne!(body, old, "GET {target}");
    body
}

/// Assert that requests for `target` are still answered from the cache.
fn assert_still_cached(port: u16, backend: &Backend, target: &str, body: &str) {
    let before = backend.count();
    assert_eq!(get(port, target), body, "GET {target}");
    assert_eq!(
        backend.count(),
        before,
        "GET {target} reached the upstream, but it was not purged"
    );
}

#[test]
fn a_purge_with_a_query_invalidates_that_entry_and_no_other() {
    let backend = Backend::start(false);
    let (port, _proxy) = start(&backend);

    let with_x1 = cached(port, &backend, "/p?x=1");
    let with_x2 = cached(port, &backend, "/p?x=2");
    let without = cached(port, &backend, "/p");

    let answer = purge(port, "/p?x=1");
    assert!(answer.contains(r#""pattern": "/p?x=1""#), "{answer}");
    assert!(answer.contains(r#""purged_entries": 1"#), "{answer}");

    assert_refetched(port, &backend, "/p?x=1", &with_x1);
    assert_still_cached(port, &backend, "/p?x=2", &with_x2);
    assert_still_cached(port, &backend, "/p", &without);
}

#[test]
fn a_purge_of_a_path_leaves_the_entries_with_a_query_cached() {
    let backend = Backend::start(false);
    let (port, _proxy) = start(&backend);

    let without = cached(port, &backend, "/p");
    let with_x1 = cached(port, &backend, "/p?x=1");

    purge(port, "/p");

    assert_refetched(port, &backend, "/p", &without);
    assert_still_cached(port, &backend, "/p?x=1", &with_x1);
}

#[test]
fn an_entry_stored_after_a_purge_is_served_from_the_cache() {
    let backend = Backend::start(false);
    let (port, _proxy) = start(&backend);

    let before_purge = cached(port, &backend, "/p");
    purge(port, "/p");
    let fetched = assert_refetched(port, &backend, "/p", &before_purge);

    // The response fetched because of the purge is newer than the purge, so it
    // is cached again and the same purge does not invalidate it.
    let again = cached(port, &backend, "/p");
    assert_eq!(again, fetched);
    for _ in 0..3 {
        assert_still_cached(port, &backend, "/p", &fetched);
    }
}

/// The upstream gives the response an `ETag` and answers `304` to a request
/// that carries it. A purged entry is fetched in full, without that validator,
/// so the upstream cannot answer `304` and keep the purged body.
#[test]
fn a_purged_entry_is_fetched_without_a_validator() {
    let backend = Backend::start(true);
    let (port, _proxy) = start(&backend);

    let stored = cached(port, &backend, "/p");

    purge(port, "/p");

    let before = backend.count();
    let fetched = get(port, "/p");
    let requests = backend.requests();
    assert_eq!(
        requests.len(),
        before + 1,
        "the purged entry was not fetched"
    );
    assert!(
        !requests.last().unwrap().conditional,
        "the purged entry was revalidated: {requests:?}"
    );
    assert_ne!(fetched, stored, "the purged body was served");

    // The new response is stored after the purge, so it is served from the cache.
    assert_eq!(cached(port, &backend, "/p"), fetched);
    for _ in 0..3 {
        assert_still_cached(port, &backend, "/p", &fetched);
    }
}

/// A purged entry is a miss: the requests that arrive while it is fetched wait
/// for that fetch, as they do for any miss, and are answered from the entry it
/// stores. They do not each reach the upstream.
///
/// What is asserted does not depend on how the threads are scheduled: the
/// entry is fetched at least once, every response is the new one, and the
/// upstream is reached by fewer requests than there are clients. Usually it is
/// reached once; how often more than one client gets in before the first
/// fetch is stored is up to the scheduler, so that is not asserted.
#[test]
fn requests_for_a_purged_entry_do_not_each_reach_the_upstream() {
    const CLIENTS: usize = 8;
    let backend = Backend::start(false);
    let (port, _proxy) = start(&backend);
    let stored = cached(port, &backend, "/p");

    purge(port, "/p");

    let before = backend.count();
    let clients: Vec<_> = (0..CLIENTS)
        .map(|_| std::thread::spawn(move || get(port, "/p")))
        .collect();
    let bodies: Vec<String> = clients.into_iter().map(|c| c.join().unwrap()).collect();

    let fetches = backend.count() - before;
    assert!(
        (1..CLIENTS).contains(&fetches),
        "{fetches} upstream requests for {CLIENTS} clients: {bodies:?}"
    );
    assert!(
        bodies
            .iter()
            .all(|body| *body != stored && body.starts_with("/p #")),
        "{bodies:?}, stored {stored}"
    );
}

#[test]
fn a_wildcard_purge_covers_the_path_and_the_entries_with_a_query() {
    let backend = Backend::start(false);
    let (port, _proxy) = start(&backend);

    let path = cached(port, &backend, "/p");
    let with_query = cached(port, &backend, "/p?x=1");
    let other = cached(port, &backend, "/q?x=1");

    let answer = purge_wildcard(port, "/p*");
    assert!(answer.contains(r#""wildcard": true"#), "{answer}");

    assert_refetched(port, &backend, "/p", &path);
    assert_refetched(port, &backend, "/p?x=1", &with_query);
    assert_still_cached(port, &backend, "/q?x=1", &other);
}

#[test]
fn a_purge_applies_to_every_host_and_to_head() {
    let backend = Backend::start(false);
    let (port, _proxy) = start(&backend);

    let a = until_cached(port, &backend, "GET", "a.example", "/p");
    until_cached(port, &backend, "GET", "b.example", "/p");

    purge(port, "/p");

    let before = backend.count();
    let (status, body) = request(port, "GET", "a.example", "/p", "");
    assert_eq!(status, 200);
    assert_ne!(body, a);
    // HEAD is answered from the entry of GET, which the purge covers too.
    let (status, _) = request(port, "HEAD", "b.example", "/p", "");
    assert_eq!(status, 200);
    assert_eq!(
        backend.count(),
        before + 2,
        "a request for a purged URL was served from the cache"
    );
    let requests = backend.requests();
    assert_eq!(requests[before + 1].method, "GET", "HEAD is fetched as GET");
}

/// An absolute-form request for an IPv6 host: the host of the cached entry
/// has colons in it.
#[test]
fn a_purge_applies_to_an_entry_requested_for_an_ipv6_host() {
    let backend = Backend::start(false);
    let (port, _proxy) = start(&backend);
    let target = format!("http://[::1]:{port}/p?x=1");
    let host = format!("[::1]:{port}");

    let stored = until_cached(port, &backend, "GET", &host, &target);

    purge(port, "/p?x=1");

    let before = backend.count();
    let (status, body) = request(port, "GET", &host, &target, "");
    assert_eq!(status, 200);
    assert_eq!(
        backend.count(),
        before + 1,
        "the purged entry was served from the cache"
    );
    assert_ne!(body, stored);
}

#[test]
fn purges_and_the_hits_they_invalidate_are_counted() {
    let backend = Backend::start(false);
    let (port, _proxy) = start(&backend);
    let recorded = |kind| counter(port, "zentinel_cache_purges_recorded_total", "kind", kind);
    let dropped = |kind| counter(port, "zentinel_cache_purges_dropped_total", "kind", kind);
    let invalidated = |reason| {
        counter(
            port,
            "zentinel_cache_hits_invalidated_total",
            "reason",
            reason,
        )
    };

    let by_url = cached(port, &backend, "/p");
    let by_query = cached(port, &backend, "/p?x=1");
    let by_glob = cached(port, &backend, "/w/a");
    let untouched = cached(port, &backend, "/q");
    // The series exist before anything is purged.
    assert_eq!((recorded("exact"), recorded("wildcard")), (0, 0));
    assert_eq!((dropped("exact"), invalidated("wildcard")), (0, 0));

    purge(port, "/p");
    purge(port, "/p?x=1");
    purge_wildcard(port, "/w/*");
    assert_eq!((recorded("exact"), recorded("wildcard")), (2, 1));
    assert_eq!(invalidated("exact"), 0, "a purge alone invalidates no hit");

    assert_refetched(port, &backend, "/p", &by_url);
    assert_refetched(port, &backend, "/p?x=1", &by_query);
    assert_refetched(port, &backend, "/w/a", &by_glob);
    assert_still_cached(port, &backend, "/q", &untouched);
    assert_eq!(invalidated("exact"), 2);
    assert_eq!(invalidated("wildcard"), 1);
    assert_eq!(invalidated("dropped_purges"), 0);
    assert_eq!((dropped("exact"), dropped("wildcard")), (0, 0));
}

/// A URL or glob over the limit is refused before anything is recorded.
#[test]
fn a_purge_of_a_url_or_glob_over_the_limit_is_refused() {
    let backend = Backend::start(false);
    let (port, _proxy) = start(&backend);
    let stored = cached(port, &backend, "/p");
    let recorded = |kind| counter(port, "zentinel_cache_purges_recorded_total", "kind", kind);

    // A URL a little over 4 KiB, as an exact purge and as a glob.
    let long = format!("/p/{}", "a".repeat(4 * 1024));
    let (status, body) = request(port, "PURGE", "example.com", &long, "");
    assert_eq!(status, 414, "{body}");
    assert!(body.contains("names at most 4096 bytes"), "{body}");
    let (status, body) = request(
        port,
        "PURGE",
        "example.com",
        &long,
        "X-Purge-Wildcard: true\r\n",
    );
    assert_eq!(status, 414, "{body}");
    assert!(body.contains("names at most 4096 bytes"), "{body}");

    // A short glob that compiles to more than the limit.
    let big = format!("/{}", "?".repeat(1024));
    let (status, body) = request(
        port,
        "PURGE",
        "example.com",
        &big,
        "X-Purge-Wildcard: true\r\n",
    );
    assert_eq!(status, 400, "{body}");
    assert!(
        body.contains("compiles to more than 262144 bytes"),
        "{body}"
    );

    assert_eq!((recorded("exact"), recorded("wildcard")), (0, 0));
    assert_still_cached(port, &backend, "/p", &stored);
}
