//! Purging the response cache, end to end against the real binary.
//!
//! A `cache-purge` route is asked to purge a URL: the host, the path and the
//! query of its request. It covers the entries of the namespace or service the
//! route is in, or every entry for a top-level route and for one with
//! `purge-scope "all"`. The next request for a matching entry that was stored
//! before the purge goes to the upstream; an entry stored after it, such as the
//! one fetched because of the purge, is served from the cache again. The
//! upstreams here are plain listeners on `127.0.0.1` that count the requests
//! they receive, so a cache hit shows up as a request that never reached them.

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
fn a_purge_applies_to_the_host_of_its_request_and_to_head() {
    let backend = Backend::start(false);
    let (port, _proxy) = start(&backend);

    until_cached(port, &backend, "GET", "a.example", "/p");
    let b = until_cached(port, &backend, "GET", "b.example", "/p");

    // The host is compared as it is for the cache key.
    let (status, answer) = request(port, "PURGE", "A.Example:80", "/p", "");
    assert_eq!(status, 200, "{answer}");
    assert!(answer.contains(r#""scope": "global""#), "{answer}");
    assert!(answer.contains(r#""host": "a.example""#), "{answer}");
    assert!(answer.contains(r#""all_hosts": false"#), "{answer}");

    let before = backend.count();
    assert_eq!(request(port, "GET", "b.example", "/p", ""), (200, b));
    assert_eq!(
        backend.count(),
        before,
        "the entry of another host was purged"
    );
    // HEAD is answered from the entry of GET, which the purge covers too.
    let (status, _) = request(port, "HEAD", "a.example", "/p", "");
    assert_eq!(status, 200);
    assert_eq!(
        backend.count(),
        before + 1,
        "a request for a purged URL was served from the cache"
    );
    let requests = backend.requests();
    assert_eq!(requests[before].method, "GET", "HEAD is fetched as GET");
}

#[test]
fn a_purge_with_the_all_hosts_header_applies_to_every_host() {
    let backend = Backend::start(false);
    let (port, _proxy) = start(&backend);

    for (target, headers) in [
        ("/p", "X-Purge-All-Hosts: true\r\n"),
        (
            "/*",
            "X-Purge-All-Hosts: true\r\nX-Purge-Wildcard: true\r\n",
        ),
    ] {
        let a = until_cached(port, &backend, "GET", "a.example", "/p");
        let b = until_cached(port, &backend, "GET", "b.example", "/p");

        let (status, answer) = request(port, "PURGE", "example.com", target, headers);
        assert_eq!(status, 200, "{answer}");
        assert!(answer.contains(r#""host": null"#), "{answer}");
        assert!(answer.contains(r#""all_hosts": true"#), "{answer}");

        let before = backend.count();
        for (host, old) in [("a.example", a), ("b.example", b)] {
            let (status, body) = request(port, "GET", host, "/p", "");
            assert_eq!(status, 200);
            assert_ne!(body, old, "PURGE {target}: {host}");
        }
        assert_eq!(backend.count(), before + 2, "PURGE {target}");
    }
}

/// Only `true` lifts the limit to the host, as for `X-Purge-Wildcard`. With
/// any other value the purge is for its host, and is made.
#[test]
fn a_purge_with_another_all_hosts_value_is_for_its_host() {
    let backend = Backend::start(false);
    let (port, _proxy) = start(&backend);
    let other = until_cached(port, &backend, "GET", "b.example", "/p");

    for value in ["false", "1", "True", ""] {
        let stored = until_cached(port, &backend, "GET", "a.example", "/p");
        let header = format!("X-Purge-All-Hosts: {value}\r\n");
        let (status, answer) = request(port, "PURGE", "a.example", "/p", &header);
        assert_eq!(status, 200, "{answer}");
        assert!(answer.contains(r#""all_hosts": false"#), "{answer}");

        let before = backend.count();
        let (_, body) = request(port, "GET", "b.example", "/p", "");
        assert_eq!(
            (body, backend.count()),
            (other.clone(), before),
            "{value:?}"
        );
        let (_, body) = request(port, "GET", "a.example", "/p", "");
        assert_ne!(body, stored, "{value:?}");
    }
}

/// A site with a cache and a purge route, for the top level, a namespace or a
/// service. `host` is an extra condition of both routes.
fn site(host: &str) -> String {
    format!(
        r#"
    routes {{
        route "purge" {{
            priority "critical"
            matches {{
                path-prefix "/"
                method "PURGE"
                {host}
            }}
            builtin-handler "cache-purge"
        }}
        route "site" {{
            matches {{
                path-prefix "/"
                {host}
            }}
            upstream "backend"
            cache {{
                enabled #true
                default-ttl-secs 3600
            }}
        }}
    }}
"#
    )
}

/// The same site at the top level, in two namespaces and in a service of the
/// first, each on a listener of its own: the ports, in that order.
fn start_scoped(backend: &Backend) -> (Vec<u16>, Proxy) {
    let dir = tempfile::tempdir().unwrap();
    let upstream_port = backend.port;
    let site = site("");
    let config = |ports: &[u16]| {
        let listeners = |port: u16| {
            format!(
                r#"listeners {{ listener "http" {{ address "127.0.0.1:{port}"; protocol "http"; }} }}"#
            )
        };
        let top = listeners(ports[0]);
        let shop = listeners(ports[1]);
        let api = ports[2];
        let blog = listeners(ports[3]);
        format!(
            r#"
system {{ worker-threads 2 }}
upstreams {{ upstream "backend" {{ target "127.0.0.1:{upstream_port}" }} }}
{top}
{site}
namespace "shop" {{
    {shop}
    {site}
    service "api" {{
        listener {{ id "http"; address "127.0.0.1:{api}"; protocol "http"; }}
        {site}
    }}
}}
namespace "blog" {{
    {blog}
    {site}
}}
observability {{ metrics {{ enabled #false }} }}
"#
        )
    };
    let (proxy, ports) = start_proxy(dir.path(), 4, config);
    (ports, Proxy(proxy, dir))
}

/// What a purge route covers is decided by where it is in the configuration:
/// the widest purge a client can ask for stays in its namespace or service.
#[test]
fn a_purge_covers_the_namespace_or_service_of_its_route() {
    let backend = Backend::start(false);
    let (ports, _proxy) = start_scoped(&backend);
    let names = ["top level", "shop", "shop/api", "blog"];
    let headers = "X-Purge-All-Hosts: true\r\nX-Purge-Wildcard: true\r\n";

    for (purged, scope, covered) in [
        (3, "namespace:blog", vec![3]),
        (2, "service:shop:api", vec![2]),
        (1, "namespace:shop", vec![1, 2]),
        (0, "global", vec![0, 1, 2, 3]),
    ] {
        let stored: Vec<String> = ports
            .iter()
            .map(|port| cached(*port, &backend, "/p"))
            .collect();

        let (status, answer) = request(ports[purged], "PURGE", "example.com", "/**", headers);
        assert_eq!(status, 200, "{answer}");
        let expected = format!(r#""scope": "{scope}""#);
        assert!(answer.contains(&expected), "{answer}");

        for (index, port) in ports.iter().enumerate() {
            let before = backend.count();
            let body = get(*port, "/p");
            let refetched = backend.count() > before;
            assert_eq!(
                (refetched, body != stored[index]),
                (covered.contains(&index), covered.contains(&index)),
                "a purge on the {} route, an entry of {}",
                names[purged],
                names[index]
            );
        }
    }
}

/// The layout the docs recommend: the purge route is in a namespace of its own,
/// on a listener only operators reach, and what it purges is elsewhere. Only
/// `purge-scope "all"` lets it, and without it the proxy says at startup that
/// the purges cover nothing.
#[test]
fn a_purge_route_in_a_namespace_of_its_own_needs_purge_scope_all() {
    for (purge_scope, scope, reaches) in [
        ("", "namespace:admin", false),
        (r#"purge-scope "namespace""#, "namespace:admin", false),
        (r#"purge-scope "all""#, "global", true),
    ] {
        let backend = Backend::start(false);
        let dir = tempfile::tempdir().unwrap();
        let upstream_port = backend.port;
        let cached_site = r#"
            routes {
                route "site" {
                    matches { path-prefix "/"; }
                    upstream "backend"
                    cache { enabled #true; default-ttl-secs 3600; }
                }
            }"#;
        let (proxy, ports) = start_proxy(dir.path(), 3, |ports: &[u16]| {
            let (top, shop, admin) = (ports[0], ports[1], ports[2]);
            format!(
                r#"
system {{ worker-threads 2 }}
upstreams {{ upstream "backend" {{ target "127.0.0.1:{upstream_port}" }} }}
listeners {{ listener "http" {{ address "127.0.0.1:{top}"; protocol "http"; }} }}
{cached_site}
namespace "shop" {{
    listeners {{ listener "http" {{ address "127.0.0.1:{shop}"; protocol "http"; }} }}
    {cached_site}
}}
namespace "admin" {{
    listeners {{ listener "http" {{ address "127.0.0.1:{admin}"; protocol "http"; }} }}
    routes {{
        route "cache-purge" {{
            matches {{ path-prefix "/"; method "PURGE"; }}
            builtin-handler "cache-purge"
            {purge_scope}
        }}
    }}
}}
observability {{ metrics {{ enabled #false }} }}
"#
            )
        });
        let (sites, admin) = (&ports[..2], ports[2]);

        let warned = proxy.output().contains("cover nothing");
        assert_eq!(warned, !reaches, "{purge_scope}: {}", proxy.output());

        // The host of the request still limits it: the header lifts that.
        for (headers, host_covered) in [("", false), ("X-Purge-All-Hosts: true\r\n", true)] {
            let stored: Vec<[String; 2]> = sites
                .iter()
                .map(|port| {
                    ["example.com", "other.example"]
                        .map(|host| until_cached(*port, &backend, "GET", host, "/p"))
                })
                .collect();

            let (status, answer) = request(admin, "PURGE", "example.com", "/p", headers);
            assert_eq!(status, 200, "{answer}");
            let expected = format!(r#""scope": "{scope}""#);
            assert!(answer.contains(&expected), "{purge_scope}: {answer}");

            for (port, [named, other]) in sites.iter().zip(&stored) {
                let (_, body) = request(*port, "GET", "example.com", "/p", "");
                assert_eq!(body != *named, reaches, "{purge_scope} {headers}");
                let (_, body) = request(*port, "GET", "other.example", "/p", "");
                assert_eq!(
                    body != *other,
                    reaches && host_covered,
                    "{purge_scope} {headers}"
                );
            }
        }
    }
}

/// `active_purges` counts the purges of the scope of the route.
#[test]
fn a_purge_reports_the_purges_of_its_own_scope() {
    let backend = Backend::start(false);
    let (ports, _proxy) = start_scoped(&backend);

    purge(ports[1], "/a");
    purge(ports[1], "/b");
    let answer = purge(ports[3], "/a");
    assert!(answer.contains(r#""active_purges": 1"#), "{answer}");
    let answer = purge(ports[1], "/c");
    assert!(answer.contains(r#""active_purges": 3"#), "{answer}");
}

/// Within a namespace, a purge is limited to its host as at the top level.
#[test]
fn a_purge_in_a_namespace_applies_to_the_host_of_its_request() {
    let backend = Backend::start(false);
    let (ports, _proxy) = start_scoped(&backend);
    let shop = ports[1];
    let a = until_cached(shop, &backend, "GET", "a.example", "/p");
    let b = until_cached(shop, &backend, "GET", "b.example", "/p");

    let (status, answer) = request(shop, "PURGE", "a.example", "/p", "");
    assert_eq!(status, 200, "{answer}");

    let before = backend.count();
    assert_eq!(request(shop, "GET", "b.example", "/p", ""), (200, b));
    assert_eq!(backend.count(), before);
    assert_ne!(request(shop, "GET", "a.example", "/p", "").1, a);
    assert_eq!(backend.count(), before + 1);
}

/// The purges of a namespace over reloads that keep it, take it out and put it
/// back. It has no listener of its own: its routes are served on the top-level
/// one, and a purge still covers the namespace only.
#[test]
fn the_purges_of_a_namespace_outlive_reloads_that_keep_it() {
    let backend = Backend::start(false);
    let dir = tempfile::tempdir().unwrap();
    let upstream_port = backend.port;
    let site = site(r#"host "shop.example""#);
    // `probe` is a path that only the routes of this configuration answer.
    let config = |port: u16, probe: &str, with_shop: bool| {
        let shop = if with_shop {
            format!(r#"namespace "shop" {{ {site} }}"#)
        } else {
            String::new()
        };
        format!(
            r#"
system {{ worker-threads 2 }}
listeners {{ listener "http" {{ address "127.0.0.1:{port}"; protocol "http"; }} }}
upstreams {{ upstream "backend" {{ target "127.0.0.1:{upstream_port}" }} }}
routes {{
    route "probe" {{
        matches {{ path "{probe}" }}
        builtin-handler "health"
    }}
}}
{shop}
observability {{ metrics {{ enabled #false }} }}
"#
        )
    };
    let (mut proxy, ports) = start_proxy(dir.path(), 1, |ports| config(ports[0], "/_0", true));
    let port = ports[0];
    let mut reload = |probe: &str, with_shop: bool| {
        let path = dir.path().join("zentinel.kdl");
        std::fs::write(path, config(port, probe, with_shop)).unwrap();
        let pid = proxy.child().id() as i32;
        // SAFETY: plain kill(2) on our own child's pid.
        assert_eq!(unsafe { libc::kill(pid, libc::SIGHUP) }, 0);
        let deadline = Instant::now() + Duration::from_secs(20);
        while request(port, "GET", "probe.example", probe, "").0 != 200 {
            assert!(Instant::now() < deadline, "the reload did not happen");
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    let purge = |target: &str, active: usize| {
        let (status, answer) = request(port, "PURGE", "shop.example", target, "");
        assert_eq!(status, 200, "{answer}");
        assert!(answer.contains(r#""scope": "namespace:shop""#), "{answer}");
        let expected = format!(r#""active_purges": {active},"#);
        assert!(answer.contains(&expected), "PURGE {target}: {answer}");
    };

    let purged = until_cached(port, &backend, "GET", "shop.example", "/p");
    let kept = until_cached(port, &backend, "GET", "shop.example", "/kept");
    purge("/p", 1);

    // Reloads that keep the namespace leave its purges as they are. The purges
    // are looked at after the new routes are live, so the second one shows
    // what the first did.
    reload("/_1", true);
    reload("/_2", true);
    purge("/q", 2);
    let before = backend.count();
    assert_eq!(
        request(port, "GET", "shop.example", "/kept", ""),
        (200, kept.clone())
    );
    assert_eq!(backend.count(), before, "an entry that was not purged");
    // Stored after every purge of the namespace.
    let fresh = until_cached(port, &backend, "GET", "shop.example", "/fresh");

    // Taken out, its purges are dropped. Put back, the namespace starts with
    // nothing served from before: the entry of `/p` is still stored and is
    // not served, and neither are the ones of `/kept` and `/fresh`, which no
    // purge covers.
    reload("/_3", false);
    assert_eq!(request(port, "GET", "shop.example", "/p", "").0, 404);
    reload("/_4", true);
    purge("/r", 1);
    for (target, old) in [("/p", &purged), ("/kept", &kept), ("/fresh", &fresh)] {
        let before = backend.count();
        let (status, body) = request(port, "GET", "shop.example", target, "");
        assert_eq!(status, 200);
        assert_ne!(body, *old, "{target}: a response stored before was served");
        assert_eq!(backend.count(), before + 1, "{target}");
    }
}

/// The configuration a proxy starts with adds no namespace: after a restart,
/// the entries a `disk` cache kept for the routes of a namespace are served
/// from the cache, as the ones of the top level are.
#[test]
fn a_restart_serves_what_a_disk_cache_kept_for_a_namespace() {
    let backend = Backend::start(false);
    let dir = tempfile::tempdir().unwrap();
    let disk = dir.path().join("cache");
    std::fs::create_dir_all(&disk).unwrap();
    let upstream_port = backend.port;
    let top = site(r#"host "top.example""#);
    let shop = site(r#"host "shop.example""#);
    let config = |ports: &[u16]| {
        format!(
            r#"
system {{ worker-threads 2 }}
cache {{
    enabled #true
    backend "disk"
    disk-path "{disk}"
}}
listeners {{ listener "http" {{ address "127.0.0.1:{port}"; protocol "http"; }} }}
upstreams {{ upstream "backend" {{ target "127.0.0.1:{upstream_port}" }} }}
{top}
namespace "shop" {{ {shop} }}
observability {{ metrics {{ enabled #false }} }}
"#,
            disk = disk.display(),
            port = ports[0]
        )
    };
    let hosts = ["top.example", "shop.example"];

    let (proxy, ports) = start_proxy(dir.path(), 1, config);
    let stored = hosts.map(|host| until_cached(ports[0], &backend, "GET", host, "/p"));
    drop(proxy);

    let (_proxy, ports) = start_proxy(dir.path(), 1, config);
    for (host, body) in hosts.into_iter().zip(stored) {
        let before = backend.count();
        assert_eq!(request(ports[0], "GET", host, "/p", ""), (200, body));
        assert_eq!(
            backend.count(),
            before,
            "{host}: not served from the disk cache"
        );
    }
}

/// A reload makes the new configuration current, builds its upstream pools and
/// then swaps the routes. Here it waits for service discovery in between: the
/// routes of the namespace it takes out are still served, and the current
/// configuration no longer has them. They must not be taken for top-level
/// routes, whose purges cover every entry.
#[test]
fn a_namespace_keeps_its_purges_during_the_reload_that_takes_it_out() {
    let backend = Backend::start(false);
    let dir = tempfile::tempdir().unwrap();
    let (consul, consul_port) = listen_local();
    let upstream_port = backend.port;
    let top = site(r#"host "top.example""#);
    let shop = site(r#"host "shop.example""#);
    let before_reload = |ports: &[u16]| {
        format!(
            r#"
system {{ worker-threads 2 }}
listeners {{ listener "http" {{ address "127.0.0.1:{port}"; protocol "http"; }} }}
upstreams {{ upstream "backend" {{ target "127.0.0.1:{upstream_port}" }} }}
{top}
namespace "shop" {{ {shop} }}
observability {{ metrics {{ enabled #false }} }}
"#,
            port = ports[0]
        )
    };
    let (mut proxy, ports) = start_proxy(dir.path(), 1, before_reload);
    let port = ports[0];
    let get = |host: &str| {
        let before = backend.count();
        let (status, body) = request(port, "GET", host, "/p", "");
        (status, body, backend.count() - before)
    };

    let top_entry = until_cached(port, &backend, "GET", "top.example", "/p");
    let shop_entry = until_cached(port, &backend, "GET", "shop.example", "/p");
    let (status, answer) = request(port, "PURGE", "shop.example", "/p", "");
    assert_eq!(status, 200, "{answer}");

    let after_reload = format!(
        r#"
system {{ worker-threads 2 }}
listeners {{ listener "http" {{ address "127.0.0.1:{port}"; protocol "http"; }} }}
upstreams {{
    upstream "backend" {{ target "127.0.0.1:{upstream_port}" }}
    upstream "discovered" {{
        discovery "consul" {{
            address "http://127.0.0.1:{consul_port}"
            service "web"
        }}
    }}
}}
{top}
observability {{ metrics {{ enabled #false }} }}
"#
    );
    std::fs::write(dir.path().join("zentinel.kdl"), after_reload).unwrap();
    let pid = proxy.child().id() as i32;
    // SAFETY: plain kill(2) on our own child's pid.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGHUP) }, 0);
    consul.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut discovery = loop {
        if let Ok((stream, _)) = consul.accept() {
            break stream;
        }
        assert!(Instant::now() < deadline, "no service discovery");
        std::thread::sleep(Duration::from_millis(10));
    };

    // The reload is waiting. The namespace's earlier purge still applies to
    // its entry, and a new one, as wide as a client can ask for, stays in it.
    let (status, body, fetched) = get("shop.example");
    assert_eq!((status, fetched), (200, 1), "the purged entry was served");
    assert_ne!(body, shop_entry);
    let headers = "X-Purge-All-Hosts: true\r\nX-Purge-Wildcard: true\r\n";
    let (status, answer) = request(port, "PURGE", "shop.example", "/**", headers);
    assert_eq!(status, 200, "{answer}");
    assert!(answer.contains(r#""scope": "namespace:shop""#), "{answer}");

    // Let the reload finish.
    let _ = discovery.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n[]");
    drop(discovery);
    let deadline = Instant::now() + Duration::from_secs(20);
    while get("shop.example").0 != 404 {
        assert!(Instant::now() < deadline, "the reload did not happen");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(get("top.example"), (200, top_entry, 0));
}

#[test]
fn a_purge_for_a_host_over_the_limit_is_refused() {
    let backend = Backend::start(false);
    let (port, _proxy) = start(&backend);

    let host = "a".repeat(256);
    let (status, body) = request(port, "PURGE", &host, "/p", "");
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("a host of at most 255 bytes"), "{body}");
    let (status, body) = request(port, "PURGE", &host, "/p", "X-Purge-All-Hosts: true\r\n");
    assert_eq!(status, 200, "{body}");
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

    let (status, answer) = request(port, "PURGE", &host, "/p?x=1", "");
    assert_eq!(status, 200, "{answer}");
    assert!(answer.contains(r#""host": "[::1]""#), "{answer}");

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

    assert_eq!((recorded("exact"), recorded("wildcard")), (0, 0));
    assert_still_cached(port, &backend, "/p", &stored);
}

/// A glob is matched without a regex, so one with more wildcards than the
/// regex could hold, such as 1024 `?`, is recorded and purges what it
/// matches.
#[test]
fn a_glob_of_many_wildcards_is_recorded_and_purges() {
    let backend = Backend::start(false);
    let (port, _proxy) = start(&backend);
    let long = format!("/{}", "a".repeat(1024));
    let matched = cached(port, &backend, &long);
    let shorter = format!("/{}", "a".repeat(1023));
    let unmatched = cached(port, &backend, &shorter);

    let glob = format!("/{}", "?".repeat(1024));
    let (status, body) = request(
        port,
        "PURGE",
        "example.com",
        &glob,
        "X-Purge-Wildcard: true\r\n",
    );
    assert_eq!(status, 200, "{body}");

    assert_refetched(port, &backend, &long, &matched);
    assert_still_cached(port, &backend, &shorter, &unmatched);
}
