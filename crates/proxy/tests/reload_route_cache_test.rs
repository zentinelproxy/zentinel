//! A reload applies the `cache` settings of the routes.
//!
//! The cache settings of each route were registered once, at startup. A reload
//! that turned a route's cache on or off changed nothing until a restart, and a
//! route that a reload added was never cached, whether or not it had a `cache`
//! block. This runs the real binary over HTTP and reloads it with SIGHUP.
//!
//! The backend counts the requests that reach it. A response counts as stored
//! when a repeated request is answered without a new request reaching the
//! backend. Nothing waits a fixed time: a reload is waited for through a route
//! it adds (answering means the new routes are live, and what the reload
//! registers for them is registered before they go live), and a store that may
//! land a moment after the first response is polled for against a deadline.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

mod support;
use support::{listen_local, start_proxy, ProxyProcess};

/// How long to wait for a reload to be applied, or for a response to be stored.
const DEADLINE: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------------
// Backend
// ---------------------------------------------------------------------------

/// An HTTP backend that counts the requests it receives.
#[derive(Clone)]
struct Backend {
    hits: Arc<AtomicUsize>,
}

impl Backend {
    /// Serve on `listener`, which stays open from the moment it was bound.
    fn spawn(listener: TcpListener) -> Self {
        let backend = Backend {
            hits: Arc::new(AtomicUsize::new(0)),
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

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

fn serve(mut stream: TcpStream, hits: &AtomicUsize) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
        line.clear();
    }
    // Count before answering, so a client that has read the response can
    // rely on the count including its own request.
    hits.fetch_add(1, Ordering::SeqCst);
    let _ =
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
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
}

impl Proxy {
    /// Start the proxy on `routes`, with a backend of its own.
    fn start(routes: &str) -> Self {
        let (listener, backend_port) = listen_local();
        let backend = Backend::spawn(listener);
        let dir = tempfile::tempdir().unwrap();
        let (process, ports) = start_proxy(dir.path(), 1, |ports| {
            config(ports[0], backend_port, 0, routes)
        });
        Proxy {
            process,
            port: ports[0],
            backend_port,
            backend,
            dir,
        }
    }

    /// Rewrite the configuration to `routes` and SIGHUP, then wait until the
    /// route that only this reload adds, `/ready-<generation>`, answers.
    fn reload(&mut self, generation: u32, routes: &str) {
        let path = self.dir.path().join("zentinel.kdl");
        let new_config = config(self.port, self.backend_port, generation, routes);
        std::fs::write(&path, new_config).unwrap();
        // SAFETY: plain kill(2) on our own child's pid.
        assert_eq!(
            unsafe { libc::kill(self.process.child().id() as libc::pid_t, libc::SIGHUP) },
            0
        );
        let ready = format!("/ready-{generation}");
        let deadline = Instant::now() + DEADLINE;
        while get(self.port, &ready).0 != 200 {
            assert!(
                Instant::now() < deadline,
                "the reload was never applied: {ready} does not answer"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// `GET path` through the proxy: the status and the body.
    fn get(&self, path: &str) -> (u16, String) {
        get(self.port, path)
    }

    /// `GET path` once and check that it reached the backend.
    fn assert_reaches_backend(&self, path: &str, what: &str) {
        let before = self.backend.hits();
        assert_eq!(self.get(path).0, 200, "{what}");
        assert_eq!(
            self.backend.hits(),
            before + 1,
            "{what}: the request did not reach the backend, it was answered from the cache"
        );
    }

    /// `GET path` once and check that it was answered without the backend.
    fn assert_served_from_cache(&self, path: &str, what: &str) {
        let before = self.backend.hits();
        assert_eq!(self.get(path).0, 200, "{what}");
        assert_eq!(
            self.backend.hits(),
            before,
            "{what}: the request reached the backend, it was not answered from the cache"
        );
    }

    /// Repeat the request until one is answered without reaching the backend.
    fn wait_until_stored(&self, path: &str, what: &str) {
        let deadline = Instant::now() + DEADLINE;
        loop {
            let before = self.backend.hits();
            assert_eq!(self.get(path).0, 200, "{what}");
            if self.backend.hits() == before {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "{what}: {path} was never served from the cache"
            );
        }
    }
}

/// `GET path` on `port`: the status and the body.
fn get(port: u16, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: cache.example\r\nConnection: close\r\n\r\n");
    let _ = stream.write_all(request.as_bytes());
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let raw = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|status| status.parse().ok())
        .unwrap_or(0);
    (status, body.to_string())
}

/// The configuration: `routes`, and the route `/ready-<generation>` that a
/// reload adds so that the test can tell when it has been applied.
fn config(listen: u16, backend: u16, generation: u32, routes: &str) -> String {
    format!(
        r#"
system {{ worker-threads 1 }}
listeners {{
    listener "http" {{ address "127.0.0.1:{listen}"; protocol "http"; }}
}}
upstreams {{
    upstream "backend" {{ target "127.0.0.1:{backend}"; }}
}}
routes {{
    route "ready-{generation}" {{
        matches {{ path "/ready-{generation}"; }}
        builtin-handler "health"
    }}
    {routes}
}}
observability {{
    metrics {{ enabled #false; }}
}}
"#
    )
}

/// The route `id` on the path prefix `/<id>`, with the given `cache` block
/// (or none).
fn route(id: &str, cache: &str) -> String {
    format!(
        r#"route "{id}" {{
        matches {{ path-prefix "/{id}"; }}
        upstream "backend"
        {cache}
    }}"#
    )
}

const CACHE_ON: &str = "cache { enabled #true; default-ttl-secs 60; }";
const CACHE_OFF: &str = "cache { enabled #false; }";

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn a_reload_that_turns_a_routes_cache_on_caches_its_responses() {
    let mut proxy = Proxy::start(&route("cached", ""));
    // No `cache` block, so nothing is cached.
    proxy.assert_reaches_backend("/cached", "before the reload, first request");
    proxy.assert_reaches_backend("/cached", "before the reload, second request");

    proxy.reload(1, &route("cached", CACHE_ON));
    proxy.wait_until_stored("/cached", "after the reload that turned the cache on");
}

#[test]
fn a_reload_that_turns_a_routes_cache_off_stops_caching_its_responses() {
    let mut proxy = Proxy::start(&route("cached", CACHE_ON));
    proxy.wait_until_stored("/cached", "before the reload");

    proxy.reload(1, &route("cached", CACHE_OFF));
    proxy.assert_reaches_backend(
        "/cached",
        "after the reload that turned the cache off, first",
    );
    proxy.assert_reaches_backend(
        "/cached",
        "after the reload that turned the cache off, second",
    );

    // The response stored before is still in the cache: a reload does not
    // empty it, so it is served again once the route's cache is back on.
    proxy.reload(2, &route("cached", CACHE_ON));
    proxy.assert_served_from_cache("/cached", "after the reload that turned the cache on again");
}

#[test]
fn a_route_added_by_a_reload_has_its_cache_settings() {
    let mut proxy = Proxy::start(&route("other", ""));
    assert_eq!(proxy.get("/cached").0, 404, "no route yet");

    proxy.reload(
        1,
        &format!("{}\n{}", route("other", ""), route("cached", CACHE_ON)),
    );
    proxy.wait_until_stored("/cached", "the route added by the reload");
}
