//! A reload applies the token limits of the inference routes.
//!
//! The `rate-limit`, `budget` and `cost-attribution` of an inference route
//! were registered once, at startup. A reload that added or changed one of
//! them changed nothing until a restart, and an inference route that a reload
//! added was never limited, whatever limits it listed. This runs the real
//! binary over HTTP and reloads it with SIGHUP.
//!
//! A prompt of 4000 characters is estimated at 1000 tokens (`chars`: four
//! characters a token), above the 500 tokens the limits below allow, and an
//! upstream response reports 600 tokens used, above the budget's 500.
//!
//! Nothing waits a fixed time: a reload is waited for through a route it adds
//! (answering means the new routes are live, and what the reload registers for
//! them is registered before they go live), and the budget, which records the
//! usage of a response when the request ends, is polled for against a
//! deadline.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

mod support;
use support::{listen_local, start_proxy, ProxyProcess};

/// How long to wait for a reload to be applied, or for a budget to be used up.
const DEADLINE: Duration = Duration::from_secs(30);

/// A `rate-limit` block that a prompt of 4000 characters exceeds.
const RATE_LIMIT: &str = "rate-limit { tokens-per-minute 600; burst-tokens 500; }";
/// A `budget` block that one response (600 tokens) uses up.
const BUDGET: &str = "budget { period \"daily\"; limit 500; }";

// ---------------------------------------------------------------------------
// Backend
// ---------------------------------------------------------------------------

/// An HTTP backend that answers every request `200`, with a header saying the
/// response used 600 tokens.
fn spawn_backend(listener: TcpListener) {
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            std::thread::spawn(move || serve(stream));
        }
    });
}

fn serve(mut stream: TcpStream) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut length = 0;
    let mut line = String::new();
    while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse().unwrap_or(0);
            }
        }
        line.clear();
    }
    let mut body = vec![0; length];
    let _ = reader.read_exact(&mut body);
    let _ = stream.write_all(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nx-ratelimit-used-tokens: 600\r\n\
          Connection: close\r\n\r\nok",
    );
}

// ---------------------------------------------------------------------------
// Proxy
// ---------------------------------------------------------------------------

struct Proxy {
    process: ProxyProcess,
    port: u16,
    backend_port: u16,
    // Held so the configuration file outlives the process.
    dir: tempfile::TempDir,
}

impl Proxy {
    /// Start the proxy on `routes`, with a backend of its own.
    fn start(routes: &str) -> Self {
        let (listener, backend_port) = listen_local();
        spawn_backend(listener);
        let dir = tempfile::tempdir().unwrap();
        let (process, ports) = start_proxy(dir.path(), 1, |ports| {
            config(ports[0], backend_port, 0, routes)
        });
        Proxy {
            process,
            port: ports[0],
            backend_port,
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
        while request(self.port, "GET", &ready, "").0 != 200 {
            assert!(
                Instant::now() < deadline,
                "the reload was never applied: {ready} does not answer"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// `POST path` through the proxy: the status and the body of the answer.
    fn post(&self, path: &str, body: &str) -> (u16, String) {
        request(self.port, "POST", path, body)
    }

    /// Send small requests to `path` until the budget refuses one.
    fn wait_until_the_budget_is_used_up(&self, path: &str, what: &str) {
        let deadline = Instant::now() + DEADLINE;
        loop {
            let (status, body) = self.post(path, &chat("hello"));
            if status == 429 {
                assert!(body.contains("Token budget exhausted"), "{what}: {body}");
                return;
            }
            assert_eq!(status, 200, "{what}: {body}");
            assert!(
                Instant::now() < deadline,
                "{what}: the budget of {path} was never used up"
            );
        }
    }

    /// A small request to `path` is refused by the budget.
    fn assert_budget_used_up(&self, path: &str, what: &str) {
        let (status, body) = self.post(path, &chat("hello"));
        assert_eq!(status, 429, "{what}: {body}");
        assert!(body.contains("Token budget exhausted"), "{what}: {body}");
    }

    /// How many times the proxy has logged `message`.
    fn logged(&self, message: &str) -> usize {
        self.process.output().matches(message).count()
    }

    /// The proxy has logged the registration of a budget tracker `trackers`
    /// times, of a cost calculator `calculators` times, and of an inference
    /// route `routes` times, since it started.
    fn assert_registered(&self, trackers: usize, calculators: usize, routes: usize, when: &str) {
        let logged = (
            self.logged("Registered token budget tracker"),
            self.logged("Registered cost calculator"),
            self.logged("Registered inference route"),
        );
        assert_eq!(
            logged,
            (trackers, calculators, routes),
            "{when}: registrations logged (budget trackers, cost calculators, routes)"
        );
    }
}

/// `method path` with a JSON `body` on `port`: the status and the body of the
/// answer. The proxy may answer and close before the request is all sent.
fn request(port: u16, method: &str, path: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: llm.example\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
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

/// A chat request whose one message says `content`.
fn chat(content: &str) -> String {
    serde_json::json!({
        "model": "m1",
        "messages": [{ "role": "user", "content": content }],
    })
    .to_string()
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

/// The route `id` on the path prefix `/<id>`, without an `inference` block.
fn plain_route(id: &str) -> String {
    format!(
        r#"route "{id}" {{
        matches {{ path-prefix "/{id}"; }}
        upstream "backend"
    }}"#
    )
}

/// The inference route `id` on the path prefix `/<id>`, with `settings` in
/// its `inference` block (`rate-limit`, `budget`, `cost-attribution`).
fn inference_route(id: &str, settings: &str) -> String {
    format!(
        r#"route "{id}" {{
        matches {{ path-prefix "/{id}"; }}
        upstream "backend"
        inference {{
            provider "openai"
            {settings}
        }}
    }}"#
    )
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn a_reload_applies_a_rate_limit_added_to_an_inference_route() {
    let mut proxy = Proxy::start(&inference_route("chat", ""));
    let big = chat(&"a".repeat(4000));
    assert_eq!(
        proxy.post("/chat", &big).0,
        200,
        "before the reload the route has no limit"
    );

    proxy.reload(1, &inference_route("chat", RATE_LIMIT));
    let (status, body) = proxy.post("/chat", &big);
    assert_eq!(status, 429, "after the reload that added the rate limit");
    assert!(body.contains("Token rate limit exceeded"), "{body}");
    assert_eq!(
        proxy.post("/chat", &chat("hello")).0,
        200,
        "a small prompt is within the limit"
    );

    // And a reload that takes it out again.
    proxy.reload(2, &inference_route("chat", ""));
    assert_eq!(
        proxy.post("/chat", &big).0,
        200,
        "after the reload that removed the rate limit"
    );
}

#[test]
fn an_inference_route_added_by_a_reload_has_its_token_limits() {
    let mut proxy = Proxy::start(&plain_route("other"));
    let big = chat(&"a".repeat(4000));
    assert_eq!(proxy.post("/metered", &big).0, 404, "no route yet");

    proxy.reload(
        1,
        &format!(
            "{}\n{}",
            plain_route("other"),
            inference_route("metered", BUDGET)
        ),
    );
    let (status, body) = proxy.post("/metered", &big);
    assert_eq!(status, 429, "the route added by the reload");
    assert!(body.contains("Token budget exhausted"), "{body}");
    assert_eq!(
        proxy.post("/metered", &chat("hello")).0,
        200,
        "a small prompt is within the budget"
    );
}

/// What a reload does not change keeps its state, and is not registered
/// again: the usage a budget has recorded is not given back because another
/// part of the route changed, or because nothing did, and the route logs its
/// `Registered ...` lines for what a reload creates, as startup does. A route
/// the reload replaces logs the parts it builds anew (the cost calculator it
/// adds, the route) and not the budget tracker it keeps, and one it leaves as
/// it is logs nothing.
#[test]
fn a_reload_that_leaves_a_budget_as_it_is_keeps_its_usage_and_does_not_register_it_again() {
    let budgeted = |cost: &str| inference_route("metered", &format!("{BUDGET}\n{cost}"));
    let mut proxy = Proxy::start(&budgeted(""));
    proxy.wait_until_the_budget_is_used_up("/metered", "before the reload");
    proxy.assert_registered(1, 0, 1, "at startup");

    // The reload changes the cost attribution of the route, not its budget.
    let priced = budgeted("cost-attribution { enabled #true; }");
    proxy.reload(1, &priced);
    proxy.assert_budget_used_up(
        "/metered",
        "after the reload that added the cost attribution",
    );
    proxy.assert_registered(1, 1, 2, "after the reload that added the cost attribution");

    // The reload changes nothing of the route.
    proxy.reload(2, &priced);
    proxy.assert_budget_used_up("/metered", "after the reload that left the route as it is");
    proxy.assert_registered(1, 1, 2, "after the reload that left the route as it is");
}
