//! What a tool call on a route that fronts several MCP servers tells the
//! circuit breaker of the target it was sent to.
//!
//! A tool call on such a route is proxied to the upstream its prefix names.
//! Its result is reported under the target the upstream's pool selected, as
//! written in the upstream (`host:port` for a hostname): that is the key of
//! the target's circuit breaker. The call used to record no target, so only an
//! error of the upstream after the connection was established was reported,
//! under the address the peer connected to. For a target written as an
//! address that counted failures and never a success, and neither a response
//! with a `5xx` status nor a failure to connect; for a target written as a
//! hostname it counted nothing, so the breaker never opened.
//!
//! Each test runs the real binary in front of two MCP server stubs. One of
//! them can be told how to answer a tool call, and counts the tool calls it
//! receives. The client reuses the session token the first call returned, so
//! that every later call is proxied straight to the stub, with no
//! `initialize` round trip of the gateway's own before it.
//!
//! `localhost` resolves to `::1` first on many systems, so the stub listens
//! on both loopback addresses (on the same port): which of them the proxy
//! dials does not change what is counted. The tests of a hostname's next
//! address close the `::1` listener, and are skipped where `localhost` does
//! not resolve to `::1` first.

#![cfg(unix)]

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod support;
use support::{listen_local, start_proxy, unused_ports, ProxyProcess};

const BREAKER_OPENED_LOG: &str = "Circuit breaker opened";
const BREAKER_CLOSED_LOG: &str = "Circuit breaker closed";
/// Logged for each failure of a target an error of the upstream causes.
const FAILURE_REPORTED_LOG: &str = "Connection failure reported for target";
/// Logged when a connection to the peer fails and the request is not retried.
const CONNECT_FAILED_LOG: &str = "Failed to connect to upstream peer";
const BACKEND_FAILURE_BODY: &str = "backend-failed";
/// Consecutive failures that open the breaker in these tests.
const FAILURE_THRESHOLD: usize = 3;
/// Tool calls sent once the breaker has opened.
const CALLS_AFTER_OPEN: usize = 4;
const SESSION_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

/// How the stub answers a tool call.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Answer {
    /// `200` with a result.
    Result,
    /// `500`.
    ServerError,
    /// Read the request and close the connection without answering.
    DropConnection,
}

/// An MCP server stub. It answers `initialize` with a session whatever the
/// `Answer` is, and counts the tool calls it receives.
struct Stub {
    port: u16,
    answer: Arc<Mutex<Answer>>,
    tool_calls: Arc<AtomicUsize>,
    /// Set to make the `127.0.0.1` listener stop and close.
    close_v4: Arc<AtomicBool>,
    /// Set to make the `[::1]` listener stop and close.
    close_v6: Arc<AtomicBool>,
    has_v6: bool,
}

impl Stub {
    fn tool_calls(&self) -> usize {
        self.tool_calls.load(Ordering::SeqCst)
    }

    fn answer_with(&self, answer: Answer) {
        *self.answer.lock().unwrap() = answer;
    }

    /// Stop listening on `[::1]`, leaving `127.0.0.1`. Returns once a
    /// connection to `[::1]` is refused. The port stays the stub's: the
    /// `127.0.0.1` listener holds it.
    fn close_ipv6(&self) {
        if self.has_v6 {
            close_listener(&self.close_v6, "::1", self.port);
        }
    }

    /// Stop listening on both loopback addresses: connections to the port are
    /// refused. For a stub made with [`spawn_stub_to_close`].
    fn close(&self) {
        close_listener(&self.close_v4, "127.0.0.1", self.port);
        self.close_ipv6();
    }
}

/// Make the accept loop of the listener on `host` return, and wait until a
/// connection to it is refused.
fn close_listener(closed: &AtomicBool, host: &str, port: u16) {
    closed.store(true, Ordering::SeqCst);
    // The accept loop notices the flag on its next connection.
    let _ = TcpStream::connect((host, port));
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect((host, port)).is_ok() {
        assert!(
            Instant::now() < deadline,
            "the listener on {host}:{port} never closed"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A listener on `127.0.0.1` and, where the host has an IPv6 loopback, one on
/// `[::1]` with the same port. The listeners are held from the start, so the
/// port is the stub's.
///
/// With `released_later`, the port is one of the range [`unused_ports`] hands
/// out instead of one the system picks, for a stub that [`Stub::close`]s its
/// listeners. A port the system picked and that was released could be given
/// to the server of a parallel test, which would then answer where the proxy
/// must find a refused connection. Nothing but `unused_ports` hands out a port
/// of its range, and it does not hand one out twice in a test binary.
fn bind_loopback(released_later: bool) -> (TcpListener, Option<TcpListener>) {
    for _ in 0..100 {
        let (v4, port) = if released_later {
            let port = unused_ports(1)[0];
            match TcpListener::bind(("127.0.0.1", port)) {
                Ok(v4) => (v4, port),
                // Taken since it was found free: try another port.
                Err(_) => continue,
            }
        } else {
            listen_local()
        };
        match TcpListener::bind(("::1", port)) {
            Ok(v6) => return (v4, Some(v6)),
            // Taken on `::1`: try another port.
            Err(e) if e.kind() == ErrorKind::AddrInUse => continue,
            // No IPv6 loopback: `localhost` cannot resolve to `::1` either.
            Err(e) => {
                eprintln!("note: no listener on [::1]:{port} ({e}); the stub is IPv4 only");
                return (v4, None);
            }
        }
    }
    panic!("no port is free on both loopback addresses");
}

fn spawn_stub(answer: Answer) -> Stub {
    spawn_stub_on(answer, false)
}

/// A stub for a test that closes it: see [`bind_loopback`].
fn spawn_stub_to_close(answer: Answer) -> Stub {
    spawn_stub_on(answer, true)
}

fn spawn_stub_on(answer: Answer, released_later: bool) -> Stub {
    let (v4, v6) = bind_loopback(released_later);
    let port = v4.local_addr().unwrap().port();
    let answer = Arc::new(Mutex::new(answer));
    let tool_calls = Arc::new(AtomicUsize::new(0));
    let close_v4 = Arc::new(AtomicBool::new(false));
    let close_v6 = Arc::new(AtomicBool::new(false));
    let has_v6 = v6.is_some();
    for (listener, closed) in [(Some(v4), close_v4.clone()), (v6, close_v6.clone())] {
        let Some(listener) = listener else { continue };
        let answer = answer.clone();
        let tool_calls = tool_calls.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                if closed.load(Ordering::SeqCst) {
                    // Dropping the listener closes the port.
                    return;
                }
                let Ok(stream) = stream else { continue };
                let answer = answer.clone();
                let tool_calls = tool_calls.clone();
                std::thread::spawn(move || serve(stream, &answer, &tool_calls));
            }
        });
    }
    Stub {
        port,
        answer,
        tool_calls,
        close_v4,
        close_v6,
        has_v6,
    }
}

/// Serve one request, then close the connection.
fn serve(mut stream: TcpStream, answer: &Mutex<Answer>, tool_calls: &AtomicUsize) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    if reader.read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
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
    let request: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    let id = request
        .get("id")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let is_tool_call = request.get("method").and_then(|m| m.as_str()) == Some("tools/call");

    let answer = if is_tool_call {
        tool_calls.fetch_add(1, Ordering::SeqCst);
        *answer.lock().unwrap()
    } else {
        Answer::Result
    };
    let reply = if is_tool_call {
        serde_json::json!({"jsonrpc":"2.0","id":id,"result":{
            "content":[{"type":"text","text":"ok"}]}})
    } else {
        serde_json::json!({"jsonrpc":"2.0","id":id,"result":{
            "protocolVersion":"2026-07-28","capabilities":{"tools":{}},
            "serverInfo":{"name":"stub","version":"1"}}})
    }
    .to_string();
    match answer {
        Answer::Result => {
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                 Mcp-Session-Id: stub-session\r\nConnection: close\r\n\
                 Content-Length: {}\r\n\r\n{reply}",
                reply.len()
            );
        }
        Answer::ServerError => {
            let _ = write!(
                stream,
                "HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\n\
                 Content-Length: {}\r\n\r\n{BACKEND_FAILURE_BODY}",
                BACKEND_FAILURE_BODY.len()
            );
        }
        Answer::DropConnection => {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}

/// What a client got back for a tool call.
struct Reply {
    /// `0` when no answer could be read.
    status: u16,
    /// The session token the gateway issued, if the answer carried one.
    token: Option<String>,
}

struct Proxy {
    process: ProxyProcess,
    port: u16,
    access_log: PathBuf,
    /// Tool calls sent so far: each makes one access log entry.
    sent: usize,
    /// The session token the first answered call returned.
    token: Option<String>,
    _dir: tempfile::TempDir,
}

/// A target of an upstream, as written in the configuration.
#[derive(Clone, Copy)]
enum Target {
    /// `127.0.0.1:<port>`.
    Address,
    /// `localhost:<port>`.
    Hostname,
}

impl Target {
    fn written(self, port: u16) -> String {
        match self {
            Target::Address => format!("127.0.0.1:{port}"),
            Target::Hostname => format!("localhost:{port}"),
        }
    }
}

impl Proxy {
    /// A proxy whose route fronts `a` (the upstream `mcp-a`, at `target`, with
    /// a circuit breaker that opens after [`FAILURE_THRESHOLD`] failures and
    /// is tried again after `timeout_seconds`) and `b`.
    fn start(a: &Stub, target: Target, b: &Stub, timeout_seconds: u64) -> Proxy {
        Proxy::start_with(a, target, b, timeout_seconds, "")
    }

    /// As [`start`](Self::start), with `route_extra` added to the route.
    fn start_with(
        a: &Stub,
        target: Target,
        b: &Stub,
        timeout_seconds: u64,
        route_extra: &str,
    ) -> Proxy {
        let dir = tempfile::tempdir().unwrap();
        let access_log = dir.path().join("access.log");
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
    upstream "mcp-a" {{
        target "{target_a}"
        circuit-breaker {{
            failure-threshold {FAILURE_THRESHOLD}
            success-threshold 1
            timeout-seconds {timeout_seconds}
        }}
    }}
    upstream "mcp-b" {{
        target "127.0.0.1:{port_b}"
    }}
}}
routes {{
    route "mcp" {{
        matches {{ path "/mcp" }}
        upstream "mcp-a"
        {route_extra}
        mcp {{
            require-validated-version #false
            session-key "{SESSION_KEY}"
            upstreams {{
                upstream "mcp-a" prefix="a" path="/mcp"
                upstream "mcp-b" prefix="b" path="/mcp"
            }}
        }}
    }}
}}
observability {{
    metrics {{ enabled #false }}
    logging {{
        access-log {{
            enabled #true
            file "{access}"
            format "json"
            buffer-size 1
        }}
    }}
}}
"#,
                target_a = target.written(a.port),
                port_b = b.port,
                access = access_log.display(),
            )
        };
        let (process, ports) = start_proxy(dir.path(), 1, config);
        Proxy {
            process,
            port: ports[0],
            access_log,
            sent: 0,
            token: None,
            _dir: dir,
        }
    }

    fn log(&self) -> String {
        self.process.output()
    }

    fn access_log_lines(&self) -> Vec<String> {
        std::fs::read_to_string(&self.access_log)
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// The first tool call, which carries no session: the gateway opens the
    /// upstream's session itself, then proxies the call. The token the answer
    /// carries is sent with every later call.
    fn open_session(&mut self, stub: &Stub) {
        stub.answer_with(Answer::Result);
        let reply = self.send_tool_call("a.work", None);
        assert_eq!(reply.status, 200, "the first call was not answered");
        self.token = Some(reply.token.expect("the first answer carries a session"));
    }

    /// One tool call for `a`, sent with the session token.
    fn call(&mut self) -> Reply {
        let token = self.token.clone();
        self.send_tool_call("a.work", token.as_deref())
    }

    /// Send a `tools/call` for `tool` and wait until the proxy has logged it.
    /// The result of a call is reported by then, except an error of the
    /// upstream after the connection was established, which a task the proxy
    /// spawns reports and which can land a moment later: see
    /// [`wait_for_failure_reports`](Self::wait_for_failure_reports).
    fn send_tool_call(&mut self, tool: &str, token: Option<&str>) -> Reply {
        let body = serde_json::json!({
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": {"name": tool, "arguments": {"q": "x"}}
        })
        .to_string();
        let session = token
            .map(|t| format!("Mcp-Session-Id: {t}\r\n"))
            .unwrap_or_default();
        let request = format!(
            "POST /mcp HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\
             Content-Type: application/json\r\n\
             Accept: application/json, text/event-stream\r\n\
             MCP-Protocol-Version: 2026-07-28\r\n{session}\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).unwrap_or_else(|e| {
            panic!(
                "cannot connect to the proxy on port {}: {e} (exit status: {:?}); log:\n{}",
                self.port,
                self.process.child().try_wait(),
                self.log()
            )
        });
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        // One write, so the head is not sent in pieces. It can still fail when
        // the proxy has already answered and closed (on Linux the client then
        // sees a reset); the answer is read anyway, and what reached the stub
        // is what the tests check.
        let _ = stream.write_all(request.as_bytes());
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw);
        let raw = String::from_utf8_lossy(&raw).into_owned();
        let status = raw
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let token = raw
            .split("\r\n\r\n")
            .next()
            .unwrap_or("")
            .lines()
            .find_map(|l| {
                let (name, value) = l.split_once(':')?;
                name.eq_ignore_ascii_case("mcp-session-id")
                    .then(|| value.trim().to_string())
            });

        self.sent += 1;
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.access_log_lines().len() < self.sent {
            assert!(
                Instant::now() < deadline,
                "call {} was never logged; log:\n{}",
                self.sent,
                self.log()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        Reply { status, token }
    }

    /// Wait until a line of the log has both `needle` and `also`.
    fn wait_for_log(&self, needle: &str, also: &str, within: Duration) -> bool {
        let deadline = Instant::now() + within;
        loop {
            if log_says(&self.log(), needle, also) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Lines of the log with `needle`.
    fn count_log_lines(&self, needle: &str) -> usize {
        self.log()
            .lines()
            .filter(|line| line.contains(needle))
            .count()
    }

    /// Wait until the proxy has reported `count` failures of `target`, which
    /// it logs for an error of the upstream after the connection was
    /// established, or until the breaker named `breaker` has opened (a call
    /// it refuses is reported by nobody). Such a report is made by a task the
    /// proxy spawns, so a test that needs the failures counted in the order of
    /// its calls waits for it.
    fn wait_for_failure_reports(&self, target: &str, count: usize, breaker: &str) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let log = self.log();
            let reported = log
                .lines()
                .filter(|line| line.contains(FAILURE_REPORTED_LOG) && line.contains(target))
                .count();
            if reported >= count || log_says(&log, BREAKER_OPENED_LOG, breaker) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "{count} failures of `{target}` were never reported; log:\n{log}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// Whether a line of `log` says `needle` and names the breaker `breaker`.
fn log_says(log: &str, needle: &str, breaker: &str) -> bool {
    log.lines()
        .any(|line| line.contains(needle) && line.contains(breaker))
}

/// A breaker is named `<upstream>/<target>`.
fn breaker_name(target: Target, stub: &Stub) -> String {
    format!("mcp-a/{}", target.written(stub.port))
}

/// Tool calls that fail in the same way open the target's breaker, and once it
/// is open the proxy refuses the next ones without contacting the stub.
fn assert_failures_open_the_breaker(target: Target, failure: Answer) {
    let a = spawn_stub(Answer::Result);
    let b = spawn_stub(Answer::Result);
    let mut proxy = Proxy::start(&a, target, &b, 300);
    proxy.open_session(&a);
    let breaker = breaker_name(target, &a);

    a.answer_with(failure);
    for n in 1..=FAILURE_THRESHOLD {
        let reply = proxy.call();
        // `0`: the connection was reset before an answer could be read.
        assert!(
            reply.status == 0 || reply.status >= 500,
            "call {n} answered {}",
            reply.status
        );
    }
    assert!(
        proxy.wait_for_log(BREAKER_OPENED_LOG, &breaker, Duration::from_secs(10)),
        "the breaker `{breaker}` did not open after {FAILURE_THRESHOLD} failed tool calls \
         (the stub received {}); log:\n{}",
        a.tool_calls(),
        proxy.log()
    );

    let received = a.tool_calls();
    for n in 1..=CALLS_AFTER_OPEN {
        let reply = proxy.call();
        assert!(
            reply.status == 0 || reply.status >= 500,
            "call {n} after the breaker opened answered {}",
            reply.status
        );
    }
    assert_eq!(
        a.tool_calls(),
        received,
        "tool calls reached `{}` after its breaker opened; log:\n{}",
        target.written(a.port),
        proxy.log()
    );
}

/// A success between failures starts the count again: two failures, a
/// success, then two more never reach the threshold of three. Returns the
/// proxy and the stub, for what the caller checks beyond that.
fn run_a_success_between_failures(target: Target, failure: Answer) -> (Proxy, Stub) {
    let a = spawn_stub(Answer::Result);
    let b = spawn_stub(Answer::Result);
    let mut proxy = Proxy::start(&a, target, &b, 300);
    proxy.open_session(&a);
    let written = target.written(a.port);
    let breaker = breaker_name(target, &a);

    let sequence = [
        failure,
        failure,
        Answer::Result,
        failure,
        failure,
        Answer::Result,
    ];
    let before = a.tool_calls();
    let mut statuses = Vec::new();
    let mut reported = 0;
    for answer in sequence {
        a.answer_with(answer);
        statuses.push(proxy.call().status);
        if answer == Answer::DropConnection {
            // Reported by a task the proxy spawns, which could land after the
            // success that follows: wait, so the failures are counted in the
            // order they happened.
            reported += 1;
            proxy.wait_for_failure_reports(&written, reported, &breaker);
        }
    }
    assert!(
        !log_says(&proxy.log(), BREAKER_OPENED_LOG, &breaker),
        "the breaker `{breaker}` opened though no {FAILURE_THRESHOLD} calls in a row failed; \
         log:\n{}",
        proxy.log()
    );
    assert_eq!(
        a.tool_calls() - before,
        sequence.len(),
        "a tool call was refused by the proxy; log:\n{}",
        proxy.log()
    );
    for (n, (answer, status)) in sequence.iter().zip(&statuses).enumerate() {
        if *answer == Answer::Result {
            assert_eq!(*status, 200, "call {} was not answered", n + 1);
        }
    }
    (proxy, a)
}

/// A dropped connection after the connection was established was already
/// counted for a target written as an address; a hostname's was reported
/// under the address it resolved to, which names no breaker.
#[test]
fn dropped_connections_open_the_breaker_of_a_hostname_target() {
    assert_failures_open_the_breaker(Target::Hostname, Answer::DropConnection);
}

/// A `5xx` answer is a failure of the target, as it is on any other route.
#[test]
fn server_errors_open_the_breaker_of_an_address_target() {
    assert_failures_open_the_breaker(Target::Address, Answer::ServerError);
}

/// A connection the stub refuses is a failure of the target too. It is not an
/// error of the upstream after the connection was established, and used to be
/// reported by nobody. Once the breaker is open the proxy no longer dials.
#[test]
fn refused_connections_open_the_breaker_of_an_address_target() {
    let a = spawn_stub_to_close(Answer::Result);
    let b = spawn_stub(Answer::Result);
    let mut proxy = Proxy::start(&a, Target::Address, &b, 300);
    proxy.open_session(&a);
    let breaker = breaker_name(Target::Address, &a);

    a.close();
    for n in 1..=FAILURE_THRESHOLD {
        let reply = proxy.call();
        assert!(
            reply.status == 0 || reply.status >= 500,
            "call {n} answered {}",
            reply.status
        );
    }
    assert!(
        proxy.wait_for_log(BREAKER_OPENED_LOG, &breaker, Duration::from_secs(10)),
        "the breaker `{breaker}` did not open after {FAILURE_THRESHOLD} refused connections; \
         log:\n{}",
        proxy.log()
    );
    let dialled = proxy.count_log_lines(CONNECT_FAILED_LOG);
    assert_eq!(dialled, FAILURE_THRESHOLD, "log:\n{}", proxy.log());

    for n in 1..=CALLS_AFTER_OPEN {
        let reply = proxy.call();
        assert!(
            reply.status == 0 || reply.status >= 500,
            "call {n} after the breaker opened answered {}",
            reply.status
        );
    }
    assert_eq!(
        proxy.count_log_lines(CONNECT_FAILED_LOG),
        dialled,
        "the proxy dialled `{}` after its breaker opened; log:\n{}",
        Target::Address.written(a.port),
        proxy.log()
    );
}

/// Failures that are not in a row are not counted together. The successes were
/// never reported, so the failures between them added up to the threshold.
#[test]
fn a_success_resets_the_failures_of_an_address_target() {
    run_a_success_between_failures(Target::Address, Answer::DropConnection);
}

/// A success of a hostname target is reported under the name, which keys its
/// breaker, and the access log names the address the call went to; it was
/// empty.
#[test]
fn a_success_resets_the_failures_of_a_hostname_target_and_the_access_log_names_its_address() {
    let (proxy, a) = run_a_success_between_failures(Target::Hostname, Answer::ServerError);

    let lines = proxy.access_log_lines();
    assert_eq!(lines.len(), proxy.sent, "{lines:?}");
    for line in &lines {
        let entry: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(entry["upstream"], "mcp-a", "{entry}");
        let addr = entry["upstream_addr"]
            .as_str()
            .unwrap_or_else(|| panic!("the entry names no upstream address: {entry}"));
        // The address `localhost` resolved to, not the name.
        let resolved: SocketAddr = addr
            .parse()
            .unwrap_or_else(|e| panic!("`{addr}` is not an address: {e}"));
        assert_eq!(resolved.port(), a.port, "{entry}");
        assert!(resolved.ip().is_loopback(), "{entry}");
    }
}

/// After the open period the next call is let through, and its success closes
/// the breaker (`success-threshold 1`). Unreported, it left the breaker
/// half-open.
#[test]
fn a_successful_call_after_the_open_period_closes_the_breaker() {
    let a = spawn_stub(Answer::Result);
    let b = spawn_stub(Answer::Result);
    let mut proxy = Proxy::start(&a, Target::Address, &b, 1);
    proxy.open_session(&a);
    let breaker = breaker_name(Target::Address, &a);

    a.answer_with(Answer::DropConnection);
    for _ in 0..FAILURE_THRESHOLD {
        proxy.call();
    }
    assert!(
        proxy.wait_for_log(BREAKER_OPENED_LOG, &breaker, Duration::from_secs(10)),
        "the breaker `{breaker}` did not open; log:\n{}",
        proxy.log()
    );

    // The stub is healthy again: calls are refused until the open period
    // (`timeout-seconds 1`) is over, and the first one after it is answered.
    a.answer_with(Answer::Result);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if proxy.call().status == 200 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "no call was let through after the open period; log:\n{}",
            proxy.log()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        proxy.wait_for_log(BREAKER_CLOSED_LOG, &breaker, Duration::from_secs(10)),
        "the breaker `{breaker}` did not close after a successful call; log:\n{}",
        proxy.log()
    );
}

/// The first tool call to `localhost:<port>` when the stub no longer listens on
/// `[::1]`, which `localhost` resolves to first. `route_extra` is added to the
/// route. `None`, with a note, where there is no such dead first address to
/// dial. Returns the answer, the stub (which had received one call, the one
/// that opened the session) and the proxy.
fn call_when_the_first_address_is_dead(route_extra: &str) -> Option<(Reply, Stub, Proxy)> {
    let a = spawn_stub(Answer::Result);
    let resolved: Vec<SocketAddr> = ("localhost", a.port)
        .to_socket_addrs()
        .map(Iterator::collect)
        .unwrap_or_default();
    if resolved.first().is_none_or(SocketAddr::is_ipv4) || !a.has_v6 {
        eprintln!(
            "note: localhost resolves to {resolved:?} here, and the stub listens on [::1]: \
             {}; the dead-first-address case is not exercised",
            a.has_v6
        );
        return None;
    }
    let b = spawn_stub(Answer::Result);
    let mut proxy = Proxy::start_with(&a, Target::Hostname, &b, 300, route_extra);
    proxy.open_session(&a);
    assert_eq!(a.tool_calls(), 1);

    a.close_ipv6();
    let reply = proxy.call();
    Some((reply, a, proxy))
}

/// A hostname with several addresses is retried on the next one when the first
/// refuses the connection.
#[test]
fn a_tool_call_is_retried_on_the_next_address_of_a_hostname() {
    let Some((reply, a, mut proxy)) = call_when_the_first_address_is_dead("") else {
        return;
    };
    assert_eq!(reply.status, 200, "log:\n{}", proxy.log());
    assert_eq!(a.tool_calls(), 2);
    assert!(
        proxy.wait_for_log(
            "retrying on another address of the target",
            "",
            Duration::from_secs(10)
        ),
        "log:\n{}",
        proxy.log()
    );
    // The next calls go to the address that answered.
    for n in 1..=2 {
        let reply = proxy.call();
        assert_eq!(reply.status, 200, "call {n}; log:\n{}", proxy.log());
    }
    assert_eq!(a.tool_calls(), 4);
}

/// Trying the next address of a hostname is another attempt at the request, so
/// a `max-attempts` of 1 leaves it out.
#[test]
fn another_address_of_a_hostname_counts_as_an_attempt_of_a_tool_call() {
    let Some((reply, a, proxy)) = call_when_the_first_address_is_dead(
        r#"retry-policy {
            max-attempts 1
            backoff "1ms"
            max-backoff "1ms"
        }"#,
    ) else {
        return;
    };
    assert_ne!(
        reply.status,
        200,
        "the call was sent to a second address although max-attempts is 1; log:\n{}",
        proxy.log()
    );
    assert_eq!(a.tool_calls(), 1, "log:\n{}", proxy.log());
    assert!(
        proxy.wait_for_log(
            "Not retrying on another address of the target",
            "",
            Duration::from_secs(10)
        ),
        "log:\n{}",
        proxy.log()
    );
}
