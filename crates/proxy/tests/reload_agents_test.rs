//! A reload that adds an agent or renames one keeps inspecting requests.
//!
//! The agent manager was built once at startup, so after a reload that added
//! an agent, or changed an agent's id, the route's filter named an agent the
//! manager did not have. Nothing was left to run, the request was allowed
//! (whatever the filter's `failure-mode`), and the log said the reload
//! succeeded. This runs the real binary with small blocking agents on Unix
//! sockets and checks over HTTP, before and after a SIGHUP, that a POST the
//! agent blocks is still blocked. Each agent blocks with a status of its own,
//! so the test can tell which agent answered, and that the reload took effect.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

use zentinel_agent_protocol::v2::server::AgentHandlerV2;
use zentinel_agent_protocol::v2::uds_server::UdsAgentServerV2;
use zentinel_agent_protocol::v2::AgentCapabilities;
use zentinel_agent_protocol::{AgentResponse, RequestHeadersEvent};

mod support;
use support::{listen_local, start_proxy, ProxyProcess};

/// The status the agent behind the first config blocks with.
const FIRST_AGENT_STATUS: u16 = 403;

/// The status of the agent a reload switches to (451, Unavailable For Legal
/// Reasons), so a response says which of the two agents it came from.
const SECOND_AGENT_STATUS: u16 = 451;

/// An agent that blocks every request carrying `x-block`, with `status`.
struct BlockingAgent {
    status: u16,
}

#[async_trait::async_trait]
impl AgentHandlerV2 for BlockingAgent {
    fn capabilities(&self) -> AgentCapabilities {
        AgentCapabilities::new("blocking-agent", "Blocking Agent", "0.1.0")
    }

    async fn on_request_headers(&self, event: RequestHeadersEvent) -> AgentResponse {
        if event.headers.contains_key("x-block") {
            AgentResponse::block(self.status, Some("blocked by agent".to_string()))
        } else {
            AgentResponse::default_allow()
        }
    }
}

/// Run a blocking agent that answers with `status` on `socket` from its own
/// thread and runtime.
fn spawn_agent(socket: &Path, status: u16) {
    let socket = socket.to_path_buf();
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                let _ =
                    UdsAgentServerV2::new("blocking", socket, Box::new(BlockingAgent { status }))
                        .run()
                        .await;
            });
    });
}

/// A backend answering 200 `ok` to every request.
fn backend(listener: TcpListener) -> u16 {
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                let mut content_length = 0usize;
                while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                    line.clear();
                }
                let mut body = vec![0u8; content_length];
                let _ = reader.read_exact(&mut body);
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                );
            });
        }
    });
    port
}

/// `POST /submit` with a body on `port`, with `x-block` if `block`: the status.
fn post(port: u16, block: bool) -> u16 {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let body = "field=value";
    let extra = if block { "X-Block: 1\r\n" } else { "" };
    write!(
        stream,
        "POST /submit HTTP/1.1\r\nHost: test\r\n{extra}Content-Type: \
         application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    response
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

struct Proxy(ProxyProcess);

impl Proxy {
    fn sighup(&mut self) {
        // SAFETY: plain kill(2) on our own child's pid.
        assert_eq!(
            unsafe { libc::kill(self.0.child().id() as libc::pid_t, libc::SIGHUP) },
            0
        );
    }
}

/// A config with the agent declared as `agent_id`, or with no agents, filters
/// or route filters at all when `agent_id` is `None`.
fn config(listen: u16, backend: u16, socket: &Path, agent_id: Option<&str>) -> String {
    let (agents, filters, route_filters) = match agent_id {
        Some(id) => (
            format!(
                r#"agents {{
    agent "{id}" {{
        type "custom"
        unix-socket path="{socket}"
        events "request_headers"
        timeout-ms 1000
        failure-mode "closed"
    }}
}}"#,
                socket = socket.display()
            ),
            format!(
                r#"filters {{
    filter "inspect" {{
        type "agent"
        agent "{id}"
        failure-mode "closed"
    }}
}}"#
            ),
            r#"filters "inspect""#.to_string(),
        ),
        None => (String::new(), String::new(), String::new()),
    };
    format!(
        r#"
system {{ worker-threads 1 }}
listeners {{
    listener "http" {{ address "127.0.0.1:{listen}"; protocol "http"; }}
}}
{agents}
{filters}
upstreams {{
    upstream "app" {{ target "127.0.0.1:{backend}"; }}
}}
routes {{
    route "health" {{
        priority "critical"
        matches {{ path "/health"; }}
        builtin-handler "health"
    }}
    route "app" {{
        matches {{ path-prefix "/"; }}
        upstream "app"
        {route_filters}
    }}
}}
observability {{
    metrics {{ enabled #false; }}
}}
"#
    )
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("timed out waiting for {what}");
}

/// Start the proxy with `config(listen)` in `dir`: the proxy and its port.
fn start(dir: &Path, config: impl Fn(u16) -> String) -> (Proxy, u16) {
    let (proxy, ports) = start_proxy(dir, 1, |ports| config(ports[0]));
    (Proxy(proxy), ports[0])
}

/// Rewrite the config and SIGHUP, then wait for `ready` to hold.
fn reload(proxy: &mut Proxy, path: &Path, new_config: &str, ready: impl FnMut() -> bool) {
    std::fs::write(path, new_config).unwrap();
    proxy.sighup();
    wait_for("the reloaded config", ready);
}

#[test]
fn reload_that_adds_an_agent_inspects_requests() {
    let backend = backend(listen_local().0);

    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("agent.sock");
    spawn_agent(&socket, FIRST_AGENT_STATUS);
    wait_for("the agent socket", || socket.exists());

    let (mut proxy, listen) = start(dir.path(), |listen| config(listen, backend, &socket, None));
    // Where the proxy's config was written, for the reload to rewrite.
    let path = dir.path().join("zentinel.kdl");

    // No agent yet: the request the agent would block goes through.
    assert_eq!(post(listen, true), 200);

    // The reload adds the agent, its filter and the route's `filters`. The
    // POST it blocks must now be blocked; an ordinary POST still goes through.
    reload(
        &mut proxy,
        &path,
        &config(listen, backend, &socket, Some("inspect-agent")),
        || post(listen, true) == FIRST_AGENT_STATUS,
    );
    assert_eq!(post(listen, false), 200);
}

#[test]
fn reload_that_renames_an_agent_keeps_inspecting_requests() {
    let backend = backend(listen_local().0);

    // Two agents, each blocking with a status of its own. The reload swaps the
    // config from one to the other, so a 451 can only come from the agent the
    // reload loaded: if the old agent kept answering, the POST would stay 403.
    let dir = tempfile::tempdir().unwrap();
    let first_socket = dir.path().join("first.sock");
    let second_socket = dir.path().join("second.sock");
    spawn_agent(&first_socket, FIRST_AGENT_STATUS);
    spawn_agent(&second_socket, SECOND_AGENT_STATUS);
    wait_for("the agent sockets", || {
        first_socket.exists() && second_socket.exists()
    });

    let (mut proxy, listen) = start(dir.path(), |listen| {
        config(listen, backend, &first_socket, Some("first"))
    });
    // Where the proxy's config was written, for the reload to rewrite.
    let path = dir.path().join("zentinel.kdl");

    wait_for("the first agent to answer", || {
        post(listen, true) == FIRST_AGENT_STATUS
    });

    // The agent, its filter and the route's reference all change id, and the
    // agent moves to the second socket. The route is rebuilt on reload, so it
    // now names an agent the manager had never loaded: it must be loaded, and
    // the POST blocked all along, with no request in between let through.
    std::fs::write(
        &path,
        config(listen, backend, &second_socket, Some("second")),
    )
    .unwrap();
    proxy.sighup();

    // No pause between the requests: the window is the time between the new
    // config becoming current and the agents it names being loaded, which a
    // slow poll steps over. Until the second agent answers, only the first
    // may; once it has, the first must never answer again.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut applied = false;
    while Instant::now() < deadline {
        let status = post(listen, true);
        if status == SECOND_AGENT_STATUS {
            applied = true;
            break;
        }
        assert_eq!(status, FIRST_AGENT_STATUS, "a blocked POST was let through");
    }
    assert!(
        applied,
        "the reload was not applied: the first agent still answers"
    );
    let settled = Instant::now() + Duration::from_secs(1);
    while Instant::now() < settled {
        assert_eq!(
            post(listen, true),
            SECOND_AGENT_STATUS,
            "the reloaded config stopped being served"
        );
    }
    assert_eq!(post(listen, false), 200);
}
