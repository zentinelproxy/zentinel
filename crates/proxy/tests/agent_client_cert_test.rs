//! Agents are told which client certificate the listener verified.
//!
//! On a listener with `client-auth`, the TLS handshake checks the client's
//! certificate against the listener's `ca-file`. The chain it accepted is
//! sent to agents in `RequestMetadata::client_cert_chain`, base64 DER, leaf
//! first. It comes from the connection: a listener without `client-auth`
//! sends none, and a client cannot supply one in a request header.
//!
//! This runs the real binary with three listeners (mTLS, TLS, plain HTTP)
//! and an in-test v2 agent that records the chain of every request.

#![cfg(unix)]

use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use zentinel_agent_protocol::v2::server::AgentHandlerV2;
use zentinel_agent_protocol::v2::uds_server::UdsAgentServerV2;
use zentinel_agent_protocol::v2::AgentCapabilities;
use zentinel_agent_protocol::{AgentResponse, EventType, RequestHeadersEvent};

mod support;
use support::{listen_local, start_proxy, ProxyProcess};

/// What the agent saw for one request: its path and its client cert chain.
type Log = Arc<Mutex<Vec<(String, Option<Vec<String>>)>>>;

struct Recorder {
    seen: Log,
}

#[async_trait::async_trait]
impl AgentHandlerV2 for Recorder {
    fn capabilities(&self) -> AgentCapabilities {
        AgentCapabilities::new("recorder", "Recorder", "1.0.0")
            .with_event(EventType::RequestHeaders)
    }

    async fn on_request_headers(&self, event: RequestHeadersEvent) -> AgentResponse {
        self.seen
            .lock()
            .unwrap()
            .push((event.uri.clone(), event.metadata.client_cert_chain.clone()));
        AgentResponse::default_allow()
    }
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/tls")
}

fn certs(name: &str) -> Vec<CertificateDer<'static>> {
    let file = File::open(fixtures().join(name)).unwrap();
    rustls_pemfile::certs(&mut BufReader::new(file))
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}

fn key(name: &str) -> PrivateKeyDer<'static> {
    let file = File::open(fixtures().join(name)).unwrap();
    rustls_pemfile::private_key(&mut BufReader::new(file))
        .unwrap()
        .unwrap()
}

/// A TLS client that trusts the test CA and, if `with_cert`, presents the
/// test client certificate.
fn tls_client(with_cert: bool) -> rustls::ClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    for cert in certs("ca.crt") {
        roots.add(cert).unwrap();
    }
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    if with_cert {
        builder
            .with_client_auth_cert(certs("client.crt"), key("client.key"))
            .unwrap()
    } else {
        builder.with_no_client_auth()
    }
}

/// The status of `GET path` with `headers`, over TLS when `tls` is given.
fn get(port: u16, path: &str, headers: &str, tls: Option<rustls::ClientConfig>) -> u16 {
    let mut tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{headers}Connection: close\r\n\r\n");
    let mut raw = Vec::new();
    match tls {
        Some(config) => {
            let mut conn =
                rustls::ClientConnection::new(Arc::new(config), "localhost".try_into().unwrap())
                    .unwrap();
            let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
            stream.write_all(request.as_bytes()).unwrap();
            // The proxy may close without a close_notify; what was read counts.
            let _ = stream.read_to_end(&mut raw);
        }
        None => {
            tcp.write_all(request.as_bytes()).unwrap();
            let _ = tcp.read_to_end(&mut raw);
        }
    }
    let head = String::from_utf8_lossy(&raw);
    head.split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or_else(|| panic!("no status line in {head:?}"))
}

struct Setup {
    mtls: u16,
    tls: u16,
    plain: u16,
    seen: Log,
    _proxy: ProxyProcess,
    _rt: tokio::runtime::Runtime,
    _dir: tempfile::TempDir,
}

fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("recorder.sock");
    let seen: Log = Arc::new(Mutex::new(Vec::new()));
    let rt = tokio::runtime::Runtime::new().unwrap();
    let server = UdsAgentServerV2::new(
        "recorder",
        socket.clone(),
        Box::new(Recorder { seen: seen.clone() }),
    );
    rt.spawn(async move {
        let _ = server.run().await;
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "the agent never listened");
        std::thread::sleep(Duration::from_millis(50));
    }

    let (backend_listener, backend) = listen_local();
    std::thread::spawn(move || {
        for stream in backend_listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            });
        }
    });

    let fx = fixtures();
    let config = |ports: &[u16]| {
        format!(
            r#"
system {{ worker-threads 2 }}
listeners {{
    listener "mtls" {{
        address "127.0.0.1:{mtls}"
        protocol "https"
        tls {{
            cert-file "{cert}"
            key-file "{key}"
            ca-file "{ca}"
            client-auth #true
        }}
    }}
    listener "tls" {{
        address "127.0.0.1:{tls}"
        protocol "https"
        tls {{
            cert-file "{cert}"
            key-file "{key}"
        }}
    }}
    listener "plain" {{
        address "127.0.0.1:{plain}"
        protocol "http"
    }}
}}
upstreams {{
    upstream "backend" {{
        target "127.0.0.1:{backend}"
    }}
}}
agents {{
    agent "recorder" type="custom" {{
        unix-socket "{socket}"
        events "request_headers"
        timeout-ms 2000
        failure-mode "closed"
    }}
}}
filters {{
    filter "recorder" {{
        type "agent"
        agent "recorder"
        failure-mode "closed"
    }}
}}
routes {{
    route "all" {{
        matches {{ path-prefix "/" }}
        upstream "backend"
        filters "recorder"
    }}
}}
observability {{
    metrics {{ enabled #false }}
}}
"#,
            mtls = ports[0],
            tls = ports[1],
            plain = ports[2],
            cert = fx.join("server-default.crt").display(),
            key = fx.join("server-default.key").display(),
            ca = fx.join("ca.crt").display(),
            socket = socket.display(),
        )
    };
    let (proxy, ports) = start_proxy(dir.path(), 3, config);
    // The agent fails closed, so a 200 means it was consulted.
    let deadline = Instant::now() + Duration::from_secs(15);
    while get(ports[2], "/probe", "", None) != 200 {
        assert!(Instant::now() < deadline, "the agent was never consulted");
        std::thread::sleep(Duration::from_millis(200));
    }
    Setup {
        mtls: ports[0],
        tls: ports[1],
        plain: ports[2],
        seen,
        _proxy: proxy,
        _rt: rt,
        _dir: dir,
    }
}

/// The chain the agent saw for the request to `path`.
fn chain_for(seen: &Log, path: &str) -> Option<Vec<String>> {
    let seen = seen.lock().unwrap();
    let matching: Vec<_> = seen.iter().filter(|(uri, _)| uri == path).collect();
    assert_eq!(matching.len(), 1, "one event for {path}: {seen:?}");
    matching[0].1.clone()
}

#[test]
fn agents_get_the_client_certificate_only_from_a_verifying_listener() {
    let setup = setup();
    let leaf = STANDARD.encode(certs("client.crt")[0].as_ref());

    // mTLS: the chain the handshake verified, leaf first.
    assert_eq!(get(setup.mtls, "/mtls", "", Some(tls_client(true))), 200);
    let chain = chain_for(&setup.seen, "/mtls").expect("a verified chain");
    assert_eq!(
        chain.first(),
        Some(&leaf),
        "the leaf is the client's certificate"
    );

    // A listener without client-auth does not ask for a certificate, and sends
    // none.
    assert_eq!(get(setup.tls, "/tls", "", Some(tls_client(true))), 200);
    assert_eq!(chain_for(&setup.seen, "/tls"), None);

    // Nothing in a request header becomes a verified chain.
    let forged = format!(
        "X-Forwarded-Client-Cert: {leaf}\r\nX-Client-Cert: {leaf}\r\nSsl-Client-Cert: {leaf}\r\n"
    );
    assert_eq!(get(setup.plain, "/plain", &forged, None), 200);
    assert_eq!(chain_for(&setup.seen, "/plain"), None);
    assert_eq!(
        get(setup.tls, "/tls-forged", &forged, Some(tls_client(false))),
        200
    );
    assert_eq!(chain_for(&setup.seen, "/tls-forged"), None);
}
