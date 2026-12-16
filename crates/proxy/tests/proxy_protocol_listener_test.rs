//! Listeners with `proxy-protocol`, end to end against the real binary.
//!
//! A load balancer in front sends a PROXY protocol header before the client's
//! bytes: before the TLS handshake on an `https` listener, before the request
//! on an `http` one. The proxy reads it and takes its source address as the
//! client, which the upstream sees in `X-Forwarded-For` (every client here is
//! `127.0.0.1`, which no listener trusts, so the header is the connection's
//! client address alone). A connection without the header a listener
//! requires is closed without an answer.

#![cfg(unix)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv6Addr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod support;
use support::{listen_local, start_proxy, ProxyProcess};

/// `X-Forwarded-For` of each request the backend received, by path.
type Seen = Arc<Mutex<HashMap<String, String>>>;

fn spawn_backend(listener: TcpListener, seen: Seen) {
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let seen = seen.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request_line = String::new();
                let _ = reader.read_line(&mut request_line);
                let path = request_line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_string();
                let mut forwarded_for = String::new();
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok() && line != "\r\n" && !line.is_empty() {
                    if let Some((name, value)) = line.split_once(':') {
                        if name.trim().eq_ignore_ascii_case("x-forwarded-for") {
                            forwarded_for = value.trim().to_string();
                        }
                    }
                    line.clear();
                }
                seen.lock().unwrap().insert(path, forwarded_for);
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n"
                );
            });
        }
    });
}

struct Proxy {
    /// `http`, `proxy-protocol "v1"`.
    plain_v1: u16,
    /// `https`, `proxy-protocol "v2"`.
    tls_v2: u16,
    /// `http`, `proxy-protocol "optional"`.
    plain_optional: u16,
    /// `https`, `proxy-protocol "required"`.
    tls_required: u16,
    seen: Seen,
    _child: ProxyProcess,
    _dir: tempfile::TempDir,
}

fn run_proxy() -> Proxy {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/tls");
    let dir = tempfile::tempdir().unwrap();
    let seen = Seen::default();
    let (backend, backend_port) = listen_local();
    spawn_backend(backend, seen.clone());
    let (child, ports) = start_proxy(dir.path(), 4, |ports| {
        format!(
            r#"
system {{ worker-threads 1 }}
listeners {{
    listener "plain-v1" {{
        address "127.0.0.1:{}"
        protocol "http"
        proxy-protocol "v1"
    }}
    listener "tls-v2" {{
        address "127.0.0.1:{}"
        protocol "https"
        proxy-protocol "v2"
        tls {{
            cert-file "{cert}"
            key-file "{key}"
        }}
    }}
    listener "plain-optional" {{
        address "127.0.0.1:{}"
        protocol "http"
        proxy-protocol "optional"
    }}
    listener "tls-required" {{
        address "127.0.0.1:{}"
        protocol "https"
        proxy-protocol "required"
        tls {{
            cert-file "{cert}"
            key-file "{key}"
        }}
    }}
}}
upstreams {{
    upstream "backend" {{
        target "127.0.0.1:{backend_port}"
    }}
}}
routes {{
    route "all" {{
        matches {{ path-prefix "/" }}
        upstream "backend"
    }}
}}
observability {{
    metrics {{ enabled #false }}
}}
"#,
            ports[0],
            ports[1],
            ports[2],
            ports[3],
            cert = fixtures.join("server-default.crt").display(),
            key = fixtures.join("server-default.key").display(),
        )
    });
    Proxy {
        plain_v1: ports[0],
        tls_v2: ports[1],
        plain_optional: ports[2],
        tls_required: ports[3],
        seen,
        _child: child,
        _dir: dir,
    }
}

fn request(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
}

fn connect(port: u16) -> TcpStream {
    let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    tcp
}

/// The status of the response to `GET path` on a cleartext connection that
/// starts with `header`; `0` when the connection was closed without one.
fn get_plain(port: u16, header: &[u8], path: &str) -> u16 {
    let mut tcp = connect(port);
    let mut wire = header.to_vec();
    wire.extend_from_slice(request(path).as_bytes());
    // The proxy may close before the request is written.
    let _ = tcp.write_all(&wire);
    let mut raw = Vec::new();
    let _ = tcp.read_to_end(&mut raw);
    status(&raw)
}

/// [`get_plain`] inside TLS: `header` is sent in the clear, then the TLS
/// handshake, on the same connection.
fn get_tls(port: u16, header: &[u8], path: &str) -> u16 {
    let mut tcp = connect(port);
    if tcp.write_all(header).is_err() {
        return 0;
    }
    let mut conn = rustls::ClientConnection::new(
        Arc::new(tls_client_config()),
        "localhost".try_into().unwrap(),
    )
    .unwrap();
    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
    if tls.write_all(request(path).as_bytes()).is_err() {
        return 0;
    }
    let mut raw = Vec::new();
    // The proxy may close without a close_notify; what was read is what counts.
    let _ = tls.read_to_end(&mut raw);
    status(&raw)
}

fn status(raw: &[u8]) -> u16 {
    String::from_utf8_lossy(raw)
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

fn tls_client_config() -> rustls::ClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    let ca = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/tls/ca.crt");
    let mut reader = BufReader::new(std::fs::File::open(ca).unwrap());
    for cert in rustls_pemfile::certs(&mut reader) {
        roots.add(cert.unwrap()).unwrap();
    }
    rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth()
}

const V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";

/// A v2 PROXY header for TCP over IPv6 from `source`, with an ALPN TLV.
fn v2_tcp6(source: Ipv6Addr, source_port: u16, port: u16) -> Vec<u8> {
    let mut rest = Vec::new();
    rest.extend_from_slice(&source.octets());
    rest.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
    rest.extend_from_slice(&source_port.to_be_bytes());
    rest.extend_from_slice(&port.to_be_bytes());
    rest.extend_from_slice(&[0x01, 0x00, 0x08]);
    rest.extend_from_slice(b"http/1.1");
    v2(0x21, 0x21, &rest)
}

/// A v2 LOCAL header, as a balancer's health check sends.
fn v2_local() -> Vec<u8> {
    v2(0x20, 0x00, &[])
}

fn v2(ver_cmd: u8, family: u8, rest: &[u8]) -> Vec<u8> {
    let mut out = V2_SIGNATURE.to_vec();
    out.push(ver_cmd);
    out.push(family);
    out.extend_from_slice(&(rest.len() as u16).to_be_bytes());
    out.extend_from_slice(rest);
    out
}

/// Whether the proxy has closed `tcp`, which has sent nothing: a read finds
/// the end of the stream or a reset rather than waiting for bytes.
fn closed_by_proxy(mut tcp: &TcpStream) -> bool {
    tcp.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    match tcp.read(&mut [0u8; 1]) {
        Ok(read) => read == 0,
        Err(e) => !matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
    }
}

fn forwarded_for(proxy: &Proxy, path: &str) -> Option<String> {
    proxy.seen.lock().unwrap().get(path).cloned()
}

#[test]
fn listeners_take_the_client_from_the_proxy_protocol_header() {
    let proxy = run_proxy();
    let client6: Ipv6Addr = "2001:db8::7".parse().unwrap();

    // http + v1.
    let header = format!(
        "PROXY TCP4 192.0.2.10 127.0.0.1 40000 {}\r\n",
        proxy.plain_v1
    );
    assert_eq!(
        get_plain(proxy.plain_v1, header.as_bytes(), "/plain-v1"),
        200
    );
    assert_eq!(
        forwarded_for(&proxy, "/plain-v1").as_deref(),
        Some("192.0.2.10")
    );

    // https + v2, read before the handshake.
    let header = v2_tcp6(client6, 40001, proxy.tls_v2);
    assert_eq!(get_tls(proxy.tls_v2, &header, "/tls-v2"), 200);
    assert_eq!(
        forwarded_for(&proxy, "/tls-v2").as_deref(),
        Some("2001:db8::7")
    );

    // https + required takes v1 too.
    let header = format!(
        "PROXY TCP4 198.51.100.20 127.0.0.1 40002 {}\r\n",
        proxy.tls_required
    );
    assert_eq!(
        get_tls(proxy.tls_required, header.as_bytes(), "/tls-required"),
        200
    );
    assert_eq!(
        forwarded_for(&proxy, "/tls-required").as_deref(),
        Some("198.51.100.20")
    );

    // optional: with a header, without one, and with a LOCAL one.
    let header = format!(
        "PROXY TCP4 203.0.113.30 127.0.0.1 40003 {}\r\n",
        proxy.plain_optional
    );
    assert_eq!(
        get_plain(proxy.plain_optional, header.as_bytes(), "/optional-with"),
        200
    );
    assert_eq!(
        forwarded_for(&proxy, "/optional-with").as_deref(),
        Some("203.0.113.30")
    );
    assert_eq!(
        get_plain(proxy.plain_optional, b"", "/optional-without"),
        200
    );
    assert_eq!(
        forwarded_for(&proxy, "/optional-without").as_deref(),
        Some("127.0.0.1")
    );
    assert_eq!(
        get_plain(proxy.plain_optional, &v2_local(), "/optional-local"),
        200
    );
    assert_eq!(
        forwarded_for(&proxy, "/optional-local").as_deref(),
        Some("127.0.0.1")
    );
}

#[test]
fn a_connection_without_the_required_header_is_closed_unanswered() {
    let proxy = run_proxy();
    let v1 = format!(
        "PROXY TCP4 192.0.2.10 127.0.0.1 40000 {}\r\n",
        proxy.plain_v1
    );

    // No header: the request is never read as one.
    assert_eq!(get_plain(proxy.plain_v1, b"", "/no-header"), 0);
    // The other version than the listener's.
    assert_eq!(get_plain(proxy.plain_v1, &v2_local(), "/wrong-version"), 0);
    assert_eq!(
        get_tls(proxy.tls_v2, v1.as_bytes(), "/tls-wrong-version"),
        0
    );
    // A plain TLS client: its ClientHello is not a header.
    assert_eq!(get_tls(proxy.tls_v2, b"", "/tls-no-header"), 0);
    assert_eq!(
        get_tls(proxy.tls_required, b"", "/tls-required-no-header"),
        0
    );
    // Malformed, on a required and on an optional listener.
    let bad = b"PROXY TCP4 192.0.2.10 nonsense\r\n";
    assert_eq!(get_plain(proxy.plain_v1, bad, "/malformed"), 0);
    assert_eq!(
        get_plain(proxy.plain_optional, bad, "/optional-malformed"),
        0
    );

    for path in [
        "/no-header",
        "/wrong-version",
        "/tls-wrong-version",
        "/tls-no-header",
        "/tls-required-no-header",
        "/malformed",
        "/optional-malformed",
    ] {
        assert_eq!(
            forwarded_for(&proxy, path),
            None,
            "{path} reached the backend"
        );
    }

    // The listeners still serve connections that send the header.
    assert_eq!(get_plain(proxy.plain_v1, v1.as_bytes(), "/after"), 200);
}

/// #1019: a connection waiting for its header holds a slot of
/// `max-total-connections`, so connections that send nothing cannot be held
/// open past the limit.
#[test]
fn connections_waiting_for_the_header_count_against_max_total_connections() {
    let dir = tempfile::tempdir().unwrap();
    let seen = Seen::default();
    let (backend, backend_port) = listen_local();
    spawn_backend(backend, seen);
    let (_child, ports) = start_proxy(dir.path(), 1, |ports| {
        format!(
            r#"
system {{ worker-threads 1 }}
limits {{ max-total-connections 2 }}
listeners {{
    listener "plain-v1" {{
        address "127.0.0.1:{}"
        protocol "http"
        proxy-protocol "v1"
    }}
}}
upstreams {{
    upstream "backend" {{
        target "127.0.0.1:{backend_port}"
    }}
}}
routes {{
    route "all" {{
        matches {{ path-prefix "/" }}
        upstream "backend"
    }}
}}
observability {{
    metrics {{ enabled #false }}
}}
"#,
            ports[0],
        )
    });
    let port = ports[0];
    let v1 = format!("PROXY TCP4 192.0.2.10 127.0.0.1 40000 {port}\r\n");
    let served_within = |path: &str, expected: u16| {
        let deadline = Instant::now() + Duration::from_secs(10);
        while get_plain(port, v1.as_bytes(), path) != expected {
            assert!(
                Instant::now() < deadline,
                "{path}: never answered with {expected}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    };

    // The startup probes may still hold a slot for a moment.
    served_within("/ready", 200);

    // Of three connections that send nothing, the two slots hold two at most:
    // the proxy closes the rest unanswered instead of waiting for a header.
    let idle: Vec<TcpStream> = (0..3).map(|_| connect(port)).collect();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut held = loop {
        let held: Vec<&TcpStream> = idle.iter().filter(|tcp| !closed_by_proxy(tcp)).collect();
        if held.len() < idle.len() {
            break held;
        }
        assert!(
            Instant::now() < deadline,
            "all three idle connections were held past max-total-connections 2"
        );
    };

    // One that was held was waiting for its header: it is served once the
    // header arrives.
    let mut tcp = held.pop().expect("no idle connection was held");
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut wire = v1.as_bytes().to_vec();
    wire.extend_from_slice(request("/late-header").as_bytes());
    tcp.write_all(&wire).unwrap();
    let mut raw = Vec::new();
    let _ = tcp.read_to_end(&mut raw);
    assert_eq!(status(&raw), 200);
    drop(held);
    drop(idle);

    // Its slot is given back when it closes.
    served_within("/after", 200);
}
