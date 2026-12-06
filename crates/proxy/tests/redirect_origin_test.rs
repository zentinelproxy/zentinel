//! What a `redirect` filter keeps from the request, end to end against the
//! real binary.
//!
//! The `Location` used to take its scheme from the request URI, which a
//! request in origin-form does not have, so a request that came in over TLS
//! was sent to `http://`. It took its host from the `Host` header alone, so an
//! HTTP/2 request (which has `:authority` and usually no `Host`) was sent to
//! `localhost`, and it cut an IPv6 literal at its first `:`. It also dropped
//! the port in the request's authority.
//!
//! One proxy, three listeners (plain HTTP/1.1, TLS with HTTP/1.1 or h2, h2c)
//! and three redirect filters: one with nothing set, one with only a
//! `scheme`, one with every part set.

use std::io::{BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};

mod support;
use support::{start_proxy, ProxyProcess};

struct Proxy {
    plain: u16,
    tls: u16,
    h2c: u16,
    _child: ProxyProcess,
    _dir: tempfile::TempDir,
}

fn run_proxy() -> Proxy {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/tls");
    let dir = tempfile::tempdir().unwrap();
    let (child, ports) = start_proxy(dir.path(), 3, |ports| {
        let (plain, tls, h2c) = (ports[0], ports[1], ports[2]);
        format!(
            r#"
system {{ worker-threads 1 }}
listeners {{
    listener "plain" {{
        address "127.0.0.1:{plain}"
        protocol "http"
    }}
    listener "tls" {{
        address "127.0.0.1:{tls}"
        protocol "https"
        tls {{
            cert-file "{cert}"
            key-file "{key}"
        }}
    }}
    listener "internal" {{
        address "127.0.0.1:{h2c}"
        protocol "h2c"
    }}
}}
filters {{
    filter "keep" {{
        type "redirect"
        status-code 301
    }}
    filter "upgrade" {{
        type "redirect"
        status-code 301
        scheme "https"
    }}
    filter "fixed" {{
        type "redirect"
        status-code 301
        scheme "https"
        hostname "login.example"
        port 8443
    }}
}}
routes {{
    route "keep" {{
        matches {{ path-prefix "/old" }}
        filters "keep"
    }}
    route "upgrade" {{
        matches {{ path-prefix "/upgrade" }}
        filters "upgrade"
    }}
    route "fixed" {{
        matches {{ path-prefix "/fixed" }}
        filters "fixed"
    }}
}}
observability {{
    metrics {{ enabled #false }}
}}
"#,
            cert = fixtures.join("server-default.crt").display(),
            key = fixtures.join("server-default.key").display(),
        )
    });
    Proxy {
        plain: ports[0],
        tls: ports[1],
        h2c: ports[2],
        _child: child,
        _dir: dir,
    }
}

/// A response's status and its `Location`.
#[derive(Debug, PartialEq, Eq)]
struct Redirect {
    status: u16,
    location: Option<String>,
}

fn parse_head(raw: &[u8]) -> Redirect {
    let raw = String::from_utf8_lossy(raw);
    let mut lines = raw.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let location = lines
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("location"))
        .map(|(_, value)| value.trim().to_string());
    Redirect { status, location }
}

/// `GET path` over HTTP/1.1 on a plain connection. `headers` is the request's
/// header lines after the request line, each ending in "\r\n".
fn get_plain(port: u16, path: &str, headers: &str) -> Redirect {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\n{headers}Connection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    parse_head(&raw)
}

/// The client side of TLS: it trusts the test CA, which issued the proxy's
/// certificate for `localhost`.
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

/// `GET path` over HTTP/1.1 inside TLS, verifying the proxy's certificate.
fn get_tls(port: u16, path: &str, headers: &str) -> Redirect {
    let mut conn = rustls::ClientConnection::new(
        Arc::new(tls_client_config()),
        "localhost".try_into().unwrap(),
    )
    .unwrap();
    let mut tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();

    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
    write!(
        tls,
        "GET {path} HTTP/1.1\r\n{headers}Connection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = Vec::new();
    // The proxy may close without a close_notify; what was read is what counts.
    let _ = tls.read_to_end(&mut raw);
    parse_head(&raw)
}

/// One HTTP/2 `GET` over `io`, with `uri` as the request's URI: the client
/// sends its scheme and authority as `:scheme` and `:authority`, and no `Host`
/// header.
async fn h2_get<T>(io: T, uri: &str) -> Result<Redirect, String>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (client, connection) = h2::client::handshake(io)
        .await
        .map_err(|e| format!("handshake: {e}"))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut client = client.ready().await.map_err(|e| format!("ready: {e}"))?;
    let request = http::Request::builder().uri(uri).body(()).unwrap();
    let (response, _) = client
        .send_request(request, true)
        .map_err(|e| format!("send: {e}"))?;
    let response = response.await.map_err(|e| format!("response: {e}"))?;
    Ok(Redirect {
        status: response.status().as_u16(),
        location: response
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string),
    })
}

/// Runs `attempt` to the end, or panics with `what` after 10 seconds or on an error.
fn run_h2(
    what: &str,
    attempt: impl std::future::Future<Output = Result<Redirect, String>>,
) -> Redirect {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        // The timer is made inside the runtime, so it is built in the async block.
        .block_on(async { tokio::time::timeout(Duration::from_secs(10), attempt).await })
        .unwrap_or_else(|_| Err("timed out".to_string()))
        .unwrap_or_else(|e| panic!("{what} request failed: {e}"))
}

/// `GET` with HTTP/2 prior knowledge (h2c).
fn get_h2c(port: u16, uri: &str) -> Redirect {
    run_h2("h2c", async {
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .map_err(|e| format!("connect: {e}"))?;
        h2_get(tcp, uri).await
    })
}

/// `GET` with HTTP/2 negotiated by ALPN inside TLS.
fn get_h2_tls(port: u16, uri: &str) -> Redirect {
    run_h2("h2 over TLS", async {
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .map_err(|e| format!("connect: {e}"))?;
        let mut config = tls_client_config();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect("localhost".try_into().unwrap(), tcp)
            .await
            .map_err(|e| format!("tls: {e}"))?;
        h2_get(tls, uri).await
    })
}

fn moved(location: &str) -> Redirect {
    Redirect {
        status: 301,
        location: Some(location.to_string()),
    }
}

#[test]
fn a_plain_listener_redirect_keeps_http_and_the_port() {
    let proxy = run_proxy();
    let port = proxy.plain;

    let got = get_plain(port, "/old/page", &format!("Host: example.com:{port}\r\n"));

    assert_eq!(got, moved(&format!("http://example.com:{port}/old/page")));
}

#[test]
fn a_tls_listener_redirect_keeps_https_and_the_port() {
    let proxy = run_proxy();
    let port = proxy.tls;

    let got = get_tls(port, "/old/page", &format!("Host: localhost:{port}\r\n"));

    assert_eq!(got, moved(&format!("https://localhost:{port}/old/page")));
}

/// A client says what it likes in `X-Forwarded-Proto`; the connection is what
/// decides the scheme.
#[test]
fn the_scheme_is_the_connections_not_a_header_the_client_sent() {
    let proxy = run_proxy();

    let tls = get_tls(
        proxy.tls,
        "/old/page",
        &format!(
            "Host: localhost:{}\r\nX-Forwarded-Proto: http\r\n",
            proxy.tls
        ),
    );
    let plain = get_plain(
        proxy.plain,
        "/old/page",
        &format!(
            "Host: example.com:{}\r\nX-Forwarded-Proto: https\r\n",
            proxy.plain
        ),
    );

    assert_eq!(
        tls,
        moved(&format!("https://localhost:{}/old/page", proxy.tls))
    );
    assert_eq!(
        plain,
        moved(&format!("http://example.com:{}/old/page", proxy.plain))
    );
}

/// The same for HTTP/2, whose request carries a `:scheme` of its own: a
/// cleartext (h2c) request that says `https` still gets `http`, as one behind
/// a load balancer that ends TLS does.
#[test]
fn an_http2_scheme_pseudo_header_does_not_decide_the_scheme() {
    let proxy = run_proxy();
    let port = proxy.h2c;

    let got = get_h2c(port, &format!("https://h2.example:{port}/old/page"));

    assert_eq!(got, moved(&format!("http://h2.example:{port}/old/page")));
}

/// An HTTP/2 request carries its authority in `:authority` and, from most
/// clients, no `Host` header.
#[test]
fn an_http2_request_keeps_its_authority() {
    let proxy = run_proxy();
    let port = proxy.h2c;

    let got = get_h2c(port, &format!("http://h2.example:{port}/old/page"));

    assert_eq!(got, moved(&format!("http://h2.example:{port}/old/page")));
}

/// HTTP/2 inside TLS (negotiated by ALPN): the TLS connection gives `https`
/// and `:authority` gives the host and the port.
#[test]
fn an_http2_request_over_tls_keeps_https_and_its_authority() {
    let proxy = run_proxy();
    let port = proxy.tls;

    let got = get_h2_tls(port, &format!("https://h2.example:{port}/old/page"));

    assert_eq!(got, moved(&format!("https://h2.example:{port}/old/page")));
}

#[test]
fn an_ipv6_host_keeps_its_literal() {
    let proxy = run_proxy();
    let port = proxy.plain;

    let with_port = get_plain(port, "/old/page", &format!("Host: [::1]:{port}\r\n"));
    let without_port = get_plain(port, "/old/page", "Host: [2001:db8::1]\r\n");

    assert_eq!(with_port, moved(&format!("http://[::1]:{port}/old/page")));
    assert_eq!(without_port, moved("http://[2001:db8::1]/old/page"));
}

/// The port is the one the client wrote in its authority, not the one the
/// proxy listens on (NAT, a published container port): here the two differ.
#[test]
fn the_port_is_the_one_the_client_used_not_the_listeners() {
    let proxy = run_proxy();

    let plain = get_plain(proxy.plain, "/old/page", "Host: example.com:9999\r\n");
    let tls = get_tls(proxy.tls, "/old/page", "Host: localhost:9999\r\n");
    let h2 = get_h2c(proxy.h2c, "http://h2.example:9999/old/page");

    assert_eq!(plain, moved("http://example.com:9999/old/page"));
    assert_eq!(tls, moved("https://localhost:9999/old/page"));
    assert_eq!(h2, moved("http://h2.example:9999/old/page"));
}

/// A client that wrote no port used the scheme's default, whatever port the
/// proxy listens on: the `Location` has none either.
#[test]
fn an_authority_without_a_port_keeps_no_port() {
    let proxy = run_proxy();

    let plain = get_plain(proxy.plain, "/old/page", "Host: example.com\r\n");
    let tls = get_tls(proxy.tls, "/old/page", "Host: localhost\r\n");
    let h2 = get_h2c(proxy.h2c, "http://h2.example/old/page");

    assert_eq!(plain, moved("http://example.com/old/page"));
    assert_eq!(tls, moved("https://localhost/old/page"));
    assert_eq!(h2, moved("http://h2.example/old/page"));
}

/// With a `scheme` and no `port`, the redirect goes to that scheme's
/// well-known port, not to the port the request came in on.
#[test]
fn a_scheme_override_takes_the_well_known_port() {
    let proxy = run_proxy();
    let port = proxy.plain;

    let got = get_plain(
        port,
        "/upgrade/page",
        &format!("Host: example.com:{port}\r\n"),
    );

    assert_eq!(got, moved("https://example.com/upgrade/page"));
}

#[test]
fn explicit_scheme_hostname_and_port_win_over_the_request() {
    let proxy = run_proxy();

    let plain = get_plain(
        proxy.plain,
        "/fixed/page",
        &format!("Host: example.com:{}\r\n", proxy.plain),
    );
    let tls = get_tls(
        proxy.tls,
        "/fixed/page",
        &format!("Host: localhost:{}\r\n", proxy.tls),
    );
    let h2 = get_h2c(
        proxy.h2c,
        &format!("http://h2.example:{}/fixed/page", proxy.h2c),
    );

    let expected = moved("https://login.example:8443/fixed/page");
    assert_eq!(plain, expected);
    assert_eq!(tls, expected);
    assert_eq!(h2, expected);
}
