//! What a `redirect` filter keeps from the request, end to end against the
//! real binary.
//!
//! The `Location` used to take its scheme from the request URI, which a
//! request in origin-form does not have, so a request that came in over TLS
//! was sent to `http://`. It took its host from the `Host` header alone, so an
//! HTTP/2 request (which has `:authority` and usually no `Host`) was sent to
//! `localhost`, and it cut an IPv6 literal at its first `:`. It also dropped
//! the port the request came in on.
//!
//! One proxy, six listeners (plain HTTP/1.1, TLS with HTTP/1.1 or h2, h2c,
//! and a plain, a TLS and an h2c one whose peer, `127.0.0.1`, is a trusted
//! proxy) and four redirect filters: one with nothing set, one with only a `scheme`, one
//! with every part set, one with `authority-port`.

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
    /// Listeners whose peer, `127.0.0.1`, is in `trusted-proxies`.
    lb_plain: u16,
    lb_h2c: u16,
    lb_tls: u16,
    _child: ProxyProcess,
    _dir: tempfile::TempDir,
}

fn run_proxy() -> Proxy {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/tls");
    let dir = tempfile::tempdir().unwrap();
    let (child, ports) = start_proxy(dir.path(), 6, |ports| {
        let (plain, tls, h2c, lb_plain, lb_h2c, lb_tls) =
            (ports[0], ports[1], ports[2], ports[3], ports[4], ports[5]);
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
    listener "behind-lb" {{
        address "127.0.0.1:{lb_plain}"
        protocol "http"
        trusted-proxies "127.0.0.1"
    }}
    listener "behind-lb-h2c" {{
        address "127.0.0.1:{lb_h2c}"
        protocol "h2c"
        trusted-proxies "127.0.0.1"
    }}
    listener "behind-lb-tls" {{
        address "127.0.0.1:{lb_tls}"
        protocol "https"
        tls {{
            cert-file "{cert}"
            key-file "{key}"
        }}
        trusted-proxies "127.0.0.1"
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
    filter "authority" {{
        type "redirect"
        status-code 301
        authority-port #true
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
    route "authority" {{
        matches {{ path-prefix "/authority" }}
        filters "authority"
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
        lb_plain: ports[3],
        lb_h2c: ports[4],
        lb_tls: ports[5],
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

/// One HTTP/2 `GET` over `io`, with `uri` as the request's URI and `headers`
/// besides: the client sends its scheme and authority as `:scheme` and
/// `:authority`, and no `Host` header.
async fn h2_get<T>(io: T, uri: &str, headers: &[(&str, &str)]) -> Result<Redirect, String>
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
    let mut request = http::Request::builder().uri(uri);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let request = request.body(()).unwrap();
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
    get_h2c_with(port, uri, &[])
}

/// [`get_h2c`] with request headers.
fn get_h2c_with(port: u16, uri: &str, headers: &[(&str, &str)]) -> Redirect {
    run_h2("h2c", async {
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .map_err(|e| format!("connect: {e}"))?;
        h2_get(tcp, uri, headers).await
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
        h2_get(tls, uri, &[]).await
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

/// By default the port is the listener's: what the client wrote in its
/// authority, another port (NAT, a published container port) or none, does not
/// reach the `Location`, so a cache keyed without the `Host` port cannot be
/// handed one client's value.
#[test]
fn the_port_is_the_listeners_not_the_one_the_client_wrote() {
    let proxy = run_proxy();

    let plain = get_plain(proxy.plain, "/old/page", "Host: example.com:9999\r\n");
    let tls = get_tls(proxy.tls, "/old/page", "Host: localhost:9999\r\n");
    let h2 = get_h2c(proxy.h2c, "http://h2.example:9999/old/page");
    let no_port = get_plain(proxy.plain, "/old/page", "Host: example.com\r\n");

    assert_eq!(
        plain,
        moved(&format!("http://example.com:{}/old/page", proxy.plain))
    );
    assert_eq!(
        tls,
        moved(&format!("https://localhost:{}/old/page", proxy.tls))
    );
    assert_eq!(
        h2,
        moved(&format!("http://h2.example:{}/old/page", proxy.h2c))
    );
    assert_eq!(
        no_port,
        moved(&format!("http://example.com:{}/old/page", proxy.plain))
    );
}

/// With `authority-port #true` the port is the one the client wrote, and none
/// there means the scheme's default, whatever port the proxy listens on.
#[test]
fn authority_port_takes_the_port_the_client_wrote() {
    let proxy = run_proxy();

    let plain = get_plain(proxy.plain, "/authority/page", "Host: example.com:9999\r\n");
    let tls = get_tls(proxy.tls, "/authority/page", "Host: localhost:9999\r\n");
    let h2 = get_h2c(proxy.h2c, "http://h2.example:9999/authority/page");
    let plain_no_port = get_plain(proxy.plain, "/authority/page", "Host: example.com\r\n");
    let tls_no_port = get_tls(proxy.tls, "/authority/page", "Host: localhost\r\n");
    let h2_no_port = get_h2c(proxy.h2c, "http://h2.example/authority/page");

    assert_eq!(plain, moved("http://example.com:9999/authority/page"));
    assert_eq!(tls, moved("https://localhost:9999/authority/page"));
    assert_eq!(h2, moved("http://h2.example:9999/authority/page"));
    assert_eq!(plain_no_port, moved("http://example.com/authority/page"));
    assert_eq!(tls_no_port, moved("https://localhost/authority/page"));
    assert_eq!(h2_no_port, moved("http://h2.example/authority/page"));
}

/// A client says what it likes in `X-Forwarded-Proto`; the connection is what
/// decides the scheme when the peer is not a trusted proxy.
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

/// The same for HTTP/2, whose request carries a `:scheme` of its own: an h2c
/// request from an untrusted peer that says `https` still gets `http`.
#[test]
fn an_http2_scheme_pseudo_header_does_not_decide_the_scheme() {
    let proxy = run_proxy();
    let port = proxy.h2c;

    let got = get_h2c(port, &format!("https://h2.example:{port}/old/page"));

    assert_eq!(got, moved(&format!("http://h2.example:{port}/old/page")));
}

/// A peer in the listener's `trusted-proxies` (a load balancer that ends TLS)
/// says what the client used, in the `X-Forwarded-Proto` the proxy has
/// checked; a value that is not `http` or `https` is the connection's instead.
/// The listener's port is not the one the client used, whatever the scheme:
/// the `Location` has no port.
#[test]
fn a_trusted_proxy_decides_the_scheme_with_x_forwarded_proto() {
    let proxy = run_proxy();
    let port = proxy.lb_plain;
    let get = |forwarded: &str| {
        let headers = format!("Host: example.com:{port}\r\n{forwarded}");
        get_plain(port, "/old/page", &headers)
    };

    let https = get("X-Forwarded-Proto: https\r\n");
    let chain = get("X-Forwarded-Proto: https, http\r\n");
    let upper = get("X-Forwarded-Proto: HTTPS\r\n");
    let nonsense = get("X-Forwarded-Proto: gopher\r\n");
    let none = get("");

    assert_eq!(https, moved("https://example.com/old/page"));
    assert_eq!(chain, moved("https://example.com/old/page"));
    assert_eq!(upper, moved("https://example.com/old/page"));
    // The connection's scheme, and still no listener port.
    assert_eq!(nonsense, moved("http://example.com/old/page"));
    assert_eq!(none, moved("http://example.com/old/page"));
}

/// A load balancer that does not change the scheme, on 80 and forwarding to a
/// listener on another port, or on 443 and re-encrypting to one: the
/// `Location` has no port either.
#[test]
fn a_trusted_proxy_that_keeps_the_scheme_gets_no_listener_port() {
    let proxy = run_proxy();

    let plain = get_plain(proxy.lb_plain, "/old/page", "Host: example.com\r\n");
    let tls = get_tls(proxy.lb_tls, "/old/page", "Host: localhost\r\n");
    let h2 = get_h2c(proxy.lb_h2c, "http://h2.example/old/page");

    assert_eq!(plain, moved("http://example.com/old/page"));
    assert_eq!(tls, moved("https://localhost/old/page"));
    assert_eq!(h2, moved("http://h2.example/old/page"));
}

/// The usual load balancer: the client reached it on 443, it forwards plain
/// HTTP to a listener on another port with the `Host` the client wrote.
#[test]
fn a_trusted_proxy_that_ends_tls_gets_no_listener_port() {
    let proxy = run_proxy();
    let port = proxy.lb_plain;

    let got = get_plain(
        port,
        "/old/page",
        "Host: example.com\r\nX-Forwarded-Proto: https\r\n",
    );

    assert_eq!(got, moved("https://example.com/old/page"));
}

/// `authority-port` for the same load balancer: the port the client wrote, and
/// none when it wrote none.
#[test]
fn authority_port_behind_a_trusted_proxy_that_ends_tls_takes_the_clients_port() {
    let proxy = run_proxy();
    let port = proxy.lb_plain;

    let default_port = get_plain(
        port,
        "/authority/page",
        "Host: example.com\r\nX-Forwarded-Proto: https\r\n",
    );
    let other_port = get_plain(
        port,
        "/authority/page",
        "Host: example.com:8443\r\nX-Forwarded-Proto: https\r\n",
    );

    assert_eq!(default_port, moved("https://example.com/authority/page"));
    assert_eq!(other_port, moved("https://example.com:8443/authority/page"));
}

/// A TLS-terminating load balancer that speaks h2c to the proxy: the
/// `:scheme https` it sends is not read, its `X-Forwarded-Proto` is.
#[test]
fn a_trusted_proxy_speaking_h2c_decides_the_scheme_with_x_forwarded_proto() {
    let proxy = run_proxy();
    let port = proxy.lb_h2c;

    let said_https = get_h2c_with(
        port,
        &format!("http://h2.example:{port}/old/page"),
        &[("x-forwarded-proto", "https")],
    );
    let said_nothing = get_h2c_with(port, &format!("https://h2.example:{port}/old/page"), &[]);

    assert_eq!(said_https, moved("https://h2.example/old/page"));
    assert_eq!(said_nothing, moved("http://h2.example/old/page"));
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
/// and `:authority` gives the host.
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
    let opted_in = get_plain(port, "/authority/page", "Host: [2001:db8::1]\r\n");

    assert_eq!(with_port, moved(&format!("http://[::1]:{port}/old/page")));
    assert_eq!(
        without_port,
        moved(&format!("http://[2001:db8::1]:{port}/old/page"))
    );
    assert_eq!(opted_in, moved("http://[2001:db8::1]/authority/page"));
}

/// An authority that is not a host with an optional port, or whose port is not
/// 1 to 65535 in digits, is not copied into the `Location`.
#[test]
fn an_authority_that_does_not_parse_gives_localhost() {
    let proxy = run_proxy();
    let port = proxy.plain;

    for host in ["example.com:99999", "example.com:abc", "example.com:0"] {
        let got = get_plain(port, "/old/page", &format!("Host: {host}\r\n"));
        assert_eq!(
            got,
            moved(&format!("http://localhost:{port}/old/page")),
            "Host: {host}"
        );
    }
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
