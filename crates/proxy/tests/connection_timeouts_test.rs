//! Listener connection timeouts: `header-timeout-secs` bounds the time a
//! client has to send a complete request header, and `h2-idle-timeout-secs`
//! closes HTTP/2 connections that have no open streams.
//!
//! Runs the real binary with an `http` and an `h2c` listener in front of one
//! HTTP/1.1 backend, both with `header-timeout-secs 2` and
//! `h2-idle-timeout-secs 2`.

#![cfg(unix)]

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

mod support;
use support::{listen_local, start_proxy, ProxyProcess};

const HEADER_TIMEOUT: Duration = Duration::from_secs(2);
const H2_IDLE_TIMEOUT: Duration = Duration::from_secs(2);

/// An HTTP/1.1 backend answering 200 `ok` to every request.
fn backend(listener: TcpListener) {
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok_and(|n| n > 0) {
                    if line == "\r\n" {
                        break;
                    }
                    line.clear();
                }
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            });
        }
    });
}

/// Starts the proxy; returns it with the `http` and `h2c` listener ports.
fn proxy(dir: &std::path::Path) -> (ProxyProcess, u16, u16) {
    let (l, backend_port) = listen_local();
    backend(l);
    let (proxy, ports) = start_proxy(dir, 2, |p| {
        format!(
            r#"
system {{ worker-threads 1 }}
listeners {{
    listener "h1" {{
        address "127.0.0.1:{h1}"
        protocol "http"
        keepalive-timeout-secs 10
        header-timeout-secs {header}
        h2-idle-timeout-secs {idle}
    }}
    listener "h2c" {{
        address "127.0.0.1:{h2}"
        protocol "h2c"
        keepalive-timeout-secs 10
        header-timeout-secs {header}
        h2-idle-timeout-secs {idle}
    }}
}}
routes {{
    route "default" {{
        matches {{ path-prefix "/" }}
        upstream "backend"
    }}
}}
upstreams {{ upstream "backend" {{ target "127.0.0.1:{backend_port}" }} }}
observability {{ metrics {{ enabled #false }} }}
"#,
            h1 = p[0],
            h2 = p[1],
            header = HEADER_TIMEOUT.as_secs(),
            idle = H2_IDLE_TIMEOUT.as_secs(),
        )
    });
    (proxy, ports[0], ports[1])
}

/// Whether the peer has closed `s`: a read returns end of stream or an error
/// other than a timeout.
fn closed_by_peer(s: &mut TcpStream, wait: Duration) -> bool {
    s.set_read_timeout(Some(wait)).unwrap();
    let mut buf = [0u8; 512];
    match s.read(&mut buf) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
    }
}

/// Reads one response with a `Content-Length` body; returns its status line.
fn read_response(s: &mut TcpStream) -> String {
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let n = s.read(&mut byte).expect("response header");
        assert_eq!(n, 1, "connection closed mid-response: {head:?}");
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).unwrap();
    let length: usize = head
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|v| v.trim().parse().unwrap())
        })
        .unwrap_or(0);
    let mut body = vec![0u8; length];
    s.read_exact(&mut body).unwrap();
    head.lines().next().unwrap().to_string()
}

#[test]
fn slow_header_is_disconnected_after_header_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let (proxy, h1, _) = proxy(dir.path());
    let mut s = TcpStream::connect(("127.0.0.1", h1)).unwrap();
    let start = Instant::now();
    s.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nX-Slow: ")
        .unwrap();
    // One byte every 500 ms: each read is far inside every per-read timeout.
    let mut cut_off = false;
    while start.elapsed() < Duration::from_secs(15) {
        if closed_by_peer(&mut s, Duration::from_millis(500)) || s.write_all(b"a").is_err() {
            cut_off = true;
            break;
        }
    }
    let elapsed = start.elapsed();
    assert!(
        cut_off,
        "a header sent over {elapsed:?} was still being read\n{}",
        proxy.output()
    );
    assert!(
        elapsed >= HEADER_TIMEOUT - Duration::from_millis(500),
        "{elapsed:?}"
    );
    assert!(elapsed < HEADER_TIMEOUT * 4, "{elapsed:?}");
}

#[test]
fn silent_connection_is_closed_after_header_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let (_proxy, h1, h2c) = proxy(dir.path());
    for port in [h1, h2c] {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let start = Instant::now();
        assert!(
            closed_by_peer(&mut s, Duration::from_secs(15)),
            "port {port}: a connection that sent nothing was kept open"
        );
        let elapsed = start.elapsed();
        assert!(elapsed < HEADER_TIMEOUT * 4, "port {port}: {elapsed:?}");
    }
}

#[test]
fn normal_requests_are_served_including_after_keepalive_idle() {
    let dir = tempfile::tempdir().unwrap();
    let (_proxy, h1, _) = proxy(dir.path());
    let mut s = TcpStream::connect(("127.0.0.1", h1)).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
    assert!(read_response(&mut s).starts_with("HTTP/1.1 200"));

    // Idle between requests for longer than the header timeout but within the
    // keepalive timeout: the idle wait does not count against the header.
    std::thread::sleep(HEADER_TIMEOUT + Duration::from_secs(1));
    s.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
        .unwrap();
    assert!(read_response(&mut s).starts_with("HTTP/1.1 200"));
}

#[test]
fn idle_h2c_connection_is_closed_after_h2_idle_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let (proxy, _, port) = proxy(dir.path());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let closed_after = rt.block_on(async move {
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let (client, connection) = h2::client::handshake(tcp).await.unwrap();
        let conn = tokio::spawn(connection);

        // The connection serves a request first.
        let mut client = client.ready().await.unwrap();
        let req = http::Request::builder()
            .uri(format!("http://a:{port}/"))
            .body(())
            .unwrap();
        let (resp, _) = client.send_request(req, true).unwrap();
        assert_eq!(resp.await.unwrap().status(), 200);
        // Then sits idle with no streams; the client handle stays alive so the
        // client side does not close the connection itself.
        let _client = client;
        let idle_since = Instant::now();
        while idle_since.elapsed() < Duration::from_secs(15) {
            if conn.is_finished() {
                return Some(idle_since.elapsed());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        None
    });
    let Some(elapsed) = closed_after else {
        panic!(
            "an idle HTTP/2 connection was kept open\n{}",
            proxy.output()
        );
    };
    assert!(
        elapsed >= H2_IDLE_TIMEOUT - Duration::from_millis(500),
        "{elapsed:?}"
    );
    assert!(elapsed < H2_IDLE_TIMEOUT * 4, "{elapsed:?}");
}
