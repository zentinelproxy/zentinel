//! A request the proxy refuses itself -- one no route matches (404), a body
//! over `max-body-size` (413), headers over the header limits (431) -- is
//! logged where that is decided. It was logged again as a proxy error: an
//! ERROR from `fail_to_proxy` and one from Pingora, and for a body that
//! streams past the limit, a WARN from `error_while_proxy` too.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

mod support;
use support::{listen_local, start_proxy};

/// Answers 200 to a request without a body. A chunked body is read until the
/// proxy closes the connection, which it does when the body goes over the
/// limit.
fn spawn_backend(listener: TcpListener) {
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut chunked = false;
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok_and(|n| n > 0) && line != "\r\n" {
                    chunked |= line.to_ascii_lowercase().starts_with("transfer-encoding:");
                    line.clear();
                }
                if chunked {
                    let _ = std::io::copy(&mut reader, &mut std::io::sink());
                    return;
                }
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            });
        }
    });
}

/// Sends `head` and then `parts` of the body, one write each, and returns
/// the status the proxy answered with. Writes may fail once the proxy has
/// answered and closed.
fn status(port: u16, head: &str, parts: &[&[u8]]) -> u16 {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let _ = stream.write_all(head.as_bytes());
    for part in parts {
        if stream.write_all(part).and_then(|_| stream.flush()).is_err() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    String::from_utf8_lossy(&raw)
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

#[test]
fn a_request_the_proxy_refuses_is_not_logged_as_a_proxy_error() {
    let (backend_listener, backend) = listen_local();
    spawn_backend(backend_listener);
    let dir = tempfile::tempdir().unwrap();
    let (proxy, ports) = start_proxy(dir.path(), 1, |ports| {
        format!(
            r#"
system {{ worker-threads 1 }}
listeners {{
    listener "http" {{
        address "127.0.0.1:{}"
        protocol "http"
    }}
}}
upstreams {{
    upstream "backend" {{
        target "127.0.0.1:{backend}"
    }}
}}
routes {{
    route "app" {{
        matches {{
            host "localhost"
            path-prefix "/"
        }}
        upstream "backend"
        policies {{ max-body-size "1KB"; }}
    }}
}}
observability {{
    metrics {{ enabled #false }}
}}
"#,
            ports[0]
        )
    });
    let port = ports[0];
    let get = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let deadline = Instant::now() + Duration::from_secs(10);
    while status(port, get, &[]) != 200 {
        assert!(Instant::now() < deadline, "the backend was never reached");
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_millis(300));
    let before = proxy.output();

    // A declared length over the limit is refused before the upstream.
    let declared = "POST / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
                    Content-Length: 4000\r\n\r\n";
    assert_eq!(status(port, declared, &[&[b'a'; 4000]]), 413);

    // A chunked body goes over it while it streams to the upstream.
    let chunked = "POST / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
                   Transfer-Encoding: chunked\r\n\r\n";
    let chunk = [b"3e8\r\n".as_slice(), &[b'a'; 1000], b"\r\n"].concat();
    assert_eq!(
        status(
            port,
            chunked,
            &[&chunk, &chunk, &chunk, &chunk, b"0\r\n\r\n"]
        ),
        413
    );

    let big = format!(
        "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nX-Big: {}\r\n\r\n",
        "a".repeat(20_000)
    );
    assert_eq!(status(port, &big, &[]), 431);

    let unknown = "GET / HTTP/1.1\r\nHost: unknown.example\r\nConnection: close\r\n\r\n";
    assert_eq!(status(port, unknown, &[]), 404);

    // The errors, if any, are logged after the response is sent.
    std::thread::sleep(Duration::from_millis(500));
    let after = proxy.output();
    let added = |what: &str| after.matches(what).count() - before.matches(what).count();
    assert_eq!(added("Request body size limit exceeded"), 2, "{after}");
    assert_eq!(added("exceeds header size limit"), 1, "{after}");
    assert_eq!(added("No matching route found for request"), 1, "{after}");
    assert_eq!(added("ERROR"), 0, "{after}");
    assert_eq!(added("Error during proxy operation"), 0, "{after}");
}
