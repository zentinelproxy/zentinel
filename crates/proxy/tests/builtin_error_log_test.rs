//! A request answered by a builtin handler is not logged as a proxy error
//! (#1052). A builtin route without `filters` is answered in
//! `early_request_filter`, which ends the request by returning an error.

#![cfg(unix)]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

mod support;
use support::start_proxy;

fn status_line(port: u16, path: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let raw = String::from_utf8_lossy(&raw);
    raw.lines().next().unwrap_or_default().to_string()
}

#[test]
fn builtin_answer_logs_no_error() {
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
routes {{
    route "not-found" {{
        matches {{ path-prefix "/" }}
        service-type "builtin"
        builtin-handler "not-found"
    }}
}}
observability {{
    metrics {{ enabled #false }}
}}
"#,
            ports[0]
        )
    });

    assert_eq!(status_line(ports[0], "/nothing"), "HTTP/1.1 404 Not Found");
    // The error, if any, is logged after the response is sent.
    std::thread::sleep(Duration::from_millis(500));

    let log = proxy.output();
    assert!(!log.contains("ERROR"), "{log}");
}
