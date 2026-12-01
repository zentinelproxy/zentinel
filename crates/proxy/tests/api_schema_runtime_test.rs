//! `api-schema` in the running proxy: an inline document and a schema file
//! are enforced; a schema file that cannot be read stops startup and fails
//! `zentinel test`; a reload with a schema file that no longer parses is
//! rejected, and the proxy keeps validating with the previous one.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

mod support;
use support::{listen_local, start_proxy, unused_ports};

const SPEC: &str = r#"{"openapi":"3.0.0","paths":{
 "/inline/x":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","required":["a"]}}}},"responses":{"200":{"description":"ok"}}}},
 "/file/x":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","required":["a"]}}}},"responses":{"200":{"description":"ok"}}}}
}}"#;

fn backend(listener: TcpListener) {
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut r = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                let mut len = 0;
                while r.read_line(&mut line).is_ok_and(|n| n > 0) {
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap_or(0);
                    }
                    line.clear();
                }
                let mut body = vec![0; len];
                let _ = r.read_exact(&mut body);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nbackend",
                );
            });
        }
    });
}

fn post(port: u16, path: &str, body: &str) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(
        s,
        "POST {path} HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut resp = String::new();
    let _ = s.read_to_string(&mut resp);
    let code = resp
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (code, resp)
}

fn config(port: u16, backend_port: u16, inline: &str, spec_file: &Path) -> String {
    format!(
        r#"
system {{ worker-threads 1 }}
listeners {{ listener "h1" {{ address "127.0.0.1:{port}"
    protocol "http" }} }}
routes {{
    route "inline" {{
        matches {{ path-prefix "/inline" }}
        upstream "backend"
        api-schema {{ schema-content "{inline}" }}
    }}
    route "file" {{
        matches {{ path-prefix "/file" }}
        upstream "backend"
        api-schema {{ schema-file "{spec}" }}
    }}
}}
upstreams {{ upstream "backend" {{ target "127.0.0.1:{backend_port}" }} }}
observability {{ metrics {{ enabled #false }} }}
"#,
        spec = spec_file.display()
    )
}

#[test]
fn schemas_are_enforced_and_a_broken_reload_keeps_them() {
    let (bl, bport) = listen_local();
    backend(bl);
    let dir = tempfile::tempdir().unwrap();
    let spec_path = dir.path().join("spec.json");
    std::fs::write(&spec_path, SPEC).unwrap();
    let inline = SPEC.replace('\n', "").replace('"', "\\\"");
    let (mut proxy, ports) =
        start_proxy(dir.path(), 1, |p| config(p[0], bport, &inline, &spec_path));
    let port = ports[0];

    for path in ["/inline/x", "/file/x"] {
        let (c, resp) = post(port, path, "{}");
        assert_eq!(c, 400, "{path}, invalid body: {resp}");
        assert!(
            !resp.contains(&dir.path().display().to_string()),
            "the response names the schema file: {resp}"
        );
        let (c, resp) = post(port, path, r#"{"a":1}"#);
        assert_eq!(c, 200, "{path}, valid body: {resp}");
    }

    // A reload with the schema file no longer parseable is rejected.
    std::fs::write(&spec_path, "{ not json").unwrap();
    let pid = proxy.child().id() as i32;
    assert_eq!(unsafe { libc::kill(pid, libc::SIGHUP) }, 0);
    let deadline = Instant::now() + Duration::from_secs(15);
    let rejected = |out: String| {
        out.lines()
            .any(|l| l.contains("Validator failed") && l.contains("ApiSchemaValidator"))
    };
    while !rejected(proxy.output()) {
        assert!(
            Instant::now() < deadline,
            "the reload was not rejected by the API schema check:\n{}",
            proxy.output()
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    // The previous validators are still in place.
    for path in ["/inline/x", "/file/x"] {
        let (c, resp) = post(port, path, "{}");
        assert_eq!(
            c, 400,
            "{path} after the rejected reload, invalid body: {resp}"
        );
        let (c, resp) = post(port, path, r#"{"a":1}"#);
        assert_eq!(
            c, 200,
            "{path} after the rejected reload, valid body: {resp}"
        );
    }
}

/// A config whose schema file does not exist, written into `dir`.
fn write_missing_schema_config(dir: &Path) -> (std::path::PathBuf, u16) {
    let port = unused_ports(1)[0];
    let config_path = dir.join("zentinel.kdl");
    let inline = SPEC.replace('\n', "").replace('"', "\\\"");
    // Never connected to: the proxy is not expected to get this far.
    let backend_port = unused_ports(1)[0];
    std::fs::write(
        &config_path,
        config(port, backend_port, &inline, &dir.join("missing-spec.json")),
    )
    .unwrap();
    (config_path, port)
}

#[test]
fn a_schema_file_that_cannot_be_read_stops_startup() {
    let dir = tempfile::tempdir().unwrap();
    let (config_path, port) = write_missing_schema_config(dir.path());
    let log = dir.path().join("out.log");
    let mut child = Command::new(env!("CARGO_BIN_EXE_zentinel"))
        .arg("-c")
        .arg(&config_path)
        .stdin(Stdio::null())
        .stdout(std::fs::File::create(&log).unwrap())
        .stderr(std::fs::File::create(dir.path().join("err.log")).unwrap())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut exited = false;
    let mut listening = false;
    while Instant::now() < deadline {
        if child.try_wait().unwrap().is_some() {
            exited = true;
            break;
        }
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            listening = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let status = child.wait().unwrap();
    let output = format!(
        "{}{}",
        std::fs::read_to_string(&log).unwrap_or_default(),
        std::fs::read_to_string(dir.path().join("err.log")).unwrap_or_default()
    );
    assert!(!listening, "the proxy started: {output}");
    assert!(exited, "the proxy neither exited nor listened: {output}");
    assert!(!status.success(), "{output}");
    assert!(output.contains("route 'file'"), "{output}");
}

#[test]
fn test_fails_for_a_schema_file_that_cannot_be_read() {
    let dir = tempfile::tempdir().unwrap();
    let (config_path, _) = write_missing_schema_config(dir.path());
    let output = Command::new(env!("CARGO_BIN_EXE_zentinel"))
        .args(["test", "-c", config_path.to_str().unwrap()])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output.status.success(), "`zentinel test` passed: {text}");
    assert!(text.contains("route 'file'"), "{text}");
}
