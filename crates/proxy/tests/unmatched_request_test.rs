//! A request that matches no route is answered 404, and only 404: also when
//! a reload adds a route it would match between the route lookup of
//! `early_request_filter` and the upstream selection. The request phase ran
//! without a route then, so that route's filters were not applied to it, and
//! it must not be proxied there.
//!
//! The configuration alternates between one without `/admin` and one with an
//! `/admin` route whose `redirect` filter answers every request (standing in
//! for any request-phase filter), while clients send `/admin` requests. Every
//! answer must be the 404 or the redirect, never the backend's 200.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

mod support;
use support::{listen_local, start_proxy};

/// A keep-alive backend answering every request with 200 `backend`.
fn backend(listener: TcpListener) {
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut w = stream.try_clone().unwrap();
                let mut r = BufReader::new(stream);
                loop {
                    let mut line = String::new();
                    let mut got = false;
                    while r.read_line(&mut line).is_ok_and(|n| n > 0) {
                        got = true;
                        if line == "\r\n" {
                            break;
                        }
                        line.clear();
                    }
                    if !got {
                        return;
                    }
                    if w.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nbackend")
                        .is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
}

fn config(port: u16, backend: u16, with_admin: bool) -> String {
    let admin = if with_admin {
        r#"    route "admin" {
        matches { path-prefix "/admin" }
        upstream "backend"
        filters "moved"
    }"#
    } else {
        ""
    };
    format!(
        r#"
system {{ worker-threads 2 }}
listeners {{
    listener "h1" {{
        address "127.0.0.1:{port}"
        protocol "http"
    }}
}}
filters {{
    filter "moved" {{
        type "redirect"
        status-code 301
        scheme "https"
        hostname "login.example"
    }}
}}
routes {{
    route "app" {{
        matches {{ path-prefix "/app" }}
        upstream "backend"
    }}
{admin}
}}
upstreams {{ upstream "backend" {{ target "127.0.0.1:{backend}" }} }}
observability {{ metrics {{ enabled #false }} }}
"#
    )
}

/// Status of one keep-alive `GET path`; reconnects after any error.
fn one(conn: &mut Option<BufReader<TcpStream>>, port: u16, path: &str) -> Option<u16> {
    if conn.is_none() {
        let s = TcpStream::connect(("127.0.0.1", port)).ok()?;
        s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        *conn = Some(BufReader::new(s));
    }
    let r = conn.as_mut().unwrap();
    let res = (|| {
        write!(
            r.get_mut(),
            "GET {path} HTTP/1.1\r\nHost: a.example\r\n\r\n"
        )
        .ok()?;
        let mut status = String::new();
        r.read_line(&mut status).ok()?;
        let code: u16 = status.split_whitespace().nth(1)?.parse().ok()?;
        let mut len = None;
        let mut close = false;
        loop {
            let mut h = String::new();
            if r.read_line(&mut h).ok()? == 0 {
                return None;
            }
            if h == "\r\n" {
                break;
            }
            let lower = h.to_ascii_lowercase();
            if let Some(v) = lower.strip_prefix("content-length:") {
                len = v.trim().parse::<usize>().ok();
            }
            if lower.starts_with("connection:") && lower.contains("close") {
                close = true;
            }
        }
        let mut body = vec![0; len?];
        r.read_exact(&mut body).ok()?;
        Some((code, close))
    })();
    match res {
        Some((code, close)) => {
            if close {
                *conn = None;
            }
            Some(code)
        }
        None => {
            *conn = None;
            None
        }
    }
}

/// A request that matches no route gets 404; one that does is proxied.
#[test]
fn an_unmatched_request_is_answered_404() {
    let (bl, backend_port) = listen_local();
    backend(bl);
    let dir = tempfile::tempdir().unwrap();
    let (_proxy, ports) = start_proxy(dir.path(), 1, |p| config(p[0], backend_port, false));
    for (path, status) in [("/admin", 404), ("/nowhere", 404), ("/app/x", 200)] {
        assert_eq!(one(&mut None, ports[0], path), Some(status), "{path}");
    }
}

/// Reloads that add and remove `/admin` never let an `/admin` request reach
/// the backend.
#[test]
fn a_reload_adding_a_route_does_not_proxy_a_request_that_matched_none() {
    const RELOADS: usize = 200;
    const WORKERS: usize = 16;

    let (bl, backend_port) = listen_local();
    backend(bl);
    let dir = tempfile::tempdir().unwrap();
    let (mut proxy, ports) = start_proxy(dir.path(), 1, |p| config(p[0], backend_port, false));
    let port = ports[0];
    let path = dir.path().join("zentinel.kdl");
    let pid = proxy.child().id() as i32;

    let stop = Arc::new(AtomicBool::new(false));
    let proxied = Arc::new(AtomicUsize::new(0));
    let not_found = Arc::new(AtomicUsize::new(0));
    let redirected = Arc::new(AtomicUsize::new(0));
    let mut workers = Vec::new();
    for _ in 0..WORKERS {
        let stop = stop.clone();
        let counts = [proxied.clone(), not_found.clone(), redirected.clone()];
        workers.push(std::thread::spawn(move || {
            let mut conn = None;
            while !stop.load(Ordering::Relaxed) {
                let counter = match one(&mut conn, port, "/admin") {
                    Some(200) => &counts[0],
                    Some(404) => &counts[1],
                    Some(301) => &counts[2],
                    _ => continue,
                };
                counter.fetch_add(1, Ordering::Relaxed);
            }
        }));
    }

    let started = Instant::now();
    for i in 0..RELOADS {
        std::fs::write(&path, config(port, backend_port, i % 2 == 0)).unwrap();
        assert_eq!(unsafe { libc::kill(pid, libc::SIGHUP) }, 0);
        std::thread::sleep(Duration::from_millis(100));
    }
    stop.store(true, Ordering::Relaxed);
    for w in workers {
        let _ = w.join();
    }

    let output = proxy.output();
    let applied = output
        .matches("Routes of the global listeners reloaded successfully")
        .count();
    let (proxied, not_found, redirected) = (
        proxied.load(Ordering::Relaxed),
        not_found.load(Ordering::Relaxed),
        redirected.load(Ordering::Relaxed),
    );
    println!(
        "{RELOADS} reloads in {:?} ({applied} applied): {not_found} answered 404, \
         {redirected} redirected, {proxied} proxied",
        started.elapsed()
    );
    // The test exercised both configurations.
    assert!(
        applied >= RELOADS / 2,
        "only {applied} reloads were applied"
    );
    assert!(
        not_found > 0 && redirected > 0,
        "{not_found} / {redirected}"
    );
    assert_eq!(
        proxied, 0,
        "/admin requests were proxied without the filters of the route they reached"
    );
}
