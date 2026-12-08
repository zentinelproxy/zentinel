//! SIGUSR1 reopens the log files; SIGUSR2 is ignored. Neither ends the process.
//!
//! Both signals terminate a process by default, and nothing handled them, so
//! the `kill -USR1` of a logrotate `postrotate` script stopped the proxy.
//!
//! Runs the real binary: a request is logged, the log is moved away the way
//! logrotate does, SIGUSR1 is sent, and the next request must land in a new
//! file at the original path.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

// The proxy's stdout is read line by line here, so it is started by hand
// rather than with `support::start_proxy`; its port is released before the
// proxy binds it, so `start_proxy` below retries when someone else takes it
// first.
mod support;
use support::{listen_local, unused_ports};

/// Start a backend on a port of its own choosing and return that port. The
/// listener is never released, so this cannot race.
fn backend() -> u16 {
    let (listener, port) = listen_local();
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
    port
}

fn get(proxy: u16, path: &str) -> Option<u16> {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy)).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .ok()?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    response.split_whitespace().nth(1)?.parse().ok()
}

struct Proxy {
    child: Child,
    lines: mpsc::Receiver<String>,
    log: Vec<String>,
    stderr: PathBuf,
}

impl Proxy {
    fn try_start(config: &Path, port: u16) -> Result<Self, String> {
        let stderr = config.with_extension("stderr");
        let mut child = support::spawn(
            Command::new(env!("CARGO_BIN_EXE_zentinel"))
                .arg("-c")
                .arg(config)
                .stdout(Stdio::piped())
                .stderr(std::fs::File::create(&stderr).unwrap()),
        );
        let (tx, lines) = mpsc::channel();
        let stdout = child.stdout.take().unwrap();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let mut proxy = Self {
            child,
            lines,
            log: Vec::new(),
            stderr,
        };
        proxy.try_wait_for("Zentinel proxy started successfully")?;
        // The line is logged before the listeners are bound.
        let deadline = Instant::now() + Duration::from_secs(30);
        while TcpStream::connect(("127.0.0.1", port)).is_err() {
            if let Some(status) = proxy.child.try_wait().unwrap() {
                return Err(format!(
                    "the proxy exited ({status:?}) before it listened; log:\n{}",
                    proxy.drain_log()
                ));
            }
            if Instant::now() > deadline {
                return Err("the proxy never listened".to_string());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(proxy)
    }

    fn drain_log(&mut self) -> String {
        while let Ok(line) = self.lines.try_recv() {
            self.log.push(line);
        }
        let stderr = std::fs::read_to_string(&self.stderr).unwrap_or_default();
        format!("{}\n--- stderr ---\n{stderr}", self.log.join("\n"))
    }

    fn wait_for(&mut self, needle: &str) {
        if let Err(message) = self.try_wait_for(needle) {
            panic!("{message}");
        }
    }

    /// Read the proxy's output until a line contains `needle`.
    fn try_wait_for(&mut self, needle: &str) -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            match self.lines.recv_timeout(Duration::from_millis(100)) {
                Ok(line) => {
                    let found = line.contains(needle);
                    self.log.push(line);
                    if found {
                        return Ok(());
                    }
                }
                Err(_) => {
                    if let Some(status) = self.child.try_wait().unwrap() {
                        return Err(format!(
                            "the proxy exited ({status:?}) before {needle:?}; log:\n{}",
                            self.drain_log()
                        ));
                    }
                }
            }
        }
        Err(format!("never saw {needle:?}; log:\n{}", self.drain_log()))
    }

    fn signal(&self, sig: libc::c_int) {
        // SAFETY: plain kill(2) on our own child's pid.
        assert_eq!(
            unsafe { libc::kill(self.child.id() as libc::pid_t, sig) },
            0
        );
    }

    fn assert_alive(&mut self, after: &str) {
        let status = self.child.try_wait().unwrap();
        assert!(
            status.is_none(),
            "the proxy exited ({status:?}) after {after}; log:\n{}",
            self.drain_log()
        );
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The config: a proxy on `proxy_port` in front of the backend, with an access
/// log at `access` and an error log next to it. A pid file turns on nothing by
/// itself; the daemon test passes `-d`.
fn config_text(
    dir: &Path,
    proxy_port: u16,
    backend_port: u16,
    access: &Path,
    pid_file: &Path,
) -> String {
    format!(
        r#"
system {{
    worker-threads 1
    pid-file "{pid_file}"
}}
listeners {{
    listener "http" {{
        address "127.0.0.1:{proxy_port}"
        protocol "http"
    }}
}}
routes {{
    route "default" {{
        matches {{ path-prefix "/" }}
        upstream "backend"
    }}
}}
upstreams {{
    upstream "backend" {{
        target "127.0.0.1:{backend_port}"
    }}
}}
observability {{
    metrics {{ enabled #false }}
    logging {{
        access-log {{
            enabled #true
            file "{access}"
            format "json"
            buffer-size 1
        }}
        // Kept apart from the default error log under /var/log/zentinel, so
        // the test writes nothing outside its temp dir.
        error-log {{
            enabled #true
            file "{error}"
        }}
    }}
}}
"#,
        access = access.display(),
        error = dir.join("error.log").display(),
        pid_file = pid_file.display(),
    )
}

/// Write the config for a fresh port and start the proxy on it. Another process
/// can take the port between the probe and the bind, so a proxy that dies
/// before it listens is tried again on a new port.
fn start_proxy(dir: &Path, backend_port: u16, access: &Path) -> (Proxy, u16) {
    let config = dir.join("zentinel.kdl");
    let pid_file = dir.join("zentinel.pid");
    let mut last = String::new();
    for _ in 0..5 {
        let proxy_port = unused_ports(1)[0];
        std::fs::write(
            &config,
            config_text(dir, proxy_port, backend_port, access, &pid_file),
        )
        .unwrap();
        match Proxy::try_start(&config, proxy_port) {
            Ok(proxy) => return (proxy, proxy_port),
            Err(message) => last = message,
        }
    }
    panic!("the proxy would not start on 5 ports; last attempt:\n{last}");
}

/// After `/before` was logged and the log moved to `rotated`, `/after` must be
/// in the new file at `access` and not in the moved one.
fn assert_rotated(access: &Path, rotated: &Path) {
    // A proxy with `buffer-size 1` writes through, but give it a moment.
    let deadline = Instant::now() + Duration::from_secs(5);
    let new = loop {
        let new = std::fs::read_to_string(access).unwrap_or_default();
        if new.contains("/after") || Instant::now() > deadline {
            break new;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let old = std::fs::read_to_string(rotated).unwrap();
    assert!(old.contains("/before") && !old.contains("/after"), "{old}");
    assert!(new.contains("/after") && !new.contains("/before"), "{new}");
}

#[test]
fn sigusr1_reopens_the_logs_and_sigusr2_is_ignored() {
    let backend_port = backend();

    let dir = tempfile::tempdir().unwrap();
    let access = dir.path().join("access.log");
    let rotated = dir.path().join("access.log.1");

    let (mut proxy, proxy_port) = start_proxy(dir.path(), backend_port, &access);

    assert_eq!(get(proxy_port, "/before"), Some(200));
    std::fs::rename(&access, &rotated).unwrap();

    proxy.signal(libc::SIGUSR2);
    proxy.wait_for("Received SIGUSR2");
    proxy.assert_alive("SIGUSR2");

    proxy.signal(libc::SIGUSR1);
    proxy.wait_for("Log files reopened");
    proxy.assert_alive("SIGUSR1");

    assert_eq!(get(proxy_port, "/after"), Some(200));
    assert_rotated(&access, &rotated);
}

/// Kills the daemon, whatever happens to the test.
struct Daemon {
    pid_file: std::path::PathBuf,
    log: std::path::PathBuf,
}

impl Daemon {
    fn pid(&self) -> libc::pid_t {
        std::fs::read_to_string(&self.pid_file)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .expect("the pid file names a process")
    }

    fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    fn alive(&self) -> bool {
        // SAFETY: signal 0 only checks that the process exists.
        unsafe { libc::kill(self.pid(), 0) == 0 }
    }

    fn signal(&self, sig: libc::c_int) {
        // SAFETY: plain kill(2) on the daemon's pid.
        assert_eq!(unsafe { libc::kill(self.pid(), sig) }, 0);
    }

    fn wait_for_log(&self, needle: &str) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if self.log().contains(needle) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("never saw {needle:?}; log:\n{}", self.log());
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if let Some(pid) = std::fs::read_to_string(&self.pid_file)
            .ok()
            .and_then(|s| s.trim().parse::<libc::pid_t>().ok())
        {
            // SAFETY: plain kill(2) on the daemon's pid.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }
}

/// The same as above for `-d`: the daemon keeps the launcher's stdout and
/// stderr, which go to a file here, and the signals go to the pid in the pid
/// file. Before #582 the thread reading the signals did not survive the fork.
#[test]
fn sigusr1_reopens_the_logs_and_sigusr2_is_ignored_in_a_daemon() {
    let backend_port = backend();

    let dir = tempfile::tempdir().unwrap();
    let access = dir.path().join("access.log");
    let rotated = dir.path().join("access.log.1");
    let config = dir.path().join("zentinel.kdl");
    let pid_file = dir.path().join("zentinel.pid");
    let proxy_port = unused_ports(1)[0];
    std::fs::write(
        &config,
        config_text(dir.path(), proxy_port, backend_port, &access, &pid_file),
    )
    .unwrap();

    let log = dir.path().join("daemon.log");
    let out = std::fs::File::create(&log).unwrap();
    let mut launcher = support::spawn(
        Command::new(env!("CARGO_BIN_EXE_zentinel"))
            .arg("-d")
            .arg("-c")
            .arg(&config)
            .stdin(Stdio::null())
            .stdout(Stdio::from(out.try_clone().unwrap()))
            .stderr(Stdio::from(out)),
    );
    let daemon = Daemon { pid_file, log };

    let status = launcher.wait().unwrap();
    assert!(
        status.success(),
        "launcher: {status}; log:\n{}",
        daemon.log()
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    while get(proxy_port, "/ready").is_none() {
        assert!(
            Instant::now() < deadline,
            "the daemon never answered; log:\n{}",
            daemon.log()
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    assert_eq!(get(proxy_port, "/before"), Some(200));
    std::fs::rename(&access, &rotated).unwrap();

    daemon.signal(libc::SIGUSR2);
    daemon.wait_for_log("Received SIGUSR2");
    assert!(daemon.alive(), "the daemon died on SIGUSR2");

    daemon.signal(libc::SIGUSR1);
    daemon.wait_for_log("Log files reopened");
    assert!(daemon.alive(), "the daemon died on SIGUSR1");

    assert_eq!(get(proxy_port, "/after"), Some(200));
    assert_rotated(&access, &rotated);
}
