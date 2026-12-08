//! Ports and proxy processes for the integration tests that run the real
//! binary (#868).
//!
//! Picking a port by binding it, dropping the listener and binding it again
//! later races with every other socket opened in between: a parallel test's
//! outgoing connection, or the proxy's own upstream connections, can take the
//! port, and the test fails with `AddrInUse` or a proxy that never listens.
//! So:
//!
//! - in-test servers (backends, fake upstreams) bind with [`listen_local`]
//!   and keep the listener, so the port is theirs from the start;
//! - the proxy, which has to be told its ports in its config, gets them from
//!   a range no listener on port 0 is given ([`unused_ports`]) and is started
//!   with [`start_proxy`], which starts it again on fresh ports when one of
//!   them was taken, and keeps its output so a failure shows why;
//! - no listener is opened here while a process is being spawned
//!   ([`no_spawn_meanwhile`]), so the process cannot inherit one. A test that
//!   does not use [`start_proxy`] spawns its processes with [`spawn`] or
//!   [`output`].

#![allow(dead_code)]

use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Held while a listener is opened and while a process is spawned, so that the
/// two do not happen at the same time.
///
/// macOS has no way to open a socket with close-on-exec already set: the
/// standard library sets it with a second call. A process that a parallel test
/// spawns between the two inherits the socket and keeps it listening for as
/// long as it runs. If the socket was opened by [`unused_ports`] to see
/// whether a port is free, connections to the port then succeed and are never
/// answered, and the proxy that was given the port cannot bind it.
fn no_spawn_meanwhile() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    // A test that panics while it holds the lock must not fail the others.
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

/// [`Command::spawn`], while no listener is being opened here (see
/// [`no_spawn_meanwhile`]). For a process that a test starts itself.
pub fn spawn(command: &mut Command) -> Child {
    let _guard = no_spawn_meanwhile();
    command
        .spawn()
        .unwrap_or_else(|e| panic!("spawn {command:?}: {e}"))
}

/// [`Command::output`], with the process started by [`spawn`].
///
/// It replaces any `Stdio` set on `command`, where [`Command::output`] keeps
/// it: stdin is null, and stdout and stderr are captured.
pub fn output(command: &mut Command) -> Output {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    spawn(command).wait_with_output().unwrap()
}

/// A listener on a port of the loopback address that the system picked,
/// and that port.
pub fn listen_local() -> (TcpListener, u16) {
    let _guard = no_spawn_meanwhile();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

/// The ports [`unused_ports`] hands out: below the ranges the system picks
/// ephemeral ports from (Linux 32768..60999, macOS 49152..65535), so no
/// [`listen_local`] listener or outgoing connection of a parallel test can
/// take one between the check and the proxy's bind.
const PROXY_PORTS: std::ops::Range<u16> = 20000..32000;

/// `n` distinct ports for a child process to bind, that were free a moment
/// ago. Only for ports a child binds itself; anything in-test uses
/// [`listen_local`].
///
/// Each test binary walks [`PROXY_PORTS`] from its own starting point, so
/// no two calls in a binary get the same port.
pub fn unused_ports(n: usize) -> Vec<u16> {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(u32::MAX);
    let span = u32::from(PROXY_PORTS.end - PROXY_PORTS.start);
    let _ = NEXT.compare_exchange(
        u32::MAX,
        std::process::id().wrapping_mul(613) % span,
        Ordering::SeqCst,
        Ordering::SeqCst,
    );
    let mut ports = Vec::with_capacity(n);
    for _ in 0..span {
        if ports.len() == n {
            break;
        }
        let offset = NEXT.fetch_add(1, Ordering::SeqCst) % span;
        let port = PROXY_PORTS.start + offset as u16;
        let _guard = no_spawn_meanwhile();
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            ports.push(port);
        }
    }
    assert_eq!(ports.len(), n, "{n} free ports in {PROXY_PORTS:?}");
    ports
}

/// What the proxy logs when a port it was given is taken. It keeps running
/// in both cases (pingora retries the listener; the metrics server is left
/// off), so the process does not exit.
const PORT_TAKEN: [&str; 2] = ["is in use, will try again", "Failed to bind metrics server"];

/// A running proxy: killed on drop, its log (stdout) and stderr kept in
/// files that are printed when the test fails.
pub struct ProxyProcess {
    child: Child,
    stdout: PathBuf,
    stderr: PathBuf,
}

impl ProxyProcess {
    /// The proxy's stderr so far.
    pub fn stderr(&self) -> String {
        std::fs::read_to_string(&self.stderr).unwrap_or_default()
    }

    /// The proxy's log (it logs to stdout) and stderr so far.
    pub fn output(&self) -> String {
        let stdout = std::fs::read_to_string(&self.stdout).unwrap_or_default();
        format!("{stdout}{}", self.stderr())
    }

    /// The child process, for tests that signal or wait on it.
    pub fn child(&mut self) -> &mut Child {
        &mut self.child
    }
}

impl Drop for ProxyProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!("--- zentinel output ---\n{}", tail(&self.output(), 8000));
        }
    }
}

fn tail(text: &str, max: usize) -> &str {
    let start = text.len().saturating_sub(max);
    let start = (start..text.len())
        .find(|&i| text.is_char_boundary(i))
        .unwrap_or(text.len());
    &text[start..]
}

/// Starts the proxy with the config `config(&ports)` writes for `n` fresh
/// ports, and waits until it accepts connections on every one of them.
///
/// The config is written to `dir/zentinel.kdl`. When the proxy exits before
/// it listens or logs that a port was taken, it is started again on new
/// ports, a few times, before the test fails with the proxy's output. Its
/// log goes to a file; `customize` may send stdout elsewhere instead.
pub fn start_proxy(
    dir: &Path,
    n: usize,
    config: impl Fn(&[u16]) -> String,
) -> (ProxyProcess, Vec<u16>) {
    start_proxy_with(dir, n, config, |_| {})
}

/// [`start_proxy`], letting `customize` add arguments or environment to the
/// command before it is spawned.
pub fn start_proxy_with(
    dir: &Path,
    n: usize,
    config: impl Fn(&[u16]) -> String,
    customize: impl Fn(&mut Command),
) -> (ProxyProcess, Vec<u16>) {
    let path = dir.join("zentinel.kdl");
    let mut last = String::new();
    for attempt in 1..=5 {
        let ports = unused_ports(n);
        std::fs::write(&path, config(&ports)).unwrap();
        let stdout = dir.join(format!("zentinel-{attempt}.log"));
        let stderr = dir.join(format!("zentinel-{attempt}.stderr"));
        let mut command = Command::new(env!("CARGO_BIN_EXE_zentinel"));
        command
            .arg("-c")
            .arg(&path)
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(&stdout).unwrap())
            .stderr(std::fs::File::create(&stderr).unwrap());
        customize(&mut command);
        let mut proxy = ProxyProcess {
            child: spawn(&mut command),
            stdout,
            stderr,
        };
        match wait_listening(&mut proxy, &ports) {
            Ok(()) => return (proxy, ports),
            Err(reason) => {
                // Dropping `proxy` kills it.
                last = format!(
                    "attempt {attempt}: {reason}\n{}",
                    tail(&proxy.output(), 8000)
                );
            }
        }
    }
    panic!("the proxy never started listening\n{last}");
}

/// Waits until the proxy accepts connections on every port, or fails when
/// it exits first, logs that a port was taken, or does not listen within 30
/// seconds.
fn wait_listening(proxy: &mut ProxyProcess, ports: &[u16]) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(30);
    for &port in ports {
        loop {
            port_taken(proxy)?;
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                break;
            }
            if let Some(status) = proxy.child.try_wait().unwrap() {
                return Err(format!("exited ({status}) before listening on {port}"));
            }
            if Instant::now() >= deadline {
                return Err(format!("not listening on {port} after 30s"));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    // A port another process happened to hold would also answer. Give the
    // proxy a moment to log that, then make sure it is still running.
    std::thread::sleep(Duration::from_millis(100));
    port_taken(proxy)?;
    match proxy.child.try_wait().unwrap() {
        Some(status) => Err(format!("exited ({status}) right after starting")),
        None => Ok(()),
    }
}

/// Fails when the proxy logged that one of its ports was taken.
fn port_taken(proxy: &ProxyProcess) -> Result<(), String> {
    let output = proxy.output();
    match PORT_TAKEN.iter().find(|m| output.contains(**m)) {
        Some(message) => Err(format!("a port was taken: \"{message}\"")),
        None => Ok(()),
    }
}
