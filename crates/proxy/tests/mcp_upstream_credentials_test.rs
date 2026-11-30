//! MCP upstream credentials (#793, phase 3): an upstream MCP server is sent
//! the credential the operator configured, from an environment variable or
//! a file, on every request -- proxied, or made by the gateway itself on a
//! multiplexing route -- and never the client's token. The credential is
//! read at startup and on every reload, and is never written to the proxy's
//! output or the audit log.
//!
//! Runs the real binary against a key set stub and MCP server stubs that
//! record every request they are sent, headers and body.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self as sig, KeyPair};
use base64::Engine;
use serde_json::{json, Value};

mod support;
use support::{listen_local, start_proxy_with, unused_ports, ProxyProcess};

const SESSION_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

// === Keys and tokens (as in mcp_authorization_test) ===

fn b64(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

/// Read `SEQUENCE { INTEGER n, INTEGER e }` (PKCS#1 RSAPublicKey).
fn rsa_components(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    fn read(der: &[u8], at: &mut usize) -> Vec<u8> {
        *at += 1; // tag
        let mut len = der[*at] as usize;
        *at += 1;
        if len & 0x80 != 0 {
            let n = len & 0x7f;
            len = 0;
            for _ in 0..n {
                len = (len << 8) | der[*at] as usize;
                *at += 1;
            }
        }
        let value = der[*at..*at + len].to_vec();
        *at += len;
        value
    }
    let seq = read(der, &mut 0);
    let mut at = 0;
    let n = read(&seq, &mut at);
    let e = read(&seq, &mut at);
    let strip = |v: Vec<u8>| v.into_iter().skip_while(|b| *b == 0).collect::<Vec<_>>();
    (strip(n), strip(e))
}

struct SigningKey {
    pair: sig::RsaKeyPair,
}

impl SigningKey {
    fn generate() -> Self {
        Self {
            pair: sig::RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap(),
        }
    }

    fn jwks(&self) -> String {
        let (n, e) = rsa_components(self.pair.public_key().as_ref());
        json!({"keys":[{"kty":"RSA","kid":"k1","use":"sig","alg":"RS256",
            "n":b64(&n),"e":b64(&e)}]})
        .to_string()
    }

    fn sign(&self, claims: &Value) -> String {
        let header = json!({"alg":"RS256","typ":"at+jwt","kid":"k1"});
        let input = format!(
            "{}.{}",
            b64(header.to_string().as_bytes()),
            b64(claims.to_string().as_bytes())
        );
        let mut out = vec![0; self.pair.public_modulus_len()];
        self.pair
            .sign(
                &sig::RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                input.as_bytes(),
                &mut out,
            )
            .unwrap();
        format!("{input}.{}", b64(&out))
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

// === Stubs ===

/// Read one HTTP/1.1 request off `reader`: its head and body. `None` at the
/// end of the connection.
fn read_request(reader: &mut BufReader<TcpStream>) -> Option<(String, String)> {
    let mut head = String::new();
    let mut length = 0usize;
    let mut line = String::new();
    while reader.read_line(&mut line).is_ok() && line != "\r\n" && !line.is_empty() {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse().unwrap_or(0);
            }
        }
        head.push_str(&line);
        line.clear();
    }
    if head.is_empty() {
        return None;
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).ok()?;
    Some((head, String::from_utf8_lossy(&body).into_owned()))
}

/// A key set server: answers every request with `body`.
fn start_jwks(body: String) -> u16 {
    let (listener, port) = listen_local();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let body = body.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let _ = read_request(&mut reader);
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\
                     Content-Length: {}\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    port
}

/// Which MCP revision a stub speaks.
#[derive(Clone, Copy, PartialEq)]
enum Era {
    /// 2026-07-28: answers `server/discover`, no handshake.
    Modern,
    /// 2025-11-25: refuses `server/discover` as an unknown method in a
    /// `200`, so the gateway opens a session with `initialize`.
    Legacy,
}

/// An MCP server stub that records every request it is sent.
struct Mcp {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Mcp {
    fn start(era: Era) -> Self {
        let (listener, port) = listen_local();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let seen = Arc::clone(&record);
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    while let Some((head, body)) = read_request(&mut reader) {
                        seen.lock().unwrap().push(format!("{head}\r\n{body}"));
                        let doc: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                        let method = doc.get("method").and_then(Value::as_str).unwrap_or("");
                        let id = doc.get("id").cloned();
                        let reply = match (method, id) {
                            (_, None) => None,
                            ("server/discover", Some(id)) if era == Era::Legacy => Some(json!({
                                "jsonrpc":"2.0","id":id,
                                "error":{"code":-32601,"message":"Method not found"}})),
                            ("server/discover", Some(id)) => Some(json!({
                                "jsonrpc":"2.0","id":id,
                                "result":{"supportedVersions":["2026-07-28"],
                                    "capabilities":{"tools":{}},
                                    "serverInfo":{"name":"stub","version":"1"}}})),
                            ("initialize", Some(id)) => Some(json!({
                                "jsonrpc":"2.0","id":id,
                                "result":{"protocolVersion":"2025-11-25",
                                    "capabilities":{"tools":{}},
                                    "serverInfo":{"name":"stub","version":"1"}}})),
                            ("tools/list", Some(id)) => Some(json!({
                                "jsonrpc":"2.0","id":id,
                                "result":{"tools":[{"name":"search",
                                    "inputSchema":{"type":"object"}}]}})),
                            (_, Some(id)) => Some(json!({
                                "jsonrpc":"2.0","id":id,
                                "result":{"content":[{"type":"text","text":"ok"}]}})),
                        };
                        let written = match reply {
                            None => {
                                write!(stream, "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
                            }
                            Some(reply) => {
                                let reply = reply.to_string();
                                let session = if era == Era::Legacy {
                                    "Mcp-Session-Id: stub-session\r\n"
                                } else {
                                    ""
                                };
                                write!(
                                    stream,
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                                     {session}Content-Length: {}\r\n\r\n{reply}",
                                    reply.len()
                                )
                            }
                        };
                        if written.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        Self { port, seen }
    }

    fn requests(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }

    /// The `Authorization` header values of every request so far, one per
    /// request (`None` for a request without one).
    fn authorizations(&self) -> Vec<Option<String>> {
        self.requests()
            .iter()
            .map(|r| {
                let values: Vec<&str> = r
                    .split("\r\n\r\n")
                    .next()
                    .unwrap_or("")
                    .lines()
                    .filter_map(|line| {
                        let (n, v) = line.split_once(':')?;
                        n.trim()
                            .eq_ignore_ascii_case("authorization")
                            .then(|| v.trim())
                    })
                    .collect();
                assert!(values.len() <= 1, "Authorization sent twice: {r}");
                values.first().map(|v| v.to_string())
            })
            .collect()
    }

    /// Wait until a request whose body contains `needle` has arrived.
    fn wait_for(&self, needle: &str) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !self.requests().iter().any(|r| r.contains(needle)) {
            assert!(
                Instant::now() < deadline,
                "no request with {needle} arrived: {:?}",
                self.requests()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

// === Requests ===

struct Response {
    status: u16,
    head: String,
    body: String,
}

impl std::fmt::Debug for Response {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}\n{}", self.head, self.body)
    }
}

impl Response {
    fn header(&self, name: &str) -> Option<String> {
        self.head.lines().find_map(|line| {
            let (n, v) = line.split_once(':')?;
            n.trim()
                .eq_ignore_ascii_case(name)
                .then(|| v.trim().to_string())
        })
    }
}

/// POST `body` to `path` on the proxy, with `extra` header lines.
fn post(port: u16, path: &str, body: &str, extra: &str) -> Response {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    write!(
        stream,
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\
         Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n\
         MCP-Protocol-Version: 2026-07-28\r\n{extra}Content-Length: {}\r\n\r\n{body}",
        body.len(),
    )
    .unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let raw = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    Response {
        status: head
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
        head: head.to_string(),
        body: body.to_string(),
    }
}

fn rpc(method: &str) -> String {
    json!({"jsonrpc":"2.0","id":1,"method":method}).to_string()
}

fn tool_call(tool: &str) -> String {
    json!({"jsonrpc":"2.0","id":7,"method":"tools/call",
        "params":{"name":tool,"arguments":{"q":"x"}}})
    .to_string()
}

fn bearer(token: &str) -> String {
    format!("Authorization: Bearer {token}\r\n")
}

/// Write a secret file readable only by its owner, as an operator would.
fn write_secret(path: &Path, value: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, value).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

// === Credentials on plain and multiplexing routes ===

const PLAIN_SECRET: &str = "plain-file-secret-6c1f0a";
const A_SECRET: &str = "a-env-secret-93be71";
const B_SECRET: &str = "b-file-secret-0d4c22";
const A_ENV: &str = "ZENTINEL_TEST_MCP_A_TOKEN";

struct Setup {
    proxy: ProxyProcess,
    port: u16,
    key: SigningKey,
    issuer: String,
    audit_log: PathBuf,
    plain: Mcp,
    mux_a: Mcp,
    mux_b: Mcp,
    mux_c: Mcp,
    _dir: tempfile::TempDir,
}

/// A plain route at `/mcp` with a credential from a file, and a multiplexing
/// one at `/mux` whose upstreams are a 2025 server with a credential from
/// the environment, a 2026-07-28 server with one from a file, and a server
/// with none. Both routes have `authorization`. The proxy logs at debug
/// level, so a secret logged anywhere it could be would show.
fn setup() -> Setup {
    let key = SigningKey::generate();
    let issuer = format!("http://127.0.0.1:{}", start_jwks(key.jwks()));
    let plain = Mcp::start(Era::Modern);
    let mux_a = Mcp::start(Era::Legacy);
    let mux_b = Mcp::start(Era::Modern);
    let mux_c = Mcp::start(Era::Modern);
    let dir = tempfile::tempdir().unwrap();
    let plain_file = dir.path().join("plain-token");
    let b_file = dir.path().join("b-token");
    write_secret(&plain_file, &format!("{PLAIN_SECRET}\n"));
    write_secret(&b_file, B_SECRET);
    let audit_log = dir.path().join("audit.log");
    let config = |ports: &[u16]| {
        let port = ports[0];
        let authorization = |path: &str| {
            format!(
                r#"authorization {{
                resource "http://127.0.0.1:{port}{path}"
                authorization-server "{issuer}"
                jwks-uri "{issuer}/jwks.json"
            }}"#
            )
        };
        format!(
            r#"
system {{ worker-threads 2 }}
listeners {{
    listener "http" {{
        address "127.0.0.1:{port}"
        protocol "http"
    }}
}}
upstreams {{
    upstream "plain" {{ target "127.0.0.1:{plain}" }}
    upstream "mux-a" {{ target "127.0.0.1:{a}" }}
    upstream "mux-b" {{ target "127.0.0.1:{b}" }}
    upstream "mux-c" {{ target "127.0.0.1:{c}" }}
}}
routes {{
    route "plain" {{
        matches {{ path "/mcp" }}
        upstream "plain"
        policies {{
            request-headers {{
                set {{ Authorization "Bearer operator-set" }}
            }}
        }}
        mcp {{
            require-validated-version #false
            {plain_auth}
            credentials {{ bearer-file "{plain_file}" }}
        }}
    }}
    route "mux" {{
        matches {{ path "/mux" }}
        upstream "mux-a"
        mcp {{
            require-validated-version #false
            session-key "{SESSION_KEY}"
            upstreams {{
                upstream "mux-a" prefix="a" path="/mcp" {{
                    credentials {{ bearer-env "{A_ENV}" }}
                }}
                upstream "mux-b" prefix="b" path="/mcp" {{
                    credentials {{ bearer-file "{b_file}" }}
                }}
                upstream "mux-c" prefix="c" path="/mcp"
            }}
            {mux_auth}
        }}
    }}
}}
observability {{
    metrics {{ enabled #false }}
    logging {{
        audit-log {{
            file "{audit}"
            buffer-size 1
        }}
    }}
}}
"#,
            plain = plain.port,
            a = mux_a.port,
            b = mux_b.port,
            c = mux_c.port,
            plain_auth = authorization("/mcp"),
            mux_auth = authorization("/mux"),
            plain_file = plain_file.display(),
            b_file = b_file.display(),
            audit = audit_log.display(),
        )
    };
    let (proxy, ports) = start_proxy_with(dir.path(), 1, config, |command| {
        command.env(A_ENV, A_SECRET).env("RUST_LOG", "debug");
    });
    Setup {
        proxy,
        port: ports[0],
        key,
        issuer,
        audit_log,
        plain,
        mux_a,
        mux_b,
        mux_c,
        _dir: dir,
    }
}

impl Setup {
    fn token(&self, path: &str) -> String {
        self.key.sign(&json!({
            "iss": self.issuer,
            "aud": format!("http://127.0.0.1:{}{path}", self.port),
            "sub": "alice",
            "client_id": "https://app.example.com/client.json",
            "scope": "mcp:call",
            "iat": now(),
            "exp": now() + 600,
        }))
    }

    /// POST with a valid token for `path`, once the key set is fetched.
    fn call(&self, path: &str, body: &str) -> Response {
        let token = self.token(path);
        let deadline = Instant::now() + Duration::from_secs(40);
        loop {
            let r = post(self.port, path, body, &bearer(&token));
            if r.status != 503 || Instant::now() > deadline {
                return r;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

/// On a plain route the upstream gets the configured credential, in place
/// of the client's token and of the route's own `set "Authorization"`.
#[test]
fn a_plain_route_sends_the_configured_bearer_and_never_the_clients() {
    let s = setup();
    let token = s.token("/mcp");
    let r = s.call("/mcp", &tool_call("search"));
    assert_eq!(r.status, 200, "{r:?}");
    let r = s.call("/mcp", &rpc("tools/list"));
    assert_eq!(r.status, 200, "{r:?}");

    let seen = s.plain.authorizations();
    assert!(seen.len() >= 2, "{:?}", s.plain.requests());
    for auth in &seen {
        assert_eq!(auth.as_deref(), Some(&*format!("Bearer {PLAIN_SECRET}")));
    }
    for request in s.plain.requests() {
        assert!(!request.contains(&token), "{request}");
        assert!(!request.contains("operator-set"), "{request}");
    }
}

/// On a multiplexing route each upstream gets its own credential, on the
/// requests the gateway makes itself (the era probe, `initialize` and its
/// notification, listings, a forwarded notification) and on proxied tool
/// calls; an upstream without one gets no `Authorization` at all. Nothing
/// the proxy writes -- its log at debug level, its stderr, the audit log --
/// holds a secret.
#[test]
fn a_multiplexed_route_sends_each_upstream_its_own_credential() {
    let s = setup();
    let token = s.token("/mux");

    // Originated: the listing probes each upstream's era, opens a session
    // on the 2025 one, and asks every one.
    let r = s.call("/mux", &rpc("tools/list"));
    assert_eq!(r.status, 200, "{r:?}");
    assert!(
        r.body.contains("a.search") && r.body.contains("b.search") && r.body.contains("c.search"),
        "{r:?}"
    );
    let session = r.header("mcp-session-id").expect("a gateway session token");
    let with_session = format!("{}Mcp-Session-Id: {session}\r\n", bearer(&token));

    // Proxied: a tool call to each.
    for tool in ["a.search", "b.search", "c.search"] {
        let r = post(s.port, "/mux", &tool_call(tool), &with_session);
        assert_eq!(r.status, 200, "{tool}: {r:?}");
    }

    // Originated, in the background: a notification goes to the upstream
    // holding a session (the 2025 one).
    let cancelled = json!({"jsonrpc":"2.0","method":"notifications/cancelled",
        "params":{"requestId":"x"}})
    .to_string();
    let r = post(s.port, "/mux", &cancelled, &with_session);
    assert_eq!(r.status, 202, "{r:?}");
    s.mux_a.wait_for("notifications/cancelled");

    // A fresh client, without a session: its tool call opens the 2025
    // upstream's session first, then is proxied.
    let r = s.call("/mux", &tool_call("a.search"));
    assert_eq!(r.status, 200, "{r:?}");

    let a = s.mux_a.requests();
    for method in [
        "server/discover",
        "\"initialize\"",
        "notifications/initialized",
        "tools/list",
        "tools/call",
        "notifications/cancelled",
    ] {
        assert!(
            a.iter().any(|r| r.contains(method)),
            "mux-a was sent no {method}: {a:?}"
        );
    }
    let b = s.mux_b.requests();
    for method in ["server/discover", "tools/list", "tools/call"] {
        assert!(
            b.iter().any(|r| r.contains(method)),
            "mux-b was sent no {method}: {b:?}"
        );
    }
    for auth in s.mux_a.authorizations() {
        assert_eq!(
            auth.as_deref(),
            Some(&*format!("Bearer {A_SECRET}")),
            "{a:?}"
        );
    }
    for auth in s.mux_b.authorizations() {
        assert_eq!(
            auth.as_deref(),
            Some(&*format!("Bearer {B_SECRET}")),
            "{b:?}"
        );
    }
    for auth in s.mux_c.authorizations() {
        assert_eq!(auth, None, "{:?}", s.mux_c.requests());
    }
    assert!(s.mux_c.requests().len() >= 2);

    // Wait for the audit records of the calls, then look everywhere.
    let deadline = Instant::now() + Duration::from_secs(10);
    let audit = loop {
        let audit = std::fs::read_to_string(&s.audit_log).unwrap_or_default();
        if audit.matches("\"mcp_call\"").count() >= 4 || Instant::now() > deadline {
            break audit;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(audit.contains("c.search"), "{audit}");
    let output = s.proxy.output();
    assert!(
        output.contains("MCP upstream credentials loaded"),
        "{output}"
    );
    for secret in [PLAIN_SECRET, A_SECRET, B_SECRET] {
        assert!(!output.contains(secret), "{secret} in the proxy's output");
        assert!(!audit.contains(secret), "{secret} in the audit log");
    }
}

// === Startup and reload ===

/// A config with one plain route `/mcp` to `upstream` (no `authorization`),
/// whose `mcp` block holds `credentials`.
fn plain_config(port: u16, upstream: u16, credentials: &str) -> String {
    format!(
        r#"
system {{ worker-threads 1 }}
listeners {{
    listener "http" {{
        address "127.0.0.1:{port}"
        protocol "http"
    }}
}}
upstreams {{ upstream "plain" {{ target "127.0.0.1:{upstream}" }} }}
routes {{
    route "plain" {{
        matches {{ path "/mcp" }}
        upstream "plain"
        mcp {{
            require-validated-version #false
            {credentials}
        }}
    }}
}}
observability {{ metrics {{ enabled #false }} }}
"#
    )
}

/// Run the proxy on `config` and expect it to stop at startup; returns its
/// output.
fn startup_failure(config: &str) -> String {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("zentinel.kdl");
    std::fs::write(&path, config).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_zentinel"))
        .arg("-c")
        .arg(&path)
        .env_remove("ZENTINEL_TEST_MCP_UNSET_TOKEN")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            let mut text = String::new();
            child
                .stdout
                .take()
                .unwrap()
                .read_to_string(&mut text)
                .unwrap();
            child
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut text)
                .unwrap();
            assert!(!status.success(), "{text}");
            return text;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("the proxy started with a credential it cannot read");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// An unset variable, a missing file and an empty file each stop startup,
/// with an error naming the source.
#[test]
fn a_credential_that_cannot_be_read_stops_startup() {
    let dir = tempfile::tempdir().unwrap();
    let empty = dir.path().join("empty");
    write_secret(&empty, "\n");
    let missing = dir.path().join("missing");
    for (credentials, expected) in [
        (
            r#"credentials { bearer-env "ZENTINEL_TEST_MCP_UNSET_TOKEN"; }"#.to_string(),
            "environment variable 'ZENTINEL_TEST_MCP_UNSET_TOKEN' is not set".to_string(),
        ),
        (
            format!(r#"credentials {{ bearer-file "{}"; }}"#, missing.display()),
            format!("credentials file '{}' cannot be read", missing.display()),
        ),
        (
            format!(r#"credentials {{ bearer-file "{}"; }}"#, empty.display()),
            "the credential is empty".to_string(),
        ),
    ] {
        let ports = unused_ports(1);
        let text = startup_failure(&plain_config(ports[0], 1, &credentials));
        assert!(text.contains(&expected), "{credentials}: {text}");
    }
}

fn sighup(proxy: &mut ProxyProcess) {
    let pid = proxy.child().id() as i32;
    // SAFETY: plain kill(2) on our own child's pid.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGHUP) }, 0);
}

/// A reload reads the credential again: a rotated file is sent from then
/// on. A reload whose credential cannot be read is rejected, and the
/// credential in use stays.
#[test]
fn a_reload_rereads_the_credential_and_an_unreadable_one_is_rejected() {
    let upstream = Mcp::start(Era::Modern);
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("token");
    write_secret(&file, "first-token");
    let credentials = format!(r#"credentials {{ bearer-file "{}"; }}"#, file.display());
    let (mut proxy, ports) = start_proxy_with(
        dir.path(),
        1,
        |ports| plain_config(ports[0], upstream.port, &credentials),
        |_| {},
    );
    let port = ports[0];
    let last_auth = |upstream: &Mcp| upstream.authorizations().last().cloned().flatten();

    let r = post(port, "/mcp", &tool_call("search"), &bearer("client-token"));
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(last_auth(&upstream).as_deref(), Some("Bearer first-token"));

    write_secret(&file, "second-token\n");
    sighup(&mut proxy);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let r = post(port, "/mcp", &tool_call("search"), "");
        assert_eq!(r.status, 200, "{r:?}");
        if last_auth(&upstream).as_deref() == Some("Bearer second-token") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the rotated credential was never sent:\n{}",
            proxy.output()
        );
        std::thread::sleep(Duration::from_millis(200));
    }

    write_secret(&file, "");
    sighup(&mut proxy);
    let deadline = Instant::now() + Duration::from_secs(20);
    while !proxy.output().contains("Configuration reload failed") {
        assert!(
            Instant::now() < deadline,
            "the reload was not rejected:\n{}",
            proxy.output()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        proxy.output().contains("the credential is empty"),
        "{}",
        proxy.output()
    );
    let r = post(port, "/mcp", &tool_call("search"), "");
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(last_auth(&upstream).as_deref(), Some("Bearer second-token"));
    let output = proxy.output();
    assert!(!output.contains("first-token") && !output.contains("second-token"));
}
