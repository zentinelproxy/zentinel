//! MCP upstream credentials from the OAuth `client_credentials` grant
//! (#793, phase 4), and gateway session tokens bound to their caller.
//!
//! The proxy gets an access token for an upstream MCP server from a token
//! endpoint, caches it, refreshes it before it expires, and sends it as
//! `Authorization: Bearer`; it never sends a request without one. On a
//! multiplexing route with `authorization`, the session token it hands a
//! client is bound to that client, and is no use to another.
//!
//! Runs the real binary against a token endpoint stub that counts requests
//! and checks how the proxy authenticates, MCP server stubs that record
//! every request, and (for `authorization`) a key set stub.

#![cfg(unix)]

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self as sig, KeyPair};
use base64::Engine;
use serde_json::{json, Value};

mod support;
use support::{listen_local, start_proxy_with, ProxyProcess};

const SESSION_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const CLIENT_ID: &str = "zentinel-gw";
const CLIENT_SECRET: &str = "client-secret-5e81c0d2";
const SECRET_ENV: &str = "ZENTINEL_TEST_MCP_CC_SECRET";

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

fn header_of(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|line| {
        let (n, v) = line.split_once(':')?;
        n.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_string())
    })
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

/// A token endpoint stub. Issues `upstream-at-<n>` for the n-th request
/// that it answers successfully, valid for `expires_in` seconds, to a
/// client that authenticates with HTTP Basic as [`CLIENT_ID`] and the
/// expected secret; refuses everything with `500` while down.
struct TokenEndpoint {
    port: u16,
    requests: Arc<AtomicUsize>,
    issued: Arc<AtomicUsize>,
    down: Arc<AtomicBool>,
    expires_in: Arc<AtomicU64>,
    secret: Arc<Mutex<String>>,
    seen: Arc<Mutex<Vec<String>>>,
}

impl TokenEndpoint {
    fn start(expires_in: u64) -> Self {
        let (listener, port) = listen_local();
        let this = Self {
            port,
            requests: Arc::new(AtomicUsize::new(0)),
            issued: Arc::new(AtomicUsize::new(0)),
            down: Arc::new(AtomicBool::new(false)),
            expires_in: Arc::new(AtomicU64::new(expires_in)),
            secret: Arc::new(Mutex::new(CLIENT_SECRET.to_string())),
            seen: Arc::new(Mutex::new(Vec::new())),
        };
        let (requests, issued, down, expires, secret, seen) = (
            Arc::clone(&this.requests),
            Arc::clone(&this.issued),
            Arc::clone(&this.down),
            Arc::clone(&this.expires_in),
            Arc::clone(&this.secret),
            Arc::clone(&this.seen),
        );
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let Some((head, body)) = read_request(&mut reader) else {
                    continue;
                };
                requests.fetch_add(1, Ordering::SeqCst);
                seen.lock().unwrap().push(format!("{head}\r\n{body}"));
                // Give concurrent callers time to pile up behind this one.
                std::thread::sleep(Duration::from_millis(150));
                let expected = format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD
                        .encode(format!("{CLIENT_ID}:{}", secret.lock().unwrap()))
                );
                let (status, reply) = if down.load(Ordering::SeqCst) {
                    (500, json!({"error":"temporarily_unavailable"}))
                } else if header_of(&head, "authorization").as_deref() != Some(&expected)
                    || !head.starts_with("POST /oauth/token ")
                    || header_of(&head, "content-type").as_deref()
                        != Some("application/x-www-form-urlencoded")
                    || !body.starts_with("grant_type=client_credentials&")
                {
                    (401, json!({"error":"invalid_client"}))
                } else {
                    let n = issued.fetch_add(1, Ordering::SeqCst) + 1;
                    (
                        200,
                        json!({"access_token": format!("upstream-at-{n}"),
                            "token_type": "Bearer",
                            "expires_in": expires.load(Ordering::SeqCst)}),
                    )
                };
                let reply = reply.to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n\
                     Connection: close\r\nContent-Length: {}\r\n\r\n{reply}",
                    reply.len()
                );
            }
        });
        this
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/oauth/token", self.port)
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    fn issued(&self) -> usize {
        self.issued.load(Ordering::SeqCst)
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

/// Which MCP revision a stub speaks.
#[derive(Clone, Copy, PartialEq)]
enum Era {
    /// 2026-07-28: answers `server/discover`, no handshake.
    Modern,
    /// 2025-11-25: refuses `server/discover` as an unknown method in a
    /// `200`, so the gateway opens a session with `initialize`, which this
    /// stub answers with a session of its own each time.
    Legacy,
}

/// An MCP server stub that records every request it is sent, and refuses
/// a request carrying a revoked `Authorization` with `401 invalid_token`.
struct Mcp {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
    revoked: Arc<Mutex<HashSet<String>>>,
}

impl Mcp {
    fn start(era: Era) -> Self {
        let (listener, port) = listen_local();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let revoked = Arc::new(Mutex::new(HashSet::new()));
        let sessions = Arc::new(AtomicUsize::new(0));
        let (record, refuse) = (Arc::clone(&seen), Arc::clone(&revoked));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let (seen, revoked, sessions) = (
                    Arc::clone(&record),
                    Arc::clone(&refuse),
                    Arc::clone(&sessions),
                );
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    while let Some((head, body)) = read_request(&mut reader) {
                        seen.lock().unwrap().push(format!("{head}\r\n{body}"));
                        let auth = header_of(&head, "authorization").unwrap_or_default();
                        if revoked.lock().unwrap().contains(&auth) {
                            let reply = r#"{"error":"invalid_token"}"#;
                            if write!(
                                stream,
                                "HTTP/1.1 401 Unauthorized\r\n\
                                 WWW-Authenticate: Bearer error=\"invalid_token\"\r\n\
                                 Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{reply}",
                                reply.len()
                            )
                            .is_err()
                            {
                                return;
                            }
                            continue;
                        }
                        let doc: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                        let method = doc.get("method").and_then(Value::as_str).unwrap_or("");
                        let id = doc.get("id").cloned();
                        let mut session = String::new();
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
                            ("initialize", Some(id)) => {
                                let n = sessions.fetch_add(1, Ordering::SeqCst) + 1;
                                session = format!("Mcp-Session-Id: stub-session-{n}\r\n");
                                Some(json!({
                                    "jsonrpc":"2.0","id":id,
                                    "result":{"protocolVersion":"2025-11-25",
                                        "capabilities":{"tools":{}},
                                        "serverInfo":{"name":"stub","version":"1"}}}))
                            }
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
        Self {
            port,
            seen,
            revoked,
        }
    }

    fn requests(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }

    /// The `Authorization` of every request so far (`None` for none).
    fn authorizations(&self) -> Vec<Option<String>> {
        self.requests()
            .iter()
            .map(|r| header_of(r.split("\r\n\r\n").next().unwrap_or(""), "authorization"))
            .collect()
    }

    fn revoke(&self, authorization: &str) {
        self.revoked
            .lock()
            .unwrap()
            .insert(authorization.to_string());
    }

    /// How many requests so far had `needle` in them.
    fn count(&self, needle: &str) -> usize {
        self.requests()
            .iter()
            .filter(|r| r.contains(needle))
            .count()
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
        header_of(&self.head, name)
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

fn wait_until(what: &str, proxy: &ProxyProcess, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(
            Instant::now() < deadline,
            "{what} did not happen:\n{}",
            proxy.output()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

// === A plain route without authorization ===

struct Plain {
    proxy: ProxyProcess,
    port: u16,
    tokens: TokenEndpoint,
    upstream: Mcp,
    audit_log: PathBuf,
    _dir: tempfile::TempDir,
}

/// The `credentials` block of a grant against `tokens`.
fn grant_block(tokens: &TokenEndpoint, secret: &str) -> String {
    format!(
        r#"credentials {{
                client-credentials {{
                    token-endpoint "{url}"
                    client-id "{CLIENT_ID}"
                    {secret}
                    scope "mcp:call"
                    resource "https://upstream.example.com/mcp"
                }}
            }}"#,
        url = tokens.url(),
    )
}

/// A plain route at `/mcp` whose upstream gets tokens from a token endpoint
/// issuing them for `expires_in` seconds, with the client secret in the
/// environment. The proxy logs at debug level and writes an audit log.
fn plain(expires_in: u64) -> Plain {
    let tokens = TokenEndpoint::start(expires_in);
    let upstream = Mcp::start(Era::Modern);
    let dir = tempfile::tempdir().unwrap();
    let audit_log = dir.path().join("audit.log");
    let credentials = grant_block(&tokens, &format!(r#"client-secret-env "{SECRET_ENV}""#));
    let config = |ports: &[u16]| {
        format!(
            r#"
system {{ worker-threads 2 }}
listeners {{
    listener "http" {{
        address "127.0.0.1:{port}"
        protocol "http"
    }}
}}
upstreams {{ upstream "plain" {{ target "127.0.0.1:{up}" }} }}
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
            port = ports[0],
            up = upstream.port,
            audit = audit_log.display(),
        )
    };
    let (proxy, ports) = start_proxy_with(dir.path(), 1, config, |command| {
        command
            .env(SECRET_ENV, CLIENT_SECRET)
            .env("RUST_LOG", "debug");
    });
    Plain {
        proxy,
        port: ports[0],
        tokens,
        upstream,
        audit_log,
        _dir: dir,
    }
}

/// A burst of concurrent first requests makes one token request; the token
/// is then reused. The token request authenticates with HTTP Basic and asks
/// for the configured scope and resource. Neither the client secret nor a
/// token is written to the proxy's output or the audit log.
#[test]
fn one_token_is_fetched_for_a_burst_reused_and_never_written_anywhere() {
    let s = plain(3600);
    let burst: Vec<_> = (0..8)
        .map(|_| {
            let port = s.port;
            std::thread::spawn(move || post(port, "/mcp", &tool_call("search"), ""))
        })
        .collect();
    for call in burst {
        let r = call.join().unwrap();
        assert_eq!(r.status, 200, "{r:?}");
    }
    for _ in 0..3 {
        let r = post(s.port, "/mcp", &tool_call("search"), "");
        assert_eq!(r.status, 200, "{r:?}");
    }
    assert_eq!(s.tokens.requests(), 1, "{:?}", s.tokens.seen());
    let auths = s.upstream.authorizations();
    assert_eq!(auths.len(), 11, "{:?}", s.upstream.requests());
    for auth in auths {
        assert_eq!(auth.as_deref(), Some("Bearer upstream-at-1"));
    }
    let request = &s.tokens.seen()[0];
    let body = request.split("\r\n\r\n").nth(1).unwrap();
    assert_eq!(
        body,
        "grant_type=client_credentials&scope=mcp%3Acall\
         &resource=https%3A%2F%2Fupstream.example.com%2Fmcp"
    );
    assert!(!request.contains(CLIENT_SECRET), "the secret in the body");

    let audit = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let audit = std::fs::read_to_string(&s.audit_log).unwrap_or_default();
            if audit.matches("\"mcp_call\"").count() >= 11 || Instant::now() > deadline {
                break audit;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    assert!(audit.contains("\"mcp_call\""), "{audit}");
    let output = s.proxy.output();
    assert!(
        output.contains("Upstream MCP access token obtained"),
        "{output}"
    );
    for secret in [CLIENT_SECRET, "upstream-at-1"] {
        assert!(!output.contains(secret), "{secret} in the proxy's output");
        assert!(!audit.contains(secret), "{secret} in the audit log");
    }
}

/// A token is replaced before it expires.
#[test]
fn a_token_is_refreshed_before_it_expires() {
    let s = plain(2);
    let r = post(s.port, "/mcp", &tool_call("search"), "");
    assert_eq!(r.status, 200, "{r:?}");
    // Refreshed at 80% of its two seconds; sent until 1.8 s.
    std::thread::sleep(Duration::from_millis(1700));
    let r = post(s.port, "/mcp", &tool_call("search"), "");
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(s.tokens.requests(), 2);
    assert_eq!(
        s.upstream.authorizations(),
        vec![
            Some("Bearer upstream-at-1".to_string()),
            Some("Bearer upstream-at-2".to_string())
        ]
    );
}

/// With the token endpoint down, a cached token that has not expired is
/// still sent, and the failing endpoint is not asked again at once.
#[test]
fn a_cached_token_outlives_a_token_endpoint_outage() {
    let s = plain(10);
    let r = post(s.port, "/mcp", &tool_call("search"), "");
    assert_eq!(r.status, 200, "{r:?}");
    s.tokens.down.store(true, Ordering::SeqCst);
    // Past the refresh (8 s), before the token stops being sent (9 s).
    std::thread::sleep(Duration::from_millis(8300));
    for _ in 0..3 {
        let r = post(s.port, "/mcp", &tool_call("search"), "");
        assert_eq!(r.status, 200, "{r:?}");
    }
    assert_eq!(s.tokens.requests(), 2, "one failed refresh, then a pause");
    for auth in s.upstream.authorizations() {
        assert_eq!(auth.as_deref(), Some("Bearer upstream-at-1"));
    }
    assert!(
        s.proxy
            .output()
            .contains("Upstream MCP access token request failed"),
        "{}",
        s.proxy.output()
    );
}

/// With no token and the token endpoint down, the call is refused with
/// `503` and the upstream is sent nothing; once the endpoint is back, the
/// next call after the pause gets a token.
#[test]
fn without_a_token_nothing_is_sent_to_the_upstream() {
    let s = plain(3600);
    s.tokens.down.store(true, Ordering::SeqCst);
    for _ in 0..3 {
        let r = post(s.port, "/mcp", &tool_call("search"), "");
        assert_eq!(r.status, 503, "{r:?}");
    }
    assert!(
        s.upstream.requests().is_empty(),
        "{:?}",
        s.upstream.requests()
    );
    assert_eq!(
        s.tokens.requests(),
        1,
        "requests are paused after a failure"
    );

    s.tokens.down.store(false, Ordering::SeqCst);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let r = post(s.port, "/mcp", &tool_call("search"), "");
        if r.status == 200 {
            break;
        }
        assert_eq!(r.status, 503, "{r:?}");
        assert!(Instant::now() < deadline, "no token after the outage");
        std::thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(
        s.upstream.authorizations(),
        vec![Some("Bearer upstream-at-1".to_string())]
    );
}

/// An upstream refusing the token as invalid makes the proxy drop it: the
/// refused call is not retried, and the next call carries a new token. A
/// second refusal soon after does not make the proxy fetch again. The
/// client, which did not send the upstream that credential, gets `502`
/// without the upstream's challenge rather than a `401` about its own.
#[test]
fn an_invalid_token_refusal_fetches_a_new_token_once() {
    let s = plain(3600);
    s.upstream.revoke("Bearer upstream-at-1");
    let r = post(s.port, "/mcp", &tool_call("search"), "");
    assert_eq!(r.status, 502, "{r:?}");
    assert_eq!(r.header("www-authenticate"), None, "{r:?}");
    let r = post(s.port, "/mcp", &tool_call("search"), "");
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(s.tokens.requests(), 2);

    s.upstream.revoke("Bearer upstream-at-2");
    for _ in 0..3 {
        let r = post(s.port, "/mcp", &tool_call("search"), "");
        assert_eq!(r.status, 502, "{r:?}");
        assert_eq!(r.header("www-authenticate"), None, "{r:?}");
    }
    assert_eq!(s.tokens.requests(), 2, "at most one drop per interval");
    let output = s.proxy.output();
    assert!(output.contains("answering 502"), "{output}");
    assert!(!output.contains("upstream-at-2"), "{output}");
}

/// A route with neither `authorization` nor upstream credentials passes an
/// upstream's `401` through unchanged: the client's own credential went to
/// the upstream, and the challenge is for the client.
#[test]
fn a_route_with_neither_authorization_nor_credentials_passes_401_through() {
    let upstream = Mcp::start(Era::Modern);
    upstream.revoke("Bearer client-own");
    let dir = tempfile::tempdir().unwrap();
    let config = |ports: &[u16]| {
        format!(
            r#"
system {{ worker-threads 1 }}
listeners {{ listener "http" {{ address "127.0.0.1:{port}"; protocol "http"; }} }}
upstreams {{ upstream "plain" {{ target "127.0.0.1:{up}" }} }}
routes {{
    route "plain" {{
        matches {{ path "/mcp" }}
        upstream "plain"
        mcp {{ require-validated-version #false }}
    }}
}}
observability {{ metrics {{ enabled #false }} }}
"#,
            port = ports[0],
            up = upstream.port,
        )
    };
    let (_proxy, ports) = start_proxy_with(dir.path(), 1, config, |_| {});
    let r = post(
        ports[0],
        "/mcp",
        &tool_call("search"),
        &bearer("client-own"),
    );
    assert_eq!(r.status, 401, "{r:?}");
    assert_eq!(
        r.header("www-authenticate").as_deref(),
        Some("Bearer error=\"invalid_token\""),
        "{r:?}"
    );
}

/// A reload that changes nothing keeps the cached token; one that rotates
/// the client secret starts afresh, authenticating with the new secret.
#[test]
fn a_reload_keeps_an_unchanged_grant_and_restarts_a_changed_one() {
    let tokens = TokenEndpoint::start(3600);
    let upstream = Mcp::start(Era::Modern);
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("client-secret");
    write_secret(&file, &format!("{CLIENT_SECRET}\n"));
    let credentials = grant_block(
        &tokens,
        &format!(r#"client-secret-file "{}""#, file.display()),
    );
    let config = |ports: &[u16]| {
        format!(
            r#"
system {{ worker-threads 1 }}
listeners {{ listener "http" {{ address "127.0.0.1:{port}"; protocol "http"; }} }}
upstreams {{ upstream "plain" {{ target "127.0.0.1:{up}" }} }}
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
"#,
            port = ports[0],
            up = upstream.port,
        )
    };
    let (mut proxy, ports) = start_proxy_with(dir.path(), 1, config, |_| {});
    let port = ports[0];
    let reloads = |proxy: &ProxyProcess| {
        proxy
            .output()
            .matches("MCP upstream credentials loaded")
            .count()
    };
    let sighup = |proxy: &mut ProxyProcess| {
        let pid = proxy.child().id() as i32;
        // SAFETY: plain kill(2) on our own child's pid.
        assert_eq!(unsafe { libc::kill(pid, libc::SIGHUP) }, 0);
    };

    assert_eq!(post(port, "/mcp", &tool_call("search"), "").status, 200);
    assert_eq!(tokens.requests(), 1);

    let before = reloads(&proxy);
    sighup(&mut proxy);
    wait_until("the reload", &proxy, || reloads(&proxy) > before);
    assert_eq!(post(port, "/mcp", &tool_call("search"), "").status, 200);
    assert_eq!(tokens.requests(), 1, "an unchanged grant keeps its token");

    write_secret(&file, "rotated-secret-77aa");
    *tokens.secret.lock().unwrap() = "rotated-secret-77aa".to_string();
    let before = reloads(&proxy);
    sighup(&mut proxy);
    wait_until("the reload", &proxy, || reloads(&proxy) > before);
    assert_eq!(post(port, "/mcp", &tool_call("search"), "").status, 200);
    assert_eq!(tokens.requests(), 2, "a rotated secret starts afresh");
    assert_eq!(tokens.issued(), 2, "authenticated with the new secret");
    assert_eq!(
        upstream
            .authorizations()
            .last()
            .cloned()
            .flatten()
            .as_deref(),
        Some("Bearer upstream-at-2")
    );
    let output = proxy.output();
    assert!(!output.contains(CLIENT_SECRET) && !output.contains("rotated-secret-77aa"));
}

// === A multiplexing route with authorization ===

struct Mux {
    proxy: ProxyProcess,
    port: u16,
    key: SigningKey,
    issuer: String,
    tokens: TokenEndpoint,
    a: Mcp,
    b: Mcp,
    _dir: tempfile::TempDir,
}

/// A multiplexing route at `/mux` with `authorization`: upstream `a` is a
/// 2025 server (sessions) with a client-credentials grant, `b` a
/// 2026-07-28 server with no credential.
fn mux() -> Mux {
    let key = SigningKey::generate();
    let issuer = format!("http://127.0.0.1:{}", start_jwks(key.jwks()));
    let tokens = TokenEndpoint::start(3600);
    let a = Mcp::start(Era::Legacy);
    let b = Mcp::start(Era::Modern);
    let dir = tempfile::tempdir().unwrap();
    let credentials = grant_block(&tokens, &format!(r#"client-secret-env "{SECRET_ENV}""#));
    let config = |ports: &[u16]| {
        let port = ports[0];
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
    upstream "mux-a" {{ target "127.0.0.1:{a}" }}
    upstream "mux-b" {{ target "127.0.0.1:{b}" }}
}}
routes {{
    route "mux" {{
        matches {{ path "/mux" }}
        upstream "mux-a"
        mcp {{
            require-validated-version #false
            session-key "{SESSION_KEY}"
            upstreams {{
                upstream "mux-a" prefix="a" path="/mcp" {{
                    {credentials}
                }}
                upstream "mux-b" prefix="b" path="/mcp"
            }}
            authorization {{
                resource "http://127.0.0.1:{port}/mux"
                authorization-server "{issuer}"
                jwks-uri "{issuer}/jwks.json"
            }}
        }}
    }}
}}
observability {{ metrics {{ enabled #false }} }}
"#,
            a = a.port,
            b = b.port,
        )
    };
    let (proxy, ports) = start_proxy_with(dir.path(), 1, config, |command| {
        command
            .env(SECRET_ENV, CLIENT_SECRET)
            .env("RUST_LOG", "debug");
    });
    Mux {
        proxy,
        port: ports[0],
        key,
        issuer,
        tokens,
        a,
        b,
        _dir: dir,
    }
}

impl Mux {
    fn token(&self, sub: &str) -> String {
        self.key.sign(&json!({
            "iss": self.issuer,
            "aud": format!("http://127.0.0.1:{}/mux", self.port),
            "sub": sub,
            "client_id": "https://app.example.com/client.json",
            "scope": "mcp:call",
            "iat": now(),
            "exp": now() + 600,
        }))
    }

    /// POST as `sub`, with `extra` headers, once the key set is fetched.
    fn call(&self, sub: &str, body: &str, extra: &str) -> Response {
        let headers = format!("{}{extra}", bearer(&self.token(sub)));
        let deadline = Instant::now() + Duration::from_secs(40);
        loop {
            let r = post(self.port, "/mux", body, &headers);
            if r.status != 503 || Instant::now() > deadline {
                return r;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

/// On the gateway path, an upstream refusing the token as invalid gets the
/// request again with a new token: the listing still has its tools.
#[test]
fn the_gateway_retries_once_with_a_new_token_after_an_invalid_token_refusal() {
    let s = mux();
    s.a.revoke("Bearer upstream-at-1");
    let r = s.call("alice", &rpc("tools/list"), "");
    assert_eq!(r.status, 200, "{r:?}");
    assert!(
        r.body.contains("a.search") && r.body.contains("b.search"),
        "{r:?}"
    );
    assert_eq!(s.tokens.requests(), 2);
    let auths = s.a.authorizations();
    assert_eq!(auths[0].as_deref(), Some("Bearer upstream-at-1"));
    assert!(auths[1..]
        .iter()
        .all(|a| a.as_deref() == Some("Bearer upstream-at-2")));
    for auth in s.b.authorizations() {
        assert_eq!(auth, None);
    }
}

/// On a route with `authorization`, an upstream's `401` to a proxied tool
/// call is about the proxy, not the caller: even to an upstream without
/// credentials, it reaches the client as `502` without the challenge.
#[test]
fn an_upstream_401_on_an_authorization_route_is_a_502() {
    let s = mux();
    // A listing first, so the gateway knows `b`'s era and the call is
    // proxied without a probe.
    let r = s.call("alice", &rpc("tools/list"), "");
    assert_eq!(r.status, 200, "{r:?}");
    s.b.revoke("");
    let r = s.call("alice", &tool_call("b.search"), "");
    assert_eq!(r.status, 502, "{r:?}");
    assert_eq!(r.header("www-authenticate"), None, "{r:?}");
    assert!(s.b.count("tools/call") >= 1);
}

/// The session token the gateway hands one caller holds that caller's
/// upstream sessions, and is no use to another: presented by a different
/// caller, it is ignored and that caller gets sessions of its own.
#[test]
fn a_session_token_is_bound_to_its_caller() {
    let s = mux();
    let r = s.call("alice", &rpc("tools/list"), "");
    assert_eq!(r.status, 200, "{r:?}");
    let alice_session = r.header("mcp-session-id").expect("a session token");
    assert_eq!(s.a.count("\"initialize\""), 1);

    // Alice's own token reuses her upstream session.
    let with = format!("Mcp-Session-Id: {alice_session}\r\n");
    let r = s.call("alice", &tool_call("a.search"), &with);
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(s.a.count("\"initialize\""), 1);
    let last = s.a.requests().last().cloned().unwrap();
    assert!(last.contains("stub-session-1"), "{last}");

    // Bob replaying it: not Alice's session, a new one of his own.
    let r = s.call("bob", &tool_call("a.search"), &with);
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(s.a.count("\"initialize\""), 2);
    let last = s.a.requests().last().cloned().unwrap();
    assert!(last.contains("tools/call"), "{last}");
    assert!(last.contains("stub-session-2"), "{last}");
    assert!(!last.contains("stub-session-1"), "{last}");
    let bob_session = r.header("mcp-session-id").expect("a session token");
    assert_ne!(bob_session, alice_session);
    assert!(
        s.proxy
            .output()
            .contains("MCP session token was issued to a different caller"),
        "{}",
        s.proxy.output()
    );

    // Bob's own token works for Bob, and Alice's still for Alice.
    let r = s.call(
        "bob",
        &tool_call("a.search"),
        &format!("Mcp-Session-Id: {bob_session}\r\n"),
    );
    assert_eq!(r.status, 200, "{r:?}");
    let r = s.call("alice", &tool_call("a.search"), &with);
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(s.a.count("\"initialize\""), 2);
    let last = s.a.requests().last().cloned().unwrap();
    assert!(last.contains("stub-session-1"), "{last}");
}
