//! An MCP route with `authorization` is an OAuth protected resource: it
//! publishes its metadata (RFC 9728), challenges a request without a token,
//! accepts only JWT access tokens signed by the issuer's keys and issued for
//! it (RFC 9068), and never passes the client's token on to an upstream.
//!
//! Runs the real binary against a key set stub (keys generated with
//! `aws-lc-rs`, fetches counted) and MCP server stubs that record what they
//! are sent.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self as sig, KeyPair};
use base64::Engine;
use serde_json::{json, Value};

// === Keys and tokens ===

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
    kid: String,
    pair: sig::RsaKeyPair,
}

impl SigningKey {
    fn generate(kid: &str) -> Self {
        Self {
            kid: kid.to_string(),
            pair: sig::RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap(),
        }
    }

    fn jwk(&self) -> Value {
        let (n, e) = rsa_components(self.pair.public_key().as_ref());
        json!({"kty":"RSA","kid":self.kid,"use":"sig","alg":"RS256","n":b64(&n),"e":b64(&e)})
    }

    fn sign(&self, claims: &Value) -> String {
        self.sign_typed("at+jwt", claims)
    }

    fn sign_typed(&self, typ: &str, claims: &Value) -> String {
        let header = json!({"alg":"RS256","typ":typ,"kid":self.kid});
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

    /// The algorithm confusion attack: HS256 "signed" with the public key's
    /// bytes, in the hope the verifier uses them as an HMAC secret.
    fn forge_hs256(&self, claims: &Value) -> String {
        let header = json!({"alg":"HS256","typ":"JWT","kid":self.kid});
        let input = format!(
            "{}.{}",
            b64(header.to_string().as_bytes()),
            b64(claims.to_string().as_bytes())
        );
        let key = aws_lc_rs::hmac::Key::new(
            aws_lc_rs::hmac::HMAC_SHA256,
            self.pair.public_key().as_ref(),
        );
        let tag = aws_lc_rs::hmac::sign(&key, input.as_bytes());
        format!("{input}.{}", b64(tag.as_ref()))
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

// === Stubs ===

/// A key set server: answers every request with the current key set, or
/// with 500 while it is down, and counts what it is asked.
struct Jwks {
    port: u16,
    body: Mutex<String>,
    up: AtomicBool,
    fetches: AtomicUsize,
}

impl Jwks {
    fn start(keys: &[&SigningKey], up: bool) -> Arc<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let jwks = Arc::new(Self {
            port: listener.local_addr().unwrap().port(),
            body: Mutex::new(String::new()),
            up: AtomicBool::new(up),
            fetches: AtomicUsize::new(0),
        });
        jwks.publish(keys);
        let server = Arc::clone(&jwks);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let server = Arc::clone(&server);
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut line = String::new();
                    while reader.read_line(&mut line).is_ok() && line != "\r\n" && !line.is_empty()
                    {
                        line.clear();
                    }
                    server.fetches.fetch_add(1, Ordering::SeqCst);
                    let reply = if server.up.load(Ordering::SeqCst) {
                        let body = server.body.lock().unwrap().clone();
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                             Connection: close\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                    } else {
                        "HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\n\
                         Content-Length: 0\r\n\r\n"
                            .to_string()
                    };
                    let _ = stream.write_all(reply.as_bytes());
                });
            }
        });
        jwks
    }

    fn publish(&self, keys: &[&SigningKey]) {
        let keys: Vec<Value> = keys.iter().map(|k| k.jwk()).collect();
        *self.body.lock().unwrap() = json!({ "keys": keys }).to_string();
    }

    fn issuer(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn fetches(&self) -> usize {
        self.fetches.load(Ordering::SeqCst)
    }
}

/// An MCP server stub: answers every JSON-RPC request with a result, and
/// records every request it is sent, headers and body.
struct Mcp {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Mcp {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let seen = Arc::clone(&record);
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    loop {
                        let mut head = String::new();
                        let mut length = 0usize;
                        let mut line = String::new();
                        while reader.read_line(&mut line).is_ok()
                            && line != "\r\n"
                            && !line.is_empty()
                        {
                            if let Some((name, value)) = line.split_once(':') {
                                if name.eq_ignore_ascii_case("content-length") {
                                    length = value.trim().parse().unwrap_or(0);
                                }
                            }
                            head.push_str(&line);
                            line.clear();
                        }
                        if head.is_empty() {
                            return;
                        }
                        let mut body = vec![0; length];
                        if reader.read_exact(&mut body).is_err() {
                            return;
                        }
                        let body = String::from_utf8_lossy(&body).into_owned();
                        let id = serde_json::from_str::<Value>(&body)
                            .ok()
                            .and_then(|v| v.get("id").cloned())
                            .unwrap_or(Value::Null);
                        let result = if body.contains("\"tools/list\"") {
                            let tool =
                                |name: &str| json!({"name":name,"inputSchema":{"type":"object"}});
                            json!({"tools":[tool("search"),tool("fetch"),tool("deploy"),tool("secret")]})
                        } else {
                            json!({"content":[{"type":"text","text":"ok"}]})
                        };
                        seen.lock().unwrap().push(format!("{head}\r\n{body}"));
                        let reply = json!({"jsonrpc":"2.0","id":id,"result":result}).to_string();
                        if write!(
                            stream,
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                             Mcp-Session-Id: stub-session\r\nContent-Length: {}\r\n\r\n{reply}",
                            reply.len()
                        )
                        .is_err()
                        {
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
}

// === The proxy ===

struct Proxy {
    child: Child,
    port: u16,
    logs: Vec<PathBuf>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            for log in &self.logs {
                eprintln!(
                    "---- {} ----\n{}",
                    log.display(),
                    std::fs::read_to_string(log).unwrap_or_default()
                );
            }
        }
    }
}

fn read_logs(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|p| std::fs::read_to_string(p).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Start the proxy with the configuration `config(port)` makes for its
/// listener port, on a fresh port each time the port turns out to be taken.
fn start_proxy(dir: &Path, config: impl Fn(u16) -> String) -> Proxy {
    let mut tried = Vec::new();
    for attempt in 0..5 {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let path = dir.join(format!("zentinel-{attempt}.kdl"));
        std::fs::write(&path, config(port)).unwrap();
        let out = dir.join(format!("proxy-{attempt}.stdout"));
        let err = dir.join(format!("proxy-{attempt}.stderr"));
        let logs = vec![out.clone(), err.clone()];
        let child = Command::new(env!("CARGO_BIN_EXE_zentinel"))
            .arg("-c")
            .arg(&path)
            .stdout(Stdio::from(std::fs::File::create(&out).unwrap()))
            .stderr(Stdio::from(std::fs::File::create(&err).unwrap()))
            .spawn()
            .unwrap();
        let mut proxy = Proxy { child, port, logs };
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let in_use = read_logs(&proxy.logs).contains("is in use, will try again");
            if in_use || proxy.child.try_wait().unwrap().is_some() {
                tried.push(read_logs(&proxy.logs));
                break;
            }
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                std::thread::sleep(Duration::from_millis(100));
                if !read_logs(&proxy.logs).contains("is in use, will try again") {
                    return proxy;
                }
            }
            if Instant::now() > deadline {
                tried.push(read_logs(&proxy.logs));
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = proxy.child.kill();
        proxy.logs.clear();
    }
    panic!("the proxy never listened:\n{}", tried.join("\n----\n"));
}

const SESSION_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

struct Setup {
    proxy: Proxy,
    jwks: Arc<Jwks>,
    plain: Mcp,
    mux_a: Mcp,
    mux_b: Mcp,
    key: SigningKey,
    _dir: tempfile::TempDir,
}

/// A plain MCP route at `/mcp` and a multiplexing one at `/mux`, both with
/// `authorization` against the key set stub, which starts `jwks_up` or down.
fn setup(jwks_up: bool) -> Setup {
    setup_with(jwks_up, "", "")
}

/// [`setup`], with `plain_extra` and `mux_extra` (policy and `grant`
/// entries) added to the two routes' `mcp` blocks.
fn setup_with(jwks_up: bool, plain_extra: &str, mux_extra: &str) -> Setup {
    let key = SigningKey::generate("k1");
    let jwks = Jwks::start(&[&key], jwks_up);
    let plain = Mcp::start();
    let mux_a = Mcp::start();
    let mux_b = Mcp::start();
    let dir = tempfile::tempdir().unwrap();
    let issuer = jwks.issuer();
    let config = |port: u16| {
        let authorization = |path: &str| {
            format!(
                r#"authorization {{
                resource "http://127.0.0.1:{port}{path}"
                authorization-server "{issuer}"
                jwks-uri "{issuer}/jwks.json"
                algorithms "RS256" "ES256"
                leeway-secs 60
                scopes-supported "mcp:read" "mcp:call" "ops:deploy"
                challenge-scope "mcp:read"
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
}}
routes {{
    route "plain" {{
        matches {{ path "/mcp" }}
        upstream "plain"
        mcp {{
            require-validated-version #false
            {plain_auth}
            {plain_extra}
        }}
    }}
    route "mux" {{
        matches {{ path "/mux" }}
        upstream "mux-a"
        mcp {{
            require-validated-version #false
            session-key "{SESSION_KEY}"
            upstreams {{
                upstream "mux-a" prefix="a" path="/mcp"
                upstream "mux-b" prefix="b" path="/mcp"
            }}
            {mux_auth}
            {mux_extra}
        }}
    }}
}}
observability {{
    metrics {{ enabled #false }}
}}
"#,
            plain = plain.port,
            a = mux_a.port,
            b = mux_b.port,
            plain_auth = authorization("/mcp"),
            mux_auth = authorization("/mux"),
        )
    };
    let proxy = start_proxy(dir.path(), config);
    Setup {
        proxy,
        jwks,
        plain,
        mux_a,
        mux_b,
        key,
        _dir: dir,
    }
}

struct Response {
    status: u16,
    head: String,
    body: String,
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

impl std::fmt::Debug for Response {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}\n{}", self.head, self.body)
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

impl Setup {
    fn port(&self) -> u16 {
        self.proxy.port
    }

    fn resource(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port())
    }

    /// Claims of a token the `/mcp` route accepts.
    fn claims(&self) -> Value {
        json!({
            "iss": self.jwks.issuer(),
            "aud": self.resource("/mcp"),
            "sub": "alice",
            "client_id": "https://app.example.com/client.json",
            "scope": "mcp:read mcp:call",
            "jti": "token-1",
            "iat": now(),
            "exp": now() + 600,
        })
    }

    fn claims_with(&self, name: &str, value: Value) -> Value {
        let mut claims = self.claims();
        claims[name] = value;
        claims
    }

    /// Send `method path` with `body` and the `extra` header lines.
    fn send(&self, method: &str, path: &str, body: &str, extra: &str) -> Response {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port())).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\
             Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n\
             MCP-Protocol-Version: 2026-07-28\r\n{extra}Content-Length: {}\r\n\r\n{body}",
            body.len(),
            port = self.port(),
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

    fn call(&self, path: &str, body: &str, token: Option<&str>) -> Response {
        let auth = token
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        self.send("POST", path, body, &auth)
    }

    /// Wait until a valid token is accepted, which needs the key set.
    fn wait_until_ready(&self) {
        let token = self.key.sign(&self.claims());
        let deadline = Instant::now() + Duration::from_secs(40);
        loop {
            let r = self.call("/mcp", &rpc("ping"), Some(&token));
            if r.status == 200 {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "a valid token was never accepted: {r:?}"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

fn invalid_token(r: &Response) -> String {
    assert_eq!(r.status, 401, "{r:?}");
    let challenge = r.header("www-authenticate").expect("a challenge");
    assert!(
        challenge.starts_with("Bearer error=\"invalid_token\""),
        "{challenge}"
    );
    challenge
}

// === Tests ===

/// The metadata document is served where RFC 9728 puts it for a resource
/// with a path, and not at the root (whose `resource` would differ).
#[test]
fn metadata_is_served_at_the_path_inserted_url_and_not_at_the_root() {
    let s = setup(true);
    let r = s.send("GET", "/.well-known/oauth-protected-resource/mcp", "", "");
    assert_eq!(r.status, 200, "{r:?}");
    assert!(r
        .header("content-type")
        .is_some_and(|c| c.starts_with("application/json")));
    let doc: Value = serde_json::from_str(&r.body).expect("JSON");
    assert_eq!(
        doc,
        json!({
            "resource": s.resource("/mcp"),
            "authorization_servers": [s.jwks.issuer()],
            "scopes_supported": ["mcp:read", "mcp:call", "ops:deploy"],
            "bearer_methods_supported": ["header"],
        })
    );

    let r = s.send("GET", "/.well-known/oauth-protected-resource/mux", "", "");
    assert_eq!(r.status, 200, "{r:?}");
    let doc: Value = serde_json::from_str(&r.body).expect("JSON");
    assert_eq!(doc["resource"], s.resource("/mux"));

    let r = s.send("GET", "/.well-known/oauth-protected-resource", "", "");
    assert_eq!(r.status, 404, "{r:?}");
}

/// A request without a token gets 401 and the challenge that tells an MCP
/// client where to start, with no error code (RFC 6750 §3.1). The
/// multiplexing route answers the same, with a JSON-RPC error body. Neither
/// reaches an MCP server.
#[test]
fn a_request_without_a_token_gets_the_exact_challenge() {
    let s = setup(true);
    let r = s.call("/mcp", &tool_call("search"), None);
    assert_eq!(r.status, 401, "{r:?}");
    assert_eq!(
        r.header("www-authenticate").as_deref(),
        Some(
            format!(
                "Bearer resource_metadata=\"http://127.0.0.1:{}/.well-known/oauth-protected-resource/mcp\", scope=\"mcp:read\"",
                s.port()
            )
            .as_str()
        )
    );

    let r = s.call("/mux", &rpc("tools/list"), None);
    assert_eq!(r.status, 401, "{r:?}");
    assert_eq!(
        r.header("www-authenticate").as_deref(),
        Some(
            format!(
                "Bearer resource_metadata=\"http://127.0.0.1:{}/.well-known/oauth-protected-resource/mux\", scope=\"mcp:read\"",
                s.port()
            )
            .as_str()
        )
    );
    let doc: Value = serde_json::from_str(&r.body).expect("a JSON-RPC error");
    assert_eq!(doc["jsonrpc"], "2.0");
    assert!(doc["error"]["code"].is_i64(), "{doc}");

    // A scheme other than Bearer is no token at all.
    let r = s.send(
        "POST",
        "/mcp",
        &tool_call("search"),
        "Authorization: Basic dXNlcjpwYXNz\r\n",
    );
    assert_eq!(r.status, 401, "{r:?}");
    assert!(!r.header("www-authenticate").unwrap().contains("error="));

    assert!(s.plain.requests().is_empty(), "{:?}", s.plain.requests());
    assert!(s.mux_a.requests().is_empty() && s.mux_b.requests().is_empty());
}

/// Tokens the route must not accept, each refused with `invalid_token`; and
/// a malformed or repeated `Authorization` header with `invalid_request`.
#[test]
fn tokens_that_are_not_for_this_route_are_refused() {
    let s = setup(true);
    s.wait_until_ready();
    let body = tool_call("search");
    let before = s.plain.requests().len();

    // Issued for another resource.
    let token = s
        .key
        .sign(&s.claims_with("aud", json!("http://127.0.0.1:1/mcp")));
    invalid_token(&s.call("/mcp", &body, Some(&token)));
    // ... or for the other route on this proxy.
    let token = s.key.sign(&s.claims_with("aud", json!(s.resource("/mux"))));
    invalid_token(&s.call("/mcp", &body, Some(&token)));

    // By another issuer, with the right key.
    let token = s
        .key
        .sign(&s.claims_with("iss", json!("https://evil.example.com")));
    invalid_token(&s.call("/mcp", &body, Some(&token)));

    // Expired beyond the leeway...
    let token = s.key.sign(&s.claims_with("exp", json!(now() - 120)));
    let challenge = invalid_token(&s.call("/mcp", &body, Some(&token)));
    assert!(
        challenge.contains("error_description=\"token expired\""),
        "{challenge}"
    );
    // ...but accepted within it.
    let token = s.key.sign(&s.claims_with("exp", json!(now() - 10)));
    let r = s.call("/mcp", &body, Some(&token));
    assert_eq!(r.status, 200, "within the leeway: {r:?}");

    // Unsigned.
    let unsigned = format!(
        "{}.{}.",
        b64(br#"{"alg":"none","typ":"JWT"}"#),
        b64(s.claims().to_string().as_bytes())
    );
    invalid_token(&s.call("/mcp", &body, Some(&format!("{unsigned}AAAA"))));
    let r = s.call("/mcp", &body, Some(&unsigned));
    assert!(matches!(r.status, 400 | 401), "{r:?}");

    // Not marked as an access token (RFC 9068 §4): the default refuses it.
    let token = s.key.sign_typed("JWT", &s.claims());
    invalid_token(&s.call("/mcp", &body, Some(&token)));

    // HS256 keyed with the issuer's public key.
    let token = s.key.forge_hs256(&s.claims());
    invalid_token(&s.call("/mcp", &body, Some(&token)));

    // Signed by a key the issuer never published.
    let stranger = SigningKey::generate("k1");
    invalid_token(&s.call("/mcp", &body, Some(&stranger.sign(&s.claims()))));

    // Malformed and repeated headers.
    let r = s.send("POST", "/mcp", &body, "Authorization: Bearer a b\r\n");
    assert_eq!(r.status, 400, "{r:?}");
    assert!(r
        .header("www-authenticate")
        .unwrap()
        .starts_with("Bearer error=\"invalid_request\""));
    let good = s.key.sign(&s.claims());
    let r = s.send(
        "POST",
        "/mcp",
        &body,
        &format!("Authorization: Bearer {good}\r\nAuthorization: Bearer {good}\r\n"),
    );
    assert_eq!(r.status, 400, "{r:?}");

    // Only the request within the leeway reached the server.
    assert_eq!(s.plain.requests().len(), before + 1);
}

/// A burst of tokens naming a key the set does not hold causes exactly one
/// refetch, not one per token; and a second burst within the interval none.
#[test]
fn an_unknown_key_burst_causes_one_refetch() {
    let s = setup(true);
    s.wait_until_ready();
    let before = s.jwks.fetches();
    let unknown = SigningKey::generate("rotated-in");
    let token = unknown.sign(&s.claims());

    let burst = |s: &Setup| {
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| s.call("/mcp", &tool_call("search"), Some(&token))))
                .collect();
            for h in handles {
                invalid_token(&h.join().unwrap());
            }
        });
    };
    burst(&s);
    assert_eq!(s.jwks.fetches(), before + 1, "one refetch for the burst");
    burst(&s);
    assert_eq!(s.jwks.fetches(), before + 1, "none within the interval");
}

/// With the key set unreachable at start, a request gets 503 and a
/// `Retry-After` (not 401: the client did nothing wrong). Once the server is
/// back, tokens are accepted.
#[test]
fn an_unavailable_key_set_gets_503_and_then_recovers() {
    let s = setup(false);
    let token = s.key.sign(&s.claims());
    let r = s.call("/mcp", &tool_call("search"), Some(&token));
    assert_eq!(r.status, 503, "{r:?}");
    assert!(r.header("retry-after").is_some(), "{r:?}");
    assert!(r.header("www-authenticate").is_none(), "{r:?}");
    let r = s.call("/mux", &rpc("tools/list"), Some(&token));
    assert_eq!(r.status, 503, "{r:?}");
    assert!(s.plain.requests().is_empty());

    s.jwks.up.store(true, Ordering::SeqCst);
    s.wait_until_ready();
}

/// An outage after the keys were fetched does not lock callers out: a
/// refresh that fails (here, one forced by an unknown key) keeps the keys
/// already held, and they still verify.
#[test]
fn a_failed_refresh_keeps_the_last_good_key_set() {
    let s = setup(true);
    s.wait_until_ready();
    let token = s.key.sign(&s.claims());
    s.jwks.up.store(false, Ordering::SeqCst);
    let before = s.jwks.fetches();
    let unknown = SigningKey::generate("other").sign(&s.claims());
    invalid_token(&s.call("/mcp", &tool_call("search"), Some(&unknown)));
    assert!(s.jwks.fetches() > before, "the forced refresh was tried");
    let r = s.call("/mcp", &tool_call("search"), Some(&token));
    assert_eq!(r.status, 200, "{r:?}");
}

/// The client's token is for the proxy: it never reaches an MCP server, on a
/// plain route or a multiplexing one, whether the call is proxied or the
/// gateway originates it.
#[test]
fn the_client_token_never_reaches_an_upstream() {
    let s = setup(true);
    s.wait_until_ready();
    let token = s.key.sign(&s.claims());
    let r = s.call("/mcp", &tool_call("search"), Some(&token));
    assert_eq!(r.status, 200, "{r:?}");

    let mux = s.key.sign(&s.claims_with("aud", json!(s.resource("/mux"))));
    // Originated: a merged listing asks every server.
    let r = s.call("/mux", &rpc("tools/list"), Some(&mux));
    assert_eq!(r.status, 200, "{r:?}");
    assert!(r.body.contains("a.search"), "{r:?}");
    // Proxied: a tool call goes to its server.
    let r = s.call("/mux", &tool_call("b.search"), Some(&mux));
    assert_eq!(r.status, 200, "{r:?}");

    let all: Vec<String> = [&s.plain, &s.mux_a, &s.mux_b]
        .iter()
        .flat_map(|m| m.requests())
        .collect();
    assert!(
        s.plain.requests().len() >= 2,
        "the plain server was called: {all:?}"
    );
    assert!(
        s.mux_b.requests().iter().any(|r| r.contains("\"search\"")),
        "the proxied call reached its server: {all:?}"
    );
    for request in &all {
        let lower = request.to_ascii_lowercase();
        assert!(
            !lower.contains("authorization:"),
            "an Authorization header reached an upstream: {request}"
        );
        assert!(!request.contains(&token) && !request.contains(&mux));
    }
}

// === Grants (#793, phase 2) ===

/// The client whose grant denies `deploy`.
const BLOCKED_CLIENT: &str = "https://blocked.example.com/client.json";

/// Both routes with grants: `mcp:read` may list, `mcp:call` may use `search`
/// and `fetch` (and `secret`, which the route itself denies), `ops:deploy`
/// adds `deploy`, and one client may never deploy. On the multiplexing route
/// the same, by the prefixed names.
fn grants_setup() -> Setup {
    let grants = |p: &str| {
        format!(
            r#"tools {{ deny "{p}secret"; }}
            grant scope="mcp:read" {{ methods {{ allow "tools/list"; }} }}
            grant scope="mcp:call" {{ tools {{ allow "{p}search" "{p}fetch" "{p}secret"; }} }}
            grant scope="ops:deploy" {{ tools {{ allow "{p}deploy"; }} }}
            grant client="{BLOCKED_CLIENT}" {{ tools {{ deny "{p}deploy"; }} }}"#
        )
    };
    let s = setup_with(true, &grants(""), &grants("a."));
    s.wait_until_ready();
    s
}

impl Setup {
    /// A token for the route at `path` with `scope` and the claims `extra`.
    fn token(&self, path: &str, scope: &str, extra: &[(&str, Value)]) -> String {
        let mut claims = self.claims_with("aud", json!(self.resource(path)));
        claims["scope"] = json!(scope);
        for (name, value) in extra {
            claims[*name] = value.clone();
        }
        self.key.sign(&claims)
    }

    fn metadata_url(&self, path: &str) -> String {
        format!(
            "http://127.0.0.1:{}/.well-known/oauth-protected-resource{path}",
            self.port()
        )
    }
}

fn tool_names(r: &Response) -> Vec<String> {
    assert_eq!(r.status, 200, "{r:?}");
    let doc: Value = serde_json::from_str(&r.body).expect("JSON");
    doc["result"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("a tool list: {r:?}"))
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect()
}

/// A refusal for a request outside the caller's grants: `403` with the exact
/// challenge `expected`.
fn insufficient_scope(r: &Response, expected: &str) {
    assert_eq!(r.status, 403, "{r:?}");
    assert_eq!(
        r.header("www-authenticate").as_deref(),
        Some(expected),
        "{r:?}"
    );
}

/// `tools/list` shows only what the caller may call, on both routes, and
/// nothing to a caller that may list but call nothing.
#[test]
fn a_scoped_listing_shows_only_granted_tools() {
    let s = grants_setup();
    let token = s.token("/mcp", "mcp:read mcp:call", &[]);
    // `deploy` is not granted, `secret` is denied by the route.
    assert_eq!(
        tool_names(&s.call("/mcp", &rpc("tools/list"), Some(&token))),
        ["search", "fetch"]
    );
    let token = s.token("/mcp", "mcp:read mcp:call ops:deploy", &[]);
    assert_eq!(
        tool_names(&s.call("/mcp", &rpc("tools/list"), Some(&token))),
        ["search", "fetch", "deploy"]
    );
    let token = s.token("/mcp", "mcp:read", &[]);
    assert!(tool_names(&s.call("/mcp", &rpc("tools/list"), Some(&token))).is_empty());

    let token = s.token("/mux", "mcp:read mcp:call", &[]);
    assert_eq!(
        tool_names(&s.call("/mux", &rpc("tools/list"), Some(&token))),
        ["a.search", "a.fetch"]
    );
    let token = s.token("/mux", "mcp:read", &[]);
    assert!(tool_names(&s.call("/mux", &rpc("tools/list"), Some(&token))).is_empty());
}

/// A call to a tool outside the caller's grants gets `403` and the exact
/// challenge: the caller's scopes, then the one that would allow it. It never
/// reaches an MCP server. With that scope the call goes through.
#[test]
fn a_call_outside_the_grants_gets_the_exact_insufficient_scope_challenge() {
    let s = grants_setup();
    let before = s.plain.requests().len();
    let token = s.token("/mcp", "mcp:read mcp:call", &[]);
    let r = s.call("/mcp", &tool_call("deploy"), Some(&token));
    insufficient_scope(
        &r,
        &format!(
            "Bearer error=\"insufficient_scope\", scope=\"mcp:read mcp:call ops:deploy\", resource_metadata=\"{}\"",
            s.metadata_url("/mcp")
        ),
    );
    assert_eq!(
        s.plain.requests().len(),
        before,
        "refused before the upstream"
    );

    let r = s.call("/mcp", &tool_call("search"), Some(&token));
    assert_eq!(r.status, 200, "{r:?}");
    let token = s.token("/mcp", "mcp:read mcp:call ops:deploy", &[]);
    let r = s.call("/mcp", &tool_call("deploy"), Some(&token));
    assert_eq!(r.status, 200, "{r:?}");

    // The multiplexing route: the same status and challenge, with a JSON-RPC
    // error for the call's id.
    let token = s.token("/mux", "mcp:read mcp:call", &[]);
    let r = s.call("/mux", &tool_call("a.deploy"), Some(&token));
    insufficient_scope(
        &r,
        &format!(
            "Bearer error=\"insufficient_scope\", scope=\"mcp:read mcp:call ops:deploy\", resource_metadata=\"{}\"",
            s.metadata_url("/mux")
        ),
    );
    let doc: Value = serde_json::from_str(&r.body).expect("a JSON-RPC error");
    assert_eq!(doc["id"], 7, "{doc}");
    assert!(doc["error"]["code"].is_i64(), "{doc}");
    assert!(
        s.mux_a.requests().iter().all(|r| !r.contains("deploy")),
        "{:?}",
        s.mux_a.requests()
    );
}

/// A client's deny wins over a scope's allow: no scope would help, so the
/// challenge names none. Another client with the same scopes may call it.
#[test]
fn a_client_deny_overrides_a_scope_allow() {
    let s = grants_setup();
    let blocked = [("client_id", json!(BLOCKED_CLIENT))];
    let token = s.token("/mcp", "mcp:call ops:deploy", &blocked);
    let r = s.call("/mcp", &tool_call("deploy"), Some(&token));
    insufficient_scope(
        &r,
        &format!(
            "Bearer error=\"insufficient_scope\", resource_metadata=\"{}\"",
            s.metadata_url("/mcp")
        ),
    );
    assert_eq!(
        s.call("/mcp", &tool_call("search"), Some(&token)).status,
        200
    );
    assert_eq!(
        tool_names(&s.call("/mcp", &rpc("tools/list"), Some(&token))),
        ["search", "fetch"]
    );
    // `azp` names the client when there is no `client_id`.
    let token = s.token(
        "/mcp",
        "mcp:call ops:deploy",
        &[("client_id", Value::Null), ("azp", json!(BLOCKED_CLIENT))],
    );
    assert_eq!(
        s.call("/mcp", &tool_call("deploy"), Some(&token)).status,
        403
    );

    let token = s.token("/mux", "mcp:call ops:deploy", &blocked);
    assert_eq!(
        s.call("/mux", &tool_call("a.deploy"), Some(&token)).status,
        403
    );
    let token = s.token("/mux", "mcp:call ops:deploy", &[]);
    assert_eq!(
        s.call("/mux", &tool_call("a.deploy"), Some(&token)).status,
        200
    );
}

/// A caller matching no grant may connect -- `initialize`, `ping` and
/// notifications -- and nothing else.
#[test]
fn a_caller_matching_no_grant_gets_nothing_but_can_connect() {
    let s = grants_setup();
    let every = format!(
        "Bearer error=\"insufficient_scope\", scope=\"mcp:read mcp:call ops:deploy\", resource_metadata=\"{}\"",
        s.metadata_url("/mcp")
    );
    let token = s.token("/mcp", "unrelated", &[]);
    for method in ["initialize", "ping"] {
        let r = s.call("/mcp", &rpc(method), Some(&token));
        assert_eq!(r.status, 200, "{method}: {r:?}");
    }
    let note = json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string();
    let r = s.call("/mcp", &note, Some(&token));
    assert!(r.status < 300, "{r:?}");
    insufficient_scope(&s.call("/mcp", &rpc("tools/list"), Some(&token)), &every);
    let r = s.call("/mcp", &tool_call("search"), Some(&token));
    assert_eq!(r.status, 403, "{r:?}");
    assert!(r
        .header("www-authenticate")
        .unwrap()
        .contains("scope=\"mcp:call\""));

    let token = s.token("/mux", "unrelated", &[]);
    for method in ["initialize", "ping"] {
        let r = s.call("/mux", &rpc(method), Some(&token));
        assert_eq!(r.status, 200, "{method}: {r:?}");
        assert!(r.body.contains("\"result\""), "{method}: {r:?}");
    }
    let r = s.call("/mux", &note, Some(&token));
    assert_eq!(r.status, 202, "{r:?}");
    assert_eq!(s.call("/mux", &rpc("tools/list"), Some(&token)).status, 403);
}

/// A tool the route itself denies is refused as before -- not with a scope
/// challenge -- even though a grant allows it.
#[test]
fn a_route_deny_still_wins_over_a_grant_allow() {
    let s = grants_setup();
    let token = s.token("/mcp", "mcp:call", &[]);
    let r = s.call("/mcp", &tool_call("secret"), Some(&token));
    assert_eq!(r.status, 403, "{r:?}");
    assert!(r.header("www-authenticate").is_none(), "{r:?}");

    let token = s.token("/mux", "mcp:call", &[]);
    let r = s.call("/mux", &tool_call("a.secret"), Some(&token));
    assert!(r.header("www-authenticate").is_none(), "{r:?}");
    let doc: Value = serde_json::from_str(&r.body).expect("a JSON-RPC error");
    assert!(doc["error"]["code"].is_i64(), "{doc}");
    assert!(s.mux_a.requests().iter().all(|r| !r.contains("secret")));
}

/// A `grant` on a route without `authorization` stops the proxy from
/// starting.
#[test]
fn a_grant_without_authorization_is_a_configuration_error() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("zentinel.kdl");
    std::fs::write(
        &path,
        r#"
system { worker-threads 1 }
listeners { listener "http" { address "127.0.0.1:1"; protocol "http"; } }
upstreams { upstream "plain" { target "127.0.0.1:2"; } }
routes {
    route "plain" {
        matches { path "/mcp"; }
        upstream "plain"
        mcp { grant scope="mcp:call" { tools { allow "search"; } } }
    }
}
"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_zentinel"))
        .arg("-c")
        .arg(&path)
        .arg("--test")
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "{text}");
    assert!(text.contains("needs an 'authorization' block"), "{text}");
}
