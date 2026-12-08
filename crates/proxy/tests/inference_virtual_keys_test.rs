//! Virtual keys on inference routes (#940), end to end: a client presents a
//! key the proxy issued, the upstream is sent the key's provider credential
//! and never the client's key, a request without a known key is refused with
//! 401 before any upstream is contacted, a key's model allowlist refuses
//! other models with 403, each key is its own tenant of the token rate
//! limit, and `unknown-key "pass"` forwards the client's own credential.
//!
//! Runs the real binary against a fake provider that records the head of
//! every request it is sent and answers in the OpenAI shape.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sha2::{Digest, Sha256};

mod support;
use support::{listen_local, start_proxy_with, ProxyProcess};

// Keys the proxy issues (clients hold these).
const KEY_SEARCH: &str = "zk-search-4f1d2a9c7b";
const KEY_CHAT: &str = "zk-chat-8e3b6d0a51";
const KEY_ANTHROPIC: &str = "zk-anthropic-2b7c9e";
const KEY_AZURE: &str = "zk-azure-5a0f3d";
const KEY_PASS: &str = "zk-pass-1c9e7b";
// Provider credentials (only the proxy holds these).
const SECRET_SEARCH: &str = "sk-provider-search-0001";
const SECRET_CHAT: &str = "sk-provider-chat-0002";
const SECRET_ANTHROPIC: &str = "sk-ant-provider-0003";
const SECRET_AZURE: &str = "azure-provider-0004";
const SECRET_PASS: &str = "sk-provider-pass-0005";

const ENV_SEARCH: &str = "ZENTINEL_TEST_VKEY_SEARCH";

fn hash(key: &str) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(key.as_bytes())))
}

// ---------------------------------------------------------------------------
// Fake provider
// ---------------------------------------------------------------------------

/// Records the head of every request (request line and headers, as sent).
#[derive(Default)]
struct Provider {
    heads: Mutex<Vec<String>>,
}

impl Provider {
    fn heads_to(&self, prefix: &str) -> Vec<String> {
        self.heads
            .lock()
            .unwrap()
            .iter()
            .filter(|h| h.split(' ').nth(1).is_some_and(|p| p.starts_with(prefix)))
            .cloned()
            .collect()
    }

    fn count(&self) -> usize {
        self.heads.lock().unwrap().len()
    }
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (n, v) = line.split_once(':')?;
        n.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

fn spawn_provider() -> (u16, Arc<Provider>) {
    let (listener, port) = listen_local();
    let provider = Arc::new(Provider::default());
    let shared = provider.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let provider = shared.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut head = String::new();
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok() && line != "\r\n" && !line.is_empty() {
                    head.push_str(&line);
                    line.clear();
                }
                if head.is_empty() {
                    return;
                }
                let length: usize = header(&head, "content-length")
                    .and_then(|l| l.parse().ok())
                    .unwrap_or(0);
                let mut body = vec![0; length];
                let _ = reader.read_exact(&mut body);
                let refused = head.starts_with("POST /openai/v1/refused ");
                provider.heads.lock().unwrap().push(head);
                if refused {
                    // The provider refuses the credential it was sent.
                    let body = r#"{"error":{"message":"Incorrect API key provided"}}"#;
                    let _ = write!(
                        stream,
                        "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\n\
                         WWW-Authenticate: Bearer realm=\"provider\"\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    return;
                }
                // No `usage`: the token limit keeps counting the estimate.
                let reply = serde_json::json!({
                    "id": "chatcmpl-1",
                    "object": "chat.completion",
                    "model": "gpt-4o",
                    "choices": [{
                        "index": 0,
                        "message": { "role": "assistant", "content": "Hello." },
                        "finish_reason": "stop",
                    }],
                })
                .to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                );
            });
        }
    });
    (port, provider)
}

// ---------------------------------------------------------------------------
// Setup
// ---------------------------------------------------------------------------

struct Setup {
    proxy: ProxyProcess,
    port: u16,
    metrics_port: u16,
    provider: Arc<Provider>,
    _dir: tempfile::TempDir,
}

fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let (provider_port, provider) = spawn_provider();
    let file = |name: &str, secret: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, format!("{secret}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        path.display().to_string()
    };
    let chat_file = file("chat", SECRET_CHAT);
    let anthropic_file = file("anthropic", SECRET_ANTHROPIC);
    let azure_file = file("azure", SECRET_AZURE);
    let pass_file = file("pass", SECRET_PASS);
    let (h_search, h_chat, h_anthropic, h_azure, h_pass) = (
        hash(KEY_SEARCH),
        hash(KEY_CHAT),
        hash(KEY_ANTHROPIC),
        hash(KEY_AZURE),
        hash(KEY_PASS),
    );

    let config = |ports: &[u16]| {
        let (port, metrics_port) = (ports[0], ports[1]);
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
    upstream "provider" {{ target "127.0.0.1:{provider_port}" }}
}}
routes {{
    route "openai" {{
        matches {{ path-prefix "/openai/" }}
        upstream "provider"
        service-type "inference"
        inference {{
            provider "openai"
            // About 260 tokens per test prompt: one fits in the burst of
            // 500, two do not.
            rate-limit {{
                tokens-per-minute 600
                burst-tokens 500
                estimation-method "chars"
            }}
            keys {{
                key "team-search" hash="{h_search}" {{
                    credential {{ bearer-env "{ENV_SEARCH}" }}
                    models "gpt-4o-mini" "gpt-4o"
                    rate-limit {{
                        tokens-per-minute 1000000
                        burst-tokens 1000000
                    }}
                }}
                key "team-chat" hash="{h_chat}" {{
                    credential {{ bearer-file "{chat_file}" }}
                }}
            }}
        }}
    }}
    route "anthropic" {{
        matches {{ path-prefix "/anthropic/" }}
        upstream "provider"
        service-type "inference"
        inference {{
            provider "anthropic"
            keys {{
                key "team-claude" hash="{h_anthropic}" {{
                    credential {{ bearer-file "{anthropic_file}" }}
                }}
            }}
        }}
    }}
    route "azure" {{
        matches {{ path-prefix "/azure/" }}
        upstream "provider"
        service-type "inference"
        inference {{
            provider "openai"
            keys {{
                key "team-azure" hash="{h_azure}" {{
                    credential {{
                        bearer-file "{azure_file}"
                        header "api-key"
                    }}
                }}
            }}
        }}
    }}
    route "pass" {{
        matches {{ path-prefix "/pass/" }}
        upstream "provider"
        service-type "inference"
        inference {{
            provider "openai"
            keys {{
                key "migrated" hash="{h_pass}" {{
                    credential {{ bearer-file "{pass_file}" }}
                }}
            }}
            unknown-key "pass"
        }}
    }}
}}
observability {{
    metrics {{
        enabled #true
        address "127.0.0.1:{metrics_port}"
        path "/metrics"
    }}
}}
"#
        )
    };
    let (proxy, ports) = start_proxy_with(dir.path(), 2, config, |command| {
        command
            .env(ENV_SEARCH, SECRET_SEARCH)
            .env("RUST_LOG", "debug");
    });
    Setup {
        proxy,
        port: ports[0],
        metrics_port: ports[1],
        provider,
        _dir: dir,
    }
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Response {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// A POST of `body` (a GET without one) with more request headers.
fn send(port: u16, path: &str, body: Option<&str>, headers: &[(&str, &str)]) -> Response {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let (method, mut extra) = match body {
        Some(body) => (
            "POST",
            format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            ),
        ),
        None => ("GET", String::new()),
    };
    for (name, value) in headers {
        extra.push_str(&format!("{name}: {value}\r\n"));
    }
    let head =
        format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{extra}\r\n");
    stream.write_all(head.as_bytes()).unwrap();
    let _ = stream.write_all(body.unwrap_or_default().as_bytes());
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let raw = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let headers = head
        .lines()
        .skip(1)
        .filter_map(|line| {
            let (n, v) = line.split_once(':')?;
            Some((n.trim().to_string(), v.trim().to_string()))
        })
        .collect();
    Response {
        status,
        headers,
        body: body.to_string(),
    }
}

fn chat(model: &str, content: &str) -> String {
    serde_json::json!({
        "model": model,
        "messages": [{ "role": "user", "content": content }],
    })
    .to_string()
}

fn bearer(key: &str) -> String {
    format!("Bearer {key}")
}

/// No client key and no provider secret anywhere in the proxy's output.
fn assert_no_secret_in_output(setup: &Setup) {
    let output = setup.proxy.output();
    for secret in [
        KEY_SEARCH,
        KEY_CHAT,
        KEY_ANTHROPIC,
        KEY_AZURE,
        KEY_PASS,
        SECRET_SEARCH,
        SECRET_CHAT,
        SECRET_ANTHROPIC,
        SECRET_AZURE,
        SECRET_PASS,
    ] {
        assert!(
            !output.contains(secret),
            "the proxy's output holds a secret ({secret})"
        );
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// A known key is replaced by its provider credential, in the provider's
/// form, and the client's key and other credential headers never reach the
/// upstream.
#[test]
fn a_valid_key_sends_the_provider_credential_and_never_the_clients_key() {
    let setup = setup();
    let prompt = chat("gpt-4o", "hello");

    // OpenAI, credential from the environment; the client also sends an
    // `x-api-key` and an `api-key`, which are removed too.
    let auth = bearer(KEY_SEARCH);
    let r = send(
        setup.port,
        "/openai/v1/chat/completions",
        Some(&prompt),
        &[
            ("Authorization", &auth),
            ("x-api-key", "client-extra"),
            ("api-key", "client-extra-2"),
        ],
    );
    assert_eq!(r.status, 200, "{}", r.body);
    // OpenAI, credential from a file, key in `x-api-key`.
    let r = send(
        setup.port,
        "/openai/v1/chat/completions",
        Some(&prompt),
        &[("x-api-key", KEY_CHAT)],
    );
    assert_eq!(r.status, 200, "{}", r.body);
    let heads = setup.provider.heads_to("/openai/");
    assert_eq!(heads.len(), 2);
    assert_eq!(
        header(&heads[0], "authorization"),
        Some(bearer(SECRET_SEARCH).as_str())
    );
    assert_eq!(
        header(&heads[1], "authorization"),
        Some(bearer(SECRET_CHAT).as_str())
    );
    for head in &heads {
        assert_eq!(header(head, "x-api-key"), None, "{head}");
        assert_eq!(header(head, "api-key"), None, "{head}");
        assert!(
            !head.contains(KEY_SEARCH) && !head.contains(KEY_CHAT),
            "{head}"
        );
        assert!(!head.contains("client-extra"), "{head}");
    }

    // Anthropic: `x-api-key`, and no `Authorization`.
    let auth = bearer(KEY_ANTHROPIC);
    let r = send(
        setup.port,
        "/anthropic/v1/messages",
        Some(&prompt),
        &[("Authorization", &auth)],
    );
    assert_eq!(r.status, 200, "{}", r.body);
    let head = setup.provider.heads_to("/anthropic/").pop().unwrap();
    assert_eq!(header(&head, "x-api-key"), Some(SECRET_ANTHROPIC));
    assert_eq!(header(&head, "authorization"), None, "{head}");
    assert!(!head.contains(KEY_ANTHROPIC), "{head}");

    // Azure: `credential { header "api-key" }`, key sent in `api-key`.
    let r = send(
        setup.port,
        "/azure/openai/deployments/d/chat/completions",
        Some(&prompt),
        &[("api-key", KEY_AZURE)],
    );
    assert_eq!(r.status, 200, "{}", r.body);
    let head = setup.provider.heads_to("/azure/").pop().unwrap();
    assert_eq!(header(&head, "api-key"), Some(SECRET_AZURE));
    assert_eq!(header(&head, "authorization"), None, "{head}");
    assert!(!head.contains(KEY_AZURE), "{head}");

    assert_no_secret_in_output(&setup);
}

/// Without a known key the request is refused with 401 and a short JSON
/// error, and the upstream is never contacted.
#[test]
fn an_unknown_or_missing_key_is_refused_before_the_upstream() {
    let setup = setup();
    let prompt = chat("gpt-4o", "hello");
    let wrong = bearer("zk-not-issued");
    let provider_key = bearer(SECRET_SEARCH);
    let cases: [&[(&str, &str)]; 5] = [
        &[],
        &[("Authorization", &wrong)],
        &[("x-api-key", "zk-not-issued")],
        // A provider key the client somehow holds is not a virtual key.
        &[("Authorization", &provider_key)],
        // Another scheme presents no key.
        &[("Authorization", "Basic Zm9vOmJhcg==")],
    ];
    for headers in cases {
        let r = send(
            setup.port,
            "/openai/v1/chat/completions",
            Some(&prompt),
            headers,
        );
        assert_eq!(r.status, 401, "{headers:?}: {}", r.body);
        assert_eq!(
            r.header("www-authenticate"),
            Some("Bearer"),
            "{:?}",
            r.headers
        );
        let body: serde_json::Value =
            serde_json::from_str(&r.body).unwrap_or_else(|e| panic!("not JSON ({e}): {}", r.body));
        assert_eq!(body["error"]["type"], "invalid_api_key", "{}", r.body);
        assert!(!r.body.contains("zk-not-issued"), "{}", r.body);
    }
    assert_eq!(setup.provider.count(), 0, "the upstream was contacted");
    let metrics = send(setup.metrics_port, "/metrics", None, &[]);
    let refused = metrics
        .body
        .lines()
        .find(|l| {
            l.starts_with("zentinel_blocked_requests_total{")
                && l.contains(r#"reason="inference_unknown_key""#)
        })
        .and_then(|l| l.rsplit(' ').next())
        .and_then(|v| v.trim().parse::<f64>().ok());
    assert_eq!(refused, Some(5.0), "{}", metrics.body);
    assert_no_secret_in_output(&setup);
}

/// A key with `models` may request only those, whether the model is named
/// in a header or in the body; others get 403 before the upstream.
#[test]
fn a_model_the_key_does_not_allow_is_refused() {
    let setup = setup();
    let auth = bearer(KEY_SEARCH);
    let with_key = [("Authorization", auth.as_str())];

    let r = send(
        setup.port,
        "/openai/v1/chat/completions",
        Some(&chat("gpt-4o-mini", "hello")),
        &with_key,
    );
    assert_eq!(r.status, 200, "{}", r.body);
    let allowed = setup.provider.count();

    for (body, model_header) in [
        (chat("gpt-4", "hello"), None),
        (chat("o1-preview", "hello"), Some("gpt-4o")),
        (chat("gpt-4o", "hello"), Some("gpt-4")),
        // A body that names no model cannot be checked.
        (r#"{"messages":[]}"#.to_string(), None),
    ] {
        let mut headers = with_key.to_vec();
        if let Some(model) = model_header {
            headers.push(("x-model", model));
        }
        let r = send(
            setup.port,
            "/openai/v1/chat/completions",
            Some(&body),
            &headers,
        );
        assert_eq!(r.status, 403, "{body} {model_header:?}: {}", r.body);
        let json: serde_json::Value = serde_json::from_str(&r.body).unwrap();
        assert_eq!(json["error"]["type"], "model_not_allowed", "{}", r.body);
    }
    assert_eq!(
        setup.provider.count(),
        allowed,
        "the upstream was contacted"
    );

    // A key without `models` may request any.
    let r = send(
        setup.port,
        "/openai/v1/chat/completions",
        Some(&chat("gpt-4", "hello")),
        &[("x-api-key", KEY_CHAT)],
    );
    assert_eq!(r.status, 200, "{}", r.body);
}

/// Each key is its own tenant of the route's token rate limit, wherever its
/// requests come from; a key with its own `rate-limit` is counted by that.
#[test]
fn keys_are_separate_tenants_of_the_token_rate_limit() {
    let setup = setup();
    // About 260 tokens: one fits in the route's burst of 500, two do not.
    let prompt = chat("gpt-4o", &"a".repeat(1000));
    let chat_key = [("x-api-key", KEY_CHAT)];

    let r = send(setup.port, "/openai/c1", Some(&prompt), &chat_key);
    assert_eq!(r.status, 200, "{}", r.body);
    let r = send(setup.port, "/openai/c2", Some(&prompt), &chat_key);
    assert_eq!(r.status, 429, "{}", r.body);

    // The other key, from the same address, has its own (much larger)
    // limit and is not refused.
    let auth = bearer(KEY_SEARCH);
    for i in 0..3 {
        let r = send(
            setup.port,
            &format!("/openai/s{i}"),
            Some(&prompt),
            &[("Authorization", &auth)],
        );
        assert_eq!(r.status, 200, "request {i} of another key: {}", r.body);
    }
    let forwarded: Vec<_> = setup
        .provider
        .heads_to("/openai/")
        .iter()
        .map(|h| h.split(' ').nth(1).unwrap().to_string())
        .collect();
    assert_eq!(
        forwarded,
        ["/openai/c1", "/openai/s0", "/openai/s1", "/openai/s2"]
    );
}

/// With `unknown-key "pass"`, a request without a known key is forwarded
/// with the client's own credential, unchanged; one with a known key still
/// gets the key's credential.
#[test]
fn unknown_key_pass_forwards_the_clients_own_credential() {
    let setup = setup();
    let prompt = chat("gpt-4o", "hello");

    let r = send(
        setup.port,
        "/pass/own",
        Some(&prompt),
        &[("Authorization", "Bearer sk-clients-own-provider-key")],
    );
    assert_eq!(r.status, 200, "{}", r.body);
    let r = send(setup.port, "/pass/none", Some(&prompt), &[]);
    assert_eq!(r.status, 200, "{}", r.body);
    let auth = bearer(KEY_PASS);
    let r = send(
        setup.port,
        "/pass/key",
        Some(&prompt),
        &[("Authorization", &auth)],
    );
    assert_eq!(r.status, 200, "{}", r.body);

    let heads = setup.provider.heads_to("/pass/");
    assert_eq!(heads.len(), 3);
    assert_eq!(
        header(&heads[0], "authorization"),
        Some("Bearer sk-clients-own-provider-key")
    );
    assert_eq!(header(&heads[1], "authorization"), None);
    assert_eq!(
        header(&heads[2], "authorization"),
        Some(bearer(SECRET_PASS).as_str())
    );
}

/// A credential that cannot be read stops startup, naming the route, the
/// key and the source, never a value.
#[test]
fn an_unreadable_credential_stops_startup() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing");
    let config = format!(
        r#"
system {{ worker-threads 1 }}
listeners {{ listener "http" {{ address "127.0.0.1:1"; protocol "http"; }} }}
upstreams {{ upstream "p" {{ target "127.0.0.1:2"; }} }}
routes {{
    route "llm" {{
        matches {{ path-prefix "/" }}
        upstream "p"
        service-type "inference"
        inference {{
            provider "openai"
            keys {{
                key "team-x" hash="{}" {{
                    credential {{ bearer-file "{}" }}
                }}
            }}
        }}
    }}
}}
"#,
        hash(KEY_SEARCH),
        missing.display()
    );
    let path = dir.path().join("zentinel.kdl");
    std::fs::write(&path, config).unwrap();
    let log = dir.path().join("out.log");
    let mut child = support::spawn(
        std::process::Command::new(env!("CARGO_BIN_EXE_zentinel"))
            .arg("-c")
            .arg(&path)
            .stdin(std::process::Stdio::null())
            .stdout(std::fs::File::create(&log).unwrap())
            .stderr(std::fs::File::create(dir.path().join("err.log")).unwrap()),
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            panic!("the proxy started with a credential it cannot read");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(!status.success(), "the proxy exited successfully");
    let text = format!(
        "{}{}",
        std::fs::read_to_string(&log).unwrap_or_default(),
        std::fs::read_to_string(dir.path().join("err.log")).unwrap_or_default()
    );
    assert!(
        text.contains("route 'llm' inference key 'team-x'"),
        "{text}"
    );
    assert!(text.contains("bearer-file"), "{text}");
}

/// A provider that refuses the key's credential answers 401; the client gets
/// 502 without the provider's challenge, since its own key was fine (#943).
#[test]
fn a_provider_401_for_a_valid_key_is_a_bad_gateway() {
    let setup = setup();
    let prompt = chat("gpt-4o", "hello");
    let auth = bearer(KEY_SEARCH);
    let r = send(
        setup.port,
        "/openai/v1/refused",
        Some(&prompt),
        &[("Authorization", &auth)],
    );
    assert_eq!(r.status, 502, "{}", r.body);
    assert_eq!(r.header("www-authenticate"), None);
    assert_eq!(setup.provider.heads_to("/openai/v1/refused").len(), 1);
    assert_no_secret_in_output(&setup);
}
