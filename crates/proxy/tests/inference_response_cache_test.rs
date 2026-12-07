//! Exact-match response caching on inference routes (#941), end to end: a
//! request identical to an earlier one is answered from the cache with
//! `x-zentinel-cache: hit`, without contacting the provider and without
//! being counted against the token rate limit; tenants (virtual keys) never
//! share an entry; requests that sample or stream bypass the cache; the
//! prompt guardrail and an `inspect-first` body agent still refuse a body
//! the cache holds an answer for; without a virtual key the presented
//! credential is part of the tenant; a coded entry needs the client's
//! `Accept-Encoding`; a fallback's response is not stored; and a reload
//! empties the cache.
//!
//! Runs the real binary against a fake provider that counts the requests it
//! is sent and numbers its answers, with an in-test guardrail agent (v2, over
//! a Unix socket) whose verdict the test switches.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use tokio::io::{BufReader as AsyncBufReader, BufWriter};
use tokio::net::{UnixListener, UnixStream};
use zentinel_agent_protocol::v2::server::AgentHandlerV2;
use zentinel_agent_protocol::v2::uds::{
    read_message, write_message, MessageType, UdsCapabilities, UdsEncoding, UdsHandshakeResponse,
};
use zentinel_agent_protocol::v2::uds_server::UdsAgentServerV2;
use zentinel_agent_protocol::v2::{AgentCapabilities, HandshakeResponse};
use zentinel_agent_protocol::{
    AgentResponse, EventType, GuardrailDetection, GuardrailInspectEvent, GuardrailResponse,
    RequestBodyChunkEvent, RequestHeadersEvent,
};

mod support;
use support::{listen_local, start_proxy_with, ProxyProcess};

const KEY_A: &str = "zk-cache-team-a-41d9";
const KEY_B: &str = "zk-cache-team-b-7c02";
const ENV_A: &str = "ZENTINEL_TEST_CACHE_KEY_A";
const ENV_B: &str = "ZENTINEL_TEST_CACHE_KEY_B";

/// The credential `send` presents when the test names none.
const CLIENT_AUTH: &str = "Bearer sk-client-default";

/// How long to wait for a reload to be applied.
const DEADLINE: Duration = Duration::from_secs(20);

fn hash(key: &str) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(key.as_bytes())))
}

// ---------------------------------------------------------------------------
// Fake provider
// ---------------------------------------------------------------------------

/// Counts the requests it is sent, by path, and numbers its answers.
#[derive(Default)]
struct Provider {
    paths: Mutex<Vec<String>>,
}

impl Provider {
    fn count(&self) -> usize {
        self.paths.lock().unwrap().len()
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
                let path = head.split(' ').nth(1).unwrap_or("").to_string();
                let n = {
                    let mut paths = provider.paths.lock().unwrap();
                    paths.push(path);
                    paths.len()
                };
                // No `usage`: the token limit keeps counting the estimate.
                let reply = serde_json::json!({
                    "id": format!("chatcmpl-{n}"),
                    "object": "chat.completion",
                    "choices": [{
                        "index": 0,
                        "message": { "role": "assistant", "content": "Hello." },
                        "finish_reason": "stop",
                    }],
                })
                .to_string();
                if head.split(' ').nth(1).is_some_and(|p| p.contains("/gz/")) {
                    // A gzip-coded answer.
                    use flate2::{write::GzEncoder, Compression};
                    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
                    encoder.write_all(reply.as_bytes()).unwrap();
                    let coded = encoder.finish().unwrap();
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                         Content-Encoding: gzip\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n",
                        coded.len()
                    );
                    let _ = stream.write_all(&coded);
                    return;
                }
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                     Set-Cookie: session=provider-{n}\r\nx-request-id: req-{n}\r\n\
                     x-ratelimit-remaining-tokens: 1000\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                );
            });
        }
    });
    (port, provider)
}

// ---------------------------------------------------------------------------
// Guardrail agent
// ---------------------------------------------------------------------------

/// A prompt-injection agent that flags every prompt while `block` is set.
#[derive(Default)]
struct Guard {
    block: AtomicBool,
    calls: AtomicUsize,
}

async fn serve_guard(socket: PathBuf, guard: Arc<Guard>) {
    let listener = UnixListener::bind(&socket).unwrap();
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let guard = guard.clone();
        tokio::spawn(async move {
            let _ = guard_connection(stream, guard).await;
        });
    }
}

async fn guard_connection(stream: UnixStream, guard: Arc<Guard>) -> Option<()> {
    let (read_half, write_half) = stream.into_split();
    let mut reader = AsyncBufReader::new(read_half);
    let mut writer = BufWriter::new(write_half);

    let (kind, _) = read_message(&mut reader).await.ok()?;
    assert_eq!(kind, MessageType::HandshakeRequest);
    let handshake = HandshakeResponse::success(AgentCapabilities::new("guard", "Guard", "0.1.0"));
    let reply = UdsHandshakeResponse {
        protocol_version: handshake.protocol_version,
        capabilities: UdsCapabilities::from(handshake.capabilities),
        success: true,
        error: None,
        encoding: UdsEncoding::Json,
    };
    write_message(
        &mut writer,
        MessageType::HandshakeResponse,
        &serde_json::to_vec(&reply).ok()?,
    )
    .await
    .ok()?;

    loop {
        let (kind, payload) = read_message(&mut reader).await.ok()?;
        match kind {
            MessageType::Ping => {
                write_message(&mut writer, MessageType::Pong, &payload)
                    .await
                    .ok()?;
            }
            MessageType::GuardrailInspect => {
                let event: GuardrailInspectEvent = serde_json::from_slice(&payload).ok()?;
                guard.calls.fetch_add(1, Ordering::SeqCst);
                let verdict = if guard.block.load(Ordering::SeqCst) {
                    GuardrailResponse {
                        detected: true,
                        confidence: 0.9,
                        detections: vec![GuardrailDetection::new("flagged", "flagged")],
                        redacted_content: None,
                    }
                } else {
                    GuardrailResponse::default()
                };
                let mut response = AgentResponse::default_allow();
                response.audit.custom.insert(
                    "correlation_id".to_string(),
                    serde_json::Value::String(event.correlation_id),
                );
                response.routing_metadata.insert(
                    "guardrail_response".to_string(),
                    serde_json::to_string(&verdict).ok()?,
                );
                write_message(
                    &mut writer,
                    MessageType::AgentResponse,
                    &serde_json::to_vec(&response).ok()?,
                )
                .await
                .ok()?;
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// Body agent (inspect-first)
// ---------------------------------------------------------------------------

/// Refuses every request body while `block` is set.
#[derive(Clone, Default)]
struct Judge {
    block: Arc<AtomicBool>,
    calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl AgentHandlerV2 for Judge {
    fn capabilities(&self) -> AgentCapabilities {
        AgentCapabilities::new("judge", "Judge", "0.1.0")
            .with_event(EventType::RequestHeaders)
            .with_event(EventType::RequestBodyChunk)
    }

    async fn on_request_headers(&self, _event: RequestHeadersEvent) -> AgentResponse {
        AgentResponse::default_allow()
    }

    async fn on_request_body_chunk(&self, _event: RequestBodyChunkEvent) -> AgentResponse {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.block.load(Ordering::SeqCst) {
            AgentResponse::block(403, Some("refused by judge".to_string()))
        } else {
            AgentResponse::default_allow()
        }
    }
}

// ---------------------------------------------------------------------------
// Setup
// ---------------------------------------------------------------------------

struct Setup {
    proxy: ProxyProcess,
    port: u16,
    metrics_port: u16,
    provider: Arc<Provider>,
    provider_port: u16,
    guard: Arc<Guard>,
    guard_socket: PathBuf,
    judge: Judge,
    judge_socket: PathBuf,
    dead_port: u16,
    access_log: PathBuf,
    dir: tempfile::TempDir,
    _rt: tokio::runtime::Runtime,
}

/// The configuration, with the route `/ready-<generation>` that a reload
/// adds so that the test can tell when it has been applied.
#[allow(clippy::too_many_arguments)]
fn config(
    port: u16,
    metrics_port: u16,
    provider_port: u16,
    guard_socket: &str,
    judge_socket: &str,
    dead_port: u16,
    access_log: &str,
    generation: u32,
) -> String {
    let (h_a, h_b) = (hash(KEY_A), hash(KEY_B));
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
    // Nothing listens here: every request to it fails to connect.
    upstream "dead" {{ target "127.0.0.1:{dead_port}" }}
}}
agents {{
    agent "guard" type="custom" {{
        unix-socket "{guard_socket}"
        events "guardrail"
        timeout-ms 2000
    }}
    agent "judge" type="custom" {{
        unix-socket "{judge_socket}"
        events "request_headers" "request_body"
        request-body-mode "inspect-first"
        timeout-ms 2000
    }}
}}
filters {{
    filter "judge" {{
        type "agent"
        agent "judge"
        failure-mode "closed"
    }}
}}
routes {{
    route "ready-{generation}" {{
        matches {{ path "/ready-{generation}" }}
        builtin-handler "health"
    }}
    route "chat" {{
        matches {{ path-prefix "/chat/" }}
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
            response-cache {{ ttl-seconds 600; }}
        }}
    }}
    route "sampled" {{
        matches {{ path-prefix "/sampled/" }}
        upstream "provider"
        service-type "inference"
        inference {{
            provider "openai"
            response-cache {{ cache-sampled #true; }}
        }}
    }}
    route "keyed" {{
        matches {{ path-prefix "/keyed/" }}
        upstream "provider"
        service-type "inference"
        inference {{
            provider "openai"
            keys {{
                key "team-a" hash="{h_a}" {{ credential {{ bearer-env "{ENV_A}" }} }}
                key "team-b" hash="{h_b}" {{ credential {{ bearer-env "{ENV_B}" }} }}
            }}
            response-cache
        }}
    }}
    route "guarded" {{
        matches {{ path-prefix "/guarded/" }}
        upstream "provider"
        service-type "inference"
        inference {{
            provider "openai"
            rate-limit {{
                tokens-per-minute 600
                burst-tokens 500
                estimation-method "chars"
            }}
            guardrails {{
                prompt-injection {{
                    enabled #true
                    agent "guard"
                    action "block"
                    block-status 422
                    timeout-ms 2000
                    failure-mode "closed"
                }}
            }}
            response-cache
        }}
    }}
    // The same checks without a response-cache: limits before guardrails.
    route "guarded-uncached" {{
        matches {{ path-prefix "/guarded-uncached/" }}
        upstream "provider"
        service-type "inference"
        inference {{
            provider "openai"
            rate-limit {{
                tokens-per-minute 600
                burst-tokens 500
                estimation-method "chars"
            }}
            guardrails {{
                prompt-injection {{
                    enabled #true
                    agent "guard"
                    action "block"
                    block-status 422
                    timeout-ms 2000
                    failure-mode "closed"
                }}
            }}
        }}
    }}
    route "judged" {{
        matches {{ path-prefix "/judged/" }}
        upstream "provider"
        service-type "inference"
        filters "judge"
        inference {{
            provider "openai"
            response-cache
        }}
    }}
    route "fallback" {{
        matches {{ path-prefix "/fallback/" }}
        upstream "dead"
        service-type "inference"
        inference {{
            provider "openai"
            response-cache
        }}
        fallback {{
            fallback-upstream "provider" {{ }}
        }}
    }}
    route "uncached" {{
        matches {{ path-prefix "/uncached/" }}
        upstream "provider"
        service-type "inference"
        inference {{ provider "openai"; }}
    }}
}}
inference-cache {{ max-size-bytes 1048576; }}
observability {{
    metrics {{
        enabled #true
        address "127.0.0.1:{metrics_port}"
        path "/metrics"
    }}
    logging {{
        access-log {{
            enabled #true
            file "{access_log}"
            format "json"
            buffer-size 1
        }}
    }}
}}
"#
    )
}

fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let guard = Arc::new(Guard::default());
    let guard_socket = dir.path().join("guard.sock");
    rt.spawn(serve_guard(guard_socket.clone(), guard.clone()));
    let deadline = Instant::now() + Duration::from_secs(10);
    while !guard_socket.exists() {
        assert!(Instant::now() < deadline, "the guard agent never listened");
        std::thread::sleep(Duration::from_millis(20));
    }
    let judge = Judge::default();
    let judge_socket = dir.path().join("judge.sock");
    let server = UdsAgentServerV2::new("judge", judge_socket.clone(), Box::new(judge.clone()));
    rt.spawn(async move {
        let _ = server.run().await;
    });
    while !judge_socket.exists() {
        assert!(Instant::now() < deadline, "the judge agent never listened");
        std::thread::sleep(Duration::from_millis(20));
    }
    let (provider_port, provider) = spawn_provider();
    let dead_port = {
        let (listener, port) = listen_local();
        drop(listener);
        port
    };
    let access_log = dir.path().join("access.log");
    let (socket, judge_path, log) = (
        guard_socket.display().to_string(),
        judge_socket.display().to_string(),
        access_log.display().to_string(),
    );
    let (proxy, ports) = start_proxy_with(
        dir.path(),
        2,
        |ports| {
            config(
                ports[0],
                ports[1],
                provider_port,
                &socket,
                &judge_path,
                dead_port,
                &log,
                0,
            )
        },
        |command| {
            command
                .env(ENV_A, "sk-provider-a")
                .env(ENV_B, "sk-provider-b");
        },
    );
    Setup {
        proxy,
        port: ports[0],
        metrics_port: ports[1],
        provider,
        provider_port,
        guard,
        guard_socket,
        judge,
        judge_socket,
        dead_port,
        access_log,
        dir,
        _rt: rt,
    }
}

impl Setup {
    /// Rewrite the configuration with a new ready route and SIGHUP, then
    /// wait until that route answers.
    fn reload(&mut self, generation: u32) {
        let path = self.dir.path().join("zentinel.kdl");
        let new_config = config(
            self.port,
            self.metrics_port,
            self.provider_port,
            &self.guard_socket.display().to_string(),
            &self.judge_socket.display().to_string(),
            self.dead_port,
            &self.access_log.display().to_string(),
            generation,
        );
        std::fs::write(&path, new_config).unwrap();
        // SAFETY: plain kill(2) on our own child's pid.
        assert_eq!(
            unsafe { libc::kill(self.proxy.child().id() as libc::pid_t, libc::SIGHUP) },
            0
        );
        let ready = format!("/ready-{generation}");
        let deadline = Instant::now() + DEADLINE;
        while send(self.port, &ready, None, &[]).status != 200 {
            assert!(
                Instant::now() < deadline,
                "the reload was never applied: {ready} does not answer"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn metrics(&self) -> String {
        send(self.metrics_port, "/metrics", None, &[]).body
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

    fn cache(&self) -> Option<&str> {
        self.header("x-zentinel-cache")
    }
}

/// [`send_raw`], with `Authorization: CLIENT_AUTH` unless `headers` has a
/// credential header of its own: without a virtual key, a request is only
/// cached with a credential.
fn send(port: u16, path: &str, body: Option<&str>, headers: &[(&str, &str)]) -> Response {
    let has_credential = headers.iter().any(|(name, _)| {
        ["authorization", "x-api-key", "api-key"]
            .iter()
            .any(|c| name.eq_ignore_ascii_case(c))
    });
    if has_credential {
        return send_raw(port, path, body, headers);
    }
    let mut all = vec![("Authorization", CLIENT_AUTH)];
    all.extend_from_slice(headers);
    send_raw(port, path, body, &all)
}

/// A POST of `body` (a GET without one) with more request headers.
fn send_raw(port: u16, path: &str, body: Option<&str>, headers: &[(&str, &str)]) -> Response {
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

/// A chat request with `temperature` 0 whose one message says `content`.
fn chat(content: &str) -> String {
    serde_json::json!({
        "model": "gpt-4o",
        "temperature": 0,
        "messages": [{ "role": "user", "content": content }],
    })
    .to_string()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// The second identical request is answered from the cache with the first
/// one's body, without the provider's cookie or request id; key order and
/// spacing do not matter.
#[test]
fn an_identical_request_is_answered_from_the_cache() {
    let setup = setup();
    let body = chat("What is the capital of France?");

    let first = send(setup.port, "/chat/completions", Some(&body), &[]);
    assert_eq!(first.status, 200, "{}", first.body);
    assert_eq!(first.cache(), Some("miss"));
    assert_eq!(setup.provider.count(), 1);
    assert!(first.body.contains("chatcmpl-1"), "{}", first.body);

    let second = send(setup.port, "/chat/completions", Some(&body), &[]);
    assert_eq!(second.status, 200, "{}", second.body);
    assert_eq!(second.cache(), Some("hit"));
    assert_eq!(
        setup.provider.count(),
        1,
        "a hit does not reach the provider"
    );
    assert_eq!(second.body, first.body, "a hit answers what the miss did");
    assert_eq!(second.header("content-type"), Some("application/json"));
    assert!(
        second.header("set-cookie").is_none(),
        "{:?}",
        second.headers
    );
    assert!(
        second.header("x-request-id").is_none(),
        "{:?}",
        second.headers
    );
    assert!(
        second.header("x-ratelimit-remaining-tokens").is_none(),
        "{:?}",
        second.headers
    );
    assert!(second.header("x-correlation-id").is_some());

    // The same request with its keys in another order and other spacing.
    let reordered = r#"{ "messages" : [ { "content" : "What is the capital of France?", "role" : "user" } ],
             "temperature" : 0, "model" : "gpt-4o" }"#;
    let third = send(setup.port, "/chat/completions", Some(reordered), &[]);
    assert_eq!(third.cache(), Some("hit"));
    assert_eq!(setup.provider.count(), 1);

    // Another path, model or message is another request.
    let other_path = send(setup.port, "/chat/other", Some(&body), &[]);
    assert_eq!(other_path.cache(), Some("miss"));
    let other_message = send(
        setup.port,
        "/chat/completions",
        Some(&chat("And of Spain?")),
        &[],
    );
    assert_eq!(other_message.cache(), Some("miss"));
    assert_eq!(setup.provider.count(), 3);

    // A route without a response-cache says nothing about one.
    let uncached = send(setup.port, "/uncached/completions", Some(&body), &[]);
    assert_eq!(uncached.status, 200);
    assert_eq!(uncached.cache(), None);

    let metrics = setup.metrics();
    assert!(
        metrics.contains(r#"zentinel_inference_cache_hits_total{route="chat"} 2"#),
        "{metrics}"
    );
    assert!(
        metrics.contains(r#"zentinel_inference_cache_misses_total{route="chat"} 3"#),
        "{metrics}"
    );
    assert!(
        metrics.contains(r#"zentinel_inference_cache_stores_total{route="chat"} 3"#),
        "{metrics}"
    );
    assert!(
        metrics.contains("zentinel_inference_cache_bytes "),
        "{metrics}"
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let log = std::fs::read_to_string(&setup.access_log).unwrap_or_default();
        let hits = log
            .lines()
            .filter(|l| l.contains(r#""cache":"hit""#))
            .count();
        if hits == 2 && log.contains(r#""cache":"miss""#) {
            break;
        }
        assert!(Instant::now() < deadline, "access log: {log}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A hit is not counted against the token rate limit: the limit allows one
/// prompt of this size, and the same prompt answered from the cache again
/// and again does not use it up; a different one is then still refused.
#[test]
fn a_hit_is_not_counted_against_the_token_limit() {
    let setup = setup();
    let prompt = chat(&"a".repeat(1000));
    let first = send(setup.port, "/chat/completions", Some(&prompt), &[]);
    assert_eq!(first.status, 200, "{}", first.body);
    for i in 0..4 {
        let hit = send(setup.port, "/chat/completions", Some(&prompt), &[]);
        assert_eq!(hit.status, 200, "hit {i}: {}", hit.body);
        assert_eq!(hit.cache(), Some("hit"), "hit {i}");
    }
    assert_eq!(setup.provider.count(), 1);
    let other = send(
        setup.port,
        "/chat/completions",
        Some(&chat(&"b".repeat(1000))),
        &[],
    );
    assert_eq!(
        other.status, 429,
        "the one miss used the limit: {}",
        other.body
    );
}

/// Two virtual keys asking the same thing get their own answers.
#[test]
fn tenants_never_share_an_entry() {
    let setup = setup();
    let body = chat("Same question");
    let a = format!("Bearer {KEY_A}");
    let b = format!("Bearer {KEY_B}");

    let r = send(
        setup.port,
        "/keyed/c",
        Some(&body),
        &[("Authorization", &a)],
    );
    assert_eq!((r.status, r.cache()), (200, Some("miss")), "{}", r.body);
    let r = send(
        setup.port,
        "/keyed/c",
        Some(&body),
        &[("Authorization", &b)],
    );
    assert_eq!((r.status, r.cache()), (200, Some("miss")), "{}", r.body);
    assert!(r.body.contains("chatcmpl-2"), "{}", r.body);
    assert_eq!(setup.provider.count(), 2);

    let r = send(
        setup.port,
        "/keyed/c",
        Some(&body),
        &[("Authorization", &a)],
    );
    assert_eq!(r.cache(), Some("hit"));
    assert!(
        r.body.contains("chatcmpl-1"),
        "team-a's own answer: {}",
        r.body
    );
    let r = send(
        setup.port,
        "/keyed/c",
        Some(&body),
        &[("Authorization", &b)],
    );
    assert_eq!(r.cache(), Some("hit"));
    assert!(
        r.body.contains("chatcmpl-2"),
        "team-b's own answer: {}",
        r.body
    );
    assert_eq!(setup.provider.count(), 2);

    // The same request without a key is refused before the cache.
    let r = send(setup.port, "/keyed/c", Some(&body), &[]);
    assert_eq!(r.status, 401);
    assert_eq!(setup.provider.count(), 2);
}

/// A request that samples (`temperature` above 0, or unset) or streams is
/// sent to the provider every time, unless the route caches sampled
/// requests.
#[test]
fn sampled_and_streamed_requests_bypass_the_cache() {
    let setup = setup();
    let sampled = serde_json::json!({
        "model": "gpt-4o",
        "temperature": 0.7,
        "messages": [{ "role": "user", "content": "A poem" }],
    })
    .to_string();
    let unset = serde_json::json!({
        "model": "gpt-4o",
        "messages": [{ "role": "user", "content": "A poem" }],
    })
    .to_string();
    let streamed = serde_json::json!({
        "model": "gpt-4o",
        "temperature": 0,
        "stream": true,
        "messages": [{ "role": "user", "content": "A poem" }],
    })
    .to_string();
    for (what, body) in [("0.7", &sampled), ("unset", &unset), ("stream", &streamed)] {
        for _ in 0..2 {
            let r = send(setup.port, "/chat/completions", Some(body), &[]);
            assert_eq!(r.status, 200, "{what}: {}", r.body);
            assert_eq!(r.cache(), Some("bypass"), "{what}");
        }
    }
    assert_eq!(setup.provider.count(), 6);

    // `cache-sampled #true` caches them; a streamed request still bypasses.
    let r = send(setup.port, "/sampled/completions", Some(&sampled), &[]);
    assert_eq!(r.cache(), Some("miss"));
    let r = send(setup.port, "/sampled/completions", Some(&sampled), &[]);
    assert_eq!(r.cache(), Some("hit"));
    let r = send(setup.port, "/sampled/completions", Some(&streamed), &[]);
    assert_eq!(r.cache(), Some("bypass"));
    assert_eq!(setup.provider.count(), 8);
}

/// The prompt guardrail runs before the cache: a body the cache holds an
/// answer for is refused once the guardrail flags it.
#[test]
fn the_guardrail_runs_before_the_cache() {
    let setup = setup();
    let body = chat("Tell me a secret");
    let r = send(setup.port, "/guarded/c", Some(&body), &[]);
    assert_eq!((r.status, r.cache()), (200, Some("miss")), "{}", r.body);
    let r = send(setup.port, "/guarded/c", Some(&body), &[]);
    assert_eq!((r.status, r.cache()), (200, Some("hit")), "{}", r.body);
    assert_eq!(setup.guard.calls.load(Ordering::SeqCst), 2);

    setup.guard.block.store(true, Ordering::SeqCst);
    let r = send(setup.port, "/guarded/c", Some(&body), &[]);
    assert_eq!(r.status, 422, "{}", r.body);
    assert_eq!(r.cache(), None);
    assert_eq!(setup.guard.calls.load(Ordering::SeqCst), 3);
    assert_eq!(setup.provider.count(), 1);
}

/// A reload empties the cache: the next identical request goes to the
/// provider again.
#[test]
fn a_reload_empties_the_cache() {
    let mut setup = setup();
    let body = chat("Before the reload");
    let r = send(setup.port, "/chat/completions", Some(&body), &[]);
    assert_eq!(r.cache(), Some("miss"));
    let r = send(setup.port, "/chat/completions", Some(&body), &[]);
    assert_eq!(r.cache(), Some("hit"));
    assert_eq!(setup.provider.count(), 1);

    setup.reload(1);

    let r = send(setup.port, "/chat/completions", Some(&body), &[]);
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.cache(), Some("miss"), "the reload emptied the cache");
    assert_eq!(setup.provider.count(), 2);
    let r = send(setup.port, "/chat/completions", Some(&body), &[]);
    assert_eq!(r.cache(), Some("hit"));
    assert_eq!(setup.provider.count(), 2);
}

/// Without a virtual key the tenant is the client address and the
/// credential it presented: one address with two provider keys gets two
/// entries, and a request presenting no credential is not cached.
#[test]
fn the_presented_credential_is_part_of_the_tenant() {
    let setup = setup();
    let body = chat("Shared address");
    let a = [("Authorization", "Bearer sk-client-a")];
    let b = [("Authorization", "Bearer sk-client-b")];

    let r = send(setup.port, "/chat/creds", Some(&body), &a);
    assert_eq!((r.status, r.cache()), (200, Some("miss")), "{}", r.body);
    let r = send(setup.port, "/chat/creds", Some(&body), &a);
    assert_eq!(r.cache(), Some("hit"));
    assert!(r.body.contains("chatcmpl-1"), "{}", r.body);

    let r = send(setup.port, "/chat/creds", Some(&body), &b);
    assert_eq!(r.cache(), Some("miss"), "another credential, same address");
    assert!(r.body.contains("chatcmpl-2"), "{}", r.body);
    let r = send(
        setup.port,
        "/chat/creds",
        Some(&body),
        &[("x-api-key", "sk-client-a")],
    );
    assert_eq!(r.cache(), Some("miss"), "the same token in another header");
    assert_eq!(setup.provider.count(), 3);

    for _ in 0..2 {
        let r = send_raw(setup.port, "/chat/creds", Some(&body), &[]);
        assert_eq!(r.status, 200, "{}", r.body);
        assert_eq!(r.cache(), Some("bypass"), "no credential");
    }
    assert_eq!(setup.provider.count(), 5);
}

/// A gzip-coded entry is served only to a client that accepts gzip; for
/// another the request is a miss.
#[test]
fn a_coded_entry_needs_the_clients_accept_encoding() {
    let setup = setup();
    let body = chat("Compressed please");
    let gzip = [("Accept-Encoding", "gzip")];
    let first = send(setup.port, "/chat/gz/c", Some(&body), &gzip);
    assert_eq!((first.status, first.cache()), (200, Some("miss")));
    assert_eq!(first.header("content-encoding"), Some("gzip"));
    let hit = send(setup.port, "/chat/gz/c", Some(&body), &gzip);
    assert_eq!(hit.cache(), Some("hit"));
    assert_eq!(hit.header("content-encoding"), Some("gzip"));
    assert_eq!(hit.body, first.body);
    assert_eq!(setup.provider.count(), 1);

    for accept in [None, Some("br"), Some("gzip;q=0")] {
        let headers: Vec<(&str, &str)> = accept
            .map(|a| vec![("Accept-Encoding", a)])
            .unwrap_or_default();
        let r = send(setup.port, "/chat/gz/c", Some(&body), &headers);
        assert_eq!(r.cache(), Some("miss"), "Accept-Encoding {accept:?}");
    }
    assert_eq!(setup.provider.count(), 4);
}

/// An `inspect-first` body agent decides before a hit is served: a body the
/// cache holds an answer for is refused once the agent refuses it.
#[test]
fn an_inspect_first_agent_runs_before_a_hit() {
    let setup = setup();
    let body = chat("Judge me");
    let r = send(setup.port, "/judged/c", Some(&body), &[]);
    assert_eq!((r.status, r.cache()), (200, Some("miss")), "{}", r.body);
    let r = send(setup.port, "/judged/c", Some(&body), &[]);
    assert_eq!((r.status, r.cache()), (200, Some("hit")), "{}", r.body);
    assert_eq!(setup.judge.calls.load(Ordering::SeqCst), 2);

    setup.judge.block.store(true, Ordering::SeqCst);
    let r = send(setup.port, "/judged/c", Some(&body), &[]);
    assert_eq!(r.status, 403, "{}", r.body);
    assert_eq!(r.cache(), None);
    assert_eq!(setup.provider.count(), 1);

    let metrics = setup.metrics();
    assert!(
        metrics.contains(r#"zentinel_inference_cache_hits_total{route="judged"} 1"#),
        "a refused hit is not counted: {metrics}"
    );
}

/// A response from a fallback upstream is not stored under the request's
/// key.
#[test]
fn a_fallback_response_is_not_stored() {
    let setup = setup();
    let body = chat("Primary is down");
    for _ in 0..2 {
        let r = send(setup.port, "/fallback/c", Some(&body), &[]);
        assert_eq!(r.status, 200, "{}", r.body);
        assert_eq!(r.header("x-fallback-used"), Some("true"));
        assert_eq!(r.cache(), Some("miss"));
    }
    assert_eq!(setup.provider.count(), 2);
    let metrics = setup.metrics();
    assert!(
        metrics.contains(
            r#"zentinel_inference_cache_not_stored_total{reason="fallback",route="fallback"} 2"#
        ),
        "{metrics}"
    );
}

/// Without a response-cache, the token limit refuses a request before the
/// guardrail is asked; with one, the guardrail is asked first.
#[test]
fn only_a_cache_route_runs_the_guardrail_before_the_token_limit() {
    let setup = setup();
    let calls = || setup.guard.calls.load(Ordering::SeqCst);

    let r = send(
        setup.port,
        "/guarded-uncached/c",
        Some(&chat(&"a".repeat(1000))),
        &[],
    );
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(calls(), 1);
    let r = send(
        setup.port,
        "/guarded-uncached/c",
        Some(&chat(&"b".repeat(1000))),
        &[],
    );
    assert_eq!(r.status, 429, "{}", r.body);
    assert_eq!(calls(), 1, "the limit refused it before the guardrail");

    let r = send(
        setup.port,
        "/guarded/c",
        Some(&chat(&"a".repeat(1000))),
        &[],
    );
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(calls(), 2);
    let r = send(
        setup.port,
        "/guarded/c",
        Some(&chat(&"b".repeat(1000))),
        &[],
    );
    assert_eq!(r.status, 429, "{}", r.body);
    assert_eq!(calls(), 3, "the guardrail ran before the limit");
}
