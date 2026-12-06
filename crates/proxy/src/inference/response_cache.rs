//! Exact-match response caching for inference routes (#941).
//!
//! A route with `inference { response-cache { } }` answers a request
//! identical to an earlier one from memory, without contacting the provider.
//!
//! - [`cache_key`]: the SHA-256 of the route, the provider, the request path,
//!   the model as requested, the tenant and the body in a canonical form
//!   (object keys sorted, no whitespace). Tenants never share an entry.
//! - [`request_cacheability`]: only a `POST` with a JSON object body, no
//!   `Content-Encoding`, `stream` absent or `false` and `temperature` set to
//!   `0` is cached; a request that samples only with `cache-sampled #true`.
//! - [`response_storability`]: only a `200` with a JSON content type that is
//!   not an event stream and fits `max-entry-bytes` is stored, with its
//!   `content-type` and `content-encoding` and no other header.
//! - [`InferenceResponseCache`]: one store for every route, bounded by total
//!   bytes with least-recently-used eviction, an expiry per entry, and a
//!   generation that every reload advances, so an entry stored under one
//!   configuration is never served under another.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{HeaderMap, ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE};
use parking_lot::Mutex;
use serde_json::Value;
use sha2::{Digest, Sha256};

use zentinel_config::InferenceProvider;

use super::get_inference_metrics;

/// The value of the `x-zentinel-cache` response header on a route with a
/// `response-cache`.
pub const CACHE_STATUS_HEADER: &str = "x-zentinel-cache";

/// What the cache did for a request on a route with a `response-cache`: the
/// value of `x-zentinel-cache` and of the access log's `cache` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheOutcome {
    /// Answered from the cache.
    Hit,
    /// Cacheable, not in the cache: sent to the provider, and its response
    /// stored if it can be.
    Miss,
    /// Not cacheable (streamed, sampled, not JSON, ...): sent to the
    /// provider and not stored.
    Bypass,
}

impl CacheOutcome {
    /// `hit`, `miss` or `bypass`.
    pub fn as_str(self) -> &'static str {
        match self {
            CacheOutcome::Hit => "hit",
            CacheOutcome::Miss => "miss",
            CacheOutcome::Bypass => "bypass",
        }
    }
}

/// The key of a cache entry: a SHA-256 digest. What it was computed from is
/// not kept.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CacheKey([u8; 32]);

impl std::fmt::Debug for CacheKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CacheKey({})", hex::encode(&self.0[..8]))
    }
}

/// Who a cached response belongs to. Tenants never share an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheTenant<'a> {
    /// The name of the request's virtual key.
    Key(&'a str),
    /// Without a virtual key: the client address (an IPv6 client by its
    /// network, as the per-client limits count it) and the SHA-256 of the
    /// credential the client presented ([`credential_digest`]), so two
    /// clients behind one address with different provider keys never share
    /// an entry, and a hit never answers a credential the provider did not
    /// see.
    Client {
        /// The client address.
        address: &'a str,
        /// The digest of the presented credential headers.
        credential: [u8; 32],
    },
}

/// The SHA-256 of the credential headers a request presents
/// (`Authorization`, `x-api-key`, `api-key`), each name and value
/// length-prefixed, in that order. `None` when it presents none (or only
/// empty ones): such a request is not cached on a route without a virtual
/// key, since nothing ties the answer to a credential.
pub fn credential_digest(headers: &HeaderMap) -> Option<[u8; 32]> {
    let mut hasher = Sha256::new();
    let mut any = false;
    for name in super::CLIENT_CREDENTIAL_HEADERS {
        for value in headers.get_all(name) {
            let value = value.as_bytes();
            if value.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            any = true;
            hasher.update((name.len() as u64).to_be_bytes());
            hasher.update(name.as_bytes());
            hasher.update((value.len() as u64).to_be_bytes());
            hasher.update(value);
        }
    }
    any.then(|| hasher.finalize().into())
}

/// The request headers that change a provider's answer and so are part of
/// the key, besides the path (Azure OpenAI's `api-version` is a query
/// parameter, which the path includes): `anthropic-version` and
/// `anthropic-beta` for `anthropic`, `openai-organization` and
/// `openai-project` for `openai`, and all four for `generic`, whose API is
/// not known.
pub fn varying_headers(provider: InferenceProvider) -> &'static [&'static str] {
    const ANTHROPIC: &[&str] = &["anthropic-version", "anthropic-beta"];
    const OPENAI: &[&str] = &["openai-organization", "openai-project"];
    const ALL: &[&str] = &[
        "anthropic-version",
        "anthropic-beta",
        "openai-organization",
        "openai-project",
    ];
    match provider {
        InferenceProvider::Anthropic => ANTHROPIC,
        InferenceProvider::OpenAi => OPENAI,
        InferenceProvider::Generic => ALL,
    }
}

/// What a cache key is computed from.
#[derive(Debug, Clone, Copy)]
pub struct CacheKeyParts<'a> {
    /// The route's id.
    pub route: &'a str,
    /// The route's provider.
    pub provider: InferenceProvider,
    /// The request path, with its query if it has one.
    pub path: &'a str,
    /// The model the request names, before any model mapping.
    pub model: Option<&'a str>,
    /// Who the request is made for.
    pub tenant: CacheTenant<'a>,
    /// The request headers; those [`varying_headers`] names for the
    /// provider are part of the key.
    pub headers: &'a HeaderMap,
    /// The request body, parsed.
    pub body: &'a Value,
}

/// The key of a request: the SHA-256 of every part, each with its length,
/// so no two different sets of parts give the same input. The body is
/// hashed in its canonical form ([`canonical_json`]); no field of it is
/// dropped.
pub fn cache_key(parts: &CacheKeyParts<'_>) -> CacheKey {
    fn field(hasher: &mut Sha256, bytes: &[u8]) {
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
    }
    let mut hasher = Sha256::new();
    field(&mut hasher, b"zentinel-inference-response-cache-v1");
    field(&mut hasher, parts.route.as_bytes());
    field(&mut hasher, parts.provider.as_str().as_bytes());
    field(&mut hasher, parts.path.as_bytes());
    match parts.model {
        Some(model) => {
            field(&mut hasher, b"model");
            field(&mut hasher, model.as_bytes());
        }
        None => field(&mut hasher, b"no-model"),
    }
    match parts.tenant {
        CacheTenant::Key(name) => {
            field(&mut hasher, b"key");
            field(&mut hasher, name.as_bytes());
        }
        CacheTenant::Client {
            address,
            credential,
        } => {
            field(&mut hasher, b"client");
            field(&mut hasher, address.as_bytes());
            field(&mut hasher, &credential);
        }
    }
    for name in varying_headers(parts.provider) {
        field(&mut hasher, name.as_bytes());
        let values: Vec<&[u8]> = parts
            .headers
            .get_all(*name)
            .iter()
            .map(|v| v.as_bytes())
            .collect();
        field(&mut hasher, &(values.len() as u64).to_be_bytes());
        for value in values {
            field(&mut hasher, value);
        }
    }
    let mut body = Vec::new();
    canonical_json(parts.body, &mut body);
    field(&mut hasher, &body);
    CacheKey(hasher.finalize().into())
}

/// Write `value` as JSON with the keys of every object sorted and no
/// whitespace, so two bodies that differ only in key order or spacing are
/// written the same.
pub fn canonical_json(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            out.push(b'{');
            for (i, (key, value)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_json_string(key, out);
                out.push(b':');
                canonical_json(value, out);
            }
            out.push(b'}');
        }
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                canonical_json(item, out);
            }
            out.push(b']');
        }
        Value::String(s) => write_json_string(s, out),
        Value::Number(n) => out.extend_from_slice(n.to_string().as_bytes()),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Null => out.extend_from_slice(b"null"),
    }
}

fn write_json_string(s: &str, out: &mut Vec<u8>) {
    // Serializing a `str` cannot fail.
    if let Ok(quoted) = serde_json::to_string(s) {
        out.extend_from_slice(quoted.as_bytes());
    }
}

/// Whether a request can be answered from the cache and its response
/// stored. Returns the parsed body, or why not (the reason is for logs).
///
/// Cacheable is a `POST` with a JSON object body, no `Content-Encoding`,
/// `stream` absent or `false`, and `temperature` set to `0`. A request
/// without `temperature` samples: the OpenAI and Anthropic defaults are
/// above `0`, and the default of a `generic` provider is not known. A
/// request that samples is cacheable only with `cache_sampled`.
pub fn request_cacheability(
    method: &http::Method,
    headers: &HeaderMap,
    body: &[u8],
    cache_sampled: bool,
) -> Result<Value, &'static str> {
    if method != http::Method::POST {
        return Err("method");
    }
    let encoded = headers.get_all(CONTENT_ENCODING).iter().any(|v| {
        let v = String::from_utf8_lossy(v.as_bytes());
        let v = v.trim();
        !v.is_empty() && !v.eq_ignore_ascii_case("identity")
    });
    if encoded {
        return Err("content_encoding");
    }
    if body.is_empty() {
        return Err("no_body");
    }
    let value: Value = serde_json::from_slice(body).map_err(|_| "not_json")?;
    let Some(object) = value.as_object() else {
        return Err("not_json");
    };
    match object.get("stream") {
        None | Some(Value::Bool(false)) => {}
        Some(_) => return Err("stream"),
    }
    let deterministic = object
        .get("temperature")
        .and_then(Value::as_f64)
        .is_some_and(|t| t == 0.0);
    if !deterministic && !cache_sampled {
        return Err("sampled");
    }
    Ok(value)
}

/// The headers a stored response keeps: its `content-type` and
/// `content-encoding`. Nothing else is stored; `set-cookie`, the provider's
/// rate-limit headers and request ids are not.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoredHeaders {
    /// The response's `content-type`.
    pub content_type: Option<String>,
    /// The response's `content-encoding`, if it is encoded.
    pub content_encoding: Option<String>,
}

/// Whether a response, as the client is about to receive it, can be stored.
/// Returns the headers to keep, or the reason it is not stored, as the
/// `reason` label of `zentinel_inference_cache_not_stored_total`.
///
/// Stored is a `200` with a JSON content type (`application/json` or
/// `*/*+json`) that is not an event stream, and no `Content-Length` above
/// `max_entry_bytes`.
pub fn response_storability(
    status: u16,
    headers: &HeaderMap,
    max_entry_bytes: usize,
) -> Result<StoredHeaders, &'static str> {
    if status != 200 {
        return Err("status");
    }
    let content_type = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let media_type = content_type
        .as_deref()
        .and_then(|ct| ct.split(';').next())
        .map(|mt| mt.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if media_type == "text/event-stream" {
        return Err("streamed");
    }
    if media_type != "application/json" && !media_type.ends_with("+json") {
        return Err("content_type");
    }
    let declared = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    if declared.is_some_and(|len| len > max_entry_bytes as u64) {
        return Err("too_large");
    }
    let codings: Vec<String> = headers
        .get_all(CONTENT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|c| c.trim().to_ascii_lowercase())
        .filter(|c| !c.is_empty() && c != "identity")
        .collect();
    Ok(StoredHeaders {
        content_type,
        content_encoding: (!codings.is_empty()).then(|| codings.join(", ")),
    })
}

/// Whether a client's `Accept-Encoding` allows every coding of
/// `content_encoding` (a list such as `gzip` or `gzip, br`).
///
/// A coding is allowed when the client lists it, or `*`, with a non-zero
/// `q`; one it lists with `q=0` is refused even under `*`. Without an
/// `Accept-Encoding` header nothing is allowed: whether such a client
/// decodes a coded body is not known.
pub fn accepts_encoding(headers: &HeaderMap, content_encoding: &str) -> bool {
    let mut listed: Vec<(String, bool)> = Vec::new();
    for value in headers.get_all(ACCEPT_ENCODING) {
        let Ok(value) = value.to_str() else {
            continue;
        };
        for item in value.split(',') {
            let mut params = item.split(';');
            let name = params.next().unwrap_or("").trim().to_ascii_lowercase();
            if name.is_empty() {
                continue;
            }
            let mut accepted = true;
            for param in params {
                let Some((k, v)) = param.split_once('=') else {
                    continue;
                };
                if k.trim().eq_ignore_ascii_case("q") {
                    accepted = v.trim().parse::<f32>().map(|q| q > 0.0).unwrap_or(false);
                }
            }
            listed.push((normalize_coding(&name), accepted));
        }
    }
    let allowed = |coding: &str| {
        let coding = normalize_coding(coding);
        if let Some((_, accepted)) = listed.iter().find(|(name, _)| *name == coding) {
            return *accepted;
        }
        listed
            .iter()
            .find(|(name, _)| name == "*")
            .is_some_and(|(_, accepted)| *accepted)
    };
    content_encoding
        .split(',')
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .all(allowed)
}

/// `x-gzip` is `gzip` (RFC 9110, section 8.4.1.3).
fn normalize_coding(coding: &str) -> String {
    let coding = coding.trim().to_ascii_lowercase();
    if coding == "x-gzip" {
        "gzip".to_string()
    } else {
        coding
    }
}

/// A stored response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedResponse {
    /// The body, as the client received it.
    pub body: Bytes,
    /// Its `content-type` and `content-encoding`.
    pub headers: StoredHeaders,
}

impl CachedResponse {
    /// The bytes an entry is counted as in the store: its body and headers,
    /// and a fixed amount for the key and the bookkeeping.
    pub fn size(&self) -> usize {
        const ENTRY_OVERHEAD: usize = 128;
        self.body.len()
            + self.headers.content_type.as_ref().map_or(0, String::len)
            + self
                .headers
                .content_encoding
                .as_ref()
                .map_or(0, String::len)
            + ENTRY_OVERHEAD
    }
}

/// Why a response was not stored, from [`InferenceResponseCache::insert`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotStored {
    /// The configuration was reloaded since the request was matched to its
    /// route.
    Reloaded,
    /// The entry is larger than the whole store.
    TooLarge,
    /// Its expiry is past what the clock can represent.
    Ttl,
}

impl NotStored {
    /// The `reason` label of `zentinel_inference_cache_not_stored_total`.
    pub fn reason(self) -> &'static str {
        match self {
            NotStored::Reloaded => "reload",
            NotStored::TooLarge => "too_large",
            NotStored::Ttl => "ttl",
        }
    }
}

struct Entry {
    response: Arc<CachedResponse>,
    size: usize,
    expires_at: Instant,
    generation: u64,
    /// Its place in `Inner::order`.
    last_use: u64,
}

struct Inner {
    entries: HashMap<CacheKey, Entry>,
    /// Entries by last use, least recent first.
    order: BTreeMap<u64, CacheKey>,
    bytes: usize,
    max_bytes: usize,
    tick: u64,
    generation: u64,
}

impl Inner {
    fn remove(&mut self, key: &CacheKey) -> Option<Entry> {
        let entry = self.entries.remove(key)?;
        self.order.remove(&entry.last_use);
        self.bytes -= entry.size;
        Some(entry)
    }

    fn next_tick(&mut self) -> u64 {
        self.tick += 1;
        self.tick
    }
}

/// The store of every inference route's `response-cache`: in memory,
/// bounded by `max-size-bytes` with least-recently-used eviction, each entry
/// served until its route's `ttl-seconds` have passed.
///
/// Every configuration reload empties it and advances its generation
/// ([`Self::reset`]). A request takes the generation when it is matched to
/// its route, and is served and stores only entries of that generation, so
/// neither an answer stored under one configuration is served under the
/// next, nor one a request under the old configuration finishes after the
/// reload is stored.
pub struct InferenceResponseCache {
    inner: Mutex<Inner>,
    /// `Inner::generation`, readable without the lock.
    generation: AtomicU64,
}

impl InferenceResponseCache {
    /// An empty store of at most `max_bytes`.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            inner: Mutex::new(Inner {
                entries: HashMap::new(),
                order: BTreeMap::new(),
                bytes: 0,
                max_bytes,
                tick: 0,
                generation: 0,
            }),
            generation: AtomicU64::new(0),
        }
    }

    /// The current generation, which a request keeps from the moment it is
    /// matched to its route.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// The entry for `key`, if one of `generation` is stored and has not
    /// expired at `now`. Marks it as the most recently used.
    pub fn get(
        &self,
        key: &CacheKey,
        generation: u64,
        now: Instant,
    ) -> Option<Arc<CachedResponse>> {
        let mut inner = self.inner.lock();
        if inner.generation != generation {
            return None;
        }
        let entry = inner.entries.get(key)?;
        let expired = entry.expires_at <= now || entry.generation != generation;
        if expired {
            inner.remove(key);
            record_bytes(inner.bytes);
            return None;
        }
        let tick = inner.next_tick();
        let entry = inner.entries.get_mut(key)?;
        let previous = std::mem::replace(&mut entry.last_use, tick);
        let response = Arc::clone(&entry.response);
        inner.order.remove(&previous);
        inner.order.insert(tick, *key);
        Some(response)
    }

    /// Store `response` under `key` until `now + ttl`, for requests of
    /// `generation`, replacing any entry under the same key and evicting the
    /// least recently used entries to make room. Returns how many entries
    /// were evicted.
    pub fn insert(
        &self,
        key: CacheKey,
        generation: u64,
        response: CachedResponse,
        ttl: Duration,
        now: Instant,
    ) -> Result<usize, NotStored> {
        let size = response.size();
        let mut inner = self.inner.lock();
        if inner.generation != generation {
            return Err(NotStored::Reloaded);
        }
        if size > inner.max_bytes {
            return Err(NotStored::TooLarge);
        }
        let Some(expires_at) = now.checked_add(ttl) else {
            return Err(NotStored::Ttl);
        };
        inner.remove(&key);
        let mut evicted = 0;
        while inner.bytes + size > inner.max_bytes {
            let Some((_, oldest)) = inner.order.pop_first() else {
                break;
            };
            if let Some(entry) = inner.entries.remove(&oldest) {
                inner.bytes -= entry.size;
                evicted += 1;
            }
        }
        let tick = inner.next_tick();
        inner.order.insert(tick, key);
        inner.bytes += size;
        inner.entries.insert(
            key,
            Entry {
                response: Arc::new(response),
                size,
                expires_at,
                generation,
                last_use: tick,
            },
        );
        record_bytes(inner.bytes);
        if evicted > 0 {
            if let Some(metrics) = get_inference_metrics() {
                metrics.record_cache_evictions(evicted as u64);
            }
        }
        Ok(evicted)
    }

    /// Empty the store and advance its generation, taking `max_bytes` as its
    /// new size. Called on every configuration reload.
    pub fn reset(&self, max_bytes: usize) {
        let mut inner = self.inner.lock();
        // Replaced rather than cleared, so the memory they held is released.
        inner.entries = HashMap::new();
        inner.order = BTreeMap::new();
        inner.bytes = 0;
        inner.max_bytes = max_bytes;
        inner.generation += 1;
        self.generation.store(inner.generation, Ordering::Release);
        record_bytes(0);
    }

    /// The bytes the stored entries are counted as.
    pub fn bytes(&self) -> usize {
        self.inner.lock().bytes
    }

    /// How many entries are stored.
    pub fn len(&self) -> usize {
        self.inner.lock().entries.len()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn record_bytes(bytes: usize) {
    if let Some(metrics) = get_inference_metrics() {
        metrics.set_cache_bytes(bytes);
    }
}

/// A miss whose response may be stored: what it is stored under, and the
/// response as it reaches the client, collected while it is sent.
#[derive(Debug)]
pub struct PendingStore {
    /// The request's key.
    pub key: CacheKey,
    /// The generation the request was matched under.
    pub generation: u64,
    /// The route's `ttl-seconds`.
    pub ttl: Duration,
    /// The route's `max-entry-bytes`.
    pub max_entry_bytes: usize,
    /// The response's headers to keep, once `response_filter` found it
    /// storable.
    pub headers: Option<StoredHeaders>,
    /// The body sent so far.
    pub body: Vec<u8>,
}

/// The cache's part in one request on a route with a `response-cache`.
#[derive(Debug)]
pub struct InferenceCacheRequest {
    /// What the cache did.
    pub outcome: CacheOutcome,
    /// On a hit, the response to answer with, once every check on the
    /// request has passed.
    pub hit: Option<Arc<CachedResponse>>,
    /// On a miss, where its response is stored.
    pub pending: Option<PendingStore>,
}

impl InferenceCacheRequest {
    /// Whether the response was answered from the cache: a hit whose stored
    /// response was sent (a hit that a later check refused was not).
    pub fn served_from_cache(&self) -> bool {
        self.outcome == CacheOutcome::Hit && self.hit.is_none()
    }

    /// The access log's `cache` field: `hit` only for a hit that was
    /// answered from the cache, nothing for one a later check refused.
    pub fn logged_outcome(&self) -> Option<&'static str> {
        match self.outcome {
            CacheOutcome::Hit if !self.served_from_cache() => None,
            outcome => Some(outcome.as_str()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn parts<'a>(body: &'a Value, tenant: CacheTenant<'a>) -> CacheKeyParts<'a> {
        CacheKeyParts {
            route: "chat",
            provider: InferenceProvider::OpenAi,
            path: "/v1/chat/completions",
            model: Some("gpt-4o"),
            tenant,
            headers: no_headers(),
            body,
        }
    }

    fn no_headers() -> &'static HeaderMap {
        static EMPTY: std::sync::OnceLock<HeaderMap> = std::sync::OnceLock::new();
        EMPTY.get_or_init(HeaderMap::new)
    }

    fn client(address: &str, credential: u8) -> CacheTenant<'_> {
        CacheTenant::Client {
            address,
            credential: [credential; 32],
        }
    }

    fn parse(text: &str) -> Value {
        serde_json::from_str(text).expect("JSON")
    }

    #[test]
    fn key_order_and_whitespace_do_not_change_the_key() {
        let a = parse(
            r#"{"model":"gpt-4o","temperature":0,"messages":[{"role":"user","content":"hi"}]}"#,
        );
        let b = parse(
            r#"{ "messages" : [ { "content" : "hi", "role" : "user" } ],
                 "temperature" : 0, "model" : "gpt-4o" }"#,
        );
        let tenant = client("10.0.0.1", 1);
        assert_eq!(cache_key(&parts(&a, tenant)), cache_key(&parts(&b, tenant)));
    }

    #[test]
    fn every_body_field_counts() {
        let a = parse(r#"{"model":"m","temperature":0,"messages":[],"user":"a"}"#);
        let b = parse(r#"{"model":"m","temperature":0,"messages":[],"user":"b"}"#);
        let c = parse(r#"{"model":"m","temperature":0,"messages":[]}"#);
        let tenant = client("10.0.0.1", 1);
        let keys = [&a, &b, &c].map(|body| cache_key(&parts(body, tenant)));
        assert_ne!(keys[0], keys[1]);
        assert_ne!(keys[0], keys[2]);
        assert_ne!(keys[1], keys[2]);
        // Array order is part of the request.
        let d = parse(r#"{"messages":[1,2]}"#);
        let e = parse(r#"{"messages":[2,1]}"#);
        assert_ne!(cache_key(&parts(&d, tenant)), cache_key(&parts(&e, tenant)));
    }

    #[test]
    fn tenants_never_share_a_key() {
        let body = parse(r#"{"model":"m","temperature":0}"#);
        let keys = [
            CacheTenant::Key("team-a"),
            CacheTenant::Key("team-b"),
            client("team-a", 1),
            client("10.0.0.1", 1),
            client("10.0.0.1", 2),
        ]
        .map(|tenant| cache_key(&parts(&body, tenant)));
        for (i, a) in keys.iter().enumerate() {
            for b in &keys[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn route_provider_path_and_model_count() {
        let body = parse(r#"{"model":"m","temperature":0}"#);
        let tenant = CacheTenant::Key("k");
        let base = parts(&body, tenant);
        let key = cache_key(&base);
        assert_ne!(
            key,
            cache_key(&CacheKeyParts {
                route: "other",
                ..base
            })
        );
        assert_ne!(
            key,
            cache_key(&CacheKeyParts {
                provider: InferenceProvider::Anthropic,
                ..base
            })
        );
        assert_ne!(
            key,
            cache_key(&CacheKeyParts {
                path: "/v1/completions",
                ..base
            })
        );
        assert_ne!(
            key,
            cache_key(&CacheKeyParts {
                path: "/v1/chat/completions?api-version=2",
                ..base
            })
        );
        assert_ne!(
            key,
            cache_key(&CacheKeyParts {
                model: Some("gpt-4o-mini"),
                ..base
            })
        );
        assert_ne!(
            key,
            cache_key(&CacheKeyParts {
                model: None,
                ..base
            })
        );
        assert_eq!(key, cache_key(&base));
    }

    #[test]
    fn the_presented_credential_is_digested() {
        let with = |pairs: &[(&'static str, &'static str)]| {
            let mut headers = HeaderMap::new();
            for (name, value) in pairs {
                headers.append(*name, HeaderValue::from_static(value));
            }
            credential_digest(&headers)
        };
        assert_eq!(with(&[]), None);
        assert_eq!(with(&[("authorization", " ")]), None);
        assert_eq!(with(&[("x-other", "k")]), None);
        let a = with(&[("authorization", "Bearer a")]).unwrap();
        let b = with(&[("authorization", "Bearer b")]).unwrap();
        let a_as_api_key = with(&[("x-api-key", "Bearer a")]).unwrap();
        assert_ne!(a, b);
        assert_ne!(a, a_as_api_key);
        assert_eq!(a, with(&[("authorization", "Bearer a")]).unwrap());
    }

    #[test]
    fn the_providers_varying_headers_count() {
        let body = parse(r#"{"model":"m","temperature":0}"#);
        let tenant = CacheTenant::Key("k");
        let mut headers = HeaderMap::new();
        headers.insert("openai-organization", HeaderValue::from_static("org-1"));
        let base = parts(&body, tenant);
        let with_org = CacheKeyParts {
            headers: &headers,
            ..base
        };
        assert_ne!(cache_key(&base), cache_key(&with_org));
        // Not a header the OpenAI key reads.
        let mut other = HeaderMap::new();
        other.insert("anthropic-beta", HeaderValue::from_static("x"));
        assert_eq!(
            cache_key(&base),
            cache_key(&CacheKeyParts {
                headers: &other,
                ..base
            })
        );
        // It is one the Anthropic key reads.
        let anthropic = CacheKeyParts {
            provider: InferenceProvider::Anthropic,
            ..base
        };
        assert_ne!(
            cache_key(&anthropic),
            cache_key(&CacheKeyParts {
                headers: &other,
                ..anthropic
            })
        );
    }

    #[test]
    fn canonical_json_sorts_nested_keys_and_keeps_escapes() {
        let value = parse(r#"{"b":{"y":1,"x":[true,null]},"a":"q\"\n"}"#);
        let mut out = Vec::new();
        canonical_json(&value, &mut out);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            r#"{"a":"q\"\n","b":{"x":[true,null],"y":1}}"#
        );
    }

    fn cacheability(body: &str, sampled: bool) -> Result<Value, &'static str> {
        request_cacheability(
            &http::Method::POST,
            &HeaderMap::new(),
            body.as_bytes(),
            sampled,
        )
    }

    #[test]
    fn only_requests_with_temperature_zero_are_cached_by_default() {
        assert!(cacheability(r#"{"temperature":0}"#, false).is_ok());
        assert!(cacheability(r#"{"temperature":0.0}"#, false).is_ok());
        assert_eq!(
            cacheability(r#"{"temperature":0.7}"#, false),
            Err("sampled")
        );
        assert_eq!(cacheability(r#"{"model":"m"}"#, false), Err("sampled"));
        assert_eq!(
            cacheability(r#"{"temperature":"0"}"#, false),
            Err("sampled")
        );
        assert_eq!(
            cacheability(r#"{"temperature":null}"#, false),
            Err("sampled")
        );
    }

    #[test]
    fn cache_sampled_caches_requests_that_sample() {
        assert!(cacheability(r#"{"temperature":0.7}"#, true).is_ok());
        assert!(cacheability(r#"{"model":"m"}"#, true).is_ok());
    }

    #[test]
    fn streamed_requests_are_not_cached() {
        assert_eq!(
            cacheability(r#"{"temperature":0,"stream":true}"#, true),
            Err("stream")
        );
        assert_eq!(
            cacheability(r#"{"temperature":0,"stream":"yes"}"#, true),
            Err("stream")
        );
        assert!(cacheability(r#"{"temperature":0,"stream":false}"#, false).is_ok());
    }

    #[test]
    fn coded_non_json_and_non_post_requests_are_not_cached() {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        assert_eq!(
            request_cacheability(&http::Method::POST, &headers, b"{\"temperature\":0}", true),
            Err("content_encoding")
        );
        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("identity"));
        assert!(
            request_cacheability(&http::Method::POST, &headers, b"{\"temperature\":0}", true)
                .is_ok()
        );
        assert_eq!(cacheability("not json", true), Err("not_json"));
        assert_eq!(cacheability("[1,2]", true), Err("not_json"));
        assert_eq!(cacheability("", true), Err("no_body"));
        assert_eq!(
            request_cacheability(
                &http::Method::GET,
                &HeaderMap::new(),
                b"{\"temperature\":0}",
                true
            ),
            Err("method")
        );
    }

    fn response_headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(*name, HeaderValue::from_static(value));
        }
        headers
    }

    #[test]
    fn only_json_200s_that_fit_are_stored() {
        let json = response_headers(&[("content-type", "application/json; charset=utf-8")]);
        assert_eq!(
            response_storability(200, &json, 100),
            Ok(StoredHeaders {
                content_type: Some("application/json; charset=utf-8".to_string()),
                content_encoding: None,
            })
        );
        assert_eq!(response_storability(201, &json, 100), Err("status"));
        assert_eq!(response_storability(429, &json, 100), Err("status"));
        let sse = response_headers(&[("content-type", "text/event-stream")]);
        assert_eq!(response_storability(200, &sse, 100), Err("streamed"));
        let text = response_headers(&[("content-type", "text/plain")]);
        assert_eq!(response_storability(200, &text, 100), Err("content_type"));
        assert_eq!(
            response_storability(200, &HeaderMap::new(), 100),
            Err("content_type")
        );
        let problem = response_headers(&[("content-type", "application/problem+json")]);
        assert!(response_storability(200, &problem, 100).is_ok());
        let long = response_headers(&[
            ("content-type", "application/json"),
            ("content-length", "101"),
        ]);
        assert_eq!(response_storability(200, &long, 100), Err("too_large"));
    }

    #[test]
    fn only_the_content_type_and_encoding_are_kept() {
        let headers = response_headers(&[
            ("content-type", "application/json"),
            ("content-encoding", "gzip"),
            ("set-cookie", "a=b"),
            ("x-request-id", "r1"),
            ("x-ratelimit-remaining-tokens", "5"),
        ]);
        assert_eq!(
            response_storability(200, &headers, 100),
            Ok(StoredHeaders {
                content_type: Some("application/json".to_string()),
                content_encoding: Some("gzip".to_string()),
            })
        );
    }

    #[test]
    fn a_coded_entry_needs_the_clients_accept_encoding() {
        let accept = |value: &'static str| response_headers(&[("accept-encoding", value)]);
        assert!(accepts_encoding(&accept("gzip, br"), "gzip"));
        assert!(accepts_encoding(&accept("br;q=1, GZIP;q=0.5"), "gzip"));
        assert!(accepts_encoding(&accept("x-gzip"), "gzip"));
        assert!(accepts_encoding(&accept("*"), "br"));
        assert!(!accepts_encoding(&accept("gzip;q=0"), "gzip"));
        assert!(!accepts_encoding(&accept("*, gzip;q=0"), "gzip"));
        assert!(!accepts_encoding(&accept("*;q=0"), "gzip"));
        assert!(!accepts_encoding(&accept("br"), "gzip"));
        assert!(!accepts_encoding(&HeaderMap::new(), "gzip"));
        assert!(accepts_encoding(&accept("gzip, br"), "gzip, br"));
        assert!(!accepts_encoding(&accept("gzip"), "gzip, br"));
    }

    fn key(n: u8) -> CacheKey {
        CacheKey([n; 32])
    }

    fn response(len: usize) -> CachedResponse {
        CachedResponse {
            body: Bytes::from(vec![b'x'; len]),
            headers: StoredHeaders::default(),
        }
    }

    const TTL: Duration = Duration::from_secs(60);

    #[test]
    fn the_store_returns_what_it_stored() {
        let store = InferenceResponseCache::new(10_000);
        let now = Instant::now();
        let g = store.generation();
        assert!(store.get(&key(1), g, now).is_none());
        store.insert(key(1), g, response(10), TTL, now).unwrap();
        let hit = store.get(&key(1), g, now).expect("stored");
        assert_eq!(hit.body.len(), 10);
        assert_eq!(store.len(), 1);
        assert_eq!(store.bytes(), response(10).size());
        // Replacing an entry does not count it twice.
        store.insert(key(1), g, response(20), TTL, now).unwrap();
        assert_eq!(store.len(), 1);
        assert_eq!(store.bytes(), response(20).size());
    }

    #[test]
    fn entries_expire_after_their_ttl() {
        let store = InferenceResponseCache::new(10_000);
        let now = Instant::now();
        let g = store.generation();
        store.insert(key(1), g, response(10), TTL, now).unwrap();
        assert!(store
            .get(&key(1), g, now + TTL - Duration::from_millis(1))
            .is_some());
        assert!(store.get(&key(1), g, now + TTL).is_none());
        assert!(store.is_empty());
        assert_eq!(store.bytes(), 0);
    }

    #[test]
    fn the_least_recently_used_entry_is_evicted_first() {
        let size = response(100).size();
        let store = InferenceResponseCache::new(size * 3);
        let now = Instant::now();
        let g = store.generation();
        for n in 1..=3 {
            assert_eq!(store.insert(key(n), g, response(100), TTL, now), Ok(0));
        }
        // Using 1 makes 2 the least recently used.
        assert!(store.get(&key(1), g, now).is_some());
        assert_eq!(store.insert(key(4), g, response(100), TTL, now), Ok(1));
        assert!(store.get(&key(2), g, now).is_none());
        for n in [1, 3, 4] {
            assert!(store.get(&key(n), g, now).is_some(), "entry {n}");
        }
        assert!(store.bytes() <= size * 3);
        // A large entry evicts as many as it needs, least recently used
        // first: 3 and 1 (4 was stored last).
        assert_eq!(store.insert(key(5), g, response(250), TTL, now), Ok(2));
        assert_eq!(store.len(), 2);
        assert!(store.get(&key(4), g, now).is_some());
        assert!(store.get(&key(1), g, now).is_none());
    }

    #[test]
    fn an_entry_larger_than_the_store_is_not_stored() {
        let store = InferenceResponseCache::new(100);
        let g = store.generation();
        assert_eq!(
            store.insert(key(1), g, response(100), TTL, Instant::now()),
            Err(NotStored::TooLarge)
        );
        assert!(store.is_empty());
    }

    #[test]
    fn a_reset_empties_the_store_and_retires_the_generation() {
        let store = InferenceResponseCache::new(10_000);
        let now = Instant::now();
        let old = store.generation();
        store.insert(key(1), old, response(10), TTL, now).unwrap();
        store.reset(10_000);
        assert!(store.is_empty());
        assert_eq!(store.bytes(), 0);
        let new = store.generation();
        assert_ne!(old, new);
        // A request matched before the reload stores nothing and is served
        // nothing.
        assert_eq!(
            store.insert(key(1), old, response(10), TTL, now),
            Err(NotStored::Reloaded)
        );
        store.insert(key(1), new, response(10), TTL, now).unwrap();
        assert!(store.get(&key(1), old, now).is_none());
        assert!(store.get(&key(1), new, now).is_some());
    }

    #[test]
    fn a_reset_takes_the_new_size() {
        let store = InferenceResponseCache::new(10_000);
        store.reset(50);
        let g = store.generation();
        assert_eq!(
            store.insert(key(1), g, response(10), TTL, Instant::now()),
            Err(NotStored::TooLarge)
        );
    }

    #[test]
    fn the_outcome_is_named_as_in_the_header() {
        assert_eq!(CacheOutcome::Hit.as_str(), "hit");
        assert_eq!(CacheOutcome::Miss.as_str(), "miss");
        assert_eq!(CacheOutcome::Bypass.as_str(), "bypass");
    }
}
