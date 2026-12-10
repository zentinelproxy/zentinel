# Module Reference

Comprehensive documentation for all modules in the Zentinel proxy crate.

## Core Modules

### `proxy`

The main proxy implementation using Pingora's `ProxyHttp` trait.

**Sub-modules:**
- `context` - Request context maintained throughout lifecycle
- `fallback` - Fallback handling when upstreams fail
- `handlers` - HTTP request handlers
- `http_trait` - `ProxyHttp` trait implementation
- `model_routing` - Model-based routing for inference

**Key Struct:** `ZentinelProxy`

```rust
pub struct ZentinelProxy {
    config_manager: Arc<ConfigManager>,
    route_matcher: Arc<RouteMatcher>,
    upstream_pool: Arc<UpstreamPool>,
    agent_manager: Arc<AgentManager>,
    rate_limit_manager: Arc<RateLimitManager>,
    cache_manager: Arc<CacheManager>,
    log_manager: Arc<LogManager>,
    // ...
}
```

### `app`

Application entry point and server lifecycle management.

**Key Struct:** `ZentinelApp`

```rust
impl ZentinelApp {
    pub fn new(config: Config) -> Result<Self, Error>;
    pub async fn run(self) -> Result<(), Error>;
    pub fn shutdown(&self);
}
```

### `routing`

Route matching with multiple match conditions.

**Match Types:**
- `Path` - Exact path match
- `PathPrefix` - Path prefix match
- `PathRegex` - Regex pattern match
- `Host` - Exact or wildcard host match
- `Header` - Header presence or value match
- `Method` - HTTP method match
- `QueryParam` - Query parameter match

**Key Struct:** `RouteMatcher`

```rust
impl RouteMatcher {
    pub fn match_request(&self, req: &Request) -> Option<&Route>;
    pub fn route_by_id(&self, id: &str) -> Option<&Route>;
    pub fn cache_stats(&self) -> CacheStats;
}
```

### Namespaces and services

There is no separate scoped matcher. `Config::lower_scopes` (config crate,
`scopes.rs`) moves every namespace and service resource to the top level under
its qualified id (`ns:name`, `ns:svc:name`) and resolves the references in it,
so scoped routes, upstreams, filters and agents are built like global ones.
`ZentinelProxy` keeps one `RouteMatcher` for the global listeners
(`Config::routes_served_on(&Scope::Global)`) and one per namespace- or
service-bound listener scope (`ListenerMatchers`). A route is served on the
listeners of the nearest scope, from its own outwards, that has a listener.

---

## Upstream Management

### `upstream`

Load balancing and upstream pool management.

**Sub-modules:**
- `p2c` - Power of Two Choices algorithm
- `least_tokens` - Token-aware load balancing
- `consistent_hash` - Consistent hashing for sticky sessions
- `adaptive` - Latency-weighted adaptive balancing
- `health` - Health checking integration
- `inference_health` - Inference-specific health checks

**Load Balancing Algorithms:**

| Algorithm | Description | Use Case |
|-----------|-------------|----------|
| `P2cBalancer` | Power of Two Choices | General purpose (default) |
| `LeastTokensQueuedBalancer` | Least queued tokens | LLM inference endpoints |
| `ConsistentHashBalancer` | Consistent hashing | Session affinity |
| `AdaptiveBalancer` | Latency-weighted | Mixed workloads |

**Key Struct:** `UpstreamPool`

```rust
impl UpstreamPool {
    pub fn select(&self, ctx: &RequestContext) -> Result<TargetSelection, Error>;
    pub fn report_health(&self, target: &Target, healthy: bool);
    pub fn healthy_targets(&self) -> Vec<&Target>;
    pub fn report_result(&self, target: &Target, result: &RequestResult);
}
```

### `health`

Active and passive health checking.

**Check Types:**
- `Http` - GET request with expected status
- `Tcp` - TCP connection attempt
- `Grpc` - gRPC health check
- `Inference` - Query `/v1/models` endpoint
- `InferenceProbe` - Send minimal completion request
- `ModelStatus` - Provider-specific status endpoints
- `QueueDepth` - Monitor queue depth

`InferenceProbe`, `ModelStatus` and `QueueDepth` are the sub-checks of an
inference check's `readiness` block. The types exist, but the active health
check the proxy runs does not use them: it queries the check's `endpoint` and
checks `expected-models`, and there is no completion probe (see
[Inference Health Checks](inference.md#inference-health-checks)).

**Key Structs:**

```rust
pub struct ActiveHealthChecker {
    pub fn check(&self, target: &Target) -> HealthStatus;
}

pub struct PassiveHealthChecker {
    pub fn record_success(&self, target: &Target);
    pub fn record_failure(&self, target: &Target);
    pub fn is_healthy(&self, target: &Target) -> bool;
}
```

**Configuration:**

```kdl
upstream "api" {
    health-check {
        type "http" {
            path "/health"
            expected-status 200
        }
        interval-secs 10
        timeout-secs 5
        healthy-threshold 2
        unhealthy-threshold 3
    }
}
```

---

## Rate Limiting

### `rate_limit`

Local token bucket rate limiting.

**Key Struct:** `RateLimitManager`

```rust
impl RateLimitManager {
    pub fn register_route(&self, route_id: &str, config: &RateLimitConfig);
    pub fn check(&self, route_id: &str, key: &str) -> RateLimitOutcome;
    pub fn cleanup(&self);  // Remove idle limiters
}

pub enum RateLimitOutcome {
    Allowed,
    Limited,
}
```

### `distributed_rate_limit`

Redis-backed distributed rate limiting using sliding window.

**Algorithm:**
1. Store timestamp in Redis sorted set
2. Remove timestamps older than window
3. Count remaining timestamps
4. Allow if count <= max_rps

**Key Struct:** `RedisRateLimiter`

```rust
impl RedisRateLimiter {
    pub async fn check(&self, key: &str, max_rps: u32) -> RateLimitOutcome;
}
```

**Requires Feature:** `distributed-rate-limit`

### `memcached_rate_limit`

Memcached-backed fixed window rate limiting.

**Key Struct:** `MemcachedRateLimiter`

**Requires Feature:** `distributed-rate-limit-memcached`

Rate limits of namespace and service routes and filters are ordinary
limiters keyed by the route's or filter's qualified id, so each scope's are
counted separately.

---

## Circuit Breakers

### `scoped_circuit_breaker`

Scope-aware circuit breakers for failure isolation.

**States:**
- `Closed` - Normal operation
- `Open` - Fast-fail after threshold
- `HalfOpen` - Testing if service recovered

**Key Struct:** `ScopedCircuitBreakerManager`

```rust
impl ScopedCircuitBreakerManager {
    pub fn set_scope_config(&self, scope: &Scope, config: &CircuitBreakerConfig);
    pub fn get_breaker(&self, scope: &Scope, upstream: &str) -> CircuitBreaker;
    pub fn admit(&self, scope: &Scope, upstream: &str) -> Admission;
    pub fn release_half_open_slot(&self, scope: &Scope, upstream: &str, slot: TrialSlot);
    pub fn record_success(&self, scope: &Scope, upstream: &str);
    pub fn record_failure(&self, scope: &Scope, upstream: &str);
}
```

**Configuration:**

No KDL block configures this manager: there is no `scope` block, and
`set_scope_config` is a Rust call. The breakers of a configuration file are
the per-target breakers of each upstream, whose settings come from the
upstream's `circuit-breaker` block (see
[Per-Scope Circuit Breakers](rate-limiting.md#per-scope-circuit-breakers)):

```kdl
upstream "backend" {
    target "10.0.0.1:8080"

    circuit-breaker {
        failure-threshold 5
        success-threshold 2
        timeout-seconds 30
    }
}
```

---

## Caching

### `cache`

HTTP response caching using Pingora's cache infrastructure.

**Key Struct:** `CacheManager`

```rust
impl CacheManager {
    pub fn configure_cache(&self, config: &CacheConfig);
    pub fn is_cache_enabled(&self, route_id: &str) -> bool;
    pub fn is_path_cacheable(&self, route_id: &str, path: &str) -> bool;
    pub fn register_route(&self, route_id: &str, config: &RouteCacheConfig);
    pub fn add_listed(&self, new: &HashMap<String, CacheConfig>);
    pub fn remove_unlisted(&self, new: &HashMap<String, CacheConfig>) -> usize;
}
```

**Features:**
- Per-route cache configuration
- Cache-Control header parsing
- TTL calculation with defaults. The lifetime is the `s-maxage` of the response's `Cache-Control` if it has one, and otherwise its `max-age` (RFC 9111 section 5.2.2.10): `max-age=60, s-maxage=3600` is 3600 seconds, in either order. Directive names are compared without regard to case, and a value may be a quoted string (`s-maxage="0"`). A directive whose value is not a number is ignored as if it were not there, so an `s-maxage` that cannot be read leaves the lifetime to `max-age`, and a repeated directive is read at its first occurrence that is a number. All `Cache-Control` lines of the response are read as one comma-separated list, a line with a byte outside visible ASCII included, and a comma inside a quoted string does not end a directive. A lifetime from `max-age`, `s-maxage` or `default-ttl-secs` is at most `MAX_FRESHNESS_LIFETIME_SECS` (2^31 seconds, the value RFC 9111 section 1.2.2 allows for a delta-seconds value a cache cannot represent); a longer one, or a `max-age` that is a number too large for `u64`, is applied as that. `calculate_ttl` returns the capped value, so `response_cache_filter` can add it to the current time
- Stale-while-revalidate support
- Stale-if-error support
- Cache entries are keyed by route, method, host, path and query. Two routes that match the same host, path and query keep separate entries. The host is normalized the same way as for route matching (port and trailing dot removed, lowercased), so requests for different hosts never share an entry. `HEAD` shares the entry of `GET`; any other cacheable method has its own. The key components are length-prefixed, so no two different requests encode to the same key.
- Path and extension-based cache exclusions (`exclude-extensions`, `exclude-paths`)
- A route's `max-size-bytes` (`CacheConfig::max_size_bytes`, 10 MiB by default) limits the responses it stores: `response_cache_filter` compares the response's `Content-Length` with it and returns `NoCacheReason::ResponseTooLarge` for a longer one, which is sent to the client and not stored, and whose key `cache_predictor` remembers (`Custom` for the two cases it does not remember, see there). A response without a `Content-Length` when it reaches the cache, such as a chunked one or one the route's `compress` filter compresses, is not counted against the limit; a refusal is counted in `zentinel_cache_not_stored_total` as `too_large` (`cache_policy::record_too_large`) and logged at `debug`. Pingora's `HttpCache::set_max_file_size_bytes` is not used: with the `memory` and `hybrid` storages, which stream a miss to the client from the cache, it fails the client's request once the limit is passed.
- A configuration reload registers the settings of every route again: `add_listed` registers the routes of the new configuration under one lock, replacing a route's settings and adding a new route's before the new routes go live, and `remove_unlisted` drops the settings of the routes the new configuration no longer lists after they are gone. Responses already stored, the purges of the scopes it still has and the statistics are not touched (see Purging below for the namespaces and services it adds or takes out)

**Purging:** a route with `builtin-handler "cache-purge"` purges the URL of the request it answers. It is not authenticated, so the route belongs on a listener that only operators can reach (see [Builtin routes and listeners](../../config/docs/kdl-format.md#builtin-routes-and-listeners)): on one that serves clients, any client could purge every entry the route covers.

- The URL is the path and the query of the request as sent (`PURGE /p`, `PURGE /p?x=1`). No route prefix is removed, so the route has to match the URL itself, for example `path-prefix "/"` with `method "PURGE"`. The percent-encoding is compared as written (`/a%2Fb` and `/a%2fb` are two URLs). An entry's path is the one the cache key uses, which is the path after the route's `url-rewrite`, so a purge names the rewritten path.
- What a purge can reach is decided by its route in the configuration, and no header widens that scope. A route in a namespace covers the entries of that namespace's routes, those of its services included; a route in a service covers the entries of that service; a top-level route covers every entry, and so does a route with `purge-scope "all"` wherever it is. A purge route in a namespace of its own, as on an admin listener, needs `purge-scope "all"` to purge what the other namespaces and the top level serve. One whose scope has no route with a cache answers 200 and covers nothing; loading the configuration logs a warning that names it.
- Within that scope a purge covers the host of its request (`Host`, or `:authority` in HTTP/2), compared as the cache key compares it: without the port and a trailing dot, in lower case. With the header `X-Purge-All-Hosts: true` it covers every host of the scope. A host longer than `MAX_PURGE_HOST_BYTES` (255) is refused with 400.
- A purge matches the entries whose path and query are both equal to it, whatever their method. `PURGE /p` purges the entry of `/p` and leaves the entry of `/p?x=1`; `PURGE /p?x=1` purges only that one.
- With the header `X-Purge-Wildcard: true` the URL is a glob: `*` matches any characters except `/`, `**` any characters, `?` one character. The glob is matched against the path of an entry and, for an entry with a query, also against the path and the query joined by `?`, so `PURGE /p*` purges `/p` and `/p?x=1`. A glob without a wildcard, such as `/p`, also purges the entries of that path that have a query.
- A purge deletes nothing when it is made. It records its time. An entry created at or before that time is treated as absent when it is next requested: the response is fetched in full from the upstream, without the validators of the stored one, so an upstream cannot answer `304` and keep the purged body; requests that arrive meanwhile wait for that fetch, as for any miss; and the stale body is not served. (A stale-while-revalidate refresh that runs in the background revalidates the entry instead; it keeps the entry's creation time, so the next client request still fetches it in full.) An entry created after the purge, such as the response fetched because of it, is not affected by it. A revalidation does not make an entry newer. A response that was already being fetched from the upstream when the purge was recorded is stored with the time its upstream response arrived, which can be after the purge, and is then served from the cache.
- A purge has no expiry: it applies however long after it is made the entry is requested. It is kept in the memory of this proxy process only, so a restart loses it (an entry that the `disk` or `hybrid` backend kept from before the restart is not covered by an earlier purge), and each proxy of a group needs its own `PURGE`.
- Each scope (the top level, a namespace, a service) keeps at most `MAX_EXACT_PURGES` (10,000) exact and `MAX_WILDCARD_PURGES` (256) wildcard purges of its own, whatever their hosts. The purges of a route with `purge-scope "all"` count as the top level's. Purging a URL or glob again for the same host, or again for every host, replaces its earlier purge. When one more is made beyond the limit, the purge made longest ago is dropped, and every entry the scope covers that was created before the newest purge dropped so far is treated as purged, whatever its host and URL, and is fetched again when next requested. Entries the scope does not cover are not affected. Reaching the limit therefore costs cache misses and never serves a purged response. In practice, once the limit is reached, an entry of the scope created before the newest dropped purge is fetched again whatever its URL, so one sweep of more than 10,000 URLs refetches every entry of the scope that was created before the sweep began, the ones it did not name included; use a wildcard purge for a sweep that size. A warning is logged, at most once a minute for each scope, with the scope and the number dropped.
- The memory the purges can take is limited for each scope, not for the proxy as a whole. A scope at both limits, with every URL, host and glob as large as it can be, takes about 60 MiB: 45 MiB for the exact purges and 13 MiB for the globs. The most the proxy can take is that times the number of scopes purges are made in (the namespaces and services with a purge route of their own, and the top level), so roughly 1.2 GiB for 20 of them. Matching a glob keeps nothing (see below). Ordinary purges take far less: 10,000 URLs of 60 bytes and 256 globs such as `/products/7/*` take about 5 MiB.
- When a reload takes a namespace or service out of the configuration, its purges are dropped once its routes are no longer selected. A request that was matched to one of its routes before the reload can still reach the cache after it, for example once an agent answers: an entry of such a namespace or service then counts as purged if a purge in any scope, or a reload that added a namespace or service, came after the entry was created (`scope_removed`). An entry created after all of them cannot be covered by a purge and is served. A purge that such a request makes once the purges are dropped is kept until the next reload, and covers nothing that is served.
- When a reload adds a namespace or service that the configuration before it did not have, every entry created for its routes before the reload counts as purged (`scope_added`), from before the new routes are live. The entries stored for its routes when an earlier configuration had it are not removed by the reloads, and the purges made then are not kept, so such a namespace or service starts with nothing served from before, even if nothing was purged. The reload logs the namespaces and services it adds. The configuration the proxy starts with adds nothing: the entries a `disk` or `hybrid` cache kept over a restart are served as before.
- A URL or glob longer than `MAX_PURGE_URL_BYTES` (4 KiB) is refused with 414 and not recorded. An entry whose URL is longer than 4 KiB can be purged with a glob such as `/long/path/**`.
- A glob is matched without a regex: one character of the URL at a time, against the set of the glob's positions the URL has reached so far, held as bits. The set is dropped when the match ends, so no worker thread keeps memory for the globs it matched. A match takes time proportional to the length of the URL times the length of the glob divided by 64: about 2 ns per character of the URL for a glob of up to 63 characters, such as `/products/7/*`, and about 65 µs per KiB of the URL for a glob of 4 KiB. That is slower than a regex with its cache: about twice for a short URL and five times for a long one.
- A hit is matched against every wildcard purge of its scopes that is newer than the entry, under the read lock of the purge records, and the URL of a request can be up to 64 KiB. 256 globs of 4 KiB that each run to the end of a URL of 64 KiB therefore take about 0.7 s for one hit. 256 short globs take about 40 ms for such a URL, and about 6 µs for a short one.
- `zentinel_cache_purges_recorded_total{kind}`, `zentinel_cache_purges_dropped_total{kind}` and `zentinel_cache_hits_invalidated_total{reason}` count the purges, the purges dropped at the limit and the hits they invalidate (see the [observability reference](../../common/docs/observability.md)). Each invalidated hit is logged at `debug`, with its `reason`.
- The response is JSON. `purged_entries` is the number of purges registered by the request, not the number of entries removed: 1, or 0 in the warning sent when the cache manager is unavailable. A refused purge gets an error without it. `scope` is the scope the purge covers (`global` for a top-level route or `purge-scope "all"`, `namespace:<id>` or `service:<namespace>:<id>`), `host` the host the purge covers, or `null` with `all_hosts` true. `active_purges` is the number of purges that scope keeps: the exact ones plus the wildcard ones, one each.

### `cache_policy`

Shared-cache rules for the response cache (RFC 9111). The rules work on header maps only.

```rust
pub fn check_storable(authorization: RequestAuthorization, response: &HeaderMap) -> Result<(), NotStorable>;
pub fn cache_control_forbids_storing(response: &HeaderMap) -> bool;
pub fn cache_control_value(headers: &HeaderMap) -> Option<Cow<'_, str>>;
pub fn variance(response: &HeaderMap, request: &HeaderMap) -> Option<HashBinary>;
pub fn record_not_stored(route_id: &str, reason: NotStorable);
pub fn record_too_large(route_id: &str);
```

- `check_storable` is called from `response_cache_filter`. A response to a request with `Authorization` is stored only if its `Cache-Control` has `public`, `s-maxage` or `must-revalidate`; a response with `Set-Cookie` or `Vary: *` is not stored. `Authorization` is judged as the client sent it: `request_filter` notes it in `ctx.client_authorization` before agents can change the headers, and the request's headers at response time are also checked.
- A refusal is counted with `record_not_stored` (`zentinel_cache_not_stored_total{route, reason}`), logged at `debug` as `reason`, and returned to Pingora as `NoCacheReason::Custom`. The reason is one of `authorization`, `set_cookie`, `vary_any`, `vary_invalid`.
- `record_too_large` counts a response left out for being longer than the route's `max-size-bytes`, under a fifth reason, `too_large` (`cache_policy::TOO_LARGE`). It is not a rule of `check_storable`, which sees header maps only; `response_cache_filter` makes the check and returns `NoCacheReason::ResponseTooLarge`, or the `Custom` reason of a refusal that is not remembered (see `cache_predictor`). A request that skips the cache for a remembered key is not counted again: it goes to `zentinel_cache_too_large_predicted_total`.
- `cache_control_forbids_storing` finds `no-store`, `no-cache` and `private` by directive name on every `Cache-Control` line. `check_storable` finds `public`, `s-maxage` and `must-revalidate` the same way. A line with a byte outside visible ASCII is read like any other.
- `cache_control_value` joins every `Cache-Control` line with `, ` (RFC 9110 section 5.3); a byte that is not UTF-8 is read as U+FFFD, so no line is left out. `response_cache_filter` passes the result to `CacheManager::is_no_cache`, which looks for `no-store`, `no-cache` and `private` anywhere in it, and to `CacheManager::calculate_ttl`.
- `variance` is called from `cache_vary_filter`. It hashes the values of the request headers that the response's `Vary` names, so a response is kept once per combination of values. `None` means the response has no `Vary`.

### `cache_predictor`

The one `CacheablePredictor` of the process: it remembers the keys whose response the cache refused for its size (#953). What an operator sees is in [Largest Response a Route Stores](../../config/docs/kdl-format.md#largest-response-a-route-stores).

```rust
pub(crate) fn predictor() -> &'static SizePredictor;
pub(crate) fn tag_key(key: &mut CacheKey, max_size_bytes: usize);
pub(crate) fn forget(key: &CacheKey);
pub(crate) fn refusal(response: &HeaderMap, revalidated: bool) -> NoCacheReason;
pub(crate) fn whole_length(status: StatusCode, response: &HeaderMap) -> Option<usize>;
pub(crate) fn record_skipped(route_id: &str);
```

- The predictor remembers the `max-size-bytes` a key was refused under, not the response's length: `mark_uncacheable` is given the key and the reason only. `cache_key_callback` puts the route's current value in `CacheKey::extensions` (`tag_key`), and the key is predicted too large while that value is not above the remembered one.
- `refusal` returns a `Custom` reason instead of `ResponseTooLarge` for the two refusals that are not remembered. All three release the cache lock as `GiveUp`.
  - `too_large_vary`: a response with `Vary`. The key does not tell the variants apart.
  - `too_large_revalidated`: a stored response that a lowered limit refuses when the upstream confirms it with a `304`. `upstream_response_filter` notes the `304` in `ctx.upstream_not_modified`, since `response_cache_filter` is given the stored header. The cache's phase does not tell: it is `Stale` too when the upstream sends a new response instead, and that one is remembered, or each `HEAD` or `Range` request would fetch it whole while the old copy is stored.
- A request that skips the cache is not rewritten, so its response may be a part, the answer to a validator or the answer to a `HEAD`. `whole_length` reads the length of the whole response it is part of for `response_cache_filter`, which decides from it whether the key is dropped: a `206`'s `Content-Length` is the part's, so its `Content-Range` is read instead. The status check takes a `206` for the `200` it is part of.
- `forget` drops the key of a response within the limit to a request that did not skip the cache, which happens after a reload raised the limit. Pingora drops it for a request that did.
- `proxy_upstream_filter` counts the request once (`record_skipped`), before its response is known.

### `memory_cache`

Fast in-memory caching with S3-FIFO + TinyLFU eviction.

**Key Struct:** `MemoryCacheManager`

```rust
impl MemoryCacheManager {
    pub fn get<K, V>(&self, key: &K) -> Option<V>;
    pub fn insert<K, V>(&self, key: K, value: V);
    pub fn stats(&self) -> CacheStats;
}
```

**Configuration:**

```rust
MemoryCacheConfig {
    max_items: 10_000,
    default_ttl: Duration::from_secs(60),
    enable_stats: true,
}
```

---

## Static Files

### `static_files`

Static file serving with compression and caching.

**Sub-modules:**
- `cache` - File caching with pre-computed compression
- `compression` - Content encoding negotiation
- `range` - HTTP Range request handling

**Key Struct:** `StaticFileServer`

```rust
impl StaticFileServer {
    pub async fn serve(&self, path: &Path, req: &Request) -> Response;
    pub fn clear_cache(&self);
    pub fn cache_stats(&self) -> CacheStats;
}
```

**Features:**
- Range requests (206 Partial Content)
- Zero-copy with mmap (files > 10MB)
- On-the-fly gzip/brotli compression
- In-memory cache (files < 1MB)
- Directory listing
- SPA fallback routing

A static route's request is checked against `max-header-count` and
`max-header-size` before the file is served, as a proxied request is (431
over either).

**Configuration:**

```kdl
route "/static" {
    service-type "static"
    static-files {
        root "/var/www/static"
        index "index.html"
        fallback "index.html"
        cache-control "public, max-age=3600"
        compress #true
    }
}
```

---

## WebSocket

### `websocket`

WebSocket frame-level handling per RFC 6455.

**Sub-modules:**
- `codec` - Frame parsing/encoding
- `inspector` - Frame inspection logic
- `proxy` - WebSocket proxying

**Key Structs:**

```rust
pub struct WebSocketFrame {
    pub opcode: Opcode,
    pub fin: bool,
    pub payload: Bytes,
}

pub struct WebSocketHandler {
    pub async fn proxy(&self, client: &mut Stream, upstream: &mut Stream);
}

pub struct WebSocketInspector {
    pub fn inspect(&self, frame: &WebSocketFrame) -> InspectionResult;
}
```

**Configuration:**

```kdl
route "/ws" {
    upstream "websocket-backend"
    websocket #true
    websocket-inspection #false
}
```

See [WebSocket Inspection](websocket.md) for what a route with
`websocket-inspection #true` does with extensions, the frame size limit, and
frames that cannot be decoded.

---

## Traffic Management

### `shadow`

Fire-and-forget request mirroring for canary testing.

**Key Struct:** `ShadowManager`

```rust
impl ShadowManager {
    pub fn should_shadow(&self, route: &Route) -> bool;
    pub async fn shadow_request(&self, req: Request, config: &ShadowConfig);
}
```

**Configuration:**

```kdl
route "/api" {
    shadow {
        upstream "canary-pool"
        percentage 10.0
        sample-header "X-Shadow" "true"
        buffer-body #true
    }
}
```

### `discovery`

Service discovery backends.

**Discovery Methods:**
- `Static` - Fixed list of backends
- `Dns` - A/AAAA record resolution
- `DnsSrv` - SRV record resolution
- `Consul` - Consul service catalog
- `Kubernetes` - Kubernetes endpoints
- `File` - Watch config file

**Key Struct:** `DiscoveryManager`

```rust
impl DiscoveryManager {
    pub fn register(&self, upstream_id: &str, config: DiscoveryConfig) -> Result<(), Box<Error>>;
    pub fn get(&self, upstream_id: &str) -> Option<Arc<dyn ServiceDiscovery + Send + Sync>>;
    pub async fn discover(&self, upstream_id: &str)
        -> Option<Result<(BTreeSet<Backend>, HashMap<u64, bool>)>>;
    pub fn remove(&self, upstream_id: &str);
    pub fn count(&self) -> usize;
}
```

**How it reaches the request path**

An `UpstreamPool` holds its own discovery source rather than going through the
manager: `build_discovery` (the body `DiscoveryManager::register` also uses)
constructs it, and `UpstreamPool::new` resolves it before the pool serves any
traffic. Discovered targets are appended to the pool's statically configured
ones.

`upstream::discovery_refresh` then keeps them current. It is a single supervisor
task, started in `ZentinelProxy::new`, that reads the upstream registries on each
tick and refreshes any pool whose interval has elapsed:

```rust
// crates/proxy/src/upstream/mod.rs
impl UpstreamPool {
    pub fn discovery_refresh_interval(&self) -> Option<Duration>;
    pub async fn refreshed(&self) -> Option<UpstreamPool>;
}
```

`refreshed()` returns a replacement pool only when the target set actually
changed. The replacement shares the original's circuit breakers and statistics,
so breaker state survives the swap; breakers for targets that disappeared are
dropped so the map stays bounded as backends churn. The supervisor installs the
replacement with `Registry::insert` / `ScopedRegistry::replace_item`, which is
the same swap the `SIGHUP` reload path performs.

Reading the registries on each tick — rather than holding an `Arc<UpstreamPool>`
per task — is what keeps this correct across a config reload, which replaces
every pool wholesale.

**Configuration:**

```kdl
upstream "api" {
    discovery "kubernetes" {
        namespace "default"
        service "my-service"
        port-name "http"
        refresh-interval 10
    }
}
```

---

## Security

### `tls`

TLS termination and certificate management.

**Features:**
- SNI-based certificate selection
- Wildcard certificate matching
- mTLS client verification
- Certificate hot-reload
- OCSP stapling (`tls/ocsp.rs`)

**OCSP stapling** (`ocsp-stapling`, default on): each listener's
`HotReloadableSniResolver` owns an `OcspStapler`. A background task
(`run_ocsp_refresher`, every 30 s) fetches a response for every served
certificate that names an OCSP responder in its AIA extension, using the next
certificate in `cert-file` as the issuer. A response is stapled only if the
responder reported success, it covers this serial number, the status is
`good`, and the current time is within `thisUpdate`/`nextUpdate`; the
responder signature is left to the client. Responses are refreshed at half
their validity window (at most hourly), retried every 5 minutes after a
failure, kept across certificate reloads for unchanged certificates, and
dropped when they expire or the status turns `revoked`/`unknown`. OCSP never
fails a handshake. Metrics: `zentinel_tls_ocsp_fetch_total{listener,result}`
(`success`, `failure`, `invalid`, `revoked`, `no_issuer`) and
`zentinel_tls_ocsp_stapled_certificates{listener}`.

**Protocol versions** (`min-version`, `max-version`): the listener accepts the
TLS versions from `min-version` (default TLS 1.2) up to `max-version` (default
TLS 1.3). Only TLS 1.2 and 1.3 exist; any other value is a config error, and so
is a `min-version` above `max-version`, for a listener in any scope. On a
reload the error keeps the running config. `build_server_config` also returns
an error naming the listener for such a range when the `TlsConfig` was built in
code, instead of enabling both versions.

**Session resumption** (`session-resumption`, default on): the `ServerConfig`
of each listener keeps rustls's default in-process session cache, 256 sessions,
oldest dropped first, with no server-side expiry and nothing kept across a
restart. TLS 1.2 clients resume by session ID and TLS 1.3 clients by ticket.
Every TLS 1.3 handshake, a resumed one included, sends two single-use tickets
(none when the client does not offer `psk_dhe_ke`), each taking one cache entry
and advertised as valid for 24 hours.
With `session-resumption #false` the cache is replaced by one that stores
nothing, so no ticket is issued and every connection is a full handshake.

**Key Structs:**

```rust
pub struct SniResolver {
    pub fn resolve(&self, server_name: &str) -> Option<&CertifiedKey>;
}

pub struct HotReloadableSniResolver {
    pub fn reload(&self) -> Result<(), Error>;
}
```

**Configuration:**

```kdl
listener "https" {
    protocol "https"
    tls {
        cert-file "/etc/certs/default.crt"
        key-file "/etc/certs/default.key"
        min-version "tls1.2"

        sni "api.example.com" "*.api.example.com" {
            cert-file "/etc/certs/api.crt"
            key-file "/etc/certs/api.key"
        }

        client-auth #true
        ca-file "/etc/certs/ca.crt"
        ocsp-stapling #true
    }
}
```

### `geo_filter`

GeoIP-based request filtering.

**Database Backends:**
- MaxMind (GeoLite2/GeoIP2)
- IP2Location

**Key Struct:** `GeoFilterManager`

```rust
impl GeoFilterManager {
    // Startup: open every database, or fail listing each filter that failed.
    pub fn from_config(config: &Config) -> anyhow::Result<Self>;
    // Reload: build the pools of a new configuration without changing
    // anything (a filter with unchanged settings keeps its pool), then...
    pub fn prepare(&self, config: &Config) -> anyhow::Result<GeoFilterPlan>;
    // ...register the added filters and replace the changed ones, and, once
    // the routes are swapped, drop the removed ones.
    pub fn apply(&self, plan: &GeoFilterPlan) -> GeoFilterChanges;
    pub fn remove_unlisted(&self, plan: &GeoFilterPlan) -> usize;
    pub fn check(&self, filter_id: &str, client_ip: &str) -> Option<GeoFilterResult>;
    pub fn clear_expired_caches(&self);
}

pub struct GeoFilterResult {
    pub allowed: bool,
    pub country_code: Option<String>,
    pub cache_hit: bool,
    pub add_header: bool,
    pub status_code: u16,
    pub block_message: Option<String>,
}
```

**Configuration:**

```kdl
filter "geo-block" {
    type "geo"
    database-path "/var/lib/GeoLite2-Country.mmdb"
    database-type "maxmind"
    action "block"
    countries "CN" "RU" "KP"
    on-failure "open"
    cache-ttl-secs 3600
}
```

Every argument of `countries` is read; each may also hold a comma-separated
list. `action`, `database-type` and `on-failure` take only the values listed in
the config schema, and `action "allow"` needs at least one country: all of
these are refused when a KDL configuration loads. `database-type` can be left
out when `database-path` ends in `.mmdb` or `.bin`, in any case; any other
name needs it.

The database file must open at startup. If it cannot, the proxy does not
start, and one error lists every geo filter that failed, in the order of their
ids, with its file and the reason. `zentinel test` and `zentinel validate` open
the databases the same way.

A database is opened at startup, on a reload, and when its file changes. Each
time, right after it opens, a few trial lookups are made: three IPv4
addresses (`0.0.0.0`, `192.0.2.1`, `255.255.255.255`) and, for a database that
has IPv6 data, two IPv6 addresses (`2001:db8::1`, `3fff::1`). An address that
is not in the database is fine; any other failure makes the database fail to
open, and the error names the file and the trial lookup. The trial lookups are
a sample: they find damage in the part of the file they read, and do not show
that the whole file can be read.

An IP2Location file that is shorter than the size its header records does not
open, and the error says that the file is cut short and gives both sizes. The
IP2Location reader maps a file and reads only its header when it opens it, so
such a file would open, and the lookups that read the part that is missing
would fail, each applying the filter's `on-failure` to its request. Files of
product code 0 (some older ones) and files that record no size are not checked
for their size.

A database that fails either check is treated like one that does not open:
startup, `zentinel test` and `zentinel validate` fail, and a reload naming it
is rejected. When the file of a filter in use changes to one that fails, the
database in use stays and an error is logged; the file is not tried again
until it changes.

A configuration reload brings the geo filters up to date with the new
configuration: a filter it adds is registered, a filter whose settings
(`database-path` included) change gets a new pool and an empty cache, and a
filter it removes is dropped. A filter whose settings did not change keeps its
pool and its cache. A reload is rejected, and the proxy keeps running on the
current configuration, when the database of any geo filter in the new
configuration does not open; the log names each filter, its file and the
reason. The check (`GeoDatabaseValidator`) runs wherever a configuration is
stored: a reload from the file, a rollback, and a configuration applied
programmatically (`apply_config`, `apply_change`). Should a database that
opened for the check not open when the filters are built, the reload is
rolled back.

The check opens the database of every geo filter in the new configuration,
those already in use included, one after another, and closes each before it
opens the next. The reload then opens the database of each filter that is
added or whose settings changed once more, and keeps that one. A MaxMind
database is read into memory whole each time it is opened. With large City
databases, a reload therefore reads each file once for the check and once more
for each filter that is added or changed, and a database that is in use is in
memory twice while the check has it open. An IP2Location database is
memory-mapped rather than read.

A changed database file is re-read on its own. The watcher watches the
directory each database file is in, not the file itself, and reads a database
again when a file of its name is created, written to or renamed there. This
way a file replaced by renaming a new one over it is seen every time, not only
the first. Databases in one directory share one watch, and a directory is no
longer watched when no filter uses a database in it. The watches follow a
reload: a database a reload adds is watched and one no filter uses any more is
not. A file that is renamed to another name, or removed, is not read: the
database in use stays. When `database-path` is a symbolic link, the directory
of the link is the one that is watched, so a change to the file it points to,
if that is in another directory, is found by the periodic check below, within
two intervals.

A change is read once it has settled: the watcher waits until 500 ms have
passed with no further change to any database file, then reads each database
that changed once. Several databases that change together are all read. Files
that never stop changing are not waited for for ever: after 10 seconds (20
times the 500 ms) what has changed so far is read.

The files are also looked at every 5 seconds, whether or not a change was
reported, in case the watch missed one (the directory itself was replaced, or
the system has no watches left). The size, modification time and, on Unix,
device and inode of each file are compared with those of the file the database
in use was opened from. A file that differs, and has stayed as it is since the
previous look, is read again. A file read again for a change event is not read
again by this, and neither is one that failed to load, until it changes. The
interval is not configurable.

To replace a database file, write the complete new file in the same directory
and rename it over the old one (`mv new.mmdb GeoLite2-Country.mmdb`). Check the
new file before it is renamed into place, for example against the checksum its
provider publishes. The checks made when a database opens catch most files that
are not completely written, not all of them (the size is checked only for an
IP2Location file that records it), and do not show that the data is correct:
renaming a complete, checked file into place is what makes the replacement
safe. Do not overwrite the file in place: an IP2Location database is
memory-mapped, so a file that is rewritten while it is in use is read
half-written, and one that becomes shorter can stop the process (`SIGBUS`)
when a lookup reads past its new end. A MaxMind database is read into memory
when it opens, so this does not apply to it, but the rename is still the way to
replace it.

### `decompression`

Safe decompression with zip bomb protection.

**Supported Encodings:**
- gzip (`gzip`, `x-gzip`)
- deflate (the zlib format of RFC 9110, or a raw deflate stream)
- brotli (`br`; `brotli` is accepted for it too)

**Request `Content-Encoding`:** `content_codings` reads every
`Content-Encoding` header of a request as a comma-separated list, without
regard to case or to spaces around a name, leaving out `identity`, and
`BodyCoding::classify` decides what is done with the body. One supported
coding is decoded for the body agents (`body-inspection { decompress }`),
within `max-decompression-ratio` and `max-inspection-bytes` of
`waf { body-inspection }`. A body that decodes to more than
`max-inspection-bytes` is handled as one longer than it as received (413
for `closed`, the agent skipped for `open`); one that reaches
`max-decompression-ratio` first fails to decode (400 for `closed`).
Anything else, several codings included, is not decoded, and the agents'
`failure-mode` decides (415 for `closed`). `is_supported_encoding` and
`parse_content_encoding` are not used for this. See
[Content-coded request bodies](../../config/docs/schema.md#content-coded-request-bodies).

**Key Function:**

```rust
pub fn decompress_body(
    body: &[u8],
    encoding: ContentEncoding,
    config: &DecompressionConfig,
) -> Result<Vec<u8>, DecompressionError>;
```

**Protection:**

```rust
DecompressionConfig {
    max_ratio: 100.0,    // Max expansion ratio
    max_output_bytes: 10 * 1024 * 1024,  // 10MB limit (a request body: the
                                         // `waf` `max-inspection-bytes`)
}
```

---

## Observability

### `logging`

Structured logging for access, errors, and audit.

**Log Types:**
- Access logs - Request/response with trace ID
- Error logs - Errors and warnings
- Audit logs - Security events

**Log Formats:**
- `Json` - Structured JSON
- `Combined` - Apache/nginx combined format

An access log entry records the request as it arrived. In the `Combined` format
the request line is the method, the path, the query string when there is one, and
the HTTP version (`HTTP/1.0`, `HTTP/1.1` or `HTTP/2.0`): `GET /search?q=a HTTP/2.0`.
In the `Json` format the query string is the `query` field, left out when the
request has none, and the entry has no field for the HTTP version. The
`access-log` setting `fields { query #false }` leaves the query string out of
both formats. Inside the `Combined` format's double quotes, `"`, `\`, control
characters and non-ASCII bytes are written as `\xHH`, as in the nginx access
log. See `AccessLogConfig` in `crates/config/docs/schema.md`.

Each log file is opened independently: an access or error log that cannot be
opened is reported and left off without affecting the others, while a
configured audit log that cannot be opened fails startup.

The audit log holds one JSON object per line, with an `event_type`:
`blocked`, `agent_decision`, `waf_match`, `waf_block`, `rate_limit_exceeded`,
`config_change`, `cert_reload`, `cache_purge`, `admin_action`, and `mcp_call`.
An `mcp_call` event is written for every MCP `tools/call`, `resources/read`
and `prompts/get` (see `agentic::audit`): the route's decision on the call is
kept in the request context (`mcp_audit`) when it is made, in
`evaluate_agentic_policy` or `serve_mcp_multiplex`, and the event is written
once in the `logging` hook, with the final status and duration. Its fields are
listed under "Audit trail" in `crates/config/docs/schema.md`.

**Key Struct:** `LogManager`

```rust
impl LogManager {
    pub fn write_access_log(&self, entry: &AccessLogEntry);
    pub fn write_error_log(&self, entry: &ErrorLogEntry);
    pub fn write_audit_log(&self, entry: &AuditLogEntry);
}
```

### `otel`

OpenTelemetry integration for distributed tracing.

**Features:**
- W3C Trace Context propagation
- OTLP export (Jaeger, Tempo, etc.)
- Configurable sampling rates

**Headers:**
- `traceparent` - W3C trace context
- `tracestate` - Vendor-specific state

**Requires Feature:** `opentelemetry`

### `trace_id`

Trace ID generation and propagation.

**Formats:**
- `TinyFlake` - 11-character high-precision IDs (default)
- `UUID` - Standard UUID v4

**Header Priority:**
1. `X-Trace-Id`
2. `X-Correlation-Id`
3. `X-Request-Id`
4. Auto-generate if missing

The trace ID appears in logs, error pages, the `X-Correlation-Id` response
header and the `X-Correlation-Id` header sent to agents. Two requests can
carry the same client-supplied value, so agent calls are not matched by it.

**Agent correlation ID:** every call the proxy makes to agents for a request
(request headers, request and response body chunks, response headers,
WebSocket frames, guardrail inspections, and the end-of-request
notification) carries one `correlation_id`, a UUID v4 generated on the
request's first agent call whatever `trace-id-format` is
(`RequestContext::agent_correlation_id`). It is never taken from a request
header, and a request that makes no agent call never gets one.

The log lines where the proxy calls agents, or acts on an agent's answer
(debug, info, warn and error), carry it as `agent_correlation_id` next to the
trace ID. The `correlation_id` log field does not mean the same everywhere:
in the request handling logs it is the trace ID, but in the logs of the agent
manager, the agent clients, WebSocket frame inspection and guardrail
inspection it is the agent correlation ID. To follow a request into those,
take `agent_correlation_id` from a call-site line; searching them for the
client's header value finds nothing.

---

## Error Handling

### `errors`

Error response generation.

**Key Struct:** `ErrorHandler`

```rust
impl ErrorHandler {
    pub fn generate_response(
        &self,
        status: StatusCode,
        service_type: ServiceType,
        accept: &str,
    ) -> Response;
}
```

**Response Formats:**
- JSON for API routes
- HTML for web routes
- Text for others

### `validation`

Request/response schema validation.

**Key Struct:** `SchemaValidator`

```rust
impl SchemaValidator {
    pub fn validate_request(&self, req: &Request, schema: &JsonSchema) -> ValidationResult;
    pub fn validate_response(&self, resp: &Response, schema: &JsonSchema) -> ValidationResult;
}
```

---

## Hot Reload

### `reload`

Configuration hot reload with graceful transition.

**Sub-modules:**
- `coordinator` - Graceful reload coordination
- `signals` - OS signal handling (SIGHUP reload, SIGUSR1 reopen log files, SIGTERM/SIGINT shutdown; SIGUSR2 is ignored), in the foreground and in daemon mode
- `validators` - Configuration validators

**Key Struct:** `ConfigManager`

```rust
impl ConfigManager {
    pub async fn reload(&self) -> Result<(), ReloadError>;
    pub fn subscribe(&self) -> Receiver<ReloadEvent>;
    pub fn validate(&self, config: &Config) -> Result<(), ValidationError>;
}
```

**Reload Triggers:**
- `Manual` - API trigger
- `FileChange` - File modification
- `Signal` - SIGHUP received
- `Scheduled` - Periodic reload

---

## Process

### `daemon`

Daemon mode (`-d` or `system { daemon #true }`).

The proxy forks at the start of `run_server`, while the process has a single
thread, and Pingora is told not to fork again: threads that exist at a fork
are lost in the child, which is how the signal thread and the runtime used to
be missing from the daemon (#573). Before the fork the configuration is loaded
and validated, so a broken one fails in the foreground with a non-zero exit.

**Key Struct:** `DaemonPlan`

- `prepare` - decide on daemon mode and check the configuration
- `daemonize` - fork; umask `0o007`, old pid file moved to `<pid-file>.old`,
  pid file written and locked, stdout/stderr kept, current directory kept
- `drop_privileges` - switch to `system { user group }` just before
  `run_forever`, so listeners are bound after the switch (daemon mode only)

---

## Built-in Handlers

### `builtin_handlers`

Built-in endpoints for operations.

**Endpoints:**
- `/status` - Service status (version, uptime)
- `/health` - Health check
- `/metrics` - Prometheus metrics
- `/upstreams` - Upstream health status
- `/config` - Current configuration

A builtin route answers on every listener that serves it, and a route written
at the top level is served on every listener without a `namespace`. The
embedded default configuration therefore declares `/metrics` and the
`/health`, `/healthz` and `/ready` probes in an `admin` namespace whose
listener is bound to `127.0.0.1:9090`, and only the status page on the main
listener. See `crates/config/docs/kdl-format.md` (Builtin routes and
listeners).

**Route filters:** A builtin route with `filters` goes through
`request_filter` like a proxied route, and every check there applies to it,
even when its only filter is a response-header one:

- rate limits: the route's own (a `rate-limit` filter or `policies { rate-limit }`),
  `rate-limits { global }`, and `rate-limits { default-rps }` for a route with
  no limit of its own;
- geo, `redirect` and `cors` (preflight) filters, and agent filters (see
  [Builtin Routes](agents.md#builtin-routes));
- the declared request-body limit (413), the WebSocket upgrade check (403), and
  `max-header-count` and `max-header-size` (431).

Its response-header policy and response filters apply to the response. A
builtin route a load balancer or orchestrator probes (health, ready) should
have no `filters`, so none of this can refuse the probe.

A builtin route without `filters` is answered first, before any of these
checks, so none of them applies to it: not `policies { rate-limit }` or
`max-body-size` on the route, nor `rate-limits { global }` or `default-rps`.
No builtin route is refused by `limits { max-in-flight-requests }`, with
`filters` or without.

**Key Struct:** `BuiltinHandlerState`

```rust
impl BuiltinHandlerState {
    pub fn uptime_string(&self) -> String;
}
```

---

## Utilities

### `http_helpers`

HTTP request/response utilities.

**Key Functions:**

```rust
pub fn extract_request_info(req: &Request) -> RequestInfo;
pub fn get_or_create_trace_id(headers: &HeaderMap) -> String;
pub fn write_response(resp: Response, downstream: &mut Session);
pub fn write_json_error(status: StatusCode, message: &str) -> Response;
```

### `grpc_health`

gRPC health check protocol implementation.

```rust
impl GrpcHealthService {
    pub fn check(&self, service: &str) -> HealthCheckResponse;
    pub fn watch(&self, service: &str) -> Stream<HealthCheckResponse>;
}
```
