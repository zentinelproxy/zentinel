# Configuration Schema Reference

Complete reference for all Zentinel configuration options.

## Table of Contents

- [Server](#server)
- [Listeners](#listeners)
  - [ACME](#acmeconfig)
  - [DNS Provider](#dnsproviderconfig)
- [Routes](#routes)
- [Upstreams](#upstreams)
- [Filters](#filters)
- [Agents](#agents)
- [WAF](#waf)
- [Observability](#observability)
- [Limits](#limits)
- [Cache](#cache)
  - [Inference response cache](#inferencecacheconfig)
- [Accepted but not applied](#accepted-but-not-applied)

---

## Server

Global server configuration.

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `worker-threads` | `u32` | `0` | Number of worker threads (0 = auto-detect CPU cores) |
| `max-connections` | `u32` | `10000` | Not applied ([details](#accepted-but-not-applied)). Client connections are not limited |
| `graceful-shutdown-timeout-secs` | `u64` | `30` | On SIGTERM/SIGINT, how long to wait for open connections to close before exiting (seconds). The process exits earlier once none are left. A second SIGTERM/SIGINT while it waits ends the process at once |
| `daemon` | `bool` | `false` | Run as daemon, as with `-d`. The configuration is checked before the fork, so a broken one fails in the foreground |
| `pid-file` | `string` | `/tmp/pingora.pid` | Path to the PID file a daemon writes (an existing one is renamed to `<pid-file>.old`) |
| `user` | `string` | - | User a daemon switches to once the configuration, TLS keys and log files are loaded, before listeners are bound. Ignored in the foreground |
| `group` | `string` | primary group of `user` | Group a daemon switches to, at the same point as `user`. Ignored in the foreground |
| `working-directory` | `string` | - | Working directory |
| `trace-id-format` | `string` | `"tinyflake"` | Format of a trace ID the proxy generates (`tinyflake` or `uuid`). A request's `X-Trace-Id`, else `X-Correlation-Id`, else `X-Request-Id`, is used instead when it is 1 to 128 bytes of ASCII letters, digits and `-._:+/=@`; a value with anything else (a space, a quote, a control character) is ignored and the next header tried |
| `auto-reload` | `bool` | `false` | Auto-reload config on file changes |
| `route-cache-size` | `u32` | `1000` | Max entries in the route-match cache (per route set); must be > 0. Evictions counted in `zentinel_route_cache_evictions_total` |
| `client-ipv6-prefix-length` | `u8` | `64` | How many leading bits of an IPv6 client address identify one client in the per-client limits: `max-connections-per-client` (global, namespace and service) and every rate limit keyed on the client's address (`client-ip`, `client-ip-and-path`, `client-ip-and-mcp-tool`, `client-ip-and-a2a-method`, and the per-client token rate limit and token budget of inference routes). The addresses of one prefix are counted as one client. A whole number from 1 to 128; anything else is a configuration error. `128` counts each IPv6 address on its own, which suits unrelated hosts that share one `/64` (a LAN, a hosting provider's subnet). IPv4 addresses, and IPv4-mapped IPv6 addresses (which are the IPv4 client), are always counted one by one. Read at startup |
| `resolvers` | `[string]` | `[]` | Nameservers (IP addresses, IPv4 or IPv6) that the hostname targets of upstreams (`target "backend.internal:8080"`) are resolved through, over UDP on port 53, instead of the system resolver: for example `resolvers "172.16.0.1" "1.1.1.1"` to resolve names served by the DNS of a site-to-site VPN. Used for requests and for active health checks; the cache of answers (refreshed in the background after 5 s, kept for up to 60 s while refreshes fail) and the failover to another address of a name are the same as with the system resolver. `/etc/hosts` is still read first. The names that service discovery (`discovery` blocks) resolves, and ACME propagation checks, are not affected. An entry that is not an IP address is a configuration error. Empty (the default) uses the system resolver. Read at startup |

> **Hot reload caveat:** routes, upstreams, filters, and agents are applied by
> hot reload (SIGHUP / auto-reload). Listener bindings and `system` settings
> are **not** — the proxy logs a warning if they changed and keeps the running
> values until restart.

---

## Listeners

Port binding configuration.

### ListenerConfig

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `id` | `string` | **required** | Unique listener identifier |
| `address` | `string` | **required** | Socket address (e.g., `0.0.0.0:8080`) |
| `protocol` | `string` | `"http"` | Protocol: `http`, `https`, `h2`, `h3`, `h2c` |
| `tls` | `TlsConfig` | - | TLS configuration: required for `https` and `h2`, and an error for `http` (the default) and `h2c` |
| `default-route` | `string` | - | Default route if no match |
| `request-timeout-secs` | `u64` | `60` | Request timeout |
| `keepalive-timeout-secs` | `u64` | `75` | Keep-alive timeout |
| `header-timeout-secs` | `u64` | `30` | Time allowed to receive a request header. See [Connection timeouts](#connection-timeouts) |
| `h2-idle-timeout-secs` | `u64` | `120` | Idle HTTP/2 connections are closed after this many seconds. See [Connection timeouts](#connection-timeouts) |
| `max-concurrent-streams` | `u32` | `100` | Not applied ([details](#accepted-but-not-applied)). The listener's HTTP/2 stream limit is not set from it |
| `proxy-protocol` | `string` | `"off"` | Read a PROXY protocol header (HAProxy v1 or v2) at the start of each connection and take its source address as the client: `off`, `v1`, `v2`, `required` or `optional`. See [PROXY protocol](#proxy-protocol) |

#### Connection timeouts

- `header-timeout-secs` is the time allowed to receive a request header. For
  the first request on a connection it counts from the start of the
  connection; for later requests on a kept-alive connection it counts from the
  first byte of the request, so the idle time between requests stays governed
  by `keepalive-timeout-secs`. A client that has not sent a complete header in
  time is disconnected. It also bounds the HTTP/2 handshake, and on an `h2c`
  listener the wait for the HTTP/2 connection preface (which is otherwise 10
  seconds).
- `h2-idle-timeout-secs`: idle HTTP/2 connections (no open streams) are
  closed after this many seconds.
- `0` disables either limit. The maximum is `86400` (one day).
- Both are applied to the proxy as a whole rather than per listener: the
  smallest non-zero value across all listeners is used for every listener.
- `request-timeout-secs` is separate: it is set once the header has been
  received, as the read timeout for the rest of the request.

#### PROXY protocol

A load balancer that forwards TCP (HAProxy, an AWS Network Load Balancer, an
Incus `proxy` device with `proxy_protocol`) can send a PROXY protocol header
ahead of the client's bytes, naming the client's address. With
`proxy-protocol` set, the listener reads that header before anything else:
before the TLS handshake on `https` and `h2` listeners, before the first
request on `http` and `h2c` ones. The header's source address then stands for
the connection's peer everywhere: access logs, `X-Forwarded-For`, the
`trusted-proxies` check, rate limits, geo filters, agents and
`max-connections-per-client`.

```kdl
listener "behind-lb" {
    address "0.0.0.0:443"
    protocol "https"
    proxy-protocol "v2"
    tls {
        cert-file "/etc/zentinel/certs/server.crt"
        key-file "/etc/zentinel/certs/server.key"
    }
}
```

| Value | Connection without a header | Versions taken |
|-------|-----------------------------|----------------|
| `off` (default) | Served; nothing is read | - |
| `v1` | Closed | v1 (text) only |
| `v2` | Closed | v2 (binary) only |
| `required` | Closed | v1 or v2, whichever it sends |
| `optional` | Served, with the TCP peer as its client | v1 or v2, whichever it sends |

- A connection is closed, before its TLS handshake or request is read, when
  its header is malformed or truncated, is of a version the listener does not
  take, or does not arrive within the listener's `header-timeout-secs` (no
  limit when that is `0`; a TLS listener still closes after Pingora's 60
  second handshake limit). Nothing is answered, since no request was read.
  This holds in `optional` mode too, for bytes that start like a header (`PROXY `
  or the v2 signature) and are not a valid one.
- A connection waiting for its header is counted while it waits: against
  `max-total-connections` (and its namespace's or service's) on `http` and
  `h2c` listeners, where a graceful shutdown closes it; as a handshake in
  progress on `https` and `h2` ones, as a TLS connection is before its
  handshake ends. `max-connections-per-client` counts it once the header has
  named its client, so the load balancer is not counted as one client.
- A v1 `UNKNOWN` header, a v2 `LOCAL` header (a load balancer's health
  check), and a v2 header for anything but TCP over IPv4 or IPv6 are accepted,
  and the connection keeps the TCP peer as its client.
- v2 TLVs are checked to fit inside the header and are otherwise ignored.
- **Anyone who can connect to such a listener can name any client address.**
  Make the listener reachable only from the load balancers that send the
  header (bind it to an internal address, or firewall it). `optional` is meant
  for moving a listener behind a load balancer: any client can send a header
  there, so treat its client addresses as unverified.
- The load balancer's own address does not need to be in `trusted-proxies`:
  the address compared with it is the one the header names.
- Like the rest of a listener, `proxy-protocol` is applied at startup; a reload
  that changes it warns that a restart is needed.

### TlsConfig

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `cert-file` | `string` | **required** | Certificate file path |
| `key-file` | `string` | **required** | Private key file path |
| `ca-file` | `string` | - | CA certificate for client verification |
| `min-version` | `string` | `"tls1.2"` | Lowest TLS version to accept: `1.2` or `1.3` (see below) |
| `max-version` | `string` | - | Highest TLS version to accept, written like `min-version`; TLS 1.3 when not set |
| `cipher-suite` | `string` (repeatable) | `[]` | Cipher suite, one node per suite (empty = defaults) |
| `client-auth` | `bool` | `false` | Require client certificates (mTLS); agents receive the verified chain in `RequestMetadata::client_cert_chain` |
| `ocsp-stapling` | `bool` | `true` | Staple OCSP responses fetched from each certificate's AIA responder; `cert-file` must include the issuer |
| `session-resumption` | `bool` | `true` | Let clients resume earlier sessions; `#false` makes every connection a full handshake (see below) |
| `sni` | `SniCertificate` (repeatable) | `[]` | Additional certs for SNI, one block per cert |
| `acme` | `AcmeConfig` | - | ACME automatic certificate management |

Unknown nodes inside `tls` and `sni` blocks are rejected at parse time.

**`min-version` and `max-version`.** Only TLS 1.2 and TLS 1.3 are supported.
Each is written as `1.2`, `tls1.2` or `tlsv1.2` (likewise `1.3`), in any letter
case, and the listener accepts the versions from `min-version` up to
`max-version`. Any other value, such as `"TLS 1.3"`, `"tls13"`, `"1.4"` or
`"1.0"`, is a load error that names the listener, the value and the accepted
values; TLS 1.0 and 1.1 are not supported. A `min-version` above `max-version`
(for example `min-version "1.3"` with `max-version "1.2"`) leaves no version to
serve and is an error: at load for KDL, in `validate` for a config built from
JSON, TOML or code. The same value for both pins one version.

**`session-resumption`.** With `true`, each listener keeps rustls's default
session cache in process memory: up to 256 sessions, dropping the oldest first
when it is full, with no time-based expiry on the server and nothing kept
across a restart. Clients that kept their session state can then skip the full
handshake: over TLS 1.2 by session ID, over TLS 1.3 by ticket. Every TLS 1.3
handshake, a resumed one included, sends two tickets (none when the client does
not offer `psk_dhe_ke`); each takes one cache entry, is good for one
resumption, and is advertised to the client as valid for 24 hours. TLS 1.2
session tickets are not used. A session resumes only for the same server name
and cipher suite. Write
`session-resumption #false` to turn this off: no session is stored, no ticket
is issued, and every connection does a full handshake.

### AcmeConfig

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `email` | `string` | **required** | Contact email for ACME account |
| `domains` | `[string]` | **required** | Domains to include in certificate |
| `server-url` | `string` | - | Custom ACME directory URL (e.g., ZeroSSL) |
| `staging` | `bool` | `false` | Use Let's Encrypt staging environment |
| `eab` | `ExternalAccountBinding` | - | EAB credentials (required by some CAs) |
| `storage` | `string` | `/var/lib/zentinel/acme` | Certificate storage directory |
| `renew-before-days` | `u32` | `30` | Days before expiry to trigger renewal |
| `challenge-type` | `string` | `"http-01"` | Challenge type: `http-01` or `dns-01` |
| `key-type` | `string` | `"ecdsa-p256"` | Key type: `ecdsa-p256`, `ecdsa-p384` |
| `dns-provider` | `DnsProviderConfig` | - | DNS provider (required for dns-01) |

### ExternalAccountBinding

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `kid` | `string` | **required** | Key ID provided by the ACME CA |
| `hmac-key` | `string` | **required** | HMAC key (base64url-encoded) from the CA |

### DnsProviderConfig

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `type` | `string` | **required** | Provider: `cloudflare`, `hetzner`, `webhook` |
| `credentials-file` | `string` | - | Path to credentials file (for `hetzner`: a Hetzner Cloud API token with Read & Write permission; old DNS Console tokens no longer work) |
| `credentials-env` | `string` | - | Environment variable with credentials |
| `api-timeout-secs` | `u64` | `30` | API request timeout |
| `url` | `string` | - | Webhook URL (for webhook provider) |
| `auth-header` | `string` | - | Auth header name (for webhook provider) |
| `propagation` | `PropagationConfig` | `{}` | Propagation check settings |

### PropagationConfig

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `initial-delay-secs` | `u64` | `10` | Wait before first propagation check |
| `check-interval-secs` | `u64` | `5` | Interval between checks |
| `timeout-secs` | `u64` | `120` | Max time to wait for propagation |
| `nameservers` | `[string]` | `[]` | DNS servers to query (empty = public DNS) |

### ListenerProtocol

| Value | Description |
|-------|-------------|
| `http` | HTTP/1.1, cleartext |
| `https` | TLS, HTTP/2 or HTTP/1.1 negotiated with ALPN. Needs a `tls` block |
| `h2` | The same as `https`. Needs a `tls` block |
| `h3` | HTTP/3 (QUIC). Not implemented: rejected by validation |
| `h2c` | HTTP/2 over cleartext TCP with prior knowledge. No `tls` block; a client that does not open with the HTTP/2 preface within 10 s is refused (`505` if it sent something else) |

---

## Routes

Request routing configuration.

### RouteConfig

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `id` | `string` | **required** | Unique route identifier |
| `priority` | `string` | `"normal"` | Priority: `low`, `normal`, `high`, `critical` |
| `matches` | `[MatchCondition]` | **required** | Match conditions |
| `upstream` | `string` | - | Target upstream ID |
| `service-type` | `string` | `"web"` | Service type |
| `policies` | `RoutePolicies` | `{}` | Route policies |
| `cache` | `RouteCacheConfig` | - | HTTP caching config (see [Cache](#routecacheconfig)) |
| `filters` | `[string]` | `[]` | Filter IDs to apply |
| `builtin-handler` | `string` | - | Built-in handler (for `builtin` service type) |
| `purge-scope` | `string` | `"namespace"` | What the purges of a `cache-purge` route cover: `"namespace"`, the entries of the namespace or service the route is in (every entry for a top-level route), or `"all"`, every entry. Refused on a route without `builtin-handler "cache-purge"` |
| `waf-enabled` | `bool` | `false` | Not applied ([details](#accepted-but-not-applied)). It does not change how requests are handled; a route's traffic is inspected by the agents its `filters` list |
| `retry-policy` | `RetryPolicy` | - | Retry policy |
| `static-files` | `StaticFileConfig` | - | Static file config (for `static` type) |
| `api-schema` | `ApiSchemaConfig` | - | API schema validation |
| `inference` | `InferenceConfig` | - | Inference config (for `inference` type) |
| `error-pages` | `ErrorPageConfig` | - | Custom error pages |
| `websocket` | `bool` | `false` | Enable WebSocket upgrade |
| `websocket-inspection` | `bool` | `false` | Inspect WebSocket frames. No WebSocket extension (such as `permessage-deflate`) is negotiated on the route, and a frame that cannot be decoded closes the connection. See [WebSocket inspection](../../proxy/docs/websocket.md) |
| `websocket-max-frame-size` | `bytes` | `1MB` | Largest WebSocket frame payload the route's inspection decodes, as a byte count or a size such as `"4MB"`. Between 1 byte and 16MB. A larger frame closes the connection with status 1009. A frame too large for an agent's transport to carry in one message fails the call to the agent and follows its filter's `failure-mode`. Only used with `websocket-inspection`, and `zentinel lint` warns when it is set without |
| `shadow` | `ShadowConfig` | - | Traffic mirroring config |
| `fallback` | `FallbackConfig` | - | Fallback routing config. A block of the route itself, beside `inference`; inside `inference` it is not read |
| `mcp` | `McpConfig` | - | Model Context Protocol policy (see [McpConfig](#mcpconfig)) |
| `a2a` | `A2aConfig` | - | Agent2Agent policy (see [A2aConfig](#a2aconfig)) |

### RetryPolicy

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `max-attempts` | `u32` | `3` | Attempts at one request, the first one included |

`max-attempts` bounds how often one request is sent to the upstream, whatever
made the proxy try again: a retryable status code, an error after the
connection was established, or a failed connection to one address of a host
name target that has another. With `max-attempts 3` a request is attempted at
most three times. `max-attempts 1` asks for no retry at all: a request that
fails on a connection kept for reuse, or on the first address of a host name
target, is not tried again. It applies to a request that an HTTP/2 upstream
did not process (REFUSED_STREAM, GOAWAY) too, whatever its method. A
`max-attempts` above 16 changes nothing beyond 16, where the server stops a
request.

A route without a `retry-policy` has no such limit. A request that fails after
an error on such a route is sent again until the server's limit of 16 attempts
per request is reached, or the circuit breaker of the target opens. See
[Retrying After an Upstream Error](../../proxy/docs/architecture.md) for what
is retried and when a retry is refused.

> The other keys of `retry-policy` (`retryable-status-codes`, `backoff`,
> `max-backoff`, `per-attempt-timeout`, `retry-non-idempotent`) are not listed
> in this table yet. `timeout-ms`, `backoff-base-ms` and `backoff-max-ms`,
> which appeared in older examples, are rejected at parse time.

### MatchCondition

| Type | Example | Description |
|------|---------|-------------|
| `path-prefix` | `"/api"` | Match path prefix |
| `path` | `"/health"` | Match exact path |
| `path-regex` | `"^/users/\\d+$"` | Match path regex |
| `host` | `"api.example.com"` | Match Host header |
| `header` | `name="X-Api-Key"` | Match header presence/value |
| `method` | `["GET", "POST"]` | Match HTTP methods |
| `query-param` | `"version" "v2"` | Match query parameter |

`query-param "name"` matches a request whose query string has a parameter of
that name, with any value: `?name=1`, `?name=` and `?name` all count.
`query-param "name" "value"` also requires the parameter's value to equal
`value`. The comparison is exact and case-sensitive, after the request's names
and values are percent-decoded (`+` is not read as a space). A name or value
whose decoding is not valid UTF-8 is compared as it was written. A query string
that repeats a name is compared on its last occurrence. The query string is not
part of the path, so `path`, `path-prefix` and `path-regex` never see it.

```kdl
route "v2-api" {
    matches {
        path-prefix "/api"
        query-param "version" "v2"
    }
    upstream "api-v2"
}
```

### ServiceType

| Value | Description |
|-------|-------------|
| `web` | Traditional web service (default) |
| `api` | REST API with JSON responses |
| `static` | Static file hosting |
| `builtin` | Built-in handler |
| `inference` | LLM/AI inference endpoint |

### BuiltinHandler

| Value | Description |
|-------|-------------|
| `status` | JSON status page |
| `health` | Health check endpoint |
| `metrics` | Prometheus metrics |
| `not-found` | 404 handler |
| `config` | Config dump (admin) |
| `upstreams` | Upstream health (admin) |
| `cache-purge` | Cache purge (admin) |
| `cache-stats` | Cache statistics (admin) |

A `cache-purge` route purges the URL of the request it answers: its path and
query as sent, so `PURGE /p?x=1` purges the entry of `/p?x=1` only (the route
has to match the URL itself, for example `path-prefix "/"` with
`method "PURGE"`). With the header `X-Purge-Wildcard: true` the URL is a glob.
What a purge matches and how long it applies is described under
[`cache`](../../proxy/docs/modules.md#cache). A URL or glob over 4 KiB is
refused with 414.

A purge covers the entries of the namespace or service its route is in that were
stored for the host of its request. A top-level route covers the entries of
every namespace and of the top level. Two things widen that:

- `purge-scope "all"` on the route, for every namespace and the top level. A
  purge route in a namespace of its own needs it to purge the rest of the
  configuration. No header can ask for it. A purge route whose purges cover
  nothing, because no route in its scope has a `cache` with `enabled #true`, is
  reported with a warning when the configuration is loaded.
- `X-Purge-All-Hosts: true` on the request, for every host within that scope.

The handler does not authenticate its clients, so declare the route on an
admin-only listener or namespace (as the handlers marked "admin" above are),
never at the top level of a configuration with a public listener: there any
client could purge every entry.

A builtin route is served on the listeners that serve the route, like any
other: written at the top level, it answers on every listener without a
`namespace`. Declare `metrics` and the handlers marked "admin" in a namespace
whose listener is bound to loopback, as the embedded default configuration does
for `metrics` (see
[Builtin routes and listeners](kdl-format.md#builtin-routes-and-listeners)).

A `builtin` route's `filters` apply to it as they do to a proxied route's
request: rate limit, geo, redirect and CORS preflight, and agent filters run
before the handler answers (agents get the `request-headers` event only), and
`headers` and CORS filters apply to its response. A route with `filters` passes
every check a proxied route passes first: `rate-limits` (`global`,
`default-rps`) and the route's own rate limit, the request-body limit,
`max-header-count` and `max-header-size`, and the WebSocket upgrade check. Do
not put `filters` on a route that is probed for health. A route with no
`filters` is answered first, before any of these checks, and calls no agent:
`policies { rate-limit }`, `max-body-size`, `rate-limits { global }` and
`default-rps` do not apply to it. No `builtin` route is refused by
`limits { max-in-flight-requests }`.

### RoutePolicies

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `request-headers` | `HeaderModifications` | `{}` | Request header modifications |
| `response-headers` | `HeaderModifications` | `{}` | Response header modifications |
| `timeout-secs` | `u64` | - | Request timeout override |
| `max-body-size` | `string` | - | Body size limit (e.g., `"10MB"`) |
| `rate-limit` | `RateLimitPolicy` | - | Rate limit policy |
| `failure-mode` | `string` | `"closed"` | Failure mode: `open` or `closed`. Also decides what a request gets when the route lists a filter the active configuration does not define, which only happens while a reload or rollback is being applied: `closed` answers 503, `open` continues with the filters that are defined |
| `cache` | `RouteCacheConfig` | - | Not read inside `policies`: a route's cache is the route's own `cache` block, beside `policies` (see [RouteCacheConfig](#routecacheconfig)) |

### RouteCacheConfig

Per-route cache configuration, written as a `cache` block in the route itself,
beside `policies`. A `cache` block inside `policies` is not read.

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `enabled` | `bool` | `true` | Enable caching for this route |
| `default-ttl-secs` | `u64` | `3600` | Default TTL in seconds, for a response with no `max-age` or `s-maxage` that can be read (a value that is not a number is ignored). At most 2147483648 (2^31); a larger value is applied as 2147483648, with a warning at startup and at every reload |
| `max-size-bytes` | `usize` | `10485760` | Largest response the route stores, in bytes (10 MiB by default). A response whose `Content-Length` is larger is sent to the client and not stored, and later requests for it skip the cache and go to the upstream as sent. A response without a `Content-Length` when it reaches the cache (a chunked one, or one the route's `compress` filter compresses) is not counted against `max-size-bytes`: it is stored, whatever its length. See [Largest Response a Route Stores](kdl-format.md#largest-response-a-route-stores) |
| `cacheable-methods` | `[string]` | `["GET", "HEAD"]` | HTTP methods to cache |
| `cacheable-status-codes` | `[u16]` | `[200, 203, 204, 206, 300, 301]` | Status codes to cache (each 100 to 599) |
| `stale-while-revalidate-secs` | `u32` | - | Serve stale while refreshing (at most `4294967295`) |
| `stale-if-error-secs` | `u32` | - | Serve stale on upstream error (at most `4294967295`) |
| `vary-headers` | `[string]` | `[]` | Not applied ([details](#accepted-but-not-applied)). The response's `Vary` decides which request headers keep entries apart |
| `ignore-query-params` | `[string]` | `[]` | Not applied ([details](#accepted-but-not-applied)). The query string is part of the cache key as written |
| `exclude-extensions` | `[string]` | `[]` | File extensions to exclude from caching (without dot, e.g., `"php"`, `"html"`) |
| `exclude-paths` | `[string]` | `[]` | Path patterns to exclude from caching (glob: `*`, `**`, `?`) |

Other names are not settings and are reported as unknown keys by
`zentinel lint`: `ttl-secs` (the TTL is `default-ttl-secs`),
`respect-cache-control` and `ignore-no-cache`.

A reload applies a route's `cache` block, as it applies the rest of the route:
turning the cache on or off, changing a setting, and adding or removing a route
take effect without a restart. A response already in the cache storage is not
removed by a reload. The route's `enabled`, `cacheable-methods`,
`exclude-extensions` and `exclude-paths` decide at once whether a request is
answered from the cache, stored responses included: a route whose cache is off
does not serve them, and does again if the cache is turned on before they expire
or are evicted. `cacheable-status-codes`, `default-ttl-secs` and the stale
periods apply when a response is stored, so only to responses stored after the
reload; an earlier one is served until the lifetime it was stored with ends or
it is evicted. The top-level `cache` block (storage) is read at startup and
needs a restart.

Responses to requests with `Authorization` (unless `Cache-Control` has `public`, `s-maxage` or `must-revalidate`), responses with `Set-Cookie`, and responses with `Vary: *` are not stored. Any other `Vary` keeps one entry per value of the request headers it names. See [What the Response Cache Stores](kdl-format.md#what-the-response-cache-stores).

### InferenceConfig

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `provider` | `string` | `"generic"` | Provider: `generic`, `openai`, `anthropic` |
| `model-header` | `string` | - | Not applied ([details](#accepted-but-not-applied)). Model routing and token counting read the model name from the `x-model` or `x-model-id` request header, else from the `model` field of the request body |
| `rate-limit` | `TokenRateLimit` | - | Token-based rate limiting |
| `budget` | `TokenBudgetConfig` | - | Token budget tracking |
| `cost-attribution` | `CostAttributionConfig` | - | Per-model pricing |
| `routing` | `InferenceRouting` | - | Not applied ([details](#accepted-but-not-applied)). No upstream is chosen by it; an upstream's strategy is its `load-balancing` |
| `model-routing` | `ModelRoutingConfig` | - | Model-based upstream routing: `model "<pattern>" upstream="<id>"` rules and `default-upstream "<id>"`, written directly in the block (a `mappings { mapping ... }` block is not read). The model is the `x-model` or `x-model-id` request header; when neither is sent, the `model` field of the JSON request body |
| `guardrails` | `GuardrailsConfig` | - | Semantic guardrails |
| `keys` | `[InferenceKey]` | - | Virtual keys: the keys clients present instead of a provider key, each mapped to a tenant and a provider credential. Only on a route with `service-type "inference"` |
| `unknown-key` | `string` | `"reject"` | A request without one of the `keys` (none presented, or one not listed): `reject` answers `401`; `pass` forwards it as if the route had no keys, with the client's own credential (for migrations only). Only with `keys` |
| `response-cache` | `InferenceResponseCacheConfig` | - | Exact-match response caching: an identical request is answered from memory, without the provider. Off unless written. Only on a route with `service-type "inference"` |

On a route with a `rate-limit`, a `budget` or `cost-attribution` (and
`service-type "inference"`), and on a route with `model-routing` when no
`x-model` / `x-model-id` header names the model, the whole request body is
read before an upstream is chosen, up to the route's body-size limit (`413`
above it), and then forwarded unchanged. The token estimate of the request
(`estimation-method`) is made from that body, so the token rate limit and the
budget count the prompt. See
[Request body](../../proxy/docs/inference.md#request-body).

A reload applies the `provider`, `rate-limit`, `budget` and `cost-attribution`
of the inference routes, as it applies the rest of the route: adding, changing
or removing one, and adding or removing an inference route, take effect without
a restart. A `rate-limit` or `budget` that the new configuration leaves as it is
keeps its buckets or the usage of its period; one that changed starts new, as it
does after a restart. See
[Reload](../../proxy/docs/inference.md#reload).

### TokenRateLimit

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `tokens-per-minute` | `u64` | **required** | Max tokens per minute |
| `requests-per-minute` | `u64` | - | Max requests per minute |
| `burst-tokens` | `u64` | `10000` | Burst token allowance |
| `estimation-method` | `string` | `"chars"` | How the request's tokens are estimated from its body: `chars`, `words`, `tiktoken` |
| `key` | `string` | `"client-ip"` | What a request is counted against: `client-ip` (the client address, IPv6 by network prefix) or `header:<name>` (the first value of that header, held as a SHA-256 hash, never raw). An empty header name is an error |
| `missing-key` | `string` | `"client-ip"` | A request without the `key` header (or with an empty value): `client-ip` counts it against its client address, `reject` refuses it with `401` |

### TokenBudgetConfig

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `period` | `string` | `"daily"` | Budget period: `hourly`, `daily`, `monthly`, or seconds |
| `limit` | `u64` | **required** | Total tokens allowed in the period |
| `alert-thresholds` | `[f64]` | `[0.80, 0.90, 0.95]` | Usage fractions that fire alerts |
| `enforce` | `bool` | `true` | Block requests when exhausted |
| `rollover` | `bool` | `false` | Carry unused tokens into the next period, raising its allowance; at most one period's `limit` carries over |
| `burst-allowance` | `f64` | - | Soft-limit burst fraction above the limit |
| `max-tenants` | `usize` | `10000` | Max distinct tenants (keys) tracked in memory; expired tenants are evicted at the cap (see `zentinel_inference_budget_tenants` / `zentinel_inference_budget_tenant_evictions_total` metrics) |
| `key` | `string` | `"client-ip"` | What a request is counted against: `client-ip` (the client address, IPv6 by network prefix) or `header:<name>` (the first value of that header, held as a SHA-256 hash, never raw). An empty header name is an error |
| `missing-key` | `string` | `"client-ip"` | A request without the `key` header (or with an empty value): `client-ip` counts it against its client address, `reject` refuses it with `401` |

### InferenceKey

One `key "<name>" hash="sha256:<hex>" { ... }` entry of an inference block's
`keys`. See [Virtual keys](../../proxy/docs/inference.md#virtual-keys).

```kdl
keys {
    key "team-search" hash="sha256:<64 hex>" {
        credential { bearer-env "OPENAI_KEY_SEARCH" }
        models "gpt-4o-mini" "gpt-4o"
        rate-limit { tokens-per-minute 50000 }
        budget { limit 5000000; period "monthly"; }
    }
}
```

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| name (argument) | `string` | **required** | The tenant the key's requests are counted against, in limits, metrics, logs and audit records. Up to 64 letters, digits, `-`, `_`, `.` and `:`; unique on the route |
| `hash` | `string` | **required** | `sha256:` and the 64 lowercase hex digits of the SHA-256 of the key (`printf %s "$KEY" \| shasum -a 256`). Unique on the route. The key itself is never written to the configuration |
| `credential` | `InferenceKeyCredential` | **required** | The provider credential sent upstream for this key |
| `models` | `[string]` | - | The models the key may request, by exact name. Without it, any model |
| `rate-limit` | `TokenRateLimit` | - | The key's own token rate limit, in place of the route's. `key` and `missing-key` cannot be set in it |
| `budget` | `TokenBudgetConfig` | - | The key's own token budget, in place of the route's. `key` and `missing-key` cannot be set in it |

A key without its own `rate-limit` or `budget` is counted by the route's,
under its own name. With `keys`, the route's `rate-limit` and `budget` cannot
set `key` or `missing-key` either: the key already names the tenant. A route
with `keys` whose `fallback` upstreams or `model-routing` rules name another
`provider` than the route's is refused: a key's credential is for the route's
provider.

### InferenceKeyCredential

Exactly one of `bearer-env` and `bearer-file`. Read when the configuration is
loaded and on every reload, as an MCP upstream's `credentials` are: an unset
variable, or a file that cannot be read or is empty, stops startup and
rejects a reload.

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `bearer-env` | `string` | - | The environment variable holding the provider token |
| `bearer-file` | `string` | - | The file holding the provider token (surrounding whitespace is ignored) |
| `header` | `string` | provider's | The header the token is sent in. By default `Authorization: Bearer <token>` for `openai` and `generic`, `x-api-key: <token>` for `anthropic`. Another header (`api-key` for Azure OpenAI) gets the token as it is; `Authorization` gets `Bearer <token>` |

### InferenceResponseCacheConfig

The `response-cache` block of an inference block (#941). See
[Response caching](../../proxy/docs/inference.md#response-caching).

```kdl
response-cache {
    ttl-seconds 600          // default 300
    max-entry-bytes 1048576  // default 1 MiB
    cache-sampled #false     // default
}
```

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `ttl-seconds` | `u64` | `300` | How long a stored response is served. `0`, or more than `2592000` (30 days), is an error |
| `max-entry-bytes` | `usize` | `1048576` | The largest response body stored; a larger one is passed on and not stored. `0`, or more than the top-level `inference-cache { max-size-bytes }`, is an error |
| `cache-sampled` | `bool` | `false` | Also cache requests that sample: `temperature` above `0`, or unset (the providers' default is above `0`) |

`response-cache` written without a block turns caching on with the defaults.
A route with a `response-cache` whose `filters` send request bodies to agents
is refused at load unless each of those agents has `request-body-mode
"inspect-first"`: a hit is answered before any body is forwarded, so an agent
in another mode would not see it. On such a route the prompt and PII
guardrails run before the token rate limit and budget, not after.

### GuardrailsConfig

| Property | Type | Description |
|----------|------|-------------|
| `prompt-injection` | `PromptInjectionConfig` | Prompt injection detection |
| `pii-detection` | `PiiDetectionConfig` | PII detection: refuses requests with `action "block"`, logs detections in streamed responses |

### PromptInjectionConfig

Checked on the request body. On a route with it enabled, the whole request
body is read before an upstream is chosen, up to the route's body-size limit
(`413` above it). See [Prompt check](../../proxy/docs/inference.md#prompt-check).

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `enabled` | `bool` | `#false` | Run the check |
| `agent` | `string` | **required** | Guardrail agent to ask. It must be an agent served over a `unix-socket`: when `enabled`, a `grpc` agent here is refused at load, because guardrail events are not carried by gRPC (see [Guardrail agents](../../proxy/docs/inference.md#guardrail-agents)) |
| `action` | `string` | `"log"` | When the agent flags the content: `block`, `warn` or `log` |
| `block-status` | `int` | `400` | Status of the refusal when `action "block"` and the agent flags the content (also of a refusal for a body with no text to check, under `failure-mode "closed"`) |
| `block-message` | `string` | - | Message of the refusal when `action "block"` and the agent flags the content |
| `timeout-ms` | `int` | `500` | How long to wait for the agent |
| `failure-mode` | `string` | `"open"` | When the check cannot be made (agent timeout or failure, no text to check in the body): `open` forwards the request, `closed` refuses it. Not for the body-size limit: a body over it gets `413` either way |

The text checked is taken from the request body as described in
[Prompt check](../../proxy/docs/inference.md#prompt-check): `messages[].content`
(a string, or the `text` of its parts), `prompt`, or `input` (a string or an
array of strings), `text`, `query`, `question`. A body of another shape, or
with a `Content-Encoding` other than `identity`, has no text to check. A
proxied MCP tool call is not checked.

### PiiDetectionConfig

With `action "block"`, checked on the request body before an upstream is
chosen, read and taken apart as for `prompt-injection` (after it, on the same
body). Under either action, a streamed (SSE) response of a route with an
enabled `pii-detection` is checked after it was sent (whether or not the route
has a `rate-limit`, `budget` or `cost-attribution`), and a detection is only
logged and counted. See
[PII check](../../proxy/docs/inference.md#pii-check).

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `enabled` | `bool` | `#false` | Run the check |
| `agent` | `string` | **required** | Guardrail agent to ask. It must be an agent served over a `unix-socket`: when `enabled`, a `grpc` agent here is refused at load, because guardrail events are not carried by gRPC (see [Guardrail agents](../../proxy/docs/inference.md#guardrail-agents)) |
| `action` | `string` | `"log"` | `block`: check the request and refuse one with PII in it. `log`: do not check the request; only log and count detections in streamed responses. `redact` is refused at load (not implemented) |
| `block-status` | `int` | `400` | Status of the refusal when `action "block"` and PII is detected (also of a refusal for a body with no text to check, under `failure-mode "closed"`) |
| `block-message` | `string` | - | Message of the refusal when `action "block"` and PII is detected |
| `categories` | `[string]` | `[]` | PII categories sent to the agent (e.g. `ssn`, `credit-card`, `email`) |
| `timeout-ms` | `int` | `1000` | How long to wait for the agent |
| `failure-mode` | `string` | `"open"` | Request check (`action "block"`) only, when it cannot be made: `open` forwards the request, `closed` refuses it (`504` on timeout, `503` on agent failure, `block-status` when the body has no text). Not applied to the response check |

### FallbackConfig

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `fallback-upstream` | `[FallbackUpstream]` | `[]` | Ordered fallback upstreams, one `fallback-upstream "<id>" { provider ...; model-mapping { ... } }` node each. An `upstream` node, or `model-mapping` directly in `fallback`, is not read |
| `triggers` | `FallbackTriggers` | `{}` | Conditions that trigger fallback |
| `max-attempts` | `u32` | `3` | Max fallback hops for one request (each upstream in the list is tried at most once) |

#### FallbackUpstream

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `provider` | `string` | the route's `inference` `provider` | `generic`, `openai` or `anthropic`: how the tokens of this upstream's responses are read (the token rate limit's actual usage, a streamed response's token count) once the request has fallen back to it |
| `skip-if-unhealthy` | `bool` | `#false` | Passed over while none of its targets passes its health check: the request goes to the next `fallback-upstream`, and the skipped one does not count against `max-attempts` |
| `model-mapping` | `{ "<model>" "<mapped>" }` | `{}` | The model sent to this upstream; see below |

#### FallbackTriggers

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `on-health-failure` | `bool` | `#true` | Before the request is sent: every target of the primary fails its health check. Also when the upstream a request is about to go to (the primary or a fallback) has no target to select: each one fails its health check or has its circuit breaker open |
| `on-budget-exhausted` | `bool` | `#false` | Before the request is sent: the route's token budget is used up |
| `on-connection-error` | `bool` | `#true` | The connection to the upstream cannot be made (refused, connect or TLS handshake timeout or failure), or it fails (closed, read or write error or timeout) before the upstream answers |
| `on-error-codes` | `[u16]` | `[]` | The upstream answers with one of these statuses |
| `on-latency-threshold-ms` | `u64` | - | Not applied; see below |

The pre-request triggers pick the upstream before the request is sent. The
other two decide after an attempt failed: the request is then sent again, to
the next `fallback-upstream` it has not tried yet, in the order listed. The
answer the client gets comes from that upstream. `X-Fallback-Used`,
`X-Fallback-Upstream` and `X-Fallback-Reason` (`connection_error_<kind>`,
`error_code_<status>`) say so, and `zentinel_fallback_attempts_total` counts
the hop with `reason="connection_error"` or `"error_code"`.

An upstream with no target to select (every target out of rotation for its
health check, or with its circuit breaker open) is passed over when
`on-health-failure` is on: instead of the `503` the request goes to the next
`fallback-upstream`, with `X-Fallback-Reason: no_healthy_target` and
`reason="no_healthy_target"`. Nothing was sent to the upstream passed over,
so its circuit breaker is not told of it; it counts as tried. The hop is an
attempt, bounded as below (apart from the body and the method, as nothing was
sent). `on-health-failure` governs it, not `on-connection-error`, because no
connection was attempted: the upstream was out of rotation, which is what a
failing health check also means.

A failed attempt is sent to the fallback only when all of these hold:

- None of the upstream's response has reached the client. A status listed in
  `on-error-codes` is caught when the response header arrives, before it is
  forwarded; a connection that fails after the response header went out ends
  the response as before.
- The request body can be sent again: it was no larger than the retry buffer
  (64 KiB, or the route's body-size limit when the body is read before the
  upstream, as on inference routes and for a `model-mapping`). A larger body
  is not replayed, and the upstream's answer or error is the client's.
- The method may be sent again. After a connection that could not be made,
  nothing was sent, so any method is. After a connection that failed once the
  request may have been sent, a method that is not idempotent (`POST`,
  `PATCH`) is sent again only where the route's `retry-policy` sets
  `retry-non-idempotent`, as for any retry. A status in `on-error-codes` is
  the operator saying the upstream did not serve the request (a `503`, a
  `429`), so the method is not looked at.
- The request has attempts left. Each hop is an attempt that the route's
  `retry-policy` `max-attempts` counts (the first try included), and its
  `backoff` applies before it. The fallback's own `max-attempts` bounds the
  hops, and an upstream already tried is never tried again, so the chain
  ends with its last upstream.

On every hop, before the request or after a failed attempt, a
`fallback-upstream` with `skip-if-unhealthy` that has no target passing its
health check is passed over, and the upstream's `provider`, when it has one,
reads the tokens of the responses from then on. When a trigger catches a
failure and no fallback is left (each one tried or skipped, or a bound above
refuses the hop), `zentinel_fallback_exhausted_total` counts the request,
once.

The upstream the attempt failed on has the failure counted once against its
circuit breaker and balancer, as for a request that ended there (a listed
status below 500 counts as an answer). A retry after the request fell back
(a `retry-policy` retry, another address of a hostname target) stays on the
fallback upstream. A tool call of an MCP route that fronts several servers
names its own upstream and does not fall back.

`on-latency-threshold-ms` is read and not applied, and is reported as such
when the configuration is loaded (see [Accepted but not
applied](#accepted-but-not-applied)). A slow upstream does not send the
request to the fallback: the proxy has no timer for the response header
alone, and an upstream's read timeout (`timeout-secs`) also bounds every
read of the body, so it cannot stand in for one without cutting off streamed
responses such as server-sent events.

A `fallback-upstream`'s `model-mapping` maps the model the request names (the
`x-model` / `x-model-id` header, else the body's `model`) to the model sent to
that upstream: the top-level `model` of the JSON request body is rewritten,
the rest of the body forwarded byte for byte. A body with a `Content-Encoding`
is not rewritten. The mapping is reported in `X-Model-Mapping`. It applies to
every way of falling back, including after a connection error or an error
status: the body the client sent is rewritten again for the fallback.

### McpConfig

The route's `mcp` block. Method and tool policy is resolved from the JSON-RPC
request body (`method`, and `params.uri` for `resources/read`,
`resources/subscribe` and `resources/unsubscribe` or `params.name` for
`tools/call` and `prompts/get`), never from the mirrored `Mcp-Method`, `Mcp-Name` and `Mcp-Param-*` headers. A mirrored
header that is present must agree with the body, whatever protocol revision
the request claims; one that disagrees is refused.

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `require-validated-version` | `bool` | unset | Which `MCP-Protocol-Version` values are accepted; see [Protocol versions](#mcp-protocol-versions). Unset, `#true` and `#false` are three different settings |
| `validate-param-headers` | `bool` | `#true` | Check `Mcp-Param-*` headers against the tool arguments they mirror. Only a header whose suffix matches an argument name (case-insensitively) can be checked |
| `filter-tool-list` | `bool` | `#true` | Remove tools, resources and prompts a call would be refused for from `tools/list`, `resources/list` and `prompts/list` responses. Does nothing unless a tool allow or deny list is set. A caller's [grants](#mcp-grants) filter listings whatever this says |
| `on-uninspectable-body` | `string` | `"deny"` | A body that cannot be parsed: `deny` or `allow` |
| `methods` | block | - | `allow "<method>" ...` and `deny "<method>" ...`. An empty allow list means all methods; the deny list applies after it |
| `tools` | block | - | `allow "<name>" ...` and `deny "<name>" ...` for tools and resources, applied the same way |
| `upstreams` | block | - | MCP servers presented as one endpoint, one `upstream "<id>" prefix="<p>"` each, optionally with a `credentials` block (see [Upstream credentials](#mcp-credentials)) |
| `session-key` | `string` | - | Hex-encoded 32-byte key for the session token; required with more than one entry in `upstreams`. With `authorization` the token is bound to its caller; see [Session binding](#mcp-session-binding) |
| `authorization` | block | - | Make the route an OAuth protected resource; see [Authorization](#mcp-authorization) |
| `audit` | block | - | `arguments "none"` (default), `"size"` or `"hash"`: what the audit record of a call says about its arguments; see [Audit trail](#mcp-audit) |
| `grant` | block | - | What callers may use, by token scope, client or subject; repeatable; needs `authorization`. See [Grants](#mcp-grants) |
| `credentials` | block | - | `bearer-env "<VAR>"`, `bearer-file "<path>"` or `client-credentials { }`: the credential sent to the route's upstream. Not on a route with `upstreams`, whose entries carry their own. See [Upstream credentials](#mcp-credentials) |

<a id="mcp-protocol-versions"></a>
#### Protocol versions

| `require-validated-version` | Accepted `MCP-Protocol-Version` | Refused |
|---|---|---|
| unset (default) | `2026-07-28` or a later dated revision; `2025-03-26`, `2025-06-18`, `2025-11-25`; no header, which is taken as `2025-03-26` | Any other value, such as `2024-11-05`, `2026-01-01` or `latest` |
| `#true` | `2026-07-28` or a later dated revision | Any earlier revision, any other value, and no header |
| `#false` | Any value, and no header | Nothing on account of the version |

The same method and tool policy, and the same header checks, apply to every
accepted request. `2026-07-28` is the first revision that itself requires
mirrored headers to match the body; earlier revisions do not define those
headers, so a client of one sends none, and the proxy checks any that are
present. A missing header is taken as `2025-03-26` because the MCP
specification tells servers to assume that revision when the header is
absent; on the earlier revisions the `initialize` request carries no header,
since the version is negotiated in its body.

Set `#true` to accept only clients on `2026-07-28` and later. A refused request
gets `403`, or a JSON-RPC error on a route with `upstreams`.

<a id="mcp-authorization"></a>
#### Authorization

With an `authorization` block the route is an OAuth 2.1 protected resource,
as the MCP specification's Authorization section describes. Every request
must carry `Authorization: Bearer <token>`, where the token is a JWT access
token (RFC 9068) signed by one of the issuer's keys. The proxy validates the
token itself; it does not introspect tokens, register clients or act as an
authorization server.

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `resource` | `string` | **required** | The URL clients use to reach the route, such as `https://gw.example.com/mcp`. It is the `resource` of the metadata document, and a token's `aud` must contain it. `https://`, or `http://` to a loopback host; no query, fragment, user name or password. Two routes may not have the same `resource` (compared as `aud` is, below) |
| `authorization-server` | `string` | **required** | An authorization server advertised in the metadata document. Repeat the line for several; at least one |
| `issuer` | `string` | the only `authorization-server` | The `iss` every token must carry, compared exactly. Required with more than one `authorization-server` |
| `jwks-uri` | `string` | **required** | Where the issuer publishes its signing keys. `https://`, or `http://` to a loopback host |
| `algorithms` | `[string]` | `RS256` `RS384` `RS512` `PS256` `PS384` `PS512` `ES256` `ES384` `EdDSA` | Signature algorithms accepted. `none` and `HS256`/`HS384`/`HS512` are refused at load |
| `leeway-secs` | `int` | `60` | Clock skew allowed on `exp`, `nbf` and `iat`, from 0 to 300 |
| `scopes-supported` | `[string]` | - | Scopes listed as `scopes_supported` in the metadata document |
| `challenge-scope` | `string` | - | The `scope` named in the challenge to a request without a token, space-separated. When `scopes-supported` is set, each scope must be in it |
| `require-at-jwt-typ` | `bool` | `#true` | Require the token header's `typ` to be `at+jwt` or `application/at+jwt` (case-insensitive), as RFC 9068 §4 asks of a resource server. Many authorization servers send `typ` `JWT`, or none, on their access tokens; in front of one of those, set `#false`, and any `typ` is accepted |

The metadata document (RFC 9728) is served on `GET` at
`/.well-known/oauth-protected-resource` followed by the path of `resource`
(`/.well-known/oauth-protected-resource/mcp` for the example), on the host of
`resource` (any port). It holds `resource`, `authorization_servers`,
`scopes_supported` and `bearer_methods_supported: ["header"]`. It is served
at `/.well-known/oauth-protected-resource` itself only when `resource` has no
path: RFC 9728 requires the document's `resource` to be the identifier the
well-known suffix was inserted into.

A request is checked after the route's filters (a CORS preflight is answered
before the check) and before its agents, its policy and, on a route with
`upstreams`, the multiplexer. Only headers are read:

| Request | Response |
|---------|----------|
| No `Authorization`, or another scheme than `Bearer` | `401`, `WWW-Authenticate: Bearer resource_metadata="<metadata URL>", scope="<challenge-scope>"` |
| `Authorization` twice, or a bearer credential that is not one token | `400`, `WWW-Authenticate: Bearer error="invalid_request", ...` |
| A token that is not a signed JWT, uses an algorithm not accepted or not fitting its key, lacks the access token `typ` (with `require-at-jwt-typ`), names an unknown key, or whose signature, `iss`, `aud`, `exp`, `nbf` or `iat` is wrong | `401`, `WWW-Authenticate: Bearer error="invalid_token", error_description="...", resource_metadata="..."`; `error_description="token expired"` for an expired token |
| The issuer's keys have never been fetched, or not for 24 hours | `503` with `Retry-After` |

On a route with `upstreams` the responses have the same status and headers,
with a JSON-RPC error body. `aud` (a string or an array) must contain
`resource`, compared with the scheme and host lowercased, the default port
dropped and one trailing slash ignored (an `aud` with a user name, password
or fragment matches nothing); `exp` is required. A token without a
`kid` is tried against every key of its algorithm's type.

The keys are fetched when the configuration is loaded, without delaying it,
then every 300 seconds (or as the response's `Cache-Control: max-age` says,
from 60 seconds to 24 hours). A failed fetch keeps the keys already held and is
retried after 1 second, doubling to at most 60. A token naming a key the set
does not hold makes the proxy fetch again, at most once every 30 seconds. A
fetch takes at most 5 seconds, follows no redirect, and a key set larger than
64 KiB or with more than 32 keys is refused.

While the authorization server cannot be reached, the last key set fetched is
used for up to 24 hours after it was fetched; after that the route answers
`503`. A key the issuer removes in that window (a rotation, or a compromised
key withdrawn) stays valid on this proxy until a fetch succeeds or the 24
hours run out, so a token it signed is accepted until then.

The same checks apply to a configuration written in JSON or TOML
(`mcp.authorization` with the settings in snake case), when it is validated.

The client's `Authorization` header is never passed on to the upstream (on a
route with `upstreams`, neither to a proxied tool call nor to a listing the
proxy asks for itself). It is removed before the route's `policies {
request-headers }`, so a `set "Authorization"` there still reaches the
upstream, unless the route has [upstream credentials](#mcp-credentials),
which take precedence. Without `grant` entries any valid token gets the route's `methods`
and `tools` policy; with them, see [Grants](#mcp-grants). Tokens are never logged; a refusal is logged with the token's
`kid` and claimed `iss`, an accepted request at debug level with `sub`,
`client_id` (or `azp`) and `iss`.

Metrics: `zentinel_mcp_auth_decisions_total{route,outcome}`, where `outcome`
is `allowed`, `missing`, `invalid`, `expired`, `audience`, `issuer`,
`unavailable` or `insufficient_scope` (see [Grants](#mcp-grants)); `zentinel_mcp_auth_jwks_refresh_total{route,result}`, with
`result` `success` or `failure`; and `zentinel_mcp_auth_jwks_age_seconds{route}`.

```kdl
route "tools" {
    matches { path-prefix "/mcp" }
    upstream "mcp-tools"
    mcp {
        authorization {
            resource "https://gw.example.com/mcp"
            authorization-server "https://auth.example.com"
            jwks-uri "https://auth.example.com/.well-known/jwks.json"
            algorithms "RS256" "ES256"
            scopes-supported "mcp:read" "mcp:call"
            challenge-scope "mcp:read"
        }
        tools { allow "search" "fetch" }
    }
}
```

<a id="mcp-credentials"></a>
#### Upstream credentials

The client's access token is never passed on (see
[Authorization](#mcp-authorization)), so an upstream MCP server that needs a
credential of its own gets one the operator configures: on a plain route in
the `mcp` block, on a route with `upstreams` in each entry that needs one.

```kdl
route "tools" {
    matches { path-prefix "/mcp" }
    upstream "mcp-tools"
    mcp {
        authorization { /* ... */ }
        credentials { bearer-file "/run/secrets/mcp-token" }
    }
}

route "mux" {
    matches { path-prefix "/mux" }
    upstream "github-mcp"
    mcp {
        authorization { /* ... */ }
        session-key "..."
        upstreams {
            upstream "github-mcp" prefix="github" path="/mcp" {
                credentials { bearer-env "GITHUB_MCP_TOKEN" }
            }
            upstream "docs-mcp" prefix="docs"   // sent no credential
        }
    }
}
```

| Property | Type | Description |
|----------|------|-------------|
| `bearer-env` | `string` | The environment variable holding the token |
| `bearer-file` | `string` | The file holding the token. Surrounding whitespace, such as a trailing newline, is ignored |

Exactly one of the two. The value is the token alone, one run of visible
ASCII without spaces (not `Bearer ...`), and is sent as `Authorization:
Bearer <token>` on every request to that upstream: proxied requests and
tool calls, and the requests the proxy makes itself on a route with
`upstreams` (the era probe, the `initialize` handshake and its
notification, listings, forwarded notifications). It replaces any
`Authorization` the request carried, the client's or one set by the route's
`policies { request-headers }` or filters. A shadowed copy of the request
(`shadow`) is sent without it.

The credential is read when the configuration is loaded, and again on every
reload (`SIGHUP`, or a change to a configuration file), so a rotated file or
variable takes effect on the next reload. An unset variable, a file that is
missing, unreadable or empty, or a value with whitespace inside stops
startup, and rejects a reload, which keeps the running configuration and
its credentials. A file that group or others can read is used, with a
warning (`0600` or `0400` is expected). `zentinel test` does not read the
credentials.

The credential is never logged, written to the audit log, counted in a
metric or shown by the `config` builtin handler; errors and logs name only
the variable or file. The configuration holds only the variable name or
path.

A route with credentials but no `authorization` is allowed, with a warning:
every client that can reach the route then uses the upstream with the
configured credential. The client's own `Authorization` is still replaced
on such a route.

`credentials` is refused in the `mcp` block of a route with `upstreams`
(put it on each entry), and on the entry of a route with a single
`upstreams` entry, which does not multiplex and forwards to the route's own
`upstream`. JSON and TOML take `mcp.credentials` and
`mcp.upstreams[].credentials`, objects with `bearer_env`, `bearer_file` or
`client_credentials` (its settings in snake case, `scopes` a list), with the
same checks.

<a id="mcp-client-credentials"></a>
##### Tokens from an authorization server (`client-credentials`)

Instead of a static token, the proxy can get access tokens for an upstream
itself, as an OAuth 2.1 client using the `client_credentials` grant:

```kdl
upstream "github-mcp" prefix="github" path="/mcp" {
    credentials {
        client-credentials {
            token-endpoint "https://auth.example.com/oauth/token"
            client-id "zentinel-gw"
            client-secret-env "GW_CLIENT_SECRET"   // or client-secret-file "/run/secrets/gw"
            scope "mcp:call"                       // optional, repeatable
            resource "https://github-mcp.internal/mcp"
        }
    }
}
```

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `token-endpoint` | `string` | **required** | The authorization server's token endpoint. `https://`, or `http://` to a loopback host; no user name, password or fragment |
| `client-id` | `string` | **required** | The proxy's client id at the authorization server |
| `client-secret-env` | `string` | - | The environment variable holding the client secret |
| `client-secret-file` | `string` | - | The file holding the client secret; surrounding whitespace is ignored. Exactly one of the two |
| `scope` | `[string]` | - | Scopes to ask for, sent space-separated as `scope`. Repeatable, and takes several values |
| `resource` | `string` | - | The RFC 8707 resource indicator to ask a token for, normally the upstream's canonical MCP URL. Unset, none is sent: the proxy does not derive one from the upstream's target, which is an address and port rather than the URL the authorization server knows the server by. Set it when the authorization server issues audience-restricted tokens |
| `client-auth` | `string` | `"basic"` | How the proxy authenticates: `basic` (`client_secret_basic`, HTTP Basic with the id and secret form-encoded) or `post` (`client_secret_post`, both in the form body) |

The client secret is read like a static token: when the configuration is
loaded and on every reload, with the same errors for a variable that is not
set or a file that is missing or empty. No token is requested at load: the
first request that needs one asks the token endpoint
(`POST`, `application/x-www-form-urlencoded`, `grant_type=client_credentials`),
and every request that arrives meanwhile waits for that one answer instead of
asking again. The answer must be `200` with an `access_token`, a
`token_type` of `Bearer` (in any case) and, usually, `expires_in`; without
`expires_in` the token is taken to last 300 seconds, and no lifetime is
believed beyond 24 hours. The token is sent as `Authorization: Bearer
<token>` exactly where a static one would be.

A token is renewed once 80% of its lifetime has passed, and is no longer
sent in the last tenth of its lifetime (at most the last 5 seconds). A
request takes at most 5 seconds, follows no redirect, and a response larger
than 64 KiB is refused. When a request fails, the token held is still sent
while it has not expired, and the token endpoint is not asked again for 1
second, doubling to 30 seconds while it keeps failing. With no token that
can be sent, nothing is sent to the upstream: a proxied request, including a
tool call on a route with `upstreams`, is answered `503`, and a request the
gateway makes itself leaves that server out (its tools are omitted from a
listing; a tool call that first needs a session opened with it gets a
JSON-RPC error).

An upstream that answers `401` with `WWW-Authenticate: Bearer
error="invalid_token"` makes the proxy drop the token it sent, so the next
request gets a new one; at most once every 10 seconds, so an upstream that
refuses every token does not turn into a stream of token requests. A
proxied request refused this way is not sent again (the client gets `502`,
see below), and the client's next request carries the new token. A request the
gateway makes itself (the era probe, `initialize`, a listing, a
notification) is sent once more with the new token: a request refused for
its token was not processed.

Defaults, in one place: a token response without `expires_in` is taken to
last 300 seconds; a refused token is dropped at most once every 10 seconds;
after a failed token request the endpoint is not asked again for 1 second,
doubling to 30; and the first token is requested lazily, by the first request
that needs one (which waits for it), not when the configuration is loaded.

A reload that leaves a grant unchanged (the same settings and the same
client secret, for the same route and upstream) keeps the token it holds;
a changed grant, such as a rotated secret, starts without one.

The client secret and the tokens are never logged, written to the audit log,
counted in a metric or shown by the `config` builtin handler; a failed token
request is logged with the HTTP status and the OAuth `error` code, never a
response body. Metric: `zentinel_mcp_upstream_token_fetch_total{upstream,result}`,
with `upstream` the configured upstream id and `result` `success` or
`failure`.

<a id="mcp-upstream-401"></a>
##### An upstream that answers `401`

On a route with `authorization`, or when the proxy sent the upstream a
configured credential (static or `client-credentials`), the client did not
present its own credential to the upstream, so an upstream's `401` to a
proxied request (a tool call on a route with `upstreams` included) is about
the proxy, not the client. It reaches the client as `502 Bad Gateway`,
without the upstream's `WWW-Authenticate`: a `401` would tell the client its
own token is invalid, and the challenge would name the upstream's
authorization server. It is logged at `warn` with the route and upstream id
(never a token) and counted in
`zentinel_blocked_requests_total{reason="mcp_upstream_unauthorized"}`; the
audit record keeps the upstream's status (`401`). The response body is the
upstream's. On a route with neither `authorization` nor credentials, the
`401` is passed through unchanged.

<a id="mcp-session-binding"></a>
#### Session binding

On a route with `upstreams` and `authorization`, the session token the
gateway hands a client (`Mcp-Session-Id`, which holds the client's sessions
with each upstream, encrypted) is bound to the caller it was issued to: it
records a digest of the access token's `iss`, `sub` and `client_id` (or
`azp`). A session token presented with an access token of another caller is
not used: it is treated as no session at all, the servers are initialised
again for this caller, and the response carries a new token bound to it.
This is what happens with a token that does not decrypt, so a conforming
client sees nothing unusual; the caller is not refused, since its own access
token is valid. A caller therefore never reaches another caller's upstream
sessions by replaying their session token. Such a request is logged at
`warn` ("issued to a different caller").

A token issued before the route had `authorization`, or by an earlier
version without binding, is treated the same way once (its servers are
initialised again). On a route without `authorization` nothing is bound.
A route with a single upstream passes the upstream's own `Mcp-Session-Id`
through, and binding it to the caller is the upstream's to do.

<a id="mcp-audit"></a>
#### Audit trail

Every `tools/call`, `resources/read` and `prompts/get` on a route with an `mcp`
block, plain or with `upstreams`, is written to the audit log as one
`mcp_call` event, whether it was forwarded or refused. Nothing is written
without an audit log (`observability { logging { audit-log { } } }`), and
`log-mcp-calls #false` there turns these events off. The event is written when
the request ends, so it has the status the client got and the duration; a call
that was retried is one request and one event.

```json
{"timestamp":"2026-11-29T08:16:57.105889+00:00","trace_id":"fTWzEZmv58m",
 "event_type":"mcp_call","method":"POST","path":"/mux","client_ip":"10.0.0.7",
 "route_id":"tools","action":"allowed","status_code":200,
 "session_id":"adb6b657943bd00cebec859385f7c3b5","user_id":"alice",
 "mcp":{"method":"tools/call","name":"a.lookup","upstream_name":"lookup",
        "upstream":"mcp-a","target":"10.0.1.4:8080","decision":"allowed",
        "upstream_status":200,"duration_ms":12,
        "caller":{"subject":"alice","client_id":"app","issuer":"https://auth.example.com"},
        "arguments":{"size":17,"sha256":"5e0b..."}}}
```

| Field | Description |
|-------|-------------|
| `trace_id` | The request's correlation id (`X-Correlation-Id`) |
| `route_id`, `method`, `path`, `client_ip` | The HTTP request |
| `status_code` | The status the client got |
| `action` | The same as `mcp.decision` |
| `session_id` | The `Mcp-Session-Id` the client sent, as a digest: the first 128 bits of SHA-256 over a fixed label and the id, in hex. The same session has the same digest on every instance; the id cannot be read back from it. On a route with `upstreams` the id is the gateway's session token, which is never written |
| `user_id` | `mcp.caller.subject`, when there is one |
| `mcp.method` | `tools/call`, `resources/read` or `prompts/get` |
| `mcp.name` | The tool, resource URI or prompt as the client sent it |
| `mcp.upstream_name` | The same as the upstream knows it: on a route with `upstreams`, without the prefix. Absent when the name has no upstream's prefix |
| `mcp.upstream` | The upstream the call went to, or was meant for |
| `mcp.target` | The upstream target the call was sent to, as configured. Only for an `allowed` call |
| `mcp.decision` | `allowed`; `denied` by the route's `methods`, `tools` or protocol checks; `rate_limited` by a limit keyed on the tool; `agent_refused` by one of the route's agents after the call was read; `insufficient_scope` when the route allows it but the caller's [grants](#mcp-grants) do not; on a route with `upstreams`, `unroutable` (a name without an upstream's prefix, a method that route does not serve) or `upstream_unavailable` (the upstream could not be reached to open its session) |
| `mcp.reason` | Why, for a call that was not allowed |
| `mcp.upstream_status` | The status of the upstream's response, when it answered |
| `mcp.duration_ms` | From the request's arrival to its end |
| `mcp.caller` | On a route with `authorization`: the access token's `sub` (`subject`), `client_id` or `azp` (`client_id`) and `iss` (`issuer`). Never the token |
| `mcp.arguments` | Only with `audit { arguments "size" }` (`size`) or `"hash"` (`size` and `sha256`), see below |

Strings that come from the client or a token (names, the reason, the caller)
are cut to 256 bytes. Arguments and results are never written. With `arguments
"size"` the event has the size in bytes of the call's `params.arguments` as
canonical JSON (keys sorted, no whitespace; 0 for a call without arguments);
with `arguments "hash"` also the SHA-256 of that JSON, in hex, so that two
calls with the same arguments can be told apart from calls with different
ones. A digest does not hide arguments that are easy to guess: anyone with the
log can test a guess against it. A value other than `none`, `size` or `hash`,
or another setting in the block, is a configuration error, in KDL as in JSON
and TOML (`mcp.audit.arguments`); setting `size` or `hash` without an audit
log that records MCP calls is reported as a warning.

A request whose call is not known is not recorded as one, because nothing in
it says which call it was: a request refused by the route's `authorization`
(decided before the body is read), by an agent on the request headers, or by a
rate limit keyed on something other than the tool. Those have their own log
lines, metrics and audit events (`rate_limit_exceeded`, `agent_decision`).

```kdl
mcp {
    audit {
        arguments "hash"
    }
}
```

<a id="mcp-grants"></a>
#### Grants

`grant` entries narrow the route's policy per caller, by what its access
token says. Each grant matches by exactly one of:

| Selector | Matches a token whose |
|---|---|
| `scope="<scope>"` | `scope` claim contains the scope (when `scopes-supported` is set, the scope must be in it) |
| `client="<client id>"` | `client_id` is this value, or, without `client_id`, `azp` |
| `subject="<sub>"` | `sub` is this value |

and holds a `methods` and/or a `tools` block with `allow` and `deny` lists,
written like the route's own. Names are matched exactly, as the route's lists
are (on a route with `upstreams`, by the prefixed name the client sees). The
same selector may not be written twice, and a grant with no list is refused.

Grants are judged one at a time. A request is allowed when **one** grant the
caller matches allows both its method and what it names:

| The grant has | It allows |
|---|---|
| `tools { allow }` and `methods { allow }` | those methods on those tools, resources and prompts, and on requests that name none |
| `tools { allow }` only | every method on those tools, resources and prompts, and on requests that name none |
| `methods { allow }` only | those methods on requests that name no tool, resource or prompt (`tools/list`, `resources/list`, ...) |
| only `deny` lists | nothing |

Then every `deny` list of every grant the caller matches is applied: a
method or name one of them denies is refused, whatever another grant allows.
Grants are never pooled, so a caller holding two scopes cannot use one
grant's method with another grant's tool. All of this applies within the
route's own `methods` and `tools`, which still bound everything. A caller
that matches no grant gets nothing, except `initialize`, `ping`,
`server/discover` and notifications (`notifications/...`), which every
authenticated caller may send so that a client can connect and keep its
session.

A request the route's own lists refuse gets the same answer as before. One
they allow but the caller's grants do not gets `403` with

```
WWW-Authenticate: Bearer error="insufficient_scope", scope="<scopes>", resource_metadata="<metadata URL>"
```

(RFC 6750 §3.1, the MCP specification's "Scope Challenge Handling"). As that
section recommends, `scope` names the caller's own scopes that a grant on the
route names, followed by each scope whose grant, on its own, would let the
request through, so that a client asking for a new token with it keeps what
it had. When no scope would (a `deny` refuses it, or no grant allows it),
`scope` is left out. On a route
with `upstreams` the body is a JSON-RPC error. Such a refusal is counted as
`insufficient_scope` in `zentinel_mcp_auth_decisions_total` (the request
was already counted as `allowed` when its token was accepted) and in the
`decision` of `zentinel_mcp_calls_total`.

`tools/list`, `resources/list` and `prompts/list` responses show only the
entries one of the caller's grants would let it use with `tools/call`,
`resources/read` and `prompts/get`, and that no deny removes. This is done
whatever `filter-tool-list` says, which governs only the route's own `tools`
lists: listing names a caller may not use would hand it an inventory it was
not granted. As with the route's lists, a listing that cannot be rewritten
(compressed, oversized, not JSON) is refused with `502` rather than
forwarded.

```kdl
route "tools" {
    matches { path-prefix "/mcp" }
    upstream "mcp-tools"
    mcp {
        authorization {
            resource "https://gw.example.com/mcp"
            authorization-server "https://auth.example.com"
            jwks-uri "https://auth.example.com/.well-known/jwks.json"
            scopes-supported "mcp:read" "mcp:call" "ops:deploy"
        }
        tools { allow "search" "fetch" "deploy" }
        grant scope="mcp:read" { methods { allow "tools/list"; } }
        grant scope="mcp:call" { tools { allow "search" "fetch"; } }
        grant scope="ops:deploy" { tools { allow "deploy"; } }
        grant client="https://app.example.com/client.json" { tools { deny "deploy"; } }
    }
}
```

Here a token with `mcp:read` alone may list but sees no tool; `mcp:call` may
list and call `search` and `fetch`; `ops:deploy` adds `deploy`, except for
the one client, which may never call it. Had `mcp:read` been written as
`methods { allow "tools/list" "tools/call" }`, it would still not let a
caller holding `mcp:read` and `ops:deploy` call `deploy` through `mcp:read`'s
`tools/call`: `ops:deploy` alone allows that, and grants are not pooled. A call to `deploy` with only
`mcp:read mcp:call` gets `scope="mcp:read mcp:call ops:deploy"`.

The same checks apply to JSON and TOML (`mcp.grants`, a list of objects with
`scope`, `client` or `subject` and `allowed_methods`, `denied_methods`,
`allowed_tools`, `denied_tools`).

### A2aConfig

The route's `a2a` block, for an Agent2Agent agent on the v1.0 JSON-RPC
binding. The method is resolved from the JSON-RPC request body; A2A mirrors
nothing into headers. One `a2a` route fronts one agent (see
[One agent per route](#one-agent-per-route)).

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `methods` | block | - | `allow "<method>" ...` and `deny "<method>" ...`. An empty allow list means all methods; the deny list applies after it |
| `unknown-methods` | `string` | `"allow"` | A method that is not an A2A v1.0 method: `allow` or `deny` |
| `on-uninspectable-body` | `string` | `"deny"` | A body that cannot be parsed: `deny` or `allow`. `deny-uninspectable-body #true`/`#false`, the earlier spelling, is still read; writing both is an error |
| `filter-agent-card` | `bool` | `#true` | Turn off, in the agent card, the capabilities whose method the route refuses: `streaming` (`SendStreamingMessage`), `pushNotifications` (`CreateTaskPushNotificationConfig`), the extended card (`GetExtendedAgentCard`; `capabilities.extendedAgentCard`, or `supportsAuthenticatedExtendedCard` on a v0.3 card). Does nothing unless a method allow or deny list is set |
| `agent-card-url` | `string` | - | Absolute `http://` or `https://` URL the card advertises for the JSON-RPC interface: every `supportedInterfaces` (and v0.3 `additionalInterfaces`) entry with the JSON-RPC binding, and the top-level v0.3 `url` when the preferred transport is JSON-RPC. Other bindings are left as the agent published them |

A refused call gets `403` with a JSON-RPC error body carrying the request's
`id` (`-32600`, or `-32700` for a body that could not be parsed). A call over a
rate limit keyed on the method (`a2a-method`, `client-ip-and-a2a-method`) gets
the limit's status, `429` by default, with a JSON-RPC error (`-32000`) body.
A route's error page for that status, if it has one, is sent instead.

A `GET` of `/.well-known/agent-card.json` is not a JSON-RPC call and is not
judged as one. When `filter-agent-card` has something to do or
`agent-card-url` is set, the card, and the `result` of an allowed
`GetExtendedAgentCard`, are rewritten on their way to the client. A rewritten
card loses its `signatures`, which no longer verify. A card that cannot be
rewritten (compressed, an event stream, larger than 1 MiB, or not a JSON
object) is refused with `502` rather than forwarded.

Calls are counted in `zentinel_a2a_calls_total{route,method,decision}`, with
`decision` one of `allowed`, `denied`, `rate_limited`; each call is counted
once (unlike `zentinel_mcp_calls_total`, where a rate-limited call is also
counted as `allowed`). `method` is the A2A
method, or a method the route's `methods` block names; anything else is
`<other>`. Capabilities turned off in a card are counted in
`zentinel_a2a_card_capabilities_hidden_total{route}`.

```kdl
route "agent" {
    matches { path-prefix "/" }
    upstream "travel-agent"
    filters "per-method"          // a rate-limit filter with key "a2a-method"
    a2a {
        agent-card-url "https://agents.example.com/travel"
        methods {
            deny "CancelTask" "CreateTaskPushNotificationConfig"
        }
    }
}
```

#### Streaming methods

Policy and method-keyed rate limits are decided on the request, before
anything is forwarded, so they apply to `SendStreamingMessage` and
`SubscribeToTask` as to any other call: a refused or rate-limited call gets its
JSON-RPC error and no stream is opened. A limit counts the call that opens a
stream, once; a stream that was let through is not cut later by a limit. The
timeouts that apply to an open stream:

- The upstream read timeout (`timeouts { read-secs }` on the upstream,
  overridden by the route's `policies { timeout-secs }`) applies to each read,
  not to the whole response. A stream stays open as long as the agent sends
  something at least that often; an agent that stays silent for longer is cut
  off when the timeout runs out, and the client keeps the events it already
  had. For agents that go quiet while they work, set it above the longest
  pause, or have the agent send SSE comments (`: keepalive`) as a heartbeat.
- The listener's `request-timeout-secs` bounds reading the request body, not
  how long the response may stream.
- Nothing bounds a stream's total duration. The upstream `timeouts
  { request-secs }` is read but not applied.

#### Skills

There are no rate-limit keys or metric labels per skill, because an A2A v1.0
request does not name one. In the
[A2A v1.0 specification](https://a2a-protocol.org/v1.0.0/specification/),
skills are declared only in the agent card (`AgentCard.skills`, `AgentSkill`,
section 4.4.5). A `SendMessage` or
`SendStreamingMessage` request carries `tenant`, `message`, `configuration`
and `metadata` (section 3.2.1), and the `Message` carries `messageId`,
`contextId`, `taskId`, `role`, `parts`, `metadata`, `extensions` and
`referenceTaskIds` (section 4.1.4); none of them selects a skill. The agent
decides which skill handles a message, and the specification leaves
authorization by "specific skills requested" to the agent's own implementation
(section 7.5). A skill id an agent reads from free-form `metadata` is a
convention of that agent, not of A2A, so the gateway does not key on it. To
limit an agent's work, key on the method (`SendMessage`,
`SendStreamingMessage`); an agent per skill can be given its own route.

#### One agent per route

Fronting several A2A agents behind one endpoint is out of scope for now. An
A2A endpoint is one agent: it has one identity and one agent card, and a
client discovers what it can do from that card. Several agents behind one
endpoint would need the gateway to compose one card out of several (with
conflicting names, skills, capabilities and security schemes) and to own the
routing state of every task: a task id only means something to the agent that
issued it, and `GetTask`, `CancelTask` or `SubscribeToTask` name nothing else
to route by, so the gateway would have to remember which agent issued each
task. Give each agent its own route and its own card instead.

---

## Upstreams

Backend server pool configuration.

### UpstreamConfig

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `id` | `string` | **required** | Unique upstream identifier |
| `targets` | `[UpstreamTarget]` | **required** unless `discovery` is set | Backend targets |
| `discovery` | `UpstreamDiscovery` | - | Service discovery source for targets |
| `load-balancing` | `string` | `"round-robin"` | Load balancing algorithm |
| `health-check` | `HealthCheck` | - | Health check configuration |
| `circuit-breaker` | `CircuitBreakerConfig` | - | Circuit breaker settings ([CircuitBreakerConfig](#circuitbreakerconfig)), applied to each target of the upstream; an upstream without the block has the defaults. A `circuit-breaker` block in a route is not read |
| `connection-pool` | `ConnectionPoolConfig` | `{}` | Connection pool settings |
| `timeouts` | `UpstreamTimeouts` | `{}` | Timeout settings |
| `tls` | `UpstreamTlsConfig` | - | TLS configuration. `ca-cert` inside it is not applied ([details](#accepted-but-not-applied)) |
| `http-version` | `HttpVersionConfig` | `{}` | HTTP version settings |
| `h2c` | `bool` | `#false` | HTTP/2 over cleartext TCP with prior knowledge. Only without `tls`; never falls back to HTTP/1.1 |

### HttpVersionConfig

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `min-version` | `1` or `2` | `1` | Lowest HTTP version to use with the upstream |
| `max-version` | `1` or `2` | `2` | Highest HTTP version to use with the upstream |
| `h2-ping-interval` | `int` (seconds) | `0` (off) | HTTP/2 PING interval on idle connections |
| `max-h2-streams` | `int` | `100` | Concurrent streams per HTTP/2 connection |

With `tls`, HTTP/2 is negotiated with ALPN within this range. Without `tls`
there is no negotiation: the upstream is spoken to over HTTP/1.1, unless
`h2c #true` is set, which uses HTTP/2 only. A plain upstream with
`min-version 2` and no `h2c` is a configuration error, as is `h2c` together
with `tls`, `max-version 1` or `min-version 1`.

### UpstreamDiscovery

Written as `discovery "<kind>" { ... }`. Targets resolved from the source are
added to any statically configured `targets`, and re-resolved on the interval
below. Settings are checked against the named kind: a setting belonging to a
different kind is a configuration error, not an ignored key.

| Kind | Settings | Refresh |
|------|----------|---------|
| `static` | `backends` (one or more `host:port`) | never |
| `dns` | `hostname`, `port`, `refresh-interval` (`30`) | `refresh-interval` |
| `dns-srv` | `service`, `refresh-interval` (`30`) | `refresh-interval` |
| `consul` | `address`, `service`, `datacenter`, `only-passing` (`#true`), `tag`, `refresh-interval` (`30`) | `refresh-interval` |
| `kubernetes` | `namespace`, `service`, `port-name`, `kubeconfig`, `refresh-interval` (`30`) | `refresh-interval` |
| `file` | `path`, `watch-interval` (`5`) | `watch-interval` |

Intervals are in seconds and must be greater than zero.

### UpstreamTarget

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `address` | `string` | **required** | Target address (host:port) |
| `weight` | `u32` | `1` | Weight for load balancing |
| `max-requests` | `u32` | - | Max concurrent requests |
| `metadata` | `map` | `{}` | Target metadata |

### LoadBalancingAlgorithm

| Value | Description |
|-------|-------------|
| `round-robin` | Round-robin (default) |
| `weighted-round-robin` | Weighted round-robin |
| `random` | Random selection |
| `least-connections` | Least connections |
| `ip-hash` | Client IP hash |
| `least_tokens_queued` | Inference: the target with the fewest estimated tokens queued (relative to its throughput). A request's tokens are estimated from its body, queued on the target while the request is in flight, and taken off when it ends |

### HealthCheck

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `type` | `string` | `"tcp"` | Check type: `tcp`, `http`, `grpc`, `inference`, `mcp`, `a2a`. A value that is not one of these is checked over TCP, and `zentinel lint` reports it. The settings of a type are children of its `type` node, as below |
| `interval-secs` | `u64` | `10` | Check interval |
| `timeout-secs` | `u64` | `5` | Check timeout |
| `healthy-threshold` | `u32` | `2` | Successes to mark healthy |
| `unhealthy-threshold` | `u32` | `3` | Failures to mark unhealthy |

Each type reads its own settings from inside its `type` node, never from
`health-check` itself (a `path` beside `type` is ignored):

```kdl
health-check {
    type "http" {
        path "/health"
        expected-status 200
    }
    interval-secs 10
}
```

| `type` | Settings (inside the `type` node) |
|--------|-----------------------------------|
| `http` | `path` (default `/health`), `expected-status` (default `200`), `host` |
| `grpc` | `service` (default `grpc.health.v1.Health`) |
| `inference` | `endpoint` (default `/v1/models`), `expected-models`, `readiness` (read, but not used by the active check; see below) |
| `mcp` | `path` (default `/`), `expected-tools` |
| `a2a` | `path`, `expected-skills`, as below |
| `tcp` | none |

`readiness` of `type "inference"` is read when the configuration is loaded, but
the active health check does not use it: it queries `endpoint` and checks
`expected-models`, and sends no completion probe. See
[Inference Health Checks](../../proxy/docs/inference.md#inference-health-checks).

`type "a2a" { path "<path>" expected-skills "<id>" ... }` fetches the agent
card (`path` defaults to `/.well-known/agent-card.json`) and requires `200`
with a JSON object carrying a `name` and a `skills` array, and with
`expected-skills` set, a skill of each listed `id`. It sends no JSON-RPC call,
so it costs the agent no work.

### CircuitBreakerConfig

The `circuit-breaker` block of an upstream or an agent. These four are its only
keys; any other key is refused when the configuration is loaded, and each value
must be a non-zero integer.

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `failure-threshold` | `u32` | `5` | Consecutive failures that open the breaker |
| `success-threshold` | `u32` | `2` | Consecutive successes, while half-open, that close it |
| `timeout-seconds` | `u64` | `30` | How long it stays open before a trial request is let through |
| `half-open-max-requests` | `u32` | `1` | Trial requests let through while half-open, besides the request that ends the open period |

What counts as a failure is not configurable. For an upstream it is an error
from the upstream side, or a status of 500 or more; see
[Circuit Breakers](../../proxy/docs/rate-limiting.md#circuit-breakers). For an
agent it is a call that returns an error or times out. A call the agent answers
is a success, whatever decision it returns, and a call that finds no free call
slot within its timeout (`max-concurrent-calls`) is not counted at all.

### ConnectionPoolConfig

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `max-connections` | `u32` | `100` | Not applied ([details](#accepted-but-not-applied)). Connections to a target are not capped by it |
| `max-idle` | `u32` | `20` | Not applied ([details](#accepted-but-not-applied)). The idle connections kept are a fixed value for the whole proxy (256), not set per upstream |
| `idle-timeout-secs` | `u64` | `60` | Idle connection timeout |
| `max-lifetime-secs` | `u64` | - | Not applied ([details](#accepted-but-not-applied)). Connections are not closed because of their age. `max-lifetime` is the same setting |

### UpstreamTimeouts

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `connect-secs` | `u64` | `10` | Connection timeout |
| `request-secs` | `u64` | `60` | Request timeout |
| `read-secs` | `u64` | `30` | Read timeout |
| `write-secs` | `u64` | `30` | Write timeout |

---

## Filters

Reusable filter definitions.

### FilterConfig

| Property | Type | Description |
|----------|------|-------------|
| `id` | `string` | Unique filter identifier |
| `type` | `string` | Filter type |
| *...* | *varies* | Type-specific properties |

### Filter Types

#### rate-limit

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `max-rps` | `u32` | **required** | Max requests per second |
| `burst` | `u32` | `10` | Burst size |
| `key` | `string` | `"client-ip"` | Rate limit key: `client-ip`, `path`, `route`, `client-ip-and-path`, `header:<name>`, `mcp-tool`, `client-ip-and-mcp-tool`, `a2a-method`, `client-ip-and-a2a-method`. The `mcp-*` and `a2a-*` keys are read from the JSON-RPC request body of a route with an `mcp` or `a2a` block, once the body has arrived; a request naming no tool or method counts against `unknown` |
| `on-limit` | `string` | `"reject"` | Action: `reject`, `delay`, `log-only` |
| `status-code` | `u16` | `429` | Response status when limited (100 to 599) |
| `backend` | `string` | `"local"` | Storage: `local`, `redis`, `memcached` |
| `max-keys` | `usize` | `100000` | Max distinct keys tracked in memory; idle keys are evicted at the cap (see `zentinel_rate_limit_keys` / `zentinel_rate_limit_key_evictions_total` metrics) |

#### headers

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `phase` | `string` | `"request"` | Phase: `request`, `response`, `both` |
| `set` | `map` | `{}` | Headers to set |
| `add` | `map` | `{}` | Headers to add |
| `remove` | `[string]` | `[]` | Headers to remove |

#### compress

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `algorithms` | `[string]` | `["gzip"]` | `gzip`, `zstd`, in order of preference: the first one the client accepts (q > 0) is used. `br` (`brotli`) is accepted but skipped with a warning: Pingora's Brotli encoder does not finish its stream. `deflate` is rejected. Also accepted comma-separated in one string. Does not transcode a response the upstream already encoded in a coding the client accepts |
| `min-size` | `u32` | `1024` | Minimum size to compress |
| `content-types` | `[string]` | `text/html`, `text/css`, `application/json`, `application/javascript` | MIME type prefixes to compress |
| `level` | `u8` | `6` | Compression level (1-9) |

#### cors

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `allowed-origins` | `[string]` | `["*"]` | Allowed origins |
| `allowed-methods` | `[string]` | *all methods* | Allowed methods |
| `allowed-headers` | `[string]` | `[]` | Allowed headers |
| `exposed-headers` | `[string]` | `[]` | Exposed headers |
| `allow-credentials` | `bool` | `false` | Allow credentials |
| `max-age-secs` | `u64` | `86400` | Preflight cache time |

#### geo

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `database-path` | `string` | **required** | Path to GeoIP database. The file must open, and answer a few trial lookups, at startup, or Zentinel does not start (an IP2Location file shorter than the size its header records does not open); `zentinel test` and `zentinel validate` open it too. A reload whose configuration names a file that does not open is rejected. The file is read again when it changes (on a rename into its directory, and by a check every 5 seconds); replace it by renaming a complete new file over it, not by overwriting it. A changed file that does not open or fails the trial lookups is not used: the database in use stays and an error is logged |
| `database-type` | `string` | - | Database type: `maxmind`, `ip2location`. Taken from the extension of `database-path` when unset (`.mmdb` is MaxMind, `.bin` is IP2Location, in any case). Required when the extension is neither. Any other value is an error |
| `action` | `string` | `"block"` | Action: `block`, `allow`, `log-only`. Any other value is an error |
| `countries` | `[string]` | `[]` | ISO 3166-1 alpha-2 codes: two uppercase ASCII letters. KDL upper-cases what is written; JSON and TOML are not changed, so a lower-case code there is an error. Every KDL argument is read, and each may hold a comma-separated list: `countries "RU" "CN"` and `countries "RU,CN"` are the same. Must not be empty when `action` is `allow` |
| `on-failure` | `string` | `"open"` | Failure mode when a lookup fails: `open`, `closed`. Any other value is an error |
| `status-code` | `u16` | `403` | Block status code (100 to 599) |
| `cache-ttl-secs` | `u64` | `3600` | Lookup cache TTL |

#### redirect

Answers the request with an HTTP redirect (Gateway API's `RequestRedirect`); a route with this filter needs no upstream. What is not set is taken from the request and the listener that accepted it, and the request's query string is not part of the `Location`.

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `status-code` | `u16` | `302` | Redirect status (100 to 599) |
| `scheme` | `string` | - | `http` or `https`; any other string is written as given and has no well-known port. Unset: the scheme the client used, `https` when its connection to the listener is TLS, else `http`; from a peer in the listener's `trusted-proxies` (a load balancer that ends TLS), the first (leftmost) element of the `X-Forwarded-Proto` it sent, so the peer should overwrite that header rather than append to one a client sent. `X-Forwarded-Proto` from any other peer and an HTTP/2 `:scheme` are not used |
| `hostname` | `string` | - | Unset: the host of the request's authority (HTTP/2 `:authority`, else the `Host` header), without its port; an IPv6 literal keeps its brackets. `localhost` when the request has no authority, and also when it does not parse (a `Host` with a space, a `/`, two `:` or an empty host, or a port that is not 1 to 65535 in up to 5 digits) |
| `port` | `u16` | - | Unset: the well-known port of `scheme` when that is set (a scheme with none, such as `ws`, is treated as unset), else the port of the listener that accepted the connection, or with `authority-port` the port in the request's authority. Left out of the `Location` when it is the well-known port of its scheme (80 for `http`, 443 for `https`). For a request from a peer in the listener's `trusted-proxies` (a load balancer) the listener's port is not the one the client used, whether or not the peer changes the scheme, so there is no port unless `port` or `authority-port` gives one |
| `authority-port` | `bool` | `false` | Take the port from the request's authority (`Host`, or HTTP/2 `:authority`; none means the scheme's default) instead of the listener's. Use it when the proxy listens on another port than the one clients use (NAT, a published container port, a Gateway listener mapped to a container port). The port is then a value the client wrote, so a shared cache whose key leaves out the `Host` port can store one client's redirect and serve it to others. It is an error with `port`, or with a `scheme` of `http` or `https`, which decide the port. The Gateway API controller sets it for a `RequestRedirect` with neither `scheme` nor `port`, since its Gateway listeners are bound to the proxy's own ports (8080 and 8443 by default) |
| `replace-full-path` | `string` | - | The `Location` path. Wins over `replace-prefix-match` when both are set |
| `replace-prefix-match` | `string` | - | Replaces the route's matched `path-prefix` and keeps the rest of the path. Neither set: the request path |

#### agent

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `agent` | `string` | **required** | Agent ID reference |
| `phase` | `string` | `"request"` | Execution phase |
| `timeout-ms` | `u64` | - | Timeout override for every call this filter's agent gets on the route (request and response headers and bodies); can only shorten the agent's `timeout-ms` |
| `failure-mode` | `string` | - | What a failed call to the agent means on routes using the filter: `open` continues, `closed` refuses (503; on a response body, the response is aborted). Unset uses the route's `policies { failure-mode }`. Applies to every request and response path and to WebSocket frames. A request body longer than the agent's limit, or than `body-inspection { max-inspection-bytes }`, follows it too: `closed` refuses with 413, `open` skips the agent |
| `inspect-body` | `bool` | - | `#false` sends this agent no request body on routes using the filter; unset or `#true` leaves it to the agent's `events` |
| `max-body-bytes` | `u64` | - | Lowers the agent's `max-request-body-bytes` for routes using the filter; cannot raise it |

---

## Agents

External processing agent configuration.

### AgentConfig

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `id` | `string` | **required** | Unique agent identifier |
| `type` | `string` | **required** | Agent type: `waf`, `auth`, `rate-limit`, `custom` |
| `unix-socket`, `grpc` | `AgentTransport` | one is **required** | Transport, written directly in the agent block (see [AgentTransport](#agenttransport)) |
| `events` | `[string]` | **required** | Events to handle |
| `timeout-ms` | `u64` | `1000` | Call timeout (must be > 0) |
| `connect-timeout-ms` | `u64` | `5000` | Longest a new connection waits for the agent to accept it and answer the handshake (must be > 0). An agent that does not answer is not used and is reconnected in the background; its filters follow their `failure-mode` |
| `failure-mode` | `string` | - | **Deprecated, no effect** (#586). A failed call follows the agent filter's `failure-mode`, else the route's `policies { failure-mode }`, on every path including WebSocket frames. Reported by `zentinel test`; will be removed in a later release |
| `circuit-breaker` | `CircuitBreakerConfig` | - | Circuit breaker |
| `max-request-body-bytes` | `u64` | `1048576` (1 MiB) | Max request body inspected by this agent. Larger bodies follow the filter's `failure-mode`: `closed` blocks with 413, `open` skips this agent with a warning and metric |
| `max-response-body-bytes` | `u64` | `1048576` (1 MiB) | Max response body inspected by this agent (same failure-mode semantics) |
| `request-body-mode` | `string` | `"buffer"` | How the request body is sent: `buffer` (the whole body, held back until the agents have decided; one longer than `max-inspection-bytes` is not sent, see [BodyInspectionPolicy](#bodyinspectionpolicy)), `stream` (each chunk as it arrives, with `is_last` on the final one, which is empty when the body ends without data of its own, as a chunked body does), `hybrid` / `hybrid:<bytes>` (buffer up to the threshold, default 64 KiB, then stream), `inspect-first` (the whole body, up to the route's body-size limit, decided on before the upstream is contacted; request-header changes apply; #608). One body goes to all of a route's body agents in one mode; when they disagree, `inspect-first` wins over `buffer` over `hybrid` (largest threshold) over `stream` |
| `response-body-mode` | `string` | `"buffer"` | How the response body is sent ([#835](https://github.com/zentinelproxy/zentinel/issues/835)): `buffer` (the whole body, up to the largest `max-response-body-bytes` of the route's agents, withheld from the client until the agents have decided), `stream` (each chunk as it is read from the upstream, as a `ResponseBodyChunk` with `chunk_index` counting from 0 and `is_last` on the final one, which may be empty; a chunk reaches the client once the agents have decided on it, and nothing more of the body is held), `hybrid` / `hybrid:<bytes>` (the body is held back until the threshold, default 64 KiB, is reached and sent as the first chunk, then streamed). In `stream` and `hybrid` an agent can drop a chunk or replace it with data of any length (base64; the client's response carries no `Content-Length` whenever agents see the body); a replacement that is not valid base64 follows the filter's `failure-mode`. A block, redirect or challenge on a chunk replaces the response if its header has not been written yet, and otherwise aborts it: the chunks already allowed may have reached the client, the rest are not sent, and the chunked body ends without its last chunk. A failed or timed-out chunk call follows the filter's `failure-mode` (`closed`: the same as a block, with 503 / 504; `open`: the chunk goes on). Past every agent's `max-response-body-bytes` the limit rule applies once and the rest goes on without the agents. One body goes to all of a route's agents in one mode; when they disagree, `buffer` wins over `hybrid` (largest threshold) over `stream`. `inspect-first` is refused |
| `chunk-timeout-ms` | `u64` | `5000` | In `request-body-mode` or `response-body-mode` `"stream"` or `"hybrid"`, the longest one body chunk call may take (must be > 0). It can only shorten the call's `timeout-ms` (the filter's, else the agent's); a chunk call past it fails like a timed-out call, by the filter's `failure-mode` |
| `body-agent-time-ms` | `u64` | - | In `stream` or `hybrid` mode, the most time the agents may spend on one request body, summed over its chunk calls (must be > 0). Unset: no limit. Once it is spent, a `closed` filter refuses the request with 504 (counted as `agent_body_time_exceeded`) and an `open` one sends the rest of the body on without the agents. With several body agents, the smallest value applies. Time the client takes to send the body does not count |
| `max-concurrent-calls` | `u32` | `100` | Most calls to this agent at once. A call waits for a free slot within its `timeout-ms` (the filter's, else the agent's), which covers the wait and the call together; a call that gets no slot in time is not made and follows the filter's `failure-mode` (`closed`: 504) |
| `connections` | `u32` | `4` | Connections the proxy keeps open to this agent, from 1 to 64. Each connection carries many calls at once, up to 100. More connections spread the calls over more of the agent's connection handlers |

### AgentTransport

One of these is written directly in the agent block. A `transport { ... }`
block around it is not read, and the agent is refused with `requires a
transport`. `tls` takes `ca-cert`, `client-cert` and `client-key`, and only
with an `https://` address.

An `http { url "..." }` transport is refused when the configuration is
loaded: the agent protocol has no HTTP transport, so the proxy could never
connect to such an agent.

```kdl
// Unix socket
unix-socket "/var/run/agent.sock"

// gRPC
grpc {
    address "https://localhost:50051"
    tls {
        ca-cert "/etc/ssl/certs/ca.crt"
    }
}
```

### AgentEvent

| Value | Description |
|-------|-------------|
| `request-headers` | Request headers received |
| `request-body` | Request body chunks |
| `response-headers` | Response headers received |
| `response-body` | Response body chunks |
| `log` | Request complete (logging) |
| `websocket-frame` | WebSocket frame received. Frames are sent to `unix-socket` agents only: a `grpc` agent that lists it is refused when the configuration is loaded |

---

## WAF

Web Application Firewall configuration.

### WafConfig

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `engine` | `string` | **required** | Engine: `modsecurity`, `coraza`, `custom` |
| `mode` | `string` | `"prevention"` | Mode: `off`, `detection`, `prevention` |
| `audit-log` | `bool` | `true` | Enable audit logging |
| `ruleset` | `WafRuleset` | **required** | Ruleset configuration |
| `body-inspection` | `BodyInspectionPolicy` | `{}` | Body inspection policy |

### WafRuleset

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `crs-version` | `string` | **required** | CRS version (e.g., `"4.0"`) |
| `custom-rules-dir` | `string` | - | Custom rules directory |
| `paranoia-level` | `u8` | `1` | Paranoia level (1-4) |
| `anomaly-threshold` | `u32` | `5` | Anomaly score threshold |
| `exclusions` | `[RuleExclusion]` | `[]` | Rule exclusions |

### BodyInspectionPolicy

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `inspect-request-body` | `bool` | `true` | Send request bodies to the route's agents that subscribe to `request_body`. `#false` keeps them from every agent. Without a `waf` block, request bodies go to those agents too, with the defaults below except `content-types` (every content type is sent) |
| `inspect-response-body` | `bool` | `false` | Not applied ([details](#accepted-but-not-applied)). A response body goes to the agents that subscribe to the `response-body` event |
| `max-inspection-bytes` | `u64` | `1048576` | The most of a request body held for the agents in `request-body-mode "buffer"`, counted as received. A content-coded body may not decode to more than this either (`decompress`), in every mode that decodes it. A body of up to this many bytes is sent whole; a longer one is not sent to any agent, and each agent's filter `failure-mode` decides (see below). With `0`, every body that is not empty is a longer one. The response-body byte count kept for inspection is capped by it too; it is only traced, and never refuses or changes a response |
| `content-types` | `[string]` | *form/json/xml* | Content types to inspect. An entry matches as a case-insensitive prefix, and `type/subtype` also matches `type/<name>+subtype` (see [below](#which-request-bodies-are-inspected-content-types)). A request with a body and no `Content-Type` is inspected whatever the list says, unless `inspect-untyped-bodies` is `#false`. A `Content-Type` with a byte outside visible ASCII is inspected whatever the list says |
| `inspect-untyped-bodies` | `bool` | `true` | Inspect the body of a request that has no `Content-Type` (absent or blank) whatever `content-types` lists. `#false` leaves such a request to the list, where it is matched as the empty string; a `Content-Type` with a byte outside visible ASCII is not "none" and is inspected either way (see [below](#which-request-bodies-are-inspected-content-types)) |
| `decompress` | `bool` | `true` | Decode a request body in a supported `Content-Encoding` (`gzip`, `x-gzip`, `deflate`, `br`) for the agents, within `max-decompression-ratio` and `max-inspection-bytes`. With `#false`, such a body is not decoded and follows the agents' `failure-mode` (see below) |
| `max-decompression-ratio` | `f32` | `100.0` | The largest ratio of decoded to received size |

#### Request bodies longer than `max-inspection-bytes`

In `request-body-mode "buffer"` (the default) an agent is sent the whole
body, or none of it: a fragment is not the body an agent decides on. A body
longer than `max-inspection-bytes` is handled by each agent's filter
`failure-mode`, as a body over the agent's own `max-request-body-bytes` is:

- `closed` (the default, from the route's `policies { failure-mode }` when
  the filter sets none): the request is refused with 413, and no part of the
  body reaches the upstream.
- `open`: the agent is skipped, with a warning and the agent's
  `body_size_skips` metric, and is sent nothing. The request goes on with
  the whole body.

A body of exactly `max-inspection-bytes` is within the limit and is sent
whole, with `is_last` set. With `max-inspection-bytes 0`, every body that is
not empty is over the limit, so each agent's `failure-mode` decides; before,
an agent was sent nothing and the body passed. To keep bodies from the
agents, use `inspect-request-body #false` instead.

This is a change for routes whose bodies are inspected: before, an agent was
sent the first `max-inspection-bytes` bytes of a longer body, the rest was
passed on without being inspected, and the agent's `failure-mode` was never
applied to it. Only bodies that are inspected are affected: those of agents
that subscribe to `request_body` (and whose filter does not set
`inspect-body #false`), unless `inspect-request-body` is `#false`, and only
of a content type that `content-types` allows, or of none (see
[below](#which-request-bodies-are-inspected-content-types)). With a `waf`
block that is `content-types`, by default
`application/x-www-form-urlencoded`, `multipart/form-data`,
`application/json`, `application/xml` and `text/xml`; without a `waf` block
it is every content type. On such a route, by default a body over 1 MiB is
now refused with 413.

A body in a `Content-Encoding` that is decoded for the agents (see
[Content-coded request bodies](#content-coded-request-bodies)) is over the
limit as well when it decodes to more than `max-inspection-bytes`, and is
handled the same way: `closed` refuses the request with 413, and `open`
skips the agent; the upstream is sent the body as the client sent it.
`max-inspection-bytes` stops a body that is not coded in `buffer` mode only.
In the other modes such a body is held to the agent's own
`max-request-body-bytes` (1 MiB by default) alone, which applies in every
mode, so a coded body is held to `max-inspection-bytes` more strictly there
only when the agent's limit is the larger of the two:

- `buffer`: a body is over the limit when it is longer than
  `max-inspection-bytes` as received, or as decoded.
- `hybrid`, for a body held whole within its threshold: a body that is not
  coded is not stopped by `max-inspection-bytes`; a coded one is over the
  limit when it decodes to more than `max-inspection-bytes`.
- `inspect-first`: a body that is not coded is not stopped by
  `max-inspection-bytes` (it is read up to the route's body-size limit); a
  coded one is over the limit when it decodes to more than
  `max-inspection-bytes`.
- `stream`: a coded body is not decoded (see below).

Raising `max-inspection-bytes` lets such a body through.

To accept larger bodies:

- raise `max-inspection-bytes` (and the agent's `max-request-body-bytes`,
  1 MiB by default). Setting it needs a `waf` block, which brings in the
  default `content-types` allowlist: if the route's bodies are of other
  types, list them in `content-types` too. A coded body needs it to be at
  least the size of the body decoded;
- or set the filter's `failure-mode "open"`, to skip the agent for them;
- or give the agent `request-body-mode "stream"` or `"hybrid"`, which send it
  the body in chunks as it arrives instead of holding it to
  `max-inspection-bytes` (the agent's own `max-request-body-bytes` still
  applies). A body in a `Content-Encoding` cannot be decoded in chunks: with
  these modes it is refused with 415 by a `closed` agent (see
  [Content-coded request bodies](#content-coded-request-bodies));
- or keep the bodies from the agents: `inspect-body #false` on the agent's
  filter for one agent, `inspect-request-body #false` for all of them.

#### Content-coded request bodies

Every `Content-Encoding` header of a request is read, each as a
comma-separated list, without regard to case or to the spaces around a
name; `identity` stands for no coding (RFC 9110 section 8.4). A body in one
supported coding is decoded for the agents when `decompress` is on, which
it is by default, and the body is held whole: `gzip` (`x-gzip`), `deflate`
(the zlib format, or a raw deflate stream) and `br` (`brotli` is accepted
for it too).

A body that is not decoded cannot be inspected as sent, so each body
agent's filter `failure-mode` decides, as it does for a body that cannot be
decoded:

- `closed` (the default): the request is refused with 415, and no part of
  the body reaches the upstream.
- `open`: the request goes on, with a warning and the
  `zentinel_decompression_total` count with the reason `not_decoded`. The
  agent is sent none of the body, as for a body over `max-inspection-bytes`,
  and the upstream is sent the body as the client sent it.

A body is not decoded when `decompress` is `#false`, when its coding is not
one of those above (`zstd`, for one), when there are several codings
(`gzip, br`), and when the agent is sent the body in pieces: with
`request-body-mode "stream"` always, even with `decompress #true`, and with
`"hybrid"` for a body longer than the buffer threshold, which is not held
whole.

A body that cannot be decoded because its data is not valid, or because it
goes over `max-decompression-ratio`, is refused with 400 by a `closed` agent;
an `open` one is sent none of it. A body that decodes to more than
`max-inspection-bytes` is not an invalid one: it is over the inspection
limit (413 for `closed`, the agent skipped for `open`; see
[above](#request-bodies-longer-than-max-inspection-bytes)). It is counted as
`size_exceeded` in `zentinel_decompression_total` all the same. The decoding
checks the size and then the ratio after each chunk of output, and stops at
the first limit reached: a body that reaches `max-decompression-ratio`
before it reaches `max-inspection-bytes` fails to decode (400), as before.
With the defaults (`1048576` and `100.0`) that is a body of less than about
10 KB as received that decodes to more than 1 MiB. The upstream is always
sent the body as the client sent it.

What the agents get of a body that is decoded:

- The `Content-Encoding` header stays as the client sent it in the request
  headers event, and the body arrives decoded. An agent that decodes the body
  itself has to expect that; with `decompress #true` set explicitly, that is
  how it was before.
- The decoded size is what is compared with the agent's own
  `max-request-body-bytes`, so a body that is small as received can be over
  it: a `closed` agent refuses the request with 413, and an `open` one is
  skipped. The decoded body is held in memory as well, up to
  `max-inspection-bytes` for a request.
- The `encoding` label of `zentinel_decompression_total` and
  `zentinel_decompression_ratio` is `gzip`, `deflate` or `br`, where it was
  the value of the header as the client wrote it; `other` stands for any
  other coding or several (see [observability](../../common/docs/observability.md)).

This is a change for routes whose bodies are inspected (see above for
which): before, `decompress` was `#false` by default, and the agents were
sent a body in any `Content-Encoding` still compressed, without a warning.
So was a body whose header was a list or was sent as more than one header,
even with `decompress #true`. By default, a `gzip`, `deflate` or `br` body
is now decoded for the agents, and a body that is not decoded is refused
with 415 where an agent fails `closed`; that includes a coded body for an
agent with `request-body-mode "stream"`, even with `decompress #true`. There
is no setting that sends a coded body to the agents compressed. To let such
bodies through without inspecting them, set the filter's
`failure-mode "open"` (with the warning and the metric), or keep the bodies
from the agents with `inspect-body #false` on the filter or
`inspect-request-body #false`. With `decompress #false`, bodies are not
decoded, and each one in a coding follows the `failure-mode` as above,
where before it was sent to the agents compressed. Where decoding fails, an
`open` agent used to be sent the body compressed, and is now sent none of
it. A body that decodes to more than `max-inspection-bytes` was decoded up
to ten times that, with `decompress #true` set, and was refused with 400 past
it; it is now over the inspection limit, as above.

#### Which request bodies are inspected (`content-types`)

An entry of `content-types` is compared without regard to ASCII case
(RFC 9110 section 8.3.1), ignoring leading whitespace and the parameters
(`; charset=utf-8`) of the request's `Content-Type`. It matches as a prefix,
so `application/json` covers `application/json; charset=utf-8`. An entry
`type/subtype` also matches the structured-syntax media types (RFC 6839) of
the same top-level type that end in `+subtype`, `type/<name>+subtype`, with
or without parameters:

| Entry | Also matches |
|-------|--------------|
| `application/json` | `application/vnd.api+json`, `application/problem+json`, `application/merge-patch+json` |
| `application/xml` | `application/soap+xml`, `application/atom+xml` |
| `text/xml` | `text/foo+xml` |

The top-level type has to be the same as the entry's. `text/vnd.api+json` is
not covered by `application/json`, and `image/svg+xml` is not covered by
`application/xml`: such a type is often handled as something else (an image,
for `image/svg+xml`), and one that is to be inspected can be written as an
entry of its own. A list without an `application/json` entry does not cover
the `+json` types either. The rule reads an entry without its own
parameters, and a request with several `Content-Type` headers is inspected
when any one of them matches.

A request that has a body and no `Content-Type` (absent or blank) is
inspected whatever `content-types` lists, as the proxy cannot tell how the
upstream will read that body. With `inspect-untyped-bodies #false` such a
request is matched as the empty string instead, so it is inspected only if
the list has an empty entry (`""`), which matches every request. A request
without a body is matched that way too. Whether a request has a body is
Pingora's decision: for HTTP/1 from the framing (a `Content-Length` other
than 0, or a `Transfer-Encoding`), for HTTP/2 from the stream.

`Content-Type` values are compared as bytes. A byte outside visible ASCII in a
parameter (`application/json; x=\xff`) does not hide the media type, so the
entry and the `+subtype` rule still match it; and a value with such a byte that
matches no entry is inspected anyway, whatever the list and
`inspect-untyped-bodies` say, as the proxy cannot tell which media type the
upstream will read from it.

All of this is the matching of the `waf` block's `content-types`. Without a
`waf` block there is no list and every request body is inspected already, so
nothing changes.

This is a change where a `waf` block's list applies (see above for which
bodies are inspected): before, the default list did not match a body of a
structured-syntax media type such as `application/vnd.api+json`, and a body
without a `Content-Type` was matched as the empty string, so the agents
were sent neither. They are now sent both, by default. The agents see more
requests, with the load and the latency that adds. These bodies are held to
`max-inspection-bytes` and to the agents' `failure-mode`: on a route whose
agent fails `closed`, an upload with no `Content-Type` that is over the
limit, such as one sent with `curl -T`, is now refused with 413 where it
went through before, and a `Content-Encoding` is decoded or refused as
described above. To leave bodies with no `Content-Type` to the list
again, set `inspect-untyped-bodies #false`; listing the types in
`content-types` does not do it. To keep bodies from the agents
altogether, use `inspect-body #false` on the agent's filter
for one agent, or `inspect-request-body #false` for all of them.

---

## Observability

Metrics, logging, and tracing configuration.

### ObservabilityConfig

| Property | Type | Description |
|----------|------|-------------|
| `metrics` | `MetricsConfig` | Metrics configuration |
| `logging` | `LoggingConfig` | Logging configuration |
| `tracing` | `TracingConfig` | Distributed tracing |

### MetricsConfig

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `enabled` | `bool` | `true` | Enable metrics |
| `address` | `string` | `"127.0.0.1:9090"` | Metrics endpoint address (loopback only; set e.g. `"0.0.0.0:9090"` to scrape from another host) |
| `path` | `string` | `"/metrics"` | Metrics path |
| `high-cardinality` | `bool` | `false` | Include high-cardinality metrics |

### LoggingConfig

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `level` | `string` | `"info"` | Not applied ([details](#accepted-but-not-applied)). The proxy's own log takes its level from the `RUST_LOG` environment variable (`info`, or `debug` with `--verbose`) |
| `format` | `string` | `"json"` | Not applied ([details](#accepted-but-not-applied)). The proxy's own log is written as text |
| `timestamps` | `bool` | `true` | Include timestamps |
| `file` | `string` | - | Log file path |
| `access-log` | `AccessLogConfig` | - | Access log config |
| `error-log` | `ErrorLogConfig` | - | Error log config |
| `audit-log` | `AuditLogConfig` | - | Audit log config |

`level` and `format` here are not the `level` of `error-log` or the `format` of
`access-log`, which are applied.

File logs are opt-in: a log is opened only when its block is present (and not
`enabled #false`). Each file is independent. An access or error log that cannot
be opened is reported at startup, naming the log and its path, and stays off
while the other logs keep working. A configured audit log that cannot be opened
stops startup, so a deployment never runs without the audit trail it asked for.

### AccessLogConfig

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `enabled` | `bool` | `true` | Enable access logging |
| `file` | `string` | `/var/log/zentinel/access.log` | Log file path |
| `format` | `string` | `"json"` | Log format |
| `sample-rate` | `f64` | `1.0` | Sampling rate (0.0-1.0) |
| `include-trace-id` | `bool` | `true` | Include trace ID (the same setting as `fields { trace-id }`) |
| `fields` | block | every field `#true` | Which fields an entry has |

Each entry records the request's method, path and query string (when the
request has one), as the request arrived:

- `json` format: the query string is the `query` field (absent when the request
  has none). A field set to `#false` in `fields` is left out of the entry. The
  entry has no field for the HTTP version.
- `combined` format: the request line is `METHOD path?query PROTOCOL`, for
  example `GET /search?q=a HTTP/2.0`. `PROTOCOL` is `HTTP/1.0`, `HTTP/1.1` or
  `HTTP/2.0`, the version the request came in on. This format has fixed columns,
  so of `fields` it applies only `query`: with `query #false` the request line
  has no `?query`.

In the `combined` format, the request line, the referer and the user agent are
written between double quotes. Inside them, as in the nginx access log, each
`"`, each `\`, each control character (0x00-0x1F, 0x7F) and each byte of 0x80
and above of the value's UTF-8 is written as `\xHH`, in uppercase hexadecimal:
a user agent of `a"b` is logged as `a\x22b`, and a path of `/café` as
`/caf\xC3\xA9`. A value without these characters is written as it is. A
`Referer` or `User-Agent` header with a byte other than a tab or 0x20-0x7E is
not logged, in either format.

The query string is written as the client sent it, percent-encoding included
(with the escapes above in the `combined` format), and `query` is on by
default. To keep it out of the log:

```kdl
access-log {
    fields {
        query #false
    }
}
```

`fields` takes one `#true` or `#false` setting per field. A field that is not
written stays on.

| Key | `json` entry field |
|-----|--------------------|
| `timestamp` | `timestamp` |
| `trace-id` | `trace_id` |
| `method` | `method` |
| `path` | `path` |
| `query` | `query` |
| `status` | `status` |
| `latency-ms` | `duration_ms` |
| `body-bytes-sent` | `body_bytes_sent` |
| `upstream-addr` | `upstream_addr` |
| `connection-reused` | `connection_reused` |
| `rate-limit-hit` | `rate_limit_hit` |
| `geo-country` | `geo_country` |

On a route with an inference `response-cache`, every entry also has `cache`
(`hit`, `miss` or `bypass`), in the `json` format as a field and in the
`combined` format as ` cache=<value>` at the end of the line. It is not
affected by `fields`.
| `user-agent` | `user_agent` |
| `referer` | `referer` |
| `client-ip` | `client_ip` |

`fields` is a block, and each key takes its value as an argument (`query #false`).
Anything else is a config error: a `fields` without a block, a value that is not
`#true` or `#false`, a value written as a property, or a key (or `fields`
itself) written twice. A key that is not in the table is reported by
`zentinel test` as ignored. `include-trace-id` and `fields { trace-id }` set the
same field, so when both are written they must agree; different values are a
config error.

### AuditLogConfig

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `enabled` | `bool` | `true` | Enable audit logging |
| `file` | `string` | `/var/log/zentinel/audit.log` | Log file path |
| `buffer-size` | `usize` | `8192` | Bytes buffered before a write |
| `log-blocked` | `bool` | `true` | Write `blocked` events |
| `log-agent-decisions` | `bool` | `true` | Write `agent_decision` events |
| `log-waf-events` | `bool` | `true` | Write `waf_match` and `waf_block` events |
| `log-mcp-calls` | `bool` | `true` | Write an `mcp_call` event per MCP call (see [Audit trail](#mcp-audit)) |

Each event is one line of JSON.

### TracingConfig

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `backend` | `TracingBackend` | **required** | Tracing backend |
| `sampling-rate` | `f64` | `0.01` | Sampling rate |
| `service-name` | `string` | `"zentinel"` | Service name |

### TracingBackend

| Type | Properties |
|------|------------|
| `jaeger` | `endpoint` |
| `zipkin` | `endpoint` |
| `otlp` | `endpoint` |

---

## Limits

Global resource limits. These are the single-file names; a directory config also
accepts the older `-bytes` spellings (`max-header-size-bytes`, `max-body-size-bytes`),
which a single-file config ignores.

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `max-header-size` | `u64` | `8192` | Max header size |
| `max-header-count` | `u32` | `100` | Max number of headers |
| `max-body-size` | `u64` | `10485760` | Max request body size |
| `max-connections-per-client` | `u32` | unlimited | Max connections per client (not set: no limit): per IPv4 address, or per IPv6 prefix (see `client-ipv6-prefix-length` in the Server block) |

`max-header-size` and `max-header-count` apply to every request that reaches
the route's filters: proxied routes, `static` routes, and `builtin` routes
that have `filters`. A request over either is refused with 431 (Request Header
Fields Too Large).

---

## Cache

HTTP response caching configuration.

### CacheStorageConfig

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `enabled` | `bool` | `true` | Enable caching |
| `backend` | `string` | `"memory"` | Backend: `memory`, `disk`, `hybrid` |
| `max-size` | `usize` | `104857600` | Max cache size in bytes (100MB); `max-size-bytes` is accepted as well |
| `eviction-limit` | `usize` | - | Eviction trigger threshold in bytes |
| `lock-timeout` | `u64` | `10` | Cache lock timeout in seconds; `lock-timeout-secs` is accepted as well |
| `disk-path` | `string` | - | Disk cache path |
| `disk-shards` | `u32` | `16` | Number of disk shards |
| `disk-max-size` | `usize` | - | Disk tier max size (hybrid only) |

### InferenceCacheConfig

The top-level `inference-cache` block: the one in-memory store the
`response-cache` of every inference route uses (#941). Separate from the HTTP
cache above. Without the block, its default applies.

```kdl
inference-cache { max-size-bytes 67108864; }  // default 64 MiB
```

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `max-size-bytes` | `usize` | `67108864` | The most bytes the stored responses take together (each counted as its body, its two headers and 128 bytes). The least recently used are evicted to make room. `0` is an error |

A reload empties the store and applies a new `max-size-bytes`; no restart is
needed.

---

## Accepted but not applied

These settings are read from the file and then used by nothing, so they do not
change how the proxy behaves. Loading still succeeds, as it always has. Each
one is logged as a warning when the configuration is loaded, naming the setting
and where it is written; `zentinel lint` reports it; and `zentinel test
--strict` fails on it. The fix is to remove the line. They are reported
whatever value is written, including the default.

| Setting | Where | What happens instead |
|---------|-------|----------------------|
| `max-connections` | `system` | Client connections are not limited |
| `max-concurrent-streams` | `listener` | The listener's HTTP/2 stream limit is not set from it |
| `waf-enabled` | `route` | It does not change how requests are handled. A route's traffic is inspected by the agents its `filters` list |
| `cache { ... }` | inside a route's `policies` | The block is not read, so the route is not cached by it. A route's cache is the `cache` block in the route itself, beside `policies`; moving the block there turns the cache on |
| `vary-headers` | route `cache` | The response's `Vary` header decides which request headers keep entries apart |
| `ignore-query-params` | route `cache` | The query string is part of the cache key as written |
| `ca-cert` | upstream `tls` | The file is not read. The upstream's certificate is verified against the platform's trusted root certificates |
| `max-connections`, `max-idle`, `max-lifetime-secs` (`max-lifetime`) | upstream `connection-pool` | Not applied. `idle-timeout-secs` is |
| `level`, `format` | `observability { logging }` | The proxy's own log takes its level from `RUST_LOG` (`info`, or `debug` with `--verbose`) and is written as text. The `level` of `error-log` and the `format` of `access-log` are applied |
| `inspect-response-body` | `waf { body-inspection }` | A response body goes to the agents that subscribe to the `response-body` event |
| `model-header` | `inference` | It names no header that is read. The model name is read from the `x-model` or `x-model-id` request header, else from the `model` field of the request body |
| `routing { strategy, queue-depth-header }` | `inference` | No upstream is chosen by it. An upstream's strategy is its `load-balancing` setting |
| `on-latency-threshold-ms` | route `fallback { triggers }` | A slow upstream does not send the request to the fallback. `on-connection-error` catches an upstream whose connection fails or times out (`timeout-secs`), and `on-error-codes` the statuses it lists |

A setting leaves this list when the proxy starts to apply it.

Some keys are not read at all, usually because they are written in the wrong
place. In a route's `inference` and `fallback` blocks, and in the blocks inside
them (`rate-limit`, `budget`, `cost-attribution`, `guardrails`, `model-routing`,
`triggers`, `fallback-upstream`), every key or property that the parser does
not read is reported the same way, saying what the block does read. Some that
were written in these docs and examples:

| Written | What is read |
|---------|--------------|
| `upstream "x"` in `fallback` | `fallback-upstream "x" { ... }` |
| `provider="x"` on a `fallback-upstream` | a child node: `provider "x"` |
| `model-mapping` directly in `fallback` | `model-mapping` inside `fallback-upstream` |
| a `fallback` block inside `inference` | `fallback` beside `inference`, in the route |
| `mappings { mapping ... }`, `model-header` in `model-routing` | `model "<pattern>" upstream="<id>"` rules and `default-upstream` |
| `key` in `rate-limit` or `budget` | not a setting of either |
| `daily-limit`, `monthly-limit`, `alert-threshold` in `budget` | `limit` over a `period`, and `alert-thresholds` |
| `models { ... }` in `cost-attribution`, `input-cost-per-1k` | `pricing { model "<pattern>" { input-cost-per-million ...; output-cost-per-million ... } }` |
| `token-estimation` in `inference`, `detect-types` or `types` in `pii-detection` | `estimation-method` in `rate-limit`, `categories` |
