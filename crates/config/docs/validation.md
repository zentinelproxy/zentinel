# Validation & Defaults

This document describes configuration validation rules and default values.

## Validation Process

Configuration validation occurs in multiple stages:

1. **Parse-time validation**: Syntax and type checking
2. **Schema validation**: Required fields, value constraints
3. **Semantic validation**: Cross-references, logical consistency
4. **Runtime validation**: File existence, network addresses

## Schema Version Compatibility

```kdl
schema-version "1.0"
```

| Config Version | Binary Support | Behavior |
|----------------|----------------|----------|
| < min supported | Not loadable | Error |
| = current | Full support | Exact match |
| > current | Loadable | Warning (may lack features) |

Current version: `1.0`
Minimum supported: `1.0`

## Validation Rules

The type of every value is checked when the file is parsed, before the rules
below: a string where an integer is expected, a number where a string is
expected, and so on, is an error and not the setting's default. See
[Value Types](kdl-format.md#value-types).

### Server

| Property | Validation |
|----------|------------|
| `worker-threads` | `>= 0` (0 = auto-detect) |
| `max-connections` | `> 0` |
| `graceful-shutdown-timeout-secs` | `> 0` |
| `trace-id-format` | Must be `tinyflake` or `uuid` |
| `client-ipv6-prefix-length` | Must be a whole number from `1` to `128` |
| `resolvers` | One or more IP addresses as strings (IPv4 or IPv6, no port); written at most once |

### Listeners

| Property | Validation |
|----------|------------|
| `id` | Non-empty, unique |
| `address` | Valid socket address (host:port) |
| `protocol` | Must be `http`, `https`, `h2`, `h3` or `h2c`; `http` is the protocol when none is written. `https` and `h2` need a `tls` block; `http` and `h2c` must not have one |
| `tls` | Required when protocol is `https` or `h2`; an error on `http` (including no `protocol`) and `h2c`. Its certificate and key files must be loadable (see below) |
| `tls.min-version`, `tls.max-version` | `1.2`, `tls1.2`, `tlsv1.2`, `1.3`, `tls1.3` or `tlsv1.3` (any letter case); any other value is an error. `min-version` must not be above `max-version`; this holds for a listener in a namespace or a service too |
| `request-timeout-secs` | `> 0` |
| `header-timeout-secs` | `0` to `86400` (`0` = no limit) |
| `h2-idle-timeout-secs` | `0` to `86400` (`0` = no limit) |
| `proxy-protocol` | `off`, `v1`, `v2`, `required` or `optional` (any letter case); any other value, or a value that is not a string, is an error |

**At least one listener is required.**

#### TLS listeners

A listener with protocol `https` or `h2` is built at startup from its `tls`
block. If that fails -- a `cert-file` or `key-file` that does not exist or is
not PEM, an `sni` certificate that cannot be loaded, a `ca-file` that cannot be
read, TLS settings that cannot be built -- the proxy logs an error naming the
listener, its address and the file, and exits with a non-zero status. No
listener is started without it. The check runs before ACME initialization and,
with `--daemon`, before the process forks, so the failure reaches the shell
that started the proxy.

`zentinel test` builds every TLS listener the same way and reports each one
that fails, so apart from certificates that ACME has yet to issue, a
configuration that `zentinel test` accepts is one whose TLS listeners startup
can build. A relative path is read from `system { working-directory }` when it
is set (startup changes into it as well) and from the current directory
otherwise.

ACME is the exception. For an `https` or `h2` listener whose default
certificate comes from an `acme` block, `zentinel test` does not require the
certificate to exist yet, because ACME issues it while the proxy starts; the
listener's `sni` certificates and `ca-file` are still loaded.

A reload keeps the certificates it already has when the new files cannot be
loaded; only startup refuses.

### Routes

| Property | Validation |
|----------|------------|
| `id` | Non-empty, unique |
| `matches` | At least one match condition |
| `upstream` | Must reference existing upstream (unless builtin/static) |
| `filters` | All filter IDs must exist |
| `builtin-handler` | Required when `service-type` is `builtin` |
| `purge-scope` | `"namespace"` or `"all"`, and only with `builtin-handler "cache-purge"` |
| `websocket-max-frame-size` | A byte count or size (`"4MB"`), from 1 byte to 16MB |
| `inference.guardrails.prompt-injection.agent`, `inference.guardrails.pii-detection.agent` | Must reference an existing agent. When the guardrail is `enabled`, an agent served over `grpc` is an error, in every scope: guardrail events are sent to `unix-socket` agents only, so every call to a `grpc` agent would fail: the requests the guardrail checks would follow its `failure-mode`, and a `pii-detection` with `action "log"` would check no streamed response (see [Guardrail agents](../../proxy/docs/inference.md#guardrail-agents)). A guardrail that is not enabled is not checked, and an agent that only a filter uses may be `grpc` |
| `static-files.root` | Required when `service-type` is `static` |

### Upstreams

| Property | Validation |
|----------|------------|
| `id` | Non-empty, unique |
| `targets` | At least one target required, unless `discovery` is set |
| `discovery` | Known kind; settings must belong to that kind; intervals `> 0` |
| `targets[].address` | Valid host:port format |
| `targets[].weight` | `> 0` |
| `health-check.interval-secs` | `> 0` |
| `health-check.timeout-secs` | `> 0`, `< interval-secs` |

### Filters

| Property | Validation |
|----------|------------|
| `id` | Non-empty, unique |
| `type` | Valid filter type |
| `rate-limit.max-rps` | `> 0` |
| `compress.algorithms` | At least one of `gzip`, `zstd`, `br`/`brotli`; `deflate` and unknown names are errors. `br`/`brotli` loads but is skipped with a warning (Pingora's Brotli output cannot be decoded yet), so list `gzip` or `zstd` as well |
| `compress.level` | 1-9 |
| `geo.database-path` | Non-empty. The file is opened at startup, on every reload, and by `zentinel test` and `zentinel validate`, which fail (and a reload is rejected) if it cannot be, if an IP2Location file is shorter than the size its header records, or if a few trial lookups in it fail |
| `geo.database-type` | `maxmind` or `ip2location`; any other value is an error. Required when `database-path` does not end in `.mmdb` or `.bin` (in any case) |
| `geo.action` | `block`, `allow` or `log-only`; any other value is an error |
| `geo.countries` | Each entry two uppercase ASCII letters (an ISO 3166-1 alpha-2 code). KDL upper-cases what is written; JSON and TOML are not changed, so a lower-case code there is an error. Every argument and every comma-separated part is checked. Non-empty when `action` is `allow` |
| `geo.on-failure` | `open` or `closed`; any other value is an error |
| `redirect.authority-port` | A boolean. An error together with `port`, or with a `scheme` of `http` or `https`, which decide the port |
| `agent.agent` | Must reference existing agent |

### Agents

| Property | Validation |
|----------|------------|
| `id` | Non-empty, unique |
| `timeout-ms` | `> 0` |
| `connect-timeout-ms` | `> 0` when set (omit for the 5000 default) |
| `chunk-timeout-ms` | `> 0` |
| `max-request-body-bytes` | `> 0` when set (omit for the 1 MiB default) |
| `max-response-body-bytes` | `> 0` when set (omit for the 1 MiB default) |
| `unix-socket` | Parent directory must exist |
| `grpc` `address` | With a `tls` block, must start with `https://`, and its `ca-cert`, `client-cert` and `client-key` must be readable files |
| `http` | An error, in every scope and whether or not a filter uses the agent: the agent protocol has no HTTP transport, so the proxy could never connect to the agent. Use `unix-socket` or `grpc` |
| `events` | At least one event. A `grpc` agent that lists `websocket-frame` is an error, whether or not a route inspects frames: frames are sent to `unix-socket` agents only (see [WebSocket inspection](../../proxy/docs/websocket.md#agent-transports)) |

### WAF

| Property | Validation |
|----------|------------|
| `engine` | Must be `modsecurity`, `coraza`, or `custom` |
| `mode` | Must be `off`, `detection`, or `prevention` |
| `ruleset.paranoia-level` | `1-4` |
| `body-inspection.max-decompression-ratio` | `> 0` |

### Observability

| Property | Validation |
|----------|------------|
| `metrics.address` | Valid socket address |
| `tracing.sampling-rate` | `0.0-1.0` |
| `logging.level` | Valid log level |

### Limits

| Property | Validation |
|----------|------------|
| `max-header-size` | `> 0` |
| `max-header-count` | `> 0` |
| `max-body-size` | `> 0` |

## Integer Ranges

An integer is also checked against the range of the type the setting is stored
in, when the file is parsed. A value outside the range is an error, and not the
value its low bits make:

| Stored as | Range | Settings, for example |
|-----------|-------|-----------------------|
| `u8` | 0 to 255 | `paranoia-level`, `min-version`, `max-version` |
| `u16` | 0 to 65535 | `port` on a `redirect` filter |
| `u32` | 0 to 4294967295 | `max-rps`, `burst`, `weight`, `healthy-threshold`, `max-concurrent-streams`, `renew-before-days`, `memcached-ttl-secs`, `stale-while-revalidate-secs`, `stale-if-error-secs` |
| `u64` | 0 to 18446744073709551615 | most `*-secs` and `*-ms` durations (`default-ttl-secs`, `timeout-secs`, `request-timeout-secs`, `timeout-ms`), `limit` and `tokens-per-minute` of an inference budget |
| `usize` | 0 to the pointer width of the platform (18446744073709551615 on a 64-bit one) | `max-connections`, `worker-threads`, `max-header-size`, `max-size-bytes`, `buffer-size` |
| `i32` | -2147483648 to 2147483647 | `priority` on a route |

A setting that holds an HTTP status code (`status-code` on the `rate-limit`,
`geo` and `redirect` filters, `block-status` of a guardrail,
`cacheable-status-codes`, `on-error-codes` of a fallback, and `expected-status`
of an HTTP health check) takes 100 to 599. `retryable-status-codes` of a retry
policy takes the same range. A narrower range that a setting has, such as the
1 to 4 of `paranoia-level`, is checked after this one.

The error names the setting, the value that was written, the range, and where:

```
Value out of range for 'default-ttl-secs' in routes > route "api" > cache: -1 is
not between 0 and 18446744073709551615.
```

A value that fits is read as written. The range is that of the type, except for two
groups of settings, which take less:

- A setting that holds an HTTP status code takes 100 to 599, so `status-code 0`,
  `status-code 700` and `expected-status 700`, which used to load, are errors.
- `stale-while-revalidate-secs` and `stale-if-error-secs` take at most 4294967295,
  so a value from 4294967296 up, which used to load, is an error.

For every other setting, a value that was accepted and fits is still accepted,
including `0`. What `0` means is up to the setting, as before.

A duration written as a string (`cookie-ttl "1h"`, the `reload-interval` of an
`sni-certs` block, a retry policy's `backoff`, `max-backoff` and
`per-attempt-timeout`) must not be negative, and must not be too long to count in a
`u64` of seconds or milliseconds. `cookie-ttl "-1h"` used to read as `0`, and a
duration too long to count used to read as the largest value; each is an error now.

Values outside these ranges used to be accepted, and stored as their low bits:
`default-ttl-secs -1` as `18446744073709551615`, `port 70000` as `4464`, and
`status-code 70000` as `4464`. A configuration that carries one now fails to load;
write the value that was meant.

## Reference Integrity

The validator ensures all cross-references are valid:

```
Route → Upstream      ✓ Upstream must exist
Route → Filter        ✓ Filter must exist
Route → Shadow, fallback, MCP and model-routing upstreams
                      ✓ Upstream must exist
Route → Guardrail agent (enabled guardrails)
                      ✓ Agent must exist
Filter → Agent        ✓ Agent must exist
Listener → Route      ✓ Default route must exist
```

Invalid references produce clear error messages:

```
Configuration validation failed:
  Route 'api' references non-existent upstream 'backend'
```

Inside a namespace or service, these references may also be qualified
(`ns:name`, `ns:svc:name`). A qualified reference must name a resource of the
kind the field expects, defined in that scope, exported or not. An agent filter
of a namespace or service is checked like an agent filter at the top level. The
id of a resource of another kind (for example a filter, an agent or a route
named as an upstream) is reported as a reference that cannot be resolved:

```
Configuration validation failed:
  Route 'main' in namespace 'api' references upstream 'api:check' which cannot be resolved.
  Available upstreams: 'backend', 'edge', 'pool'

  Route 'main' in namespace 'api' references shadow upstream 'missing' which cannot be resolved.
  Available upstreams: 'backend', 'edge', 'pool'

  Filter 'probe' in namespace 'api' references agent 'api:backend' which cannot be resolved.
  Available agents: 'auth', 'guard', 'scanner'
```

## Default Values

### Server Defaults

| Property | Default | Rationale |
|----------|---------|-----------|
| `worker-threads` | `0` | Auto-detect CPU cores for optimal performance |
| `max-connections` | `10000` | Reasonable for most deployments |
| `graceful-shutdown-timeout-secs` | `30` | Allow in-flight requests to complete |
| `daemon` | `false` | Prefer systemd/container orchestration |
| `trace-id-format` | `tinyflake` | Compact, operator-friendly IDs |
| `auto-reload` | `false` | Explicit reload preferred in production |
| `client-ipv6-prefix-length` | `64` | The addresses of one IPv6 prefix usually belong to the same subscriber or site, so a `/64` is counted as one client |
| `resolvers` | none | Upstream targets are resolved by the system resolver, as the host itself resolves names |

### Listener Defaults

| Property | Default | Rationale |
|----------|---------|-----------|
| `request-timeout-secs` | `60` | Standard HTTP timeout |
| `keepalive-timeout-secs` | `75` | Slightly longer than typical client |
| `header-timeout-secs` | `30` | Time allowed to receive a request header |
| `h2-idle-timeout-secs` | `120` | Idle HTTP/2 connections are closed after this |
| `proxy-protocol` | `off` | A PROXY protocol header is read only where a load balancer is known to send one |
| `max-concurrent-streams` | `100` | Not applied ([details](schema.md#accepted-but-not-applied)) |

### TLS Defaults

| Property | Default | Rationale |
|----------|---------|-----------|
| `min-version` | `tls1.2` | Security baseline |
| `client-auth` | `false` | mTLS opt-in |
| `ocsp-stapling` | `true` | Better client experience |
| `session-resumption` | `true` | Performance optimization |

### Route Defaults

| Property | Default | Rationale |
|----------|---------|-----------|
| `priority` | `normal` | Standard priority |
| `service-type` | `web` | Traditional web proxy |
| `failure-mode` | `closed` | Security-first (fail-closed) |
| `waf-enabled` | `false` | Not applied ([details](schema.md#accepted-but-not-applied)) |
| `websocket` | `false` | WebSocket opt-in |

### Upstream Defaults

| Property | Default | Rationale |
|----------|---------|-----------|
| `load-balancing` | `round-robin` | Simple, fair distribution |
| `targets[].weight` | `1` | Equal weight by default |
| `connection-pool.max-connections` | `100` | Not applied ([details](schema.md#accepted-but-not-applied)) |
| `connection-pool.max-idle` | `20` | Not applied ([details](schema.md#accepted-but-not-applied)) |
| `connection-pool.idle-timeout-secs` | `60` | Reclaim idle connections |
| `timeouts.connect-secs` | `10` | Reasonable connect timeout |
| `timeouts.request-secs` | `60` | Standard request timeout |
| `timeouts.read-secs` | `30` | Balance responsiveness |
| `timeouts.write-secs` | `30` | Balance responsiveness |

### Health Check Defaults

| Property | Default | Rationale |
|----------|---------|-----------|
| `interval-secs` | `10` | Balance responsiveness vs overhead |
| `timeout-secs` | `5` | Quick failure detection |
| `healthy-threshold` | `2` | Require consistent health |
| `unhealthy-threshold` | `3` | Tolerate transient failures |

### Filter Defaults

#### rate-limit

| Property | Default | Rationale |
|----------|---------|-----------|
| `burst` | `10` | Allow small bursts |
| `key` | `client-ip` | Per-client limiting |
| `on-limit` | `reject` | Clear feedback to client |
| `status-code` | `429` | Standard rate limit status |
| `backend` | `local` | Simple single-instance |

#### compress

| Property | Default | Rationale |
|----------|---------|-----------|
| `algorithms` | `["gzip"]` | Universal client support; Brotli is not produced yet |
| `min-size` | `1024` | Don't compress tiny responses |
| `level` | `6` | Balance ratio vs CPU |

#### cors

| Property | Default | Rationale |
|----------|---------|-----------|
| `allowed-origins` | `["*"]` | Permissive default |
| `allow-credentials` | `false` | Security default |
| `max-age-secs` | `86400` | Cache preflight 24h |

#### geo

| Property | Default | Rationale |
|----------|---------|-----------|
| `action` | `block` | Blocklist mode |
| `on-failure` | `open` | Fail-open on lookup error |
| `status-code` | `403` | Standard forbidden |
| `cache-ttl-secs` | `3600` | Cache lookups 1h |

### Agent Defaults

| Property | Default | Rationale |
|----------|---------|-----------|
| `timeout-ms` | `1000` | 1 second timeout |
| `failure-mode` | `closed` | Security-first |
| `request-body-mode` | `buffer` | Simpler agent implementation |
| `chunk-timeout-ms` | `5000` | Per-chunk timeout |
| `max-concurrent-calls` | `100` | Prevent agent overload |

### WAF Defaults

| Property | Default | Rationale |
|----------|---------|-----------|
| `mode` | `prevention` | Active blocking |
| `audit-log` | `true` | Security visibility |
| `ruleset.paranoia-level` | `1` | Low false positives |
| `ruleset.anomaly-threshold` | `5` | Standard CRS threshold |
| `body-inspection.inspect-request-body` | `true` | Inspect requests |
| `body-inspection.inspect-response-body` | `false` | Not applied ([details](schema.md#accepted-but-not-applied)) |
| `body-inspection.max-inspection-bytes` | `1048576` | 1MB inspection limit |
| `body-inspection.inspect-untyped-bodies` | `true` | A body with no `Content-Type` (absent or blank) is inspected whatever `content-types` lists |

### Observability Defaults

| Property | Default | Rationale |
|----------|---------|-----------|
| `metrics.enabled` | `true` | Observability by default |
| `metrics.address` | `127.0.0.1:9090` | Standard metrics port, on loopback only |
| `metrics.path` | `/metrics` | Standard Prometheus path |
| `logging.level` | `info` | Balanced verbosity |
| `logging.format` | `json` | Structured logging |
| `tracing.sampling-rate` | `0.01` | 1% sampling |
| `access-log.sample-rate` | `1.0` | Log all requests |

### Limits Defaults

| Property | Default | Rationale |
|----------|---------|-----------|
| `max-header-size` | `8192` | 8KB header limit |
| `max-header-count` | `100` | Reasonable header count |
| `max-body-size` | `10485760` | 10MB body limit |
| `max-connections-per-client` | unlimited | Per-client limit |

### Cache Defaults

| Property | Default | Rationale |
|----------|---------|-----------|
| `enabled` | `true` | Caching when configured |
| `backend` | `memory` | Simple in-memory cache |
| `max-size-bytes` | `104857600` | 100MB cache |
| `lock-timeout-secs` | `10` | Prevent thundering herd |
| `disk-shards` | `16` | Concurrent disk access |

## Security Defaults

Zentinel follows a **security-first** design philosophy:

| Setting | Default | Security Impact |
|---------|---------|-----------------|
| `failure-mode` | `closed` | Block on failure (not fail-open) |
| `tls.min-version` | `tls1.2` | No legacy TLS |
| `agent.timeout-ms` | `1000` | Bounded agent calls |
| `limits.*` | Bounded | Prevent resource exhaustion |

## Validation Error Messages

Error messages include context for debugging:

```
Configuration validation failed:

  Route 'api' references non-existent upstream 'backend'

  Available upstreams: ["web-backend", "api-backend"]
```

```
Configuration validation failed:

  Filter 'auth' references non-existent agent 'auth-agent'

  Available agents: ["waf-agent"]
```

```
Duplicate node 'timeouts' in upstreams > upstream "backend": it is written 2 times,
but only one of them would take effect. Combine them into a single 'timeouts' node,
or remove the extra ones.
```

```
Duplicate upstream ID 'backend' found. Each upstream ID must be unique.
```

```
Wrong value type for 'max-connections-per-client' in limits: expected an integer
(without quotes), found a string.
```

```
Value out of range for 'status-code' in filters > filter "limit": 1000 is not
between 100 and 599.
```

```
Listener 'web': has a 'tls' block, but protocol "http" (the protocol when none is
written) serves plain HTTP/1.1, so the block would not be used. Add protocol
"https" to serve TLS, or remove the 'tls' block.
```

```
Invalid min-version "TLS 1.3" in the tls block of listener 'web'. Accepted values are
"1.2", "tls1.2", "tlsv1.2", "1.3", "tls1.3" and "tlsv1.3" (letter case does not
matter). Only TLS 1.2 and 1.3 are supported; TLS 1.0 and 1.1 are not supported.
```

```
Invalid TLS version range for listener 'web': min-version TLS1.3 is above max-version
TLS1.2, so no TLS version is enabled. Raise max-version or lower min-version.
```

```
KDL configuration parse error:

  Expected closing brace

  --> at line 15, column 1
   14 | upstream "backend" {
   15 |     target "127.0.0.1:3000"
      | ^ expected '}'
   16 | }
```

## Dry-Run Validation

Validate configuration without starting the proxy:

```bash
zentinel test --config zentinel.kdl
```

`zentinel validate --config zentinel.kdl` is a separate check, not a stricter
`test`: it connects to each upstream target, checks that each agent's socket
exists or its address is well formed, and checks the certificates' expiry
(`--skip-network`, `--skip-agents` and `--skip-certs` leave those out). It does
not build the TLS listeners or report ignored settings as `test` does.

Or programmatically:

```rust
let config = Config::from_file("zentinel.kdl")?;
config.validate()?;
println!("Configuration is valid");
```
