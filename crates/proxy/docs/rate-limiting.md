# Rate Limiting & Circuit Breakers

Request rate limiting and failure isolation mechanisms.

## Rate Limiting Overview

Zentinel provides multiple rate limiting backends:

| Backend | Use Case | Consistency | Performance |
|---------|----------|-------------|-------------|
| Local | Single instance | Per-instance | Fastest |
| Redis | Multi-instance | Strong | Fast |
| Memcached | Multi-instance | Eventual | Fast |

## Local Rate Limiting

In-memory token bucket rate limiting using Pingora's `pingora-limits` crate.

### Configuration

```kdl
routes {
    route "api" {
        matches {
            path-prefix "/api"
        }
        upstream "backend"

        policies {
            rate-limit {
                requests-per-second 100
                burst 20
                key "client-ip"
                on-limit "reject"
                status-code 429
            }
        }
    }
}
```

### Key-Map Bounds

Per-key limiter state is bounded by `max-keys` (default `100000`) on
rate-limit filters. When a new key arrives at the cap, idle keys (not seen
for 10s — stale for 1-second windows) are swept first; if all keys are
active, the longest-idle entries are evicted down to 90% of the cap with a
warning log and an eviction counter. The current key count is exported as
`zentinel_rate_limit_keys{scope}`.

```kdl
filters {
    filter "api-limit" {
        type "rate-limit"
        max-rps 100
        max-keys 50000
    }
}
```

### Rate Limit Keys

| Key Type | Description | Example |
|----------|-------------|---------|
| `client-ip` | Client IP address (default) | `192.168.1.100` |
| `header` | Specific header value | `X-API-Key: abc123` |
| `path` | Request path | `/api/v1/users` |
| `route` | Route ID | `api` |
| `composite` | Multiple keys combined | `ip:header:path` |
| `mcp-tool` | MCP tool or resource named in the request body (filter `rate-limit` only) | `search_docs` |
| `client-ip-and-mcp-tool` | Client IP and that tool | `192.168.1.100:search_docs` |
| `a2a-method` | A2A method named in the request body (filter `rate-limit` only) | `SendMessage` |
| `client-ip-and-a2a-method` | Client IP and that method | `192.168.1.100:SendMessage` |

The `mcp-*` and `a2a-*` keys are read from the JSON-RPC body on a route with
an `mcp` or `a2a` block, after the body has arrived and the route's policy
has allowed the call; never from a header. A request that names no tool or
method counts against one shared `unknown` bucket. A refused A2A call is
answered with a JSON-RPC error body. The A2A streaming methods
(`SendStreamingMessage`, `SubscribeToTask`) are counted once, when the stream
is opened; an open stream is not cut by a limit.

There is no key for an A2A skill: an A2A v1.0 request does not name the skill
it wants (skills appear only in the agent card, and the agent picks one), so
there is nothing in the request to key on. See the `a2a` block in the config
schema.

```kdl
policies {
    rate-limit {
        // Rate limit by API key. The header name is part of the key string.
        key "header:X-API-Key"
    }
}

policies {
    rate-limit {
        // Rate limit by client IP and path together
        key "client-ip-and-path"
    }
}
```

#### IPv6 clients

The addresses of one IPv6 prefix usually belong to the same subscriber or
site, so the prefix is counted as one client. A key that contains the client's
address (`client-ip`, `client-ip-and-path`, `client-ip-and-mcp-tool`,
`client-ip-and-a2a-method`) uses the
address truncated to its first `client-ipv6-prefix-length` bits (the `system`
block; default `64`), so the addresses of one `/64` share one bucket. IPv4
addresses, and IPv4-mapped IPv6 addresses, are keyed as the full IPv4 address.
Where unrelated hosts share one `/64` (a LAN, a hosting provider's subnet), use
`128`, or raise the limit.

```kdl
system {
    // Key each IPv6 address on its own instead of by its /64.
    client-ipv6-prefix-length 128
}
```

The same prefix is used by `max-connections-per-client` and by the token rate
limit and token budget of inference routes, so every per-client limit agrees on
who a client is. Logs keep the client's own address; the `key` field of a rate limit log
line is the truncated one. The value is read at startup: a reload that
changes it warns that a restart is needed, and keeps the running value.
Proxies that share a Redis or Memcached backend should use the same value, as
the keys they write to it contain the truncated address.

### Algorithm

Token bucket with 1-second sliding window:

```
┌────────────────────────────────────────────────────────┐
│                   Token Bucket                          │
├────────────────────────────────────────────────────────┤
│                                                         │
│   Capacity: 100 tokens (requests-per-second)           │
│   Burst: 20 tokens (additional capacity)               │
│                                                         │
│   ┌─────────────────────────────────┐                  │
│   │ ●●●●●●●●●●●●●●●●●●●●●●●●●●●●●● │ ← Tokens          │
│   │ ●●●●●●●●●●●●●●●●●●●●●●●●●●●●●● │                   │
│   │ ●●●●●●●●●●●●●●●●●●●●●●●●●●●●●● │                   │
│   │ ●●●●●●●●●●                     │ ← Available: 80   │
│   └─────────────────────────────────┘                  │
│                                                         │
│   Request arrives:                                      │
│   - If tokens available → Allow, consume 1 token       │
│   - If no tokens → Reject with 429                     │
│                                                         │
│   Refill rate: 100 tokens/second                       │
│                                                         │
└────────────────────────────────────────────────────────┘
```

### Response Headers

When rate limited:

```http
HTTP/1.1 429 Too Many Requests
Retry-After: 1
X-RateLimit-Limit: 100
X-RateLimit-Remaining: 0
X-RateLimit-Reset: 1705123456
Content-Type: application/json

{
  "error": "rate_limited",
  "message": "Too many requests",
  "retry_after": 1
}
```

## Distributed Rate Limiting (Redis)

Redis-backed sliding window rate limiting for multi-instance deployments.

### Prerequisites

Enable the feature:

```toml
[features]
distributed-rate-limit = ["redis", "deadpool-redis"]
```

### Configuration

```kdl
rate-limit-backend {
    type "redis"
    address "redis://localhost:6379"
    pool-size 10
    connection-timeout-ms 1000
}

routes {
    route "api" {
        policies {
            rate-limit {
                requests-per-second 100
                burst 20
                backend "distributed"
            }
        }
    }
}
```

### Algorithm

Sliding window log using Redis sorted sets:

```
┌────────────────────────────────────────────────────────┐
│              Redis Sliding Window                       │
├────────────────────────────────────────────────────────┤
│                                                         │
│   Key: "ratelimit:api:192.168.1.100"                   │
│   Type: Sorted Set                                      │
│                                                         │
│   ┌─────────────────────────────────────────────────┐  │
│   │  Timestamp (score)  │  Request ID (member)      │  │
│   ├─────────────────────┼───────────────────────────┤  │
│   │  1705123456.001     │  req_abc123               │  │
│   │  1705123456.015     │  req_def456               │  │
│   │  1705123456.032     │  req_ghi789               │  │
│   │  ...                │  ...                      │  │
│   └─────────────────────┴───────────────────────────┘  │
│                                                         │
│   On request:                                           │
│   1. ZREMRANGEBYSCORE - Remove entries > 1 sec old     │
│   2. ZCARD - Count remaining entries                   │
│   3. If count < limit → ZADD timestamp, return ALLOW   │
│   4. If count >= limit → return REJECT                 │
│                                                         │
│   All in single MULTI/EXEC transaction                 │
│                                                         │
└────────────────────────────────────────────────────────┘
```

### Fallback

On Redis error, falls back to local rate limiting:

```rust
match redis_limiter.check(key, max_rps).await {
    Ok(result) => result,
    Err(e) => {
        log::warn!("Redis rate limit failed, using local: {}", e);
        local_limiter.check(key, max_rps)
    }
}
```

## Distributed Rate Limiting (Memcached)

Memcached-backed fixed window rate limiting.

### Prerequisites

Enable the feature:

```toml
[features]
distributed-rate-limit-memcached = ["memcached-rs"]
```

### Configuration

```kdl
rate-limit-backend {
    type "memcached"
    addresses "memcached1:11211" "memcached2:11211"
    pool-size 10
}
```

### Algorithm

Fixed window counter:

```
┌────────────────────────────────────────────────────────┐
│              Memcached Fixed Window                     │
├────────────────────────────────────────────────────────┤
│                                                         │
│   Key: "ratelimit:api:192.168.1.100:1705123456"        │
│   Value: Counter (integer)                              │
│   TTL: 1 second                                         │
│                                                         │
│   On request:                                           │
│   1. INCR key                                           │
│   2. If key not exists → SET key 1 with TTL            │
│   3. If count <= limit → ALLOW                         │
│   4. If count > limit → REJECT                         │
│                                                         │
│   Window resets every second (key expires)             │
│                                                         │
└────────────────────────────────────────────────────────┘
```

## Rate Limits in Namespaces and Services

There is no separate scoped rate limiter and no `scopes` block. A `rate-limit`
filter or route `policies { rate-limit }` written inside a namespace or service
is an ordinary limiter: when the configuration is lowered (`Config::lower_scopes`,
#548), the route and filter are keyed by their qualified ids (`ns:route`,
`ns:svc:filter`), so two namespaces that both define a filter `rl` count
separately, and a limit hit in one does not affect the other.

```kdl
namespace "api" {
    filters {
        filter "rl" { type "rate-limit"; max-rps 100; burst 200; key "client-ip"; }
    }
    routes {
        route "main" {
            matches { path-prefix "/api/"; }
            upstream "backend"
            filters "rl"          // the namespace's own `rl`: limiter key "api:rl"
        }
    }
}
```

`limits { max-requests-per-second-* }` is not a setting (at any level);
`zentinel lint` reports it as ignored.

## Circuit Breakers

Failure isolation to prevent cascade failures.

### States

```
┌────────────────────────────────────────────────────────┐
│                 Circuit Breaker FSM                     │
├────────────────────────────────────────────────────────┤
│                                                         │
│      ┌──────────────────────────────────────────┐      │
│      │                                          │      │
│      ▼                                          │      │
│  ┌────────┐                              ┌────────┐   │
│  │ CLOSED │─── failures >= threshold ───▶│  OPEN  │   │
│  │        │                              │        │   │
│  │ Normal │                              │ Reject │   │
│  │ traffic│                              │  all   │   │
│  └────────┘                              └────────┘   │
│      ▲                                       │        │
│      │                                       │        │
│      │                              timeout  │        │
│      │                                       ▼        │
│      │                               ┌────────────┐   │
│      │                               │ HALF-OPEN  │   │
│      │                               │            │   │
│      │                               │   Test     │   │
│      │                               │  traffic   │   │
│      │                               └────────────┘   │
│      │                                       │        │
│      │                          ┌────────────┴───┐    │
│      │                          │                │    │
│      │                       success          failure │
│      │                      threshold           │     │
│      │                          │               │     │
│      └──────────────────────────┘               │     │
│                                                 │     │
│                          Back to OPEN ◀─────────┘     │
│                                                       │
└───────────────────────────────────────────────────────┘
```

### Configuration

```kdl
upstreams {
    upstream "backend" {
        target "10.0.0.1:8080"
        target "10.0.0.2:8080"

        circuit-breaker {
            // Consecutive failures to open circuit
            failure-threshold 5

            // Consecutive successes to close circuit
            success-threshold 2

            // Time in open state before half-open
            timeout-seconds 30

            // Trial requests let through while half-open
            half-open-max-requests 1
        }
    }
}
```

These four are the only keys of a `circuit-breaker` block; any other key is
refused when the configuration is loaded (`Got unknown key ...`). The values
above are the defaults, and an upstream without the block has them. Each target
of the upstream has its own breaker.

What counts as a failure is fixed, not configurable. A request counts against
its target's breaker when it ends with an error from the upstream side (its
connection, a timeout, a read or write error) or when the upstream answers
with a status of 500 or more. Any other answer (a status below 500, which
includes 429) counts as a success. A request that ends for a reason of its own
(the client went away, an agent refused the request or blocked the response,
or an error raised by the proxy rather than the upstream) counts as neither.

### Per-Scope Circuit Breakers

There is no `scopes` block. A breaker takes its settings from the
`circuit-breaker` block of its upstream, and an upstream defined in a namespace
or service is its own upstream, under its qualified id (`production:backend`).
Two namespaces that both define an upstream `backend` therefore have separate
breakers, each with its own settings:

```kdl
namespace "production" {
    upstreams {
        upstream "backend" {
            target "10.0.0.1:8080"

            circuit-breaker {
                failure-threshold 10
                timeout-seconds 60
            }
        }
    }
}

namespace "staging" {
    upstreams {
        upstream "backend" {
            target "10.1.0.1:8080"

            circuit-breaker {
                failure-threshold 3
                timeout-seconds 10
            }
        }
    }
}
```

### Response When Open

```http
HTTP/1.1 503 Service Unavailable
Retry-After: 30
Content-Type: application/json

{
  "error": "circuit_open",
  "message": "Service temporarily unavailable",
  "upstream": "backend",
  "retry_after": 30
}
```

## Metrics

### Rate Limiting Metrics

```
# Request counts
zentinel_rate_limit_allowed_total{route="api", key="client-ip"} 100000
zentinel_rate_limit_limited_total{route="api", key="client-ip"} 500

# Key-map bounds (scope is the route ID, or "global")
zentinel_rate_limit_keys{scope="api"} 1532
zentinel_rate_limit_key_evictions_total{scope="api"} 0

# Current state
zentinel_rate_limit_current_requests{route="api"} 75

# Backend health (for distributed)
zentinel_rate_limit_backend_errors_total{backend="redis"} 5
zentinel_rate_limit_backend_latency_ms{backend="redis", quantile="0.99"} 2.5
```

### Circuit Breaker Metrics

```
# State of each target's breaker (0=closed, 1=open, 2=half-open)
zentinel_circuit_breaker_state{upstream="backend", target="10.0.0.1:8080"} 0

# Attempts at the upstream, and the ones that failed, which is what each
# target's breaker counts. `reason` is, for example, connect_refused,
# read_timeout or status_5xx
zentinel_upstream_attempts_total{upstream="backend", route="api"} 1200
zentinel_upstream_failures_total{upstream="backend", route="api", reason="status_5xx"} 7
```

Each of the three is also recorded with `namespace` and `service` labels, as
`zentinel_scoped_circuit_breaker_state`, `zentinel_scoped_upstream_attempts_total`
and `zentinel_scoped_upstream_failures_total`. There is no counter of
transitions: a breaker that opened shows as `1` in `zentinel_circuit_breaker_state`.

## Best Practices

### 1. Layer Rate Limits

Apply rate limits at multiple levels:

```kdl
// Global rate limit
limits {
    max-requests-per-second 10000
}

// Per-namespace: a rate-limit filter defined in the namespace
namespace "production" {
    filters {
        filter "ns-limit" { type "rate-limit"; max-rps 5000; }
    }
}

// Per-route
routes {
    route "expensive-api" {
        policies {
            rate-limit {
                requests-per-second 100
            }
        }
    }
}
```

### 2. Use Appropriate Keys

Choose rate limit keys based on use case:

```kdl
// Public API - limit by client IP
route "public-api" {
    policies {
        rate-limit {
            key "client-ip"
        }
    }
}

// Authenticated API - limit by API key
route "authenticated-api" {
    policies {
        rate-limit {
            key "header" "Authorization"
        }
    }
}

// Premium tier - higher limits
route "premium-api" {
    policies {
        rate-limit {
            key "header" "X-API-Tier"
            // Different limits based on tier value
        }
    }
}
```

### 3. Set Reasonable Bursts

Allow some burst capacity for legitimate traffic spikes:

```kdl
policies {
    rate-limit {
        requests-per-second 100
        burst 20  // 20% burst capacity
    }
}
```

### 4. Configure Circuit Breakers Conservatively

Avoid false positives with appropriate thresholds:

```kdl
circuit-breaker {
    // Require multiple failures before opening
    failure-threshold 5

    // Give service time to recover
    timeout-seconds 30

    // Require multiple successes before closing
    success-threshold 2
}
```

Failures are counted as described under [Circuit Breakers](#circuit-breakers): a
status of 500 or more and an error from the upstream count, and nothing else
does. There is no setting to leave a status out, so 429 (below 500) never
counts and a 500 always does.

### 5. Monitor and Alert

Set up alerts on rate limiting and circuit breaker events:

```yaml
# Example Prometheus alerting rules
groups:
  - name: rate_limiting
    rules:
      - alert: HighRateLimitRejections
        expr: rate(zentinel_rate_limit_limited_total[5m]) > 100
        for: 5m
        annotations:
          summary: "High rate limit rejections"

      - alert: CircuitBreakerOpen
        expr: zentinel_circuit_breaker_state == 1
        for: 1m
        annotations:
          summary: "Circuit breaker open"
```

## Comparison with Other Proxies

| Feature | Zentinel | Nginx | Envoy | HAProxy |
|---------|----------|-------|-------|---------|
| Local rate limit | Yes | Yes | Yes | Yes |
| Distributed (Redis) | Yes | No | Yes | No |
| Token bucket | Yes | Yes | Yes | Yes |
| Sliding window | Yes | No | Yes | No |
| Scoped limits | Yes | No | Partial | No |
| Circuit breaker | Yes | No | Yes | No |
| Per-agent isolation | Yes | N/A | No | N/A |
