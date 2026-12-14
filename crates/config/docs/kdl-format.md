# KDL Configuration Format

Zentinel uses [KDL](https://kdl.dev/) as its primary configuration format. KDL is a document language designed for human readability while being easy to parse.

## Why KDL?

- **Human-friendly**: Clean syntax, easy to read and write
- **Diff-friendly**: Minimal syntax noise for version control
- **Type-safe**: Supports strings, numbers, booleans, and null
- **Comments**: Both line (`//`) and block (`/* */`) comments
- **No ambiguity**: Clear structure without YAML's gotchas

## Basic Syntax

### Nodes

Nodes are the basic building blocks:

```kdl
// Simple node with a value
server-name "zentinel"

// Node with multiple arguments
target "127.0.0.1" 3000

// Node with properties (named arguments)
listener address="0.0.0.0:8080" protocol="http"

// Node with children (block)
server {
    worker-threads 4
    graceful-shutdown-timeout-secs 30
}
```

### Values

```kdl
// Strings (quoted)
name "my-service"

// Numbers
port 8080
timeout 30.5
weight 1

// Booleans
enabled #true
disabled #false

// Null
optional-field #null
```

### Comments

```kdl
// Line comment

/*
 * Block comment
 * spanning multiple lines
 */

server {
    worker-threads 4  // Inline comment
}
```

## Zentinel Configuration Structure

### Top-Level Nodes

```kdl
// Schema version (required for compatibility)
schema-version "1.0"

// Server configuration
server {
    // ...
}

// Listener definitions
listeners {
    listener "name" {
        // ...
    }
}

// Route definitions
routes {
    route "name" {
        // ...
    }
}

// Upstream pool definitions
upstreams {
    upstream "name" {
        // ...
    }
}

// Filter definitions
filters {
    filter "name" {
        // ...
    }
}

// Agent definitions
agents {
    agent "name" {
        // ...
    }
}

// WAF configuration
waf {
    // ...
}

// Observability settings
observability {
    // ...
}

// Global limits
limits {
    // ...
}

// Cache configuration
cache {
    // ...
}

// Store of the inference routes' response caches
inference-cache {
    // ...
}
```

## Configuration Examples

### Server Block

```kdl
server {
    worker-threads 0          // 0 = auto-detect CPU cores
    graceful-shutdown-timeout-secs 30
    daemon #false
    pid-file "/var/run/zentinel.pid"
    user "zentinel"
    group "zentinel"
    trace-id-format "tinyflake"  // or "uuid"
    auto-reload #true
    client-ipv6-prefix-length 64  // 1-128; 128 = count each IPv6 address on its own
}
```

### Listeners Block

```kdl
listeners {
    // HTTP listener
    listener "http" {
        address "0.0.0.0:8080"
        protocol "http"
        request-timeout-secs 60
        keepalive-timeout-secs 75
        default-route "catch-all"
    }

    // HTTPS listener with TLS
    listener "https" {
        address "0.0.0.0:8443"
        protocol "https"
        request-timeout-secs 60

        tls {
            cert-file "/etc/ssl/certs/server.crt"
            key-file "/etc/ssl/private/server.key"
            min-version "tls1.2"
            client-auth #false
            ocsp-stapling #true

            // SNI certificate for an additional domain.
            sni {
                hostnames "api.example.com"
                cert-file "/etc/ssl/certs/api.crt"
                key-file "/etc/ssl/private/api.key"
            }
        }
    }

    // HTTP/2 over cleartext (h2c) with prior knowledge, for trusted internal
    // hops: no TLS, and clients that do not open with the HTTP/2 preface get
    // a 505. (`h2` is the same as `https`: HTTP/2 negotiated over TLS.)
    listener "internal-h2c" {
        address "10.0.0.1:8080"
        protocol "h2c"
    }

    // Internal listener that serves a *separate* route set: requests here are
    // matched only against the "ops" namespace's routes, never the global ones.
    listener "admin" {
        address "127.0.0.1:9000"
        protocol "http"
        namespace "ops"
    }
}
```

#### Protocol and `tls`

A listener serves TLS when its `protocol` is `https` (or `h2`), and then it needs a
`tls` block. `protocol` is `http` when it is not written, and `http` and `h2c`
serve cleartext, so a `tls` block on them would never be used. That is a load
error rather than a listener that quietly serves plain HTTP:

```
Listener 'web': has a 'tls' block, but protocol "http" (the protocol when none is
written) serves plain HTTP/1.1, so the block would not be used. Add protocol
"https" to serve TLS, or remove the 'tls' block.
```

```kdl
listener "web" {
    address "0.0.0.0:443"
    protocol "https"   // required for the tls block below
    tls {
        cert-file "/etc/ssl/certs/server.crt"
        key-file "/etc/ssl/private/server.key"
    }
}
```

#### Per-listener route sets

A listener without `namespace` serves the global top-level `routes`, together
with the routes of every namespace and service that has no listener of its own.
Set `namespace` on a listener to make it serve **only** that namespace's routes
(and those of its services without a listener) in isolation, with no fallback
to the global set — useful for exposing an admin/metrics surface on a separate,
internal port. A namespace with a listener of its own is not served on the
other listeners.

```kdl
listeners {
    // Serves the global routes (default)
    listener "public" {
        address "0.0.0.0:8080"
    }
    // Serves only the "ops" namespace's routes
    listener "admin" {
        address "127.0.0.1:9000"
        namespace "ops"
    }
}

namespace "ops" {
    routes {
        route "metrics" {
            matches { path "/metrics" }
            service-type "builtin"
            builtin-handler "metrics"
        }
    }
}
```

A request on `127.0.0.1:9000` matches only `ops` routes; a request on `:8080`
matches the global `routes` (and those of namespaces without a listener), never
the `ops` ones. The referenced namespace must exist or configuration validation
fails.

A listener declared inside a namespace (`namespace "x" { listeners { ... } }`)
or a service (`service "y" { listener { ... } }`) works the same way: it is
bound like a top-level listener, under the id `x:listener` / `x:y:listener`,
and serves only its scope's routes. One that cannot be bound -- an address
another listener already binds -- is reported by `zentinel test` and
`zentinel lint` as ignored, and its scope's routes are then served nowhere
rather than on the global listeners.

The routes served on one listener are matched together, by priority and then
specificity, as if they were one `routes` block. Inside a namespace or service,
a route's `upstream`, `filters` and agent references resolve in the scope
first, then the namespace, then other namespaces' exports, then the top level;
`ns:name` and `ns:svc:name` name a resource of that scope directly, whether or
not it is exported. The resource must be of the kind the reference expects.
These references must resolve:

- every upstream a route names: `upstream`, `shadow`, each `fallback-upstream`,
  each entry of `mcp` `upstreams`, and each upstream of `model-routing`;
- each entry of a route's `filters`, which must be a filter;
- the agent of each enabled `guardrails` entry (`prompt-injection`,
  `pii-detection`), and the `agent` of an agent filter of the namespace or
  service. A guardrail that is not enabled is not checked.

A configuration where one of them does not resolve, including a qualified name
that is the id of a resource of another kind (a filter named as an upstream, an
upstream named as an agent, a route named as either), is rejected when it is
loaded. The top-level routes are checked for the upstreams of `shadow`,
`fallback-upstream`, `mcp` and `model-routing` and for the agents of
`guardrails` too. There a reference resolves to a top-level id, to a qualified
id, or to an id a namespace exports; a top-level route's own `upstream` accepts
only a literal top-level id. Scoped routes appear in logs and metrics under
their qualified id (`api:main`, `api:users:list`).

The agent an enabled guardrail resolves to must be served over a
`unix-socket`: a `grpc` agent is rejected when the configuration is loaded,
because guardrail events are not carried by gRPC (see
[Guardrail agents](../../proxy/docs/inference.md#guardrail-agents)).

#### Builtin routes and listeners

A route is served on a listener according to the rules above, and a builtin
route is no different: a `builtin-handler` route in the top-level `routes` block
answers on **every** listener without a `namespace`, whichever listener it was
written for.

The `metrics`, `config`, `upstreams`, `cache-stats` and `cache-purge` handlers
report or change the state of the proxy, so they belong on a listener of their
own. Declare them in a namespace that has a listener bound to a loopback
address (or to an interface only your operators can reach). The embedded
default configuration is laid out this way:

```kdl
listeners {
    listener "default-http" {
        address "0.0.0.0:8080"
        protocol "http"
    }
}

routes {
    // Served on the main listener only
    route "status" {
        priority "low"
        matches { path-prefix "/" }
        service-type "builtin"
        builtin-handler "status"
    }
}

namespace "admin" {
    listeners {
        listener "http" {
            address "127.0.0.1:9090"
            protocol "http"
        }
    }

    routes {
        // Served on 127.0.0.1:9090 only
        route "metrics" {
            priority "high"
            matches { path "/metrics" }
            service-type "builtin"
            builtin-handler "metrics"
        }
    }
}
```

A `cache-purge` route purges the entries of its own namespace (or service) only,
so one in such an `admin` namespace purges nothing of the sites served
elsewhere. Give it `purge-scope "all"` to cover every namespace and the top
level:

```kdl
namespace "admin" {
    listeners {
        listener "http" {
            address "127.0.0.1:9090"
            protocol "http"
        }
    }

    routes {
        route "cache-purge" {
            matches {
                path-prefix "/"
                method "PURGE"
            }
            builtin-handler "cache-purge"
            purge-scope "all"   // default "namespace"
        }
    }
}
```

A namespace that purges only its own entries leaves `purge-scope` out. Its purge
route still belongs on a listener that clients cannot reach. Loading a
configuration logs a warning for a purge route that covers no route with a
cache, and `purge-scope` on any other route is an error. What a purge matches is
described in the [schema reference](schema.md#builtinhandler).

The request headers `X-Purge-All-Hosts` and `X-Purge-Wildcard` take only the
value `true`, in lower case. With any other value, such as `1` or `True`, the
purge is made as if the header had not been sent: for the host of the request
only, or for the URL as written.

The conditions in a `matches` block must all hold (only several `host`
conditions are alternatives), so a route that lists two `path` conditions that
cannot both hold, such as two different exact paths or two prefixes that do not
contain one another, matches no request. To answer several paths with one
route, use one `path-regex`, as the embedded default does for its health
probes: `path-regex "^/(health|healthz|ready)$"`.

### Routes Block

```kdl
routes {
    // Basic route — integer priority (higher = evaluated first)
    route "api" {
        priority 100
        matches {
            path-prefix "/api"
        }
        upstream "api-backend"
    }

    // Route with multiple match conditions. Named string aliases are also
    // accepted: "critical" (1000), "high" (100), "normal" (50), "low" (10).
    route "admin" {
        priority "high"
        matches {
            path-prefix "/admin"
            host "admin.example.com"
            method "GET" "POST"
        }
        upstream "admin-backend"
    }

    // Static file serving
    route "static" {
        matches {
            path-prefix "/static"
        }
        service-type "static"
        static-files {
            root "/var/www/static"
            index "index.html"
            cache-control "public, max-age=3600"
            compress #true
        }
    }

    // Built-in handler — gap-based numeric priority allows fine-grained
    // ordering between the named tiers (e.g. 500 sits between HIGH and CRITICAL)
    route "health" {
        priority 1000
        matches {
            path "/health"
        }
        service-type "builtin"
        builtin-handler "health"
    }

    // Inference route (LLM)
    route "llm" {
        matches {
            path-prefix "/v1/chat"
        }
        service-type "inference"
        upstream "openai-backend"
        inference {
            provider "openai"
            rate-limit {
                tokens-per-minute 100000
                burst-tokens 10000
            }
            // Answer identical requests (temperature 0) from memory
            response-cache {
                ttl-seconds 600
            }
        }
    }

    // WebSocket route whose frames are inspected by agents. No WebSocket
    // extension is negotiated on it, and a frame larger than
    // websocket-max-frame-size (default 1MB) closes the connection.
    route "chat" {
        matches {
            path-prefix "/chat"
        }
        upstream "chat-backend"
        websocket #true
        websocket-inspection #true
        websocket-max-frame-size "4MB"
        filters "ws-filter"
    }

    // Route with policies
    route "api-protected" {
        matches {
            path-prefix "/api/v2"
        }
        upstream "api-backend"
        policies {
            timeout-secs 30
            max-body-size "10MB"
            failure-mode "closed"
            request-headers {
                set {
                    "X-Forwarded-Proto" "https"
                }
                remove "X-Debug"
            }
        }
        filters "auth" "rate-limit"
    }
}
```

### Upstreams Block

```kdl
upstreams {
    // Simple upstream
    upstream "backend" {
        target "127.0.0.1:3000"
    }

    // Multiple targets with load balancing
    upstream "api-cluster" {
        target "10.0.0.1:8080" weight=3
        target "10.0.0.2:8080" weight=2
        target "10.0.0.3:8080" weight=1

        load-balancing "weighted-round-robin"

        health-check {
            type "http" {
                path "/health"
            }
            interval-secs 10
            timeout-secs 5
            healthy-threshold 2
            unhealthy-threshold 3
        }

        connection-pool {
            idle-timeout-secs 60
        }

        timeouts {
            connect-secs 10
            request-secs 60
            read-secs 30
            write-secs 30
        }
    }

    // Upstream with TLS
    upstream "secure-backend" {
        target "api.internal:443"

        tls {
            sni "api.internal"
            insecure-skip-verify #false
        }

        http-version {
            min-version 2
            max-version 2
        }
    }

    // HTTP/2 over cleartext (h2c) with prior knowledge: no TLS, no
    // negotiation, no fallback to HTTP/1.1
    upstream "internal-h2" {
        target "10.0.0.5:8080"
        h2c #true
    }
}
```

#### Target syntax

Targets accept several equivalent forms — use whichever reads best. The
shorthand (`target "host:port"`) is recommended:

```kdl
upstream "backend" {
    // Shorthand: address as the first argument (recommended)
    target "127.0.0.1:8081"
    target "127.0.0.1:8082" weight=2

    // Block form: address (and weight) as child nodes
    target { address "127.0.0.1:8083"; weight 3 }

    // Property form
    target address="127.0.0.1:8084" weight=4

    // Optional `targets { ... }` wrapper around any of the above
    targets {
        target "127.0.0.1:8085"
    }
}

// Single-target shorthand on the upstream itself
upstream "single" {
    address "127.0.0.1:8086"
}
```

All forms are accepted identically whether the config is a single file or
split across multiple files.

### Filters Block

```kdl
filters {
    // Rate limiting filter
    filter "rate-limit" {
        type "rate-limit"
        max-rps 100
        burst 20
        key "client-ip"
        on-limit "reject"
        status-code 429
    }

    // Headers filter
    filter "security-headers" {
        type "headers"
        phase "response"
        set {
            "X-Frame-Options" "DENY"
            "X-Content-Type-Options" "nosniff"
            "Strict-Transport-Security" "max-age=31536000"
        }
    }

    // Compression filter
    filter "compress" {
        type "compress"
        algorithms "gzip" "zstd"
        min-size 1024
        level 6
    }

    // CORS filter
    filter "cors" {
        type "cors"
        allowed-origins "https://example.com"
        allowed-methods "GET" "POST" "PUT" "DELETE"
        allow-credentials #true
        max-age-secs 86400
    }

    // GeoIP filter
    filter "geo-block" {
        type "geo"
        database-path "/etc/zentinel/GeoLite2-Country.mmdb"
        action "block"
        countries "RU" "CN" "KP"
        on-failure "open"
    }

    // Agent filter
    filter "auth" {
        type "agent"
        agent "auth-agent"
        timeout-ms 100
        failure-mode "closed"
    }

    // Redirect filter: scheme, hostname and port that are not set are taken
    // from the request and the listener (see the schema reference)
    filter "to-https" {
        type "redirect"
        status-code 301
        scheme "https"
    }

    // Redirect where clients reach the proxy on another port than it listens
    // on (a published container port, a load balancer): keep the port the
    // client wrote
    filter "keep-port" {
        type "redirect"
        status-code 301
        authority-port #true
    }
}
```

### Agents Block

```kdl
agents {
    // Unix socket agent
    agent "waf-agent" {
        type "waf"
        unix-socket "/var/run/waf-agent.sock"
        events "request-headers" "request-body"
        timeout-ms 50
        max-request-body-bytes 1048576
    }

    // gRPC agent over TLS. Every TLS option is applied or the configuration is
    // rejected: an https:// address proves the agent's certificate against
    // ca-cert, and client-cert/client-key add mTLS.
    agent "auth-agent" {
        type "auth"
        grpc {
            address "https://localhost:50051"
            tls {
                ca-cert "/etc/ssl/certs/ca.crt"
            }
        }
        events "request-headers"
        timeout-ms 100
        circuit-breaker {
            failure-threshold 5
            timeout-seconds 30
        }
    }
}
```

### WAF Block

```kdl
waf {
    engine "coraza"
    mode "prevention"  // or "detection", "off"
    audit-log #true

    ruleset {
        crs-version "4.0"
        paranoia-level 1
        anomaly-threshold 5
        custom-rules-dir "/etc/zentinel/waf-rules"

        exclusions {
            exclusion {
                rule-ids "920170" "920180"
                scope "path" "/api/upload"
            }
        }
    }

    body-inspection {
        inspect-request-body #true
        max-inspection-bytes 1048576
        content-types "application/json" "application/x-www-form-urlencoded" "multipart/form-data"
        decompress #true
        max-decompression-ratio 100.0
        inspect-untyped-bodies #true
    }
}
```

`body-inspection { content-types }` is an allowlist of media types, matched
without regard to ASCII case (RFC 9110 section 8.3.1): `APPLICATION/JSON` matches
`application/json`, and leading whitespace and parameters (`; charset=utf-8`) on
the request's value are ignored. An entry matches as a prefix, and an entry
`type/subtype` also matches the structured-syntax types (RFC 6839) of the same
top-level type with that suffix, `type/<name>+subtype`: `application/json`
covers `application/vnd.api+json` and `application/problem+json`,
`application/xml` covers `application/soap+xml`, and `text/xml` covers
`text/foo+xml`. A request that carries several `Content-Type` headers is
inspected when **any** of them matches. A request that has a body but no
`Content-Type` (none, or only blank ones) is inspected whatever the list says,
unless `inspect-untyped-bodies` is `#false`. A request with neither is
inspected only when the list has an empty entry (`content-types "" "application/json"`);
an empty list inspects every body. Values are compared as bytes, so a byte
outside visible ASCII in a parameter (`application/json; x=\xff`) does not hide
the media type, and a `Content-Type` with such a byte that matches no entry is
inspected anyway, whatever `inspect-untyped-bodies` says.

### Observability Block

The metrics server binds `127.0.0.1:9090` unless `address` says otherwise. The
example below sets `0.0.0.0:9090`, which every network interface of the host
can reach; use it when the scraper runs on another host or in another
container.

```kdl
observability {
    metrics {
        enabled #true
        address "0.0.0.0:9090"
        path "/metrics"
        high-cardinality #false
    }

    logging {
        timestamps #true

        access-log {
            enabled #true
            file "/var/log/zentinel/access.log"
            format "json"
            sample-rate 1.0
            include-trace-id #true
        }

        error-log {
            enabled #true
            file "/var/log/zentinel/error.log"
            level "warn"
        }

        audit-log {
            enabled #true
            file "/var/log/zentinel/audit.log"
            log-blocked #true
            log-waf-events #true
            log-mcp-calls #true
        }
    }

    tracing {
        backend {
            otlp {
                endpoint "http://jaeger:4317"
            }
        }
        sampling-rate 0.01
        service-name "zentinel"
    }
}
```

### Limits Block

```kdl
limits {
    max-header-size 8192
    max-header-count 100
    max-body-size 10485760  // 10MB
    max-connections-per-client 100
}
```

### Cache Block

```kdl
cache {
    enabled #true
    backend "memory"  // or "disk", "hybrid"
    max-size-bytes 104857600  // 100MB
    lock-timeout-secs 10

    // For disk backend
    disk-path "/var/cache/zentinel"
    disk-shards 16
}
```

#### Inference Response Cache

The `response-cache` of an inference route is not the HTTP cache: it answers
a request identical to an earlier one (same route, path, model, tenant and
JSON body) with the stored response. All inference routes share one
in-memory store, sized by the top-level `inference-cache` block:

```kdl
inference-cache {
    max-size-bytes 67108864  // 64 MiB, the default
}
```

See [InferenceCacheConfig](schema.md#inferencecacheconfig) and
[Response caching](../../proxy/docs/inference.md#response-caching).

#### Per-Route Cache Configuration

Cache is configured per route by a `cache` block written in the route itself,
beside `policies`. A `cache` block inside `policies` is not read (see
[Accepted but not applied](schema.md#accepted-but-not-applied)).

```kdl
route "api" {
    matches {
        path-prefix "/api"
    }
    upstream "api-backend"
    // The request headers that keep entries apart are the ones the response's
    // own `Vary` header names; there is no setting for them
    cache {
        enabled #true
        default-ttl-secs 300
        stale-while-revalidate-secs 60

        // Largest response to store, by its Content-Length (default 10485760)
        max-size-bytes 1048576

        // Exclude specific file extensions from caching
        exclude-extensions "php" "html" "asp"

        // Exclude paths using glob patterns (*, **, ?)
        exclude-paths "/wp-admin/**" "/login" "/api/auth/**"
    }
}
```

The `exclude-extensions` and `exclude-paths` options are useful when a broad route pattern (e.g., `path-prefix "/"`) should cache most content but skip certain dynamic paths or file types.

A reload applies a route's `cache` block (see [RouteCacheConfig](schema.md#routecacheconfig)). The top-level `cache` block, which sets the storage, needs a restart.

#### What the Response Cache Stores

The response cache is shared by every client of a route, so it follows the shared-cache rules of [RFC 9111](https://www.rfc-editor.org/rfc/rfc9111) sections 3.5 and 4.1. In addition to those rules, Zentinel does not store a response with `Set-Cookie`. All of this applies on top of the route's `cacheable-methods` and `cacheable-status-codes` and the response's own `Cache-Control`: a response is not stored if any of its `Cache-Control` lines has `no-store`, `no-cache` or `private` as a directive, or has one of those words anywhere in it (`community="private"`):

| Request or response | Stored? |
|---------------------|---------|
| Response to a request with `Authorization` | Only if the response's `Cache-Control` has `public`, `s-maxage` or `must-revalidate` |
| Response with `Set-Cookie` | No |
| Response with `Vary: *` | No |
| Response with any other `Vary` | Yes, once per value of the request headers it names. It answers only requests with the same values |

`Authorization` is judged as the client sent it, even if an agent removes it before the request goes upstream.

Each `Vary` variant is a separate entry, bounded by the cache's size and eviction limits like any other. Header values are compared as sent, after joining repeated lines with `, `: `Accept-Encoding: gzip, br` and `Accept-Encoding: br, gzip` are different variants. A request without a named header shares a variant only with requests that send it empty.

To have a response to a request with `Authorization` stored, the upstream returns `Cache-Control: public` (or `s-maxage`). To have a response that sets a cookie stored, it must not send `Set-Cookie` on that response. A request with a `Cookie` header is cached like any other: if the response depends on the cookie, the upstream returns `Vary: Cookie`, or the route excludes the path with `exclude-paths`. To avoid per-value entries on a path, the upstream can stop sending `Vary` on it, but only if the response does not depend on that header.

A response stays fresh for the `s-maxage` of its `Cache-Control`, or for its `max-age` when it has no `s-maxage`, or for `default-ttl-secs` when it has neither of them in a form that can be read. `s-maxage` is used whether it is shorter or longer than `max-age`, and whichever comes first: `Cache-Control: max-age=60, s-maxage=3600` is fresh for 3600 seconds. A directive whose value is not a number (`s-maxage=soon`, `s-maxage=-1`, `s-maxage=1.5`, `s-maxage=5s`, or `s-maxage` with no value) is ignored, as if it were not there: an `s-maxage` that cannot be read leaves the lifetime to `max-age`. A repeated directive is read at its first occurrence that is a number. The number may be in quotes (`s-maxage="0"`). Directive names are read without regard to case (`S-MaxAge` is `s-maxage`), and all `Cache-Control` lines of the response are read as one list, a line with a byte outside visible ASCII included. A comma inside a quoted string does not end a directive. A lifetime longer than 2147483648 seconds (2^31, about 68 years), including a `max-age` that is a number too large for 64 bits, is applied as 2147483648 seconds. That is the value [RFC 9111](https://www.rfc-editor.org/rfc/rfc9111) section 1.2.2 allows for a delta-seconds value a cache cannot represent; Zentinel uses it as the limit for every lifetime. A `default-ttl-secs` above it is logged at startup and at every reload (`default-ttl-secs is longer than the cache applies`), with the value applied.

Entries that an earlier version wrote to a `disk` or `hybrid` cache are still served until they expire. To stop that, stop Zentinel and empty `disk-path`.

Responses refused under these rules are counted in `zentinel_cache_not_stored_total{route, reason}`, as are responses left out for their size (`reason="too_large"`; see [Largest Response a Route Stores](#largest-response-a-route-stores)). See [Observability](../../common/docs/observability.md).

#### Largest Response a Route Stores

A route's `max-size-bytes` is the largest response it stores. It is `10485760` (10 MiB) when the `cache` block does not set it. Zentinel compares it with the `Content-Length` of the response when it reaches the cache:

| Response | Stored? |
|----------|---------|
| `Content-Length` larger than `max-size-bytes` | No. It is sent to the client, and its key is remembered: later requests for it go to the upstream as the client sent them |
| `Content-Length` equal to or smaller than `max-size-bytes` | Yes, if the other rules allow it |
| No `Content-Length`, such as a chunked response or one the route's `compress` filter compresses | Yes, if the other rules allow it. The body is not counted against `max-size-bytes` |

The check is on the length the response declares, so a response that has no `Content-Length` is stored whatever its length. The `compress` filter runs before the cache and removes the `Content-Length` of a response it compresses, so that response is stored, compressed, whatever its original length; on a miss, a client that does not ask for compression gets an uncompressed response, which is checked against the limit, but on a hit it can be served the compressed copy another client caused to be stored, since both requests have the same key. To keep long responses of that kind out of the cache, exclude their paths with `exclude-paths` or `exclude-extensions`.

With the cache on, Zentinel sends `HEAD`, `Range` and conditional requests to the upstream as plain `GET`s, so that the response can be stored. When it refuses a response for its length, it remembers the key with the `max-size-bytes` in force. While the route's `max-size-bytes` is not above that value, a request for the key skips the cache: it is not looked up, and it goes to the upstream as the client sent it, with its method, `Range` and `If-None-Match` or `If-Modified-Since`, so the upstream answers a `HEAD`, a `206` or a `304` itself and sends no more than that. An upstream that does not support these answers as it would to the client directly, for example with a `200` and the whole body to a `Range` request. Such a request is counted in `zentinel_cache_too_large_predicted_total{route}`, not as `too_large`, is logged at `debug` as `Skipping the cache`, and has `detail=too-large` in its `Cache-Status` member when `status-header` is on (`fwd=miss` instead if its response is then stored, as below).

- The memory is one table for the process, of at most 16384 keys; the least recently used is dropped first. It has no setting, and a restart empties it.
- A reload that raises `max-size-bytes` above the value a key was refused under makes the key cacheable at once: the next request is fetched as a plain `GET`, and if its response fits, it is stored and the key is dropped. A reload that lowers `max-size-bytes`, or leaves it, drops nothing.
- A request that skips the cache still reads its response, and the key is dropped when the response is within the limit. A `200` to a `GET` is judged like a response that did not skip the cache: by its `Content-Length`, and one without is within the limit. It is stored, and its `Cache-Status` has `fwd=miss`, though the request was counted as skipping the cache. Any other response is not stored by this request, and the next `GET` is: a `206` is judged by the complete length in its `Content-Range`, also on a route whose `cacheable-status-codes` has `200` and not `206`; any other response, such as the `200` to a `HEAD` or a `404`, by its `Content-Length`. A `304`, a `206` that gives no complete length (`*`, or a `multipart/byteranges` body), a response without a usable `Content-Length`, and any other response with a status the route does not cache, such as a `503`, leave the key remembered.
- Only a refusal for the length is remembered. A response refused for another reason, such as `no-store`, is looked up again by the next request. A response over the limit that has a `Vary` field is not remembered either: all its variants share one key, and remembering a long one would stop a short one that is stored from being served. Requests for it are fetched as plain `GET`s.
- A response stored before a reload that lowered `max-size-bytes` below its length is not remembered as long as it does not change: once it is stale, each request revalidates it, the upstream answers with a `304`, and the stored copy is served. Each is counted as `too_large`, since the refreshed copy is not stored.

`max-size-bytes 0` refuses every response that declares a non-empty `Content-Length`; one without a `Content-Length` is still stored. To turn the cache off, use `enabled #false`.

`max-size-bytes` limits one response. It is not the size of the cache: the `max-size` of the top-level `cache` block is, for all routes together. A reload applies a new `max-size-bytes` to the responses stored after it; a response stored before the reload is not removed.

A response left out for its size is counted in `zentinel_cache_not_stored_total{route, reason="too_large"}`, and logged at `debug` as `Response is longer than the route's max-size-bytes, not caching`, with `route_id`, `content_length` and `max_size_bytes`. The length is checked after the other rules, so a long response that one of the shared-cache rules leaves out first, such as one with `Set-Cookie`, is counted under that rule's reason instead. Each request is counted once: the response that is refused as `too_large`, and every request that then skips the cache for its key in `zentinel_cache_too_large_predicted_total`.

A route that serves static files answers from its own file server and does not use the response cache, so `max-size-bytes` has no effect on it.

## Property Naming

KDL properties use `kebab-case`:

```kdl
// Correct
worker-threads 4
request-timeout-secs 60
websocket-inspection #true

// Incorrect (will not parse correctly)
workerThreads 4
request_timeout_secs 60
websocketInspection #true
```

## Lists and Arrays

Arrays are specified with brackets:

```kdl
// Array of strings
methods "GET" "POST" "PUT"

// Array in a match condition
matches {
    method "GET" "POST"
    path-prefix "/api"
}

// Array of numbers
ports 8080 8081 8082
```

## Value Types

A setting takes a value of one type: a string in quotes, an integer, a number,
or `#true` / `#false`. A value of another type is a load error, at startup and on
reload, instead of being read as if the setting were absent. The error names the
setting, what it takes, the type that was written, and where it is. It does not
repeat the value:

```
Wrong value type for 'max-connections-per-client' in limits: expected an integer
(without quotes), found a string.
```

```kdl
limits {
    // Integer: no quotes
    max-connections-per-client 100

    // Error: a string where an integer is expected
    // max-connections-per-client "100"
}

tls {
    // String: in quotes
    min-version "1.3"

    // Error: a number where a string is expected
    // min-version 1.3

    // Boolean: #true or #false, no quotes
    client-auth #true
}
```

The same holds for each value of a list (`domains`, `cacheable-methods`,
`filters`, `allow` and `deny`, ...), for a property such as `weight=2`, and for the
value of a header in `set`, `add` and `rename`. A setting that is written with no
value at all is an error too, and so is one written as `name=value` where it takes
an argument (`failure-mode mode="closed"`, which has to be `failure-mode "closed"`),
and an entry written as `name=value` in a list. Omit the node to get the default.
`#null` is the one way to write "no value": the setting keeps its default.
`tls-insecure` alone, with no value, means `#true`.

A few settings take more than one type, and each of the forms below is accepted:

| Setting | Accepted values |
|---------|-----------------|
| `policies { max-body-size }` | an integer number of bytes, or a size string such as `"10MB"` |
| `shadow { percentage }` | a number, or a numeric string such as `"50"` |
| `load-balancing "sticky" { cookie-ttl }` | an integer number of seconds, or a duration string such as `"1h"`, `"30m"` or `"3600"` |
| `health-check { type "http" { expected-status } }` | an integer status code, or a string such as `"204"` |
| `waf { body-inspection { max-decompression-ratio } }` | an integer or a number with a fraction |
| `priority` on a route | an integer, or one of `"low"`, `"normal"`, `"high"`, `"critical"`; any other value is reported by `zentinel lint` and the route has normal priority |

To fix a configuration that now fails, write the value with the type the error
names: add the quotes around a string, or remove them from an integer or a
boolean.

An integer has to fit the setting too: `default-ttl-secs -1` and `port 70000` are
errors, where they used to be stored as `18446744073709551615` and `4464`. See
[Integer Ranges](validation.md#integer-ranges).

## One Node, One Value

A block reads each of its settings once, so a node that is written twice in the
same block is a load error rather than a choice between the two. The error names
the node and where it is:

```
Duplicate node 'filters' in routes > route "api": it is written 2 times, but only
one of them would take effect. Combine them into a single 'filters' node, or
remove the extra ones.
```

```kdl
route "api" {
    // One node lists every filter
    filters "auth" "rate-limit"

    // Error: 'filters' is written twice in this route
    // filters "auth"
    // filters "rate-limit"
}
```

The same holds for a block (`matches`, `policies`, `timeouts`, `tls`, ...), for a
header named twice inside `set`, `add` or `rename` (header names are compared
without regard to case, so `X-A` and `x-a` are the same header), and for a
`route`, `listener`, `upstream`, `filter` or `agent` whose id is already taken.

To fix a configuration that now fails, merge the copies into one node, or remove
the one that was not in effect. Which copy was in effect depended on the block:
the first for most settings, the last for blocks that are read by walking their
children (an agent's settings, `logging`, a namespace's blocks) and for ids and
header names. Check the behavior you rely on before choosing which to keep.

Inside a `namespace` or a `service`, `limits`, `listeners`, `upstreams`, `routes`,
`agents` and `filters` are each one block, so a second `routes` block there is an
error too. At the top level, `routes` blocks add up.

Nodes that make a list by repeating are the exception, and each repetition adds
to the list: `route`, `listener`, `upstream`, `filter` and `agent` (each with its
own id), `target`, the conditions inside `matches`, an agent's `events`, a
listener's `trusted-proxies`, and the `routes`, `upstreams`, `listeners`,
`filters` and `agents` blocks at the top level.

The top-level `system`, `limits`, `observability`, `rate-limits`, `cache`,
`inference-cache` and `waf` blocks may also be written again, in another file or in an environment
override; the later one replaces the earlier one.

## Multi-Line Strings

For long values, use a multi-line raw string. The `#` prefix means the contents
are taken literally, so embedded quotes need no escaping, and the indentation of
the closing delimiter is stripped from every line:

```kdl
custom-error-page #"""
    <!DOCTYPE html>
    <html>
    <body>
    <h1>Error</h1>
    </body>
    </html>
    """#
```

## Including Other Files

While KDL itself doesn't have includes, Zentinel's multi-file loader supports directory-based configuration:

```
config/
├── main.kdl
├── routes/
│   └── *.kdl
└── upstreams/
    └── *.kdl
```
