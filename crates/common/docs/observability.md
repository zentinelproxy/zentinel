# Observability

Prometheus metrics, structured logging, and tracing infrastructure.

## Initialization

### Tracing Setup

Initialize structured logging and tracing:

```rust
use zentinel_common::init_tracing;

fn main() {
    // Initialize with environment-based configuration
    init_tracing();

    tracing::info!("Zentinel starting");
}
```

**Environment Variables:**

| Variable | Values | Default | Description |
|----------|--------|---------|-------------|
| `ZENTINEL_LOG_FORMAT` | `json`, `pretty` | Text | Log output format |
| `RUST_LOG` | Log filter | `info` | Log level filter |

**Format Examples:**

```bash
# JSON format (production)
ZENTINEL_LOG_FORMAT=json ./zentinel

# Pretty format (development)
ZENTINEL_LOG_FORMAT=pretty ./zentinel

# Custom log levels
RUST_LOG=zentinel=debug,tower=warn ./zentinel
```

## RequestMetrics

Comprehensive Prometheus metrics collector.

### Setup

```rust
use zentinel_common::RequestMetrics;

// Create and register metrics
let metrics = RequestMetrics::new();

// Metrics are automatically registered with default registry
```

### Request Metrics

```rust
// Record completed request
metrics.record_request(
    "api-route",           // route
    "GET",                 // method
    200,                   // status
    Duration::from_ms(50), // duration
);

// Track active requests
metrics.inc_active_requests();
// ... process request ...
metrics.dec_active_requests();
```

**Prometheus Metrics:**

```
zentinel_request_duration_seconds{route="api", method="GET", quantile="0.99"}
zentinel_requests_total{route="api", method="GET", status="200"}
zentinel_active_requests
```

The `method` label takes one of ten values: `GET`, `HEAD`, `POST`, `PUT`,
`DELETE`, `CONNECT`, `OPTIONS`, `TRACE`, `PATCH`, or `<other>`. A request whose
method is not one of the first nine is counted under `method="<other>"`.
Methods are case-sensitive, so `get` is counted as `<other>`. Logs, traces and
the access log keep the method as it was received; only the metric label is
reduced. `zentinel_scoped_requests_total` and
`zentinel_scoped_request_duration_seconds` use the same values.

The proxy counts a request in `zentinel_active_requests` from its first hook
(`early_request_filter`) until its access-log hook (`logging`), or until the
request is dropped if it never gets there: every request, proxied, builtin,
static or refused.

### Upstream Metrics

```rust
// Record upstream attempt
metrics.record_upstream_attempt("backend", "api-route");

// Record upstream failure
metrics.record_upstream_failure(
    "backend",        // upstream
    "api-route",      // route
    "read_timeout",   // reason
);

// Record a request that was not sent again after an error
metrics.record_retry_refused("non_idempotent_method");
```

**Prometheus Metrics:**

```
zentinel_upstream_attempts_total{upstream="backend", route="api"}
zentinel_upstream_failures_total{upstream="backend", route="api", reason="read_timeout"}
zentinel_upstream_retries_refused_total{reason="non_idempotent_method"}
```

`zentinel_upstream_attempts_total` counts one attempt per selection of a
target: the first try at a request and each retry, which is what the route's
`max-attempts` counts. A multiplexed MCP tool call is counted under the
upstream its prefix names.

`zentinel_upstream_failures_total` counts an attempt that failed at the
upstream, once, where the failure is counted against the target's circuit
breaker: an error of the upstream itself while proxying, or a request that
ended with an upstream error or a 5xx status. An error the client caused, a
request an agent refused, and the first attempt at a request the upstream did
not process (and that is sent again) are not counted. `reason` is one of
`connect_timeout`, `connect_refused`, `connect_error`, `tls_error`,
`read_timeout`, `write_timeout`, `read_error`, `write_error`,
`connection_closed`, `h2_error`, `status_5xx`, `no_response` or `other`.

`zentinel_upstream_retries_refused_total` counts requests that failed and were
not sent again, most of them after they may have reached the upstream. `reason` is
`non_idempotent_method` (the method is not idempotent and the route's
`retry-policy` does not set `retry-non-idempotent`), `retry_buffer_truncated`
(the request body was larger than the retry buffer) or `max_attempts` (the
request had made the `max-attempts` of the route's `retry-policy`). A request
that an HTTP/2 upstream did not process (REFUSED_STREAM, or a GOAWAY with a
last stream id below its stream) is not counted for its method; it is counted
as `retry_buffer_truncated` only when its body was larger than the retry
buffer, and as `max_attempts` when it had made the route's `max-attempts`. A
retry on another address of a target name that `max-attempts` stopped counts
too, and nothing had been sent to the upstream in that case.

### Circuit Breaker Metrics

```rust
// Update circuit breaker state
metrics.set_circuit_breaker_state(
    "backend",                    // upstream
    "10.0.0.1:8080",              // target, as configured
    CircuitBreakerState::Open,
);
```

**Prometheus Metrics:**

```
zentinel_circuit_breaker_state{upstream="backend", target="10.0.0.1:8080"} 1
```

The value is 0 when the breaker is closed, 1 when it is open and 2 when it is
half-open. The proxy updates it whenever it uses the target's breaker: after
selecting the target (where an open breaker whose timeout has passed turns
half-open) and after reporting an attempt's result (where it opens or closes).
A target has a series once a request has been sent to it.

### Agent Metrics

```rust
// Record agent call latency
metrics.record_agent_latency(
    "waf-agent",                   // agent
    "request-headers",             // event
    Duration::from_millis(5),      // duration
);

// Record agent timeout
metrics.record_agent_timeout("waf-agent", "request-body");

// Record blocked request
metrics.record_blocked_request("waf_rule_942100");
```

**Prometheus Metrics:**

```
zentinel_agent_latency_seconds_bucket{agent="waf-agent", event="request-headers", le="0.01"}
zentinel_agent_timeouts_total{agent="waf-agent", event="request-body"}
zentinel_blocked_requests_total{reason="waf_rule_942100"}
```

The proxy's agent manager records both for every agent call on the request
and response paths, WebSocket frames and guardrail inspections. `agent` is the
agent's id and `event` one of `request-headers`, `request-body`,
`response-headers`, `response-body`, `websocket-frame` and `guardrail`.
`zentinel_agent_latency_seconds` is observed for each call that returned,
with an answer or an error; `zentinel_agent_timeouts_total` counts calls cut
off by their timeout (the agent's `timeout-ms`, shortened by the filter's
`timeout-ms` or, for streamed body chunks, by `chunk-timeout-ms`). A call that
was not made because no call slot came free within the timeout is not
counted as an agent timeout. The informational `request-complete` event is not
recorded.

### Body Metrics

```rust
metrics.record_request_body_size("api-route", 1024);
metrics.record_response_body_size("api-route", 2048);
```

**Prometheus Metrics:**

```
zentinel_request_body_size_bytes{route="api"}
zentinel_response_body_size_bytes{route="api"}
```

The proxy observes both once per request, when it ends: the body bytes read
from the client and the body bytes written to it, whoever wrote the response
(the upstream, the cache or the proxy itself). `route` is the route id, or
`unknown` when no route matched.

### TLS Metrics

```rust
metrics.record_tls_handshake(
    "TLSv1_3",                  // version
    Duration::from_millis(10),  // duration
);
```

**Prometheus Metrics:**

```
zentinel_tls_handshake_duration_seconds_bucket{version="TLSv1_3", le="0.01"}
```

The proxy observes the handshake of every TLS connection its listeners
accept, from the accepted TCP connection to the finished handshake. `version`
is the negotiated protocol as the TLS library names it (`TLSv1_2`,
`TLSv1_3`). Handshakes that fail are not observed.

### System Metrics

```rust
use zentinel_common::observability::ProcessSampler;

// Keep the sampler: CPU usage is measured between two readings.
if let Some(mut sampler) = ProcessSampler::new() {
    metrics.update_system_metrics(&mut sampler);
}
metrics.set_open_connections(42);
```

**Prometheus Metrics:**

```
zentinel_memory_usage_bytes
zentinel_cpu_usage_percent
zentinel_open_connections
```

The proxy reads these every 5 seconds. `zentinel_memory_usage_bytes` is the
resident memory of the Zentinel process and `zentinel_cpu_usage_percent` its
CPU usage since the previous reading, in percent of one core (above 100 when it
uses more than one). `zentinel_open_connections` is the number of client
connections of the HTTP listeners the proxy is serving.

Upstream connection pools are kept by Pingora, which does not expose their
size, so there are no connection pool metrics.

### WebSocket Metrics

```rust
// Record WebSocket frame
metrics.record_websocket_frame(
    "ws-route",   // route
    "inbound",    // direction
    "text",       // opcode
    "allowed",    // decision
);

// Record frame size
metrics.record_websocket_frame_size(
    "ws-route",
    "inbound",
    "text",
    1024,
);

// Record connection
metrics.record_websocket_connection("ws-route");

// Record inspection time
metrics.record_websocket_inspection(
    "ws-route",
    Duration::from_micros(100),
);
```

**Prometheus Metrics:**

```
zentinel_websocket_frames_total{route, direction, opcode, decision}
zentinel_websocket_frame_size_bytes{route, direction, opcode}
zentinel_websocket_connections_total{route}
zentinel_websocket_inspection_duration_seconds{route}
```

### Streamed Request Body Metrics

Recorded for request bodies sent to body agents in `request-body-mode
"stream"` or `"hybrid"` (after the hybrid threshold), per route:

```rust
metrics.record_agent_body_chunk("upload", chunk.len(), agents_took);
metrics.record_agent_body_time_exceeded("upload", "open");
```

**Prometheus Metrics:**

```
zentinel_agent_body_chunks_total{route}
zentinel_agent_body_bytes_total{route}
zentinel_agent_body_chunk_duration_seconds{route}
zentinel_agent_body_time_exceeded_total{route, failure_mode}
```

`zentinel_agent_body_chunk_duration_seconds` is how long the agents took over
a chunk; the client's upload waits that long before the chunk goes upstream,
so its high buckets show where agents slow uploads down.
`zentinel_agent_body_time_exceeded_total` counts bodies whose agents spent
their `body-agent-time-ms`: `failure_mode="closed"` were refused with 504,
`"open"` were sent on without the agents.

### Decompression Metrics

```rust
metrics.record_decompression("gzip", "success");
metrics.record_decompression_ratio("gzip", 10.5);
```

**Prometheus Metrics:**

```
zentinel_decompression_total{encoding="gzip", result="success"}
zentinel_decompression_ratio{encoding="gzip"}
```

`encoding` is `gzip`, `deflate` or `br`, or `other` for a request body in
any other coding, or in several. `result` is `success`, or why a request
body was not decoded for the body agents: `ratio_exceeded`,
`size_exceeded` (it decodes to more than `max-inspection-bytes`, so the
body is also handled as one over that limit), `invalid_data`,
`unsupported`, `io_error`, or `not_decoded` (decompression is off, the
coding is not supported, there are several codings, or the agent receives
the body in chunks: always with `request-body-mode "stream"`, and past the
threshold with `"hybrid"`). The `encoding` label of the `success` and
failure counts used to be the value of the request's header as the client
wrote it; it is now one of these names.

### Shadow/Mirror Metrics

```rust
metrics.record_shadow_request("api", "canary", "success");
metrics.record_shadow_error("api", "canary", "timeout");
metrics.record_shadow_latency("api", "canary", Duration::from_ms(100));
```

**Prometheus Metrics:**

```
zentinel_shadow_requests_total{route, upstream, result}
zentinel_shadow_errors_total{route, upstream, error_type}
zentinel_shadow_latency_seconds{route, upstream}
```

### PII Detection Metrics

```rust
metrics.record_pii_detected("api-route", "credit_card");
```

**Prometheus Metrics:**

```
zentinel_pii_detected_total{route="api", category="credit_card"}
```

## ScopedMetrics

Namespace and service-scoped metrics for multi-tenant deployments.

### Setup

```rust
use zentinel_common::{ScopedMetrics, Scope};

let metrics = ScopedMetrics::new();
```

### Recording with Scope

```rust
let scope = Scope::Service {
    namespace: "production".to_string(),
    service: "payments".to_string(),
};

// Record request with scope labels
metrics.record_request(
    "checkout-route",
    "POST",
    200,
    Duration::from_ms(100),
    &scope,
);

// Record upstream attempt
metrics.record_upstream_attempt("payment-gateway", "checkout-route", &scope);

// Record a request a rate limit refused
metrics.record_rate_limit_hit("checkout-route", "route", &scope);

// Update circuit breaker
metrics.set_circuit_breaker_state(
    "payment-gateway",
    "10.0.0.1:8080",
    CircuitBreakerState::Closed,
    &scope,
);
```

**Prometheus Metrics:**

```
zentinel_scoped_requests_total{namespace="production", service="payments", route="checkout", method="POST", status="200"}
zentinel_scoped_request_duration_seconds{namespace="production", service="payments", route="checkout", method="POST"}
zentinel_scoped_active_requests{namespace="production", service="payments"}
zentinel_scoped_upstream_attempts_total{namespace="production", service="payments", upstream="payment-gateway", route="checkout"}
zentinel_scoped_upstream_failures_total{namespace="production", service="payments", upstream="payment-gateway", route="checkout", reason="read_timeout"}
zentinel_scoped_rate_limit_hits_total{namespace="production", service="payments", route="checkout", policy="route"}
zentinel_scoped_circuit_breaker_state{namespace="production", service="payments", upstream="payment-gateway", target="10.0.0.1:8080"}
```

The proxy records each scoped family where it records the unscoped one, with
the `namespace` and `service` of the route the request matched (both empty for
a global route). A request is counted in `zentinel_scoped_active_requests`
under the global scope until its route is matched, so the scoped series add up
to `zentinel_active_requests`. `zentinel_scoped_circuit_breaker_state` is the
state as last seen by a request in that scope.

`zentinel_scoped_rate_limit_hits_total` counts requests a rate limit refused:
`policy` is `global` (the global limit), `route` (a route's own limit,
including one keyed on the MCP tool or the A2A method) or `inference` (a
token rate limit). It has no unscoped counterpart of its own: the same
refusals are `zentinel_blocked_requests_total{reason="rate_limited"}` and
`{reason="inference_rate_limited"}`. A limit with `action "log-only"` or
`"delay"` refuses nothing and is not counted.

## Complete Metrics List

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `zentinel_request_duration_seconds` | Histogram | route, method (standard methods, or `<other>`) | Request latency |
| `zentinel_requests_total` | Counter | route, method (standard methods, or `<other>`), status | Request count |
| `zentinel_active_requests` | Gauge | - | Current in-flight |
| `zentinel_upstream_attempts_total` | Counter | upstream, route | Attempts at sending a request to an upstream |
| `zentinel_upstream_failures_total` | Counter | upstream, route, reason | Attempts counted as failures against the target's circuit breaker |
| `zentinel_upstream_retries_refused_total` | Counter | reason | Requests not sent again after an error |
| `zentinel_circuit_breaker_state` | Gauge | upstream, target | CB state (0 closed, 1 open, 2 half-open) |
| `zentinel_agent_latency_seconds` | Histogram | agent, event | Agent call latency |
| `zentinel_agent_timeouts_total` | Counter | agent, event | Agent timeouts |
| `zentinel_blocked_requests_total` | Counter | reason | Blocked requests |
| `zentinel_request_body_size_bytes` | Histogram | route | Request body size |
| `zentinel_response_body_size_bytes` | Histogram | route | Response body size |
| `zentinel_tls_handshake_duration_seconds` | Histogram | version | TLS handshake time |
| `zentinel_memory_usage_bytes` | Gauge | - | Resident memory of the process |
| `zentinel_cpu_usage_percent` | Gauge | - | CPU usage of the process (percent of one core) |
| `zentinel_open_connections` | Gauge | - | Client connections being served |
| `zentinel_websocket_frames_total` | Counter | route, direction, opcode, decision | WS frames |
| `zentinel_websocket_connections_total` | Counter | route | WS connections |
| `zentinel_agent_body_chunks_total` | Counter | route | Streamed request body chunks sent to body agents |
| `zentinel_agent_body_bytes_total` | Counter | route | Streamed request body bytes sent to body agents |
| `zentinel_agent_body_chunk_duration_seconds` | Histogram | route | How long the body agents took over one streamed chunk |
| `zentinel_agent_body_time_exceeded_total` | Counter | route, failure_mode | Bodies whose agents spent their `body-agent-time-ms` |
| `zentinel_decompression_total` | Counter | encoding, result | Decompressions |
| `zentinel_decompression_ratio` | Histogram | encoding | Decompression ratio |
| `zentinel_shadow_requests_total` | Counter | route, upstream, result | Shadow requests |
| `zentinel_pii_detected_total` | Counter | route, category | PII detections |
| `zentinel_cache_too_large_predicted_total` | Counter | route | Requests that skipped the response cache because their key was remembered as too large for the route's `max-size-bytes`. Counted in place of `too_large` in `zentinel_cache_not_stored_total`, which counts the response that was refused when the key was learned |
| `zentinel_cache_not_stored_total` | Counter | route, reason | Responses the response cache did not store: under the shared-cache rules, or for being longer than the route's `max-size-bytes`. `reason` is `authorization`, `set_cookie`, `vary_any`, `vary_invalid` or `too_large` |
| `zentinel_cache_purges_recorded_total` | Counter | kind | Cache purges recorded. `kind` is `exact` or `wildcard` |
| `zentinel_cache_purges_dropped_total` | Counter | kind | Cache purges dropped because the limit on purges kept was reached (10,000 exact and 256 wildcard for the top level, for each namespace and for each service). After a drop, every entry that scope covers and that was created before the newest dropped purge is fetched again; the log has the scope. `kind` is `exact` or `wildcard` |
| `zentinel_cache_hits_invalidated_total` | Counter | reason | Cache hits treated as misses because of a purge. `reason` is `exact`, `wildcard`, `dropped_purges` for an entry older than a purge that was dropped at the limit, `scope_added` for an entry older than the reload that added the namespace or service of its route, or `scope_removed` for an entry of a namespace or service that a reload took out, requested on a route of the configuration before, and older than a purge or than a reload that added a namespace or service |

## Structured Logging

Use tracing macros for structured logs:

```rust
use tracing::{info, warn, error, debug, instrument};

// Basic logging
info!("Server started on port {}", port);

// With fields
info!(
    route = %route_id,
    upstream = %upstream_id,
    latency_ms = duration.as_millis(),
    "Request completed"
);

// With span
#[instrument(skip(req), fields(route = %route_id))]
async fn handle_request(req: Request, route_id: &str) {
    debug!("Processing request");
    // ...
}
```

### Log Output (JSON)

```json
{
  "timestamp": "2024-01-15T10:30:00.000Z",
  "level": "INFO",
  "target": "zentinel::proxy",
  "fields": {
    "route": "api-v1",
    "upstream": "backend",
    "latency_ms": 50,
    "message": "Request completed"
  },
  "span": {
    "route": "api-v1"
  }
}
```
