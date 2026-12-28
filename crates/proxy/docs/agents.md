# Agent Integration

External processing integration for WAF, auth, and custom logic.

## Overview

Agents are external processes that can inspect and mutate requests/responses at various lifecycle phases. This SPOE/ext_proc-inspired design keeps complex processing logic out of the core proxy while maintaining low latency.

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                        Zentinel Proxy                                │
│                                                                      │
│  ┌────────────────────────────────────────────────────────────────┐ │
│  │                     AgentManager                                │ │
│  │                                                                 │ │
│  │   ┌─────────┐   ┌─────────┐   ┌─────────┐   ┌─────────┐      │ │
│  │   │  WAF    │   │  Auth   │   │ Custom  │   │   Log   │      │ │
│  │   │ Agent   │   │ Agent   │   │ Agent   │   │ Agent   │      │ │
│  │   └────┬────┘   └────┬────┘   └────┬────┘   └────┬────┘      │ │
│  │        │             │             │             │            │ │
│  │   ┌────┴────┐   ┌────┴────┐   ┌────┴────┐   ┌────┴────┐      │ │
│  │   │Semaphore│   │Semaphore│   │Semaphore│   │Semaphore│      │ │
│  │   │  (100)  │   │  (100)  │   │  (100)  │   │  (100)  │      │ │
│  │   └────┬────┘   └────┬────┘   └────┬────┘   └────┬────┘      │ │
│  │        │             │             │             │            │ │
│  │   ┌────┴────┐   ┌────┴────┐   ┌────┴────┐   ┌────┴────┐      │ │
│  │   │ Circuit │   │ Circuit │   │ Circuit │   │ Circuit │      │ │
│  │   │ Breaker │   │ Breaker │   │ Breaker │   │ Breaker │      │ │
│  │   └────┬────┘   └────┬────┘   └────┬────┘   └────┬────┘      │ │
│  │        │             │             │             │            │ │
│  │   ┌────┴────┐   ┌────┴────┐   ┌────┴────┐   ┌────┴────┐      │ │
│  │   │  Conn   │   │  Conn   │   │  Conn   │   │  Conn   │      │ │
│  │   │  Pool   │   │  Pool   │   │  Pool   │   │  Pool   │      │ │
│  │   └────┬────┘   └────┬────┘   └────┬────┘   └────┬────┘      │ │
│  │        │             │             │             │            │ │
│  └────────┼─────────────┼─────────────┼─────────────┼────────────┘ │
│           │             │             │             │              │
└───────────┼─────────────┼─────────────┼─────────────┼──────────────┘
            │             │             │             │
            ▼             ▼             ▼             ▼
      ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐
      │   WAF    │  │   Auth   │  │  Custom  │  │   Log    │
      │ Process  │  │ Process  │  │ Process  │  │ Process  │
      │  (UDS)   │  │ (gRPC)   │  │  (UDS)   │  │  (UDS)   │
      └──────────┘  └──────────┘  └──────────┘  └──────────┘
```

## Configuration

### Agent Definition

```kdl
agents {
    // Unix Domain Socket transport
    agent "waf-agent" {
        type "waf"
        unix-socket "/var/run/waf-agent.sock"
        events "request-headers" "request-body"
        timeout-ms 50
        max-request-body-bytes 1048576

        circuit-breaker {
            failure-threshold 5
            timeout-seconds 30
        }
    }
    // Body inspection limits: bodies larger than max-request-body-bytes /
    // max-response-body-bytes (default 1 MiB each) follow the filter's
    // failure-mode — "closed" blocks the request with 413, "open" skips
    // this agent's inspection with a warning and a body_size_skips metric.
    // Agents whose limit accommodates the body still inspect it. In buffer
    // mode the same holds for a request body longer than the waf block's
    // body-inspection max-inspection-bytes: an agent is sent the whole body
    // or none of it, never the buffered start of a longer one.
    // A request body in a Content-Encoding is sent decoded when it is in one
    // supported coding and body-inspection decompress (on by default) is on;
    // any other coded body follows the filter's failure-mode too: "closed"
    // refuses it with 415, "open" sends the agent none of the body. A body
    // that decodes to more than max-inspection-bytes is handled as one
    // longer than it as received (413 or skipped).

    // gRPC transport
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
        failure-mode "closed"

        circuit-breaker {
            failure-threshold 5
            timeout-seconds 30
        }
    }
}
```

### Attaching Agents to Routes

```kdl
routes {
    route "api" {
        matches {
            path-prefix "/api"
        }
        upstream "backend"
        filters "auth" "waf"  // Agent filters
    }
}

filters {
    filter "auth" {
        type "agent"
        agent "auth-agent"
        phase "request"
        failure-mode "closed"
    }

    filter "waf" {
        type "agent"
        agent "waf-agent"
        phase "request"
        failure-mode "open"
    }
}
```

### Static Routes

A route with `service-type "static"` runs its agent filters before the file
is served, as a proxied route runs them before the request is forwarded.
The agents' decisions apply as they do on a proxied route:

- `Block`, `Redirect` and `Challenge` answer the request instead of the file.
- An `Allow` decision's response-header changes are applied to the file's
  response.
- A filter's `failure-mode` decides what happens when its agent cannot be
  reached or does not answer in time.

The agents get the `request-headers` event, and the request-complete
notice when the request ends, as on any route. The route serves `GET` and
`HEAD` and does not read the request body, so `request-body` events are not
sent; and there is no upstream response, so `response-headers` and
`response-body` events are not sent either. An `Allow` decision's
request-header changes are applied to the request, but the route reads only
its method and URI to find the file, so they do not change the file that is
served. A static route without `filters` calls no agent.

### Builtin Routes

A route with `service-type "builtin"` that has `filters` runs them, agents
included, before its handler answers, in the same order as a proxied route.
The agents' decisions apply as they do on a static route: `Block`,
`Redirect` and `Challenge` answer the request instead of the handler's
response, an `Allow` decision's response-header changes are applied to the
handler's response, and a filter's `failure-mode` decides what happens when
its agent cannot be reached or does not answer in time. Only the
`request-headers` event and the request-complete notice are sent.

A builtin route with `filters` passes every check a proxied route passes
before its agents run; see [Built-in Handlers](modules.md#built-in-handlers).
A builtin route without `filters` is answered first, before any of them, and
calls no agent. No builtin route is counted against
`limits { max-in-flight-requests }`: a health check is not refused because
the proxy is busy.

## Event Model

### Event Types

| Event | Phase | Description |
|-------|-------|-------------|
| `request-headers` | Request | Called after headers parsed, before body |
| `request-body` | Request | Called with request body (buffered or streamed) |
| `request-body-chunk` | Request | Called per chunk for streaming bodies |
| `response-headers` | Response | Called after upstream response headers |
| `response-body` | Response | Called with response body |
| `response-body-chunk` | Response | Called per chunk for streaming responses |
| `log` | Logging | Called at request completion for logging |
| `configure` | Connection | The agent's `config { }` block, delivered on every connection (each pooled connection and every reconnect) before any request; a rejected configuration makes the connection unusable |

### Event Flow

```
        Request Phase                    Response Phase
             │                                 │
             ▼                                 ▼
    ┌─────────────────┐              ┌─────────────────┐
    │ request-headers │              │ response-headers│
    └────────┬────────┘              └────────┬────────┘
             │                                 │
             ▼                                 ▼
    ┌─────────────────┐              ┌─────────────────┐
    │  request-body   │              │  response-body  │
    │ (or body-chunk) │              │ (or body-chunk) │
    └────────┬────────┘              └────────┬────────┘
             │                                 │
             └──────────┬──────────────────────┘
                        │
                        ▼
                 ┌────────────┐
                 │    log     │
                 └────────────┘
```

### Header Values

Header values are bytes; agents receive them as strings. A value that is valid
UTF-8 is sent as that text. Any other value is sent with each byte as the
Unicode code point of the same value (U+0000 to U+00FF), so no value reaches an
agent as an empty string because of its bytes. The upstream and the client keep
the original bytes. See the [protocol reference](../../agent-protocol/docs/v2/protocol.md).

The mapping is not reversible: `caf\xE9` and `caf\xC3\xA9` both reach an agent
as `café`, so an agent cannot tell which bytes the client or the upstream sent,
or detect a value that is not valid UTF-8.

A value an agent writes in a header change (`HeaderOp::Set` or `HeaderOp::Add`)
is written as the UTF-8 encoding of its string, not as the original bytes. An
agent that sets a request header to the `café` it received for `caf\xE9` makes
the upstream receive `caf\xC3\xA9`. With `Add`, the original header stays and
the string is appended next to it, so the upstream receives both. The same holds
for a response header, which the client receives. A header the agent does not
change keeps its original bytes.

## Decision Model

### Decision Types

```rust
pub enum AgentDecision {
    // Allow request to continue
    Allow {
        mutations: Option<Mutations>,
        tags: Vec<String>,
    },

    // Block the request
    Block {
        status_code: u16,
        body: Option<String>,
        headers: HashMap<String, String>,
        reason: String,
        rule_id: Option<String>,
    },

    // Redirect the client
    Redirect {
        location: String,
        status_code: u16,  // 301, 302, 307, 308
    },

    // Challenge the client (e.g., CAPTCHA)
    Challenge {
        challenge_type: String,
        challenge_url: String,
    },
}
```

### Decisions in each phase

Every decision type has the same meaning in every phase; only `Allow` lets
the request, or the upstream's response, through.

| Decision | Request headers / body | Response headers | Response body |
|----------|------------------------|------------------|---------------|
| `Allow` | Proxied | Upstream response sent | Body sent |
| `Block` | Agent's status, body, headers | Replaces the upstream response | Aborts the response¹ |
| `Redirect` | Agent's 301/302/303/307/308 (else 302) with `Location` | Replaces the upstream response | Aborts the response¹ |
| `Challenge` | 403, or 401 with the `www-authenticate` parameter | Replaces the upstream response | Aborts the response¹ |

¹ Once the status line has gone out it cannot be replaced: the body is
withheld and the connection closed without ending it, so the client sees an
incomplete response. If the header has not gone out yet (a body that arrived
with it), the decision's response replaces the upstream's instead. Response
`Redirect` and `Challenge` were ignored before #588.

### Mutations

```rust
pub struct Mutations {
    // Request header modifications
    pub request_headers: HeaderMutations,

    // Response header modifications
    pub response_headers: HeaderMutations,

    // Request body replacement (if buffered)
    pub request_body: Option<Bytes>,

    // Response body replacement (if buffered)
    pub response_body: Option<Bytes>,

    // Routing metadata
    pub routing: Option<RoutingMutations>,
}

pub struct HeaderMutations {
    pub set: HashMap<String, String>,
    pub append: HashMap<String, Vec<String>>,
    pub remove: Vec<String>,
}

pub struct RoutingMutations {
    pub upstream_override: Option<String>,
    pub route_override: Option<String>,
    pub tags: Vec<String>,
}
```

### Decisions in the Response Phase

An agent subscribed to `response-headers` or `response-body` can block the
response as well as change it.

| Decided on | What the client gets |
|------------|----------------------|
| Response headers | The block response **in place of** the upstream's: the agent's status, its body (as `text/plain`) and its headers, or, without a body, the route's error page for the status (`Blocked by agent` where the route has none). No byte of the upstream's response is sent. |
| Response body | The upstream's status and headers have normally gone out already, so the response is **aborted**: the connection is closed without ending the body. The body is withheld until the agent has decided, so the client receives none of it, and the chunked framing the proxy uses for such responses lets it see the body is incomplete (HTTP/1.0 clients get a close-delimited body and cannot). A body that arrived together with its headers is decided on before anything is sent; it is answered with the block response, as on response headers. |

The response body is buffered for the agents up to the largest of their
`max-response-body-bytes`. A body over it is decided on at that point by the
filter's `failure-mode`: `closed` refuses it with 413 (aborting the response
if its status is out), `open` sends it on uninspected, whole.

Both are logged at WARN with the agent, its filter and (for the body) how
many body bytes had been sent, counted as blocked requests
(`agent_response_blocked`, `agent_response_body_blocked`) and written to
the audit log as an agent decision with `phase` `response_headers` or
`response_body`. Neither is counted against the upstream.

Response body agents are not used on a `101 Switching Protocols`: it has no
body, and what follows it is the upgraded connection's stream. A response
whose body they inspect is sent chunked and with `Connection: close`; a 101
is sent without either, so a route with such agents still accepts WebSocket
upgrades (see [WebSocket Inspection](websocket.md)).

## Failure Handling

### Failure Modes

| Mode | Behavior |
|------|----------|
| `open` | Allow request if agent fails (fail-open) |
| `closed` | Block request if agent fails (fail-closed) |

A failed call -- the agent is not loaded, unreachable, behind an open
circuit breaker, too slow, or the body is over its inspection limit (the
agent's own, or `max-inspection-bytes` for a request body in buffer mode, and
for a coded one that decodes to more than it) --
follows the **filter's** `failure-mode`, else the route's `policies
{ failure-mode }` (closed by default). This holds on every path: request
headers and body, response headers and body. On the request side a
fail-closed failure answers 503 (504 for a timeout, 413 for a body over the
limit, 415 for a body in a content coding that is not decoded, see
[Content-coded request bodies](../../config/docs/schema.md#content-coded-request-bodies));
on response headers the upstream response is replaced by that
refusal; on the response body the response is aborted as above. WebSocket
frames follow the same rule: only the route's agents see them, and a
fail-closed failure closes the connection with 1011 (#586).
A frame the proxy cannot decode is never sent to an agent, so no `failure-mode`
applies to it: the connection closes (see
[WebSocket Inspection](websocket.md)).

The agent's own `failure-mode` (`agents { agent "x" { failure-mode ... } }`)
is **deprecated and has no effect**. `zentinel test` and the startup log
report it, naming the filters (and their routes) where the value belongs.
It will be removed in a later release.

### Circuit Breaker

Each agent has an independent circuit breaker:

```
┌────────────────────────────────────────────────────────┐
│                  Circuit Breaker                        │
├────────────────────────────────────────────────────────┤
│                                                         │
│   CLOSED ──── failures >= threshold ───▶ OPEN          │
│      ▲                                     │            │
│      │                                     │            │
│      │                           timeout   │            │
│      │                                     ▼            │
│      │                               HALF-OPEN         │
│      │                                     │            │
│      └─────── success >= threshold ────────┘            │
│                                                         │
│   Config:                                               │
│   - failure_threshold: 5                                │
│   - success_threshold: 2                                │
│   - timeout_seconds: 30                                 │
│   - half_open_max_requests: 1                           │
│                                                         │
└────────────────────────────────────────────────────────┘
```

Failed calls and timeouts count toward `failure_threshold`, and a success
resets the count. Two kinds of call do not count, because the agent was never
asked: a call that found no free call slot (see below), and a call whose
message is over the 16 MiB limit of a Unix socket or reverse connection, which
is refused before it is sent. The second fails like any failed call and
follows the filter's `failure-mode`; it is counted in the agent's failed
calls. Over gRPC, an event that is too large for the agent is an ordinary
failed call and counts toward the breaker.

### Timeout Handling

```kdl
agent "waf-agent" {
    // Hard timeout for all agent calls
    timeout-ms 50

    // Per-event timeouts (optional, overrides global)
    event-timeouts {
        request-headers 30
        request-body 100
        response-headers 30
    }
}
```

## Queue Isolation

Each agent has its own concurrency semaphore to prevent "noisy neighbor" problems:

```
┌─────────────────────────────────────────────────────────┐
│                Queue Isolation                           │
├─────────────────────────────────────────────────────────┤
│                                                          │
│  Request 1 ──▶ [WAF Semaphore: 99/100] ──▶ WAF Agent   │
│  Request 2 ──▶ [Auth Semaphore: 98/100] ──▶ Auth Agent │
│  Request 3 ──▶ [WAF Semaphore: 98/100] ──▶ WAF Agent   │
│                                                          │
│  If WAF agent is slow:                                   │
│  - WAF semaphore fills up                                │
│  - Auth agent unaffected (own semaphore)                │
│  - Request 4 to WAF waits or times out                  │
│  - Request 5 to Auth proceeds normally                  │
│                                                          │
└─────────────────────────────────────────────────────────┘
```

Configuration:

```kdl
agent "waf-agent" {
    max-concurrent-calls 100  // Semaphore size
}
```

A call waits for a free slot within its `timeout-ms` (the filter's, else the
agent's): the wait and the call share that time. A call that gets no slot in
time is not made; it is answered by the filter's `failure-mode` (`closed`: 504,
`open`: the request continues without this agent) and logged as `No free agent
call slot within the timeout`. It does not count against the agent's circuit
breaker, since the agent is busy rather than failing. A busy agent therefore
holds a request, and what it buffered for the agent, for at most `timeout-ms`.

## Body Handling

### Body Modes

| Mode | Description | Use Case |
|------|-------------|----------|
| `buffer` | Buffer entire body before calling agent | WAF inspection |
| `stream` | Stream body chunks to agent | Large uploads |
| `skip` | Don't send body to agent | Header-only checks |

### Configuration

```kdl
agent "waf-agent" {
    events "request-headers" "request-body"

    request-body-mode "buffer"
    max-request-body-bytes 1048576  // 1MB limit
}
```

### Streaming Body Handling

For large bodies, an agent can take the request body chunk by chunk, as the
proxy reads it:

```kdl
agents {
    agent "content-filter" type="custom" {
        unix-socket "/var/run/zentinel/content-filter.sock"
        events "request_headers" "request_body"
        request-body-mode "stream"
        max-request-body-bytes 104857600
        timeout-ms 200
        chunk-timeout-ms 200
        body-agent-time-ms 30000
    }
}
```

Each chunk is sent as a `RequestBodyChunk` event and forwarded upstream once
the agent has answered it. `chunk_index` counts from 0, and `is_last` is set on
the final chunk, once. A body sent with a `Content-Length` ends with its last
data chunk. A chunked body ends with a chunk of its own that has no data, and
the agent is sent that as an empty chunk with `is_last` set, whatever its
earlier answers said (`needs_more` or not). A request with no body, or one the
agent was sent no chunk of, gets no body event. Two settings bound how long
that can take:
`chunk-timeout-ms` limits each chunk call (it can only shorten `timeout-ms`),
and `body-agent-time-ms` limits the agents' total time on one body, so a slow
agent cannot hold a large upload open one chunk at a time. Past either, the
filter's `failure-mode` applies; for `body-agent-time-ms`, `open` sends the
rest of the body on without the agents. In `stream` mode an agent can answer a chunk with a
`BodyMutation`:

- **pass through** (no data): the chunk goes upstream unchanged;
- **drop** (empty data): nothing of the chunk goes upstream;
- **replace** (base64 data): the decoded bytes go upstream instead.

The upstream is sent the request headers before any of the body. When the
request declared a `Content-Length`, a replacement must therefore keep the
chunk's length: one of another length cannot be framed, and is refused like a
replacement that is not valid base64, by the agent filter's `failure-mode`
(`closed`: the request gets 503; `open`: the original chunk is forwarded, with
a warning). A body sent chunked declares no length, so its chunks can be
replaced with data of any length.

`response-body-mode "stream"` (and `"hybrid"`) does the same for response
bodies: each chunk read from the upstream is sent as a `ResponseBodyChunk`
event (`chunk_index` counting from 0, `is_last` on the final one, which may be
empty) and reaches the client once the agents have answered it. Pass through,
drop and replace work as above; the client's response is always sent without
a `Content-Length` when agents see its body, so a replacement may have any
length. The response header usually goes out with the first chunk, so a block
(or redirect, or challenge) on a chunk cannot always be answered with a block
response: if the header has not been written yet it is, and otherwise the
response is aborted, the connection closed and the chunked body left without
its final chunk, so the client can tell it is incomplete. Chunks allowed
before the blocked one may have reached the client. See `response-body-mode`
in the schema.

## Connection Pooling

Each agent uses the v2 protocol's built-in connection pool (four connections
per agent, round-robin, health-checked). The pool is managed internally by the
agent and handles reconnection automatically: a connection that fails is
retried in the background, with a backoff that grows to two minutes.

A new connection waits at most `connect-timeout-ms` (default 5000) for the
agent to accept it and answer the handshake:

```kdl
agent "waf-agent" type="waf" {
    unix-socket "/var/run/zentinel/waf.sock"
    timeout-ms 100
    connect-timeout-ms 2000
}
```

An agent that does not answer in time is not used until it does: its filters
follow their `failure-mode` (`open` forwards the request uninspected,
`closed` answers 503), and the pool keeps reconnecting. Startup does not wait
for it: all agents connect at once, and the proxy starts serving after at
most the longest `connect-timeout-ms` plus 5 s for the agents to acknowledge
their configuration. An agent still connecting then is connected in the
background.

The other pool settings (connections per agent, load balancing, reconnect
interval, health-check interval) are not configurable from KDL; a `pool { }`
block in an agent is reported as an unknown key.

## Metrics

Agent metrics are exported for monitoring:

```
# Call latency (histogram) and calls cut off by their timeout
zentinel_agent_latency_seconds_bucket{agent="waf-agent", event="request-headers", le="0.025"} 9800
zentinel_agent_timeouts_total{agent="waf-agent", event="request-headers"} 5

# Call counts
zentinel_agent_calls_total{agent="waf-agent", event="request-headers", result="success"} 10000
zentinel_agent_calls_total{agent="waf-agent", event="request-headers", result="timeout"} 5
zentinel_agent_calls_total{agent="waf-agent", event="request-headers", result="error"} 2

# Circuit breaker state
zentinel_agent_circuit_breaker_state{agent="waf-agent"} 0  # 0=closed, 1=open, 2=half-open
zentinel_agent_circuit_breaker_opens_total{agent="waf-agent"} 3

# Queue depth
zentinel_agent_queue_depth{agent="waf-agent"} 5
zentinel_agent_queue_rejections_total{agent="waf-agent"} 0

# Decision counts
zentinel_agent_decisions_total{agent="waf-agent", decision="allow"} 9990
zentinel_agent_decisions_total{agent="waf-agent", decision="block"} 10
```

## Multi-Agent Pipeline

When multiple agents are attached to a route, they form a pipeline:

```
Request
    │
    ▼
┌─────────────┐
│   Agent 1   │──── BLOCK ────▶ Return block response
│   (Auth)    │
└──────┬──────┘
       │ ALLOW
       ▼
┌─────────────┐
│   Agent 2   │──── BLOCK ────▶ Return block response
│   (WAF)     │
└──────┬──────┘
       │ ALLOW
       ▼
┌─────────────┐
│   Agent 3   │──── BLOCK ────▶ Return block response
│  (Custom)   │
└──────┬──────┘
       │ ALLOW
       ▼
   Continue to upstream
```

### Decision Merging

- **First BLOCK wins** - Pipeline stops at first blocking decision
- **Mutations merge** - Header mutations from all agents are combined
- **Tags accumulate** - All agent tags are collected
- **Attribution survives merging** - `AgentDecision.decided_by` records which
  agent produced the deciding (non-allow) action, including synthetic blocks
  from fail-closed timeouts, circuit breakers, and body-size limits. Block
  logs carry it as `agent_id`, and audit log entries get an `agent:<id>` tag,
  so every block can answer *which agent decided, and why*.

```rust
pub fn merge_decisions(decisions: Vec<AgentDecision>) -> AgentDecision {
    let mut merged_mutations = Mutations::default();
    let mut merged_tags = Vec::new();

    for decision in decisions {
        match decision {
            AgentDecision::Block { .. } => return decision,
            AgentDecision::Redirect { .. } => return decision,
            AgentDecision::Challenge { .. } => return decision,
            AgentDecision::Allow { mutations, tags } => {
                if let Some(m) = mutations {
                    merged_mutations.merge(m);
                }
                merged_tags.extend(tags);
            }
        }
    }

    AgentDecision::Allow {
        mutations: Some(merged_mutations),
        tags: merged_tags,
    }
}
```

## Example: WAF Agent Integration

Complete configuration for WAF agent:

```kdl
agents {
    agent "waf-agent" {
        type "waf"
        unix-socket "/var/run/waf-agent.sock"
        events "request-headers" "request-body"
        timeout-ms 50

        request-body-mode "buffer"
        max-request-body-bytes 1048576

        circuit-breaker {
            failure-threshold 5
            timeout-seconds 30
        }

        connection-pool {
            max-connections 10
            idle-timeout-secs 60
        }

        max-concurrent-calls 100
    }
}

filters {
    filter "waf" {
        type "agent"
        agent "waf-agent"
        phase "request"
        failure-mode "open"
    }
}

routes {
    route "protected-api" {
        matches {
            path-prefix "/api"
        }
        upstream "backend"
        filters "waf"
    }
}
```

## Example: Auth Agent Integration

Complete configuration for authentication agent:

```kdl
agents {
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
        failure-mode "closed"  // Block if auth fails

        circuit-breaker {
            failure-threshold 5
            timeout-seconds 30
        }
    }
}

filters {
    filter "auth" {
        type "agent"
        agent "auth-agent"
        phase "request"
        failure-mode "closed"
    }
}

routes {
    route "authenticated-api" {
        matches {
            path-prefix "/api/v1"
        }
        upstream "backend"
        filters "auth"
    }

    route "public-api" {
        matches {
            path-prefix "/public"
        }
        upstream "backend"
        // No auth filter
    }
}
```

## Building Custom Agents

See the [`agent-protocol`](../../agent-protocol/README.md) crate for:

- Protocol specification
- Handler trait implementation
- Client and server libraries
- Example agents
