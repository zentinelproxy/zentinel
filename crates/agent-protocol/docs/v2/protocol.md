# Protocol Specification v2

This document describes the v2 wire protocol for communication between the Zentinel proxy dataplane and external processing agents.

## Protocol Constants

| Constant | Value | Description |
|----------|-------|-------------|
| `PROTOCOL_VERSION` | `2` | Current protocol version |
| `MAX_MESSAGE_SIZE_GRPC` | `10,485,760` (10 MB) | Maximum message size for gRPC |
| `MAX_MESSAGE_SIZE_UDS` | `16,777,216` (16 MB) | Maximum message size for UDS binary |

## Transport Options

Protocol v2 supports three transport mechanisms:

| Transport | Use Case | Latency | Features |
|-----------|----------|---------|----------|
| **gRPC over HTTP/2** | Remote agents, cross-network | ~1.2ms | TLS, flow control, streaming |
| **Binary over UDS** | Co-located agents | ~0.4ms | Lowest latency, simple format |
| **Reverse Connections** | NAT traversal, dynamic scaling | Varies | Agent-initiated connections |

---

## gRPC Transport

### Service Definition

```protobuf
syntax = "proto3";

package zentinel.agent.v2;

service AgentProcessorV2 {
    // Bidirectional streaming for request/response lifecycle
    rpc ProcessStream(stream AgentMessage) returns (stream AgentMessage);

    // Health check
    rpc HealthCheck(HealthRequest) returns (HealthResponse);

    // Capability query
    rpc GetCapabilities(CapabilityRequest) returns (CapabilityResponse);
}

message AgentMessage {
    uint64 request_id = 1;
    oneof payload {
        RequestHeaders request_headers = 2;
        RequestBodyChunk request_body_chunk = 3;
        ResponseHeaders response_headers = 4;
        ResponseBodyChunk response_body_chunk = 5;
        AgentDecision decision = 6;
        CancelRequest cancel = 7;
    }
}
```

### Streaming Semantics

The protocol uses bidirectional streaming:

```
Proxy                                    Agent
  │                                        │
  │ ──── RequestHeaders (id=1) ──────────► │
  │ ──── RequestBodyChunk (id=1) ────────► │
  │                                        │
  │ ◄──── Decision (id=1) ──────────────── │
  │                                        │
  │ ──── RequestHeaders (id=2) ──────────► │  (pipelined)
  │ ──── CancelRequest (id=1) ───────────► │  (cancellation)
  │                                        │
```

### Message Ordering

- Messages for a single `request_id` are ordered
- Messages for different `request_id`s may be interleaved
- `CancelRequest` terminates processing for a `request_id`

---

## Binary UDS Transport

### Wire Format

```
┌──────────────────┬──────────────────┬─────────────────────────────────┐
│ Length (4 bytes) │ Type (1 byte)    │ JSON Payload (variable length)  │
│ Big-endian u32   │ Message type ID  │ UTF-8 encoded                   │
└──────────────────┴──────────────────┴─────────────────────────────────┘
```

- **Length prefix**: 4-byte unsigned integer in big-endian byte order (includes type byte)
- **Type byte**: Message type identifier (see table below)
- **Payload**: JSON-encoded message body
- **Maximum size**: the length prefix is at most 16 MiB (16,777,216 bytes). It
  counts the type byte and the payload, not itself, so a payload is at most
  16,777,215 bytes. A receiver treats a larger prefix as an error and closes
  the connection.

The proxy does not send a message over the limit: the call that carries it
fails with `MessageTooLarge`, and the connection stays open for the other calls
on it. This holds for reverse connections too.

### Message Types

| Type ID | Name | Direction | Description |
|---------|------|-----------|-------------|
| `0x01` | `HandshakeRequest` | Proxy → Agent | Initial capability negotiation |
| `0x02` | `HandshakeResponse` | Agent → Proxy | Capability confirmation |
| `0x10` | `RequestHeaders` | Proxy → Agent | HTTP request headers |
| `0x11` | `RequestBodyChunk` | Proxy → Agent | Request body chunk |
| `0x12` | `ResponseHeaders` | Proxy → Agent | HTTP response headers |
| `0x13` | `ResponseBodyChunk` | Proxy → Agent | Response body chunk |
| `0x14` | `RequestComplete` | Proxy → Agent | Request finished (logging) |
| `0x15` | `WebSocketFrame` | Proxy → Agent | WebSocket frame |
| `0x16` | `GuardrailInspect` | Proxy → Agent | Guardrail inspection |
| `0x17` | `Configure` | Proxy → Agent | The agent's configuration (see [Configuration delivery](#configuration-delivery)) |
| `0x20` | `AgentResponse` | Agent → Proxy | Decision for an event, routed by `correlation_id` |
| `0x30` | `HealthStatus` | Agent → Proxy | Health report |
| `0x31` | `MetricsReport` | Agent → Proxy | Metrics report |
| `0x32` | `ConfigUpdateRequest` | Agent → Proxy | Agent asks for a config change |
| `0x33` | `FlowControl` | Agent → Proxy | Pause / resume |
| `0x40` | `Cancel` | Proxy → Agent | Cancel an in-flight request |
| `0x41` | `Ping` | Either | Keep-alive ping |
| `0x42` | `Pong` | Either | Keep-alive response |

### RequestComplete delivery

After every request finishes, the proxy sends `RequestComplete` to each agent that
participated in that request (route → body → WebSocket inspection agents,
deduplicated). This is independent of whether the agent's `events` list includes
`log` / `request_complete`; agents should use it to drop per-request state.
Failures are logged and do not affect the client response. Correlation affinity
is released only after these notifications.

### Config update requests

The proxy answers each `ConfigUpdateRequest` with a `ConfigUpdateResponse`
carrying the same `request_id`:

| Update type | Answer |
|-------------|--------|
| `RequestReload` | Refused (`accepted: false`, with an `error`). An agent cannot trigger a reload of the proxy's configuration; reloads are the operator's (SIGHUP or `auto-reload` file watching). |
| `RuleUpdate`, `ListUpdate` | Accepted or rejected by the embedding application's handler; refused as not supported when it has none (the Zentinel proxy has none). |
| `RestartRequired`, `ConfigError` | Logged and acknowledged (`accepted: true`). The proxy does not restart the agent. |

### Correlation IDs

The proxy generates one UUID v4 for each request and sends it as the
`correlation_id` of every event of that request: in `metadata` for
`RequestHeaders`, and as the event's own field for the body chunks,
`ResponseHeaders`, `RequestComplete`, `WebSocketFrame` and `GuardrailInspect`.
Agent responses are routed back by it, and the pool's connection affinity is
keyed by it. It is not derived from the client's `X-Trace-Id`,
`X-Correlation-Id` or `X-Request-Id` header, which two requests can share. The
trace ID (the client's value, when present) is in the `X-Correlation-Id`
header of the request headers an agent receives.

### Events the agent cannot decode

For most events the proxy acts on the decision in the `AgentResponse` it gets
back, whichever one it is, so none of them can mean "this event could not be
read". A server that cannot decode such an event therefore does not answer it
with a decision. For every event, `UdsAgentServerV2` logs the
failure at ERROR, with the agent id, the event, the event's `correlation_id` and
the size of its payload. The payload is not logged, and the decoder's own
message, which can quote a value from it, goes only to the DEBUG log. What
happens to the connection depends on whether the proxy uses the reply.

**An event the proxy acts on closes the connection.** This covers
`RequestHeaders`, `RequestBodyChunk`, `ResponseHeaders`, `ResponseBodyChunk`,
`WebSocketFrame` and `Configure`. The proxy sees the connection end and fails
the calls waiting on it, and the filter's `failure-mode` applies as for any
failed call:

- **`RequestHeaders`, `RequestBodyChunk`, `ResponseHeaders`,
  `ResponseBodyChunk`:** `closed` blocks, with a 503 (504 for a timeout);
  `open` carries on without that agent's decision.
- **`WebSocketFrame`:** `closed` closes the WebSocket with code 1011 and the
  reason "Agent error"; `open` passes the frame on.
- **`Configure`:** the connection counts as failed rather than as having
  accepted its configuration.

The proxy multiplexes the calls of many requests over each connection, so
closing it fails the other calls in flight on it too, not only the one whose
event could not be decoded. A closed connection keeps being chosen until the
pool marks it unhealthy (after three consecutive failures on it, or at the next
health check, every 10 s by default), and the calls sent to it in the meantime
fail too. The pool's maintenance then opens a replacement. A handler that
panics ends the connection's task and has the same effect.

**`RequestComplete` keeps the connection.** The proxy does not use the reply to
this event, and it never affects the client, so the server logs the failure at
ERROR and carries on with the next event on the connection; calls for other
requests are not affected. When the payload holds a `correlation_id`, the
server replies to the call with an `Allow`. This `Allow` is not a decision: it
only ends the call, and the proxy discards it. When the payload holds no
`correlation_id`, no reply could be matched to the call, so there is none, and
the call ends when the proxy stops waiting for it (300 ms per agent).

### Example Frame

```
00 00 00 4A 10 {"request_id":1,"method":"GET","uri":"/api/users"...}
└────┬─────┘ └┘ └──────────────────────┬────────────────────────┘
   74 bytes  │         JSON payload (RequestHeaders)
             │
    Type: RequestHeaders (0x10)
```

### Handshake Protocol

Connection establishment requires a handshake. Both messages are always JSON;
the encoding negotiated in it applies to every message after it.

```rust
pub struct UdsHandshakeRequest {
    pub supported_versions: Vec<u32>,         // [2]
    pub proxy_id: String,
    pub proxy_version: String,
    pub config: Option<serde_json::Value>,    // The agent's `config { }` block
    pub supported_encodings: Vec<UdsEncoding>, // Omitted when only JSON
}

pub struct UdsHandshakeResponse {
    pub protocol_version: u32,
    pub capabilities: UdsCapabilities,
    pub success: bool,
    pub error: Option<String>,
    pub encoding: UdsEncoding,                 // Defaults to JSON
}
```

The proxy waits at most the agent's connect timeout (`connect-timeout-ms`,
default 5 s; `AgentPoolConfig::connect_timeout`, `set_connect_timeout` on the
clients) for the connection to be accepted and the handshake answered, on
both transports. An agent that accepts the connection and never answers fails
that connection like any other failed connect: it is not used, the agent's
filters follow their `failure-mode`, and the pool retries in the background
with backoff. The proxy's startup does not wait for it beyond that timeout
(plus 5 s for the configuration below), and the pool's connections to an
agent are opened at the same time rather than one after another.

## Configuration delivery

The `config { }` block of an agent in the proxy's KDL is delivered on **every
connection** the proxy makes to the agent: each pooled connection, and every
reconnect after the agent restarts. A connection carries no request before
its configuration has been delivered.

```kdl
agent "waf" type="custom" {
    unix-socket "/run/zentinel/waf.sock"
    config {
        paranoia-level 2
    }
}
```

The block is converted to JSON (`{"paranoia-level": 2}`) and sent twice per
connection:

1. **In the handshake** — `UdsHandshakeRequest.config` (UDS) or
   `HandshakeRequest.config_json` (gRPC, `"{}"` when there is none). It reaches
   `AgentHandlerV2::on_handshake`, whose default ignores it.
2. **As a Configure message** right after the handshake, which the SDK servers
   hand to `AgentHandlerV2::on_configure(config, version)`:
   - **UDS:** message `0x17` with payload
     `{"correlation_id": "...", "config": {...}, "config_version": null}`. The
     agent answers with an `AgentResponse` carrying that `correlation_id`
     (`UdsAgentServerV2` does this): `Allow` accepts, anything else rejects.
     The proxy waits for the longer of the agent's timeout and 5 s.
   - **gRPC:** `ProxyToAgent.configure` (`ConfigureEvent`, `is_initial: true`),
     followed by a `Ping`. The protocol has no reply to a configure event, so
     an agent that rejects it ends the stream (`GrpcAgentServerV2` does this);
     the `Pong` confirms it was handled.

A connection whose agent rejects its configuration, or does not answer in
time, is not used: it counts as a failed connection, the pool keeps retrying
it, and the agent's filters fail open or closed by their `failure-mode`.
Rejections are logged at ERROR. An agent without a `config { }` block is sent
no Configure message.

`on_configure` is therefore called once per connection, several times for
one agent process (once per pooled connection), and again after every
reconnect. It must be idempotent: applying the same configuration again
should not reset state such as rate-limit buckets.

The configuration is sent only when a connection is made; there is no
in-place reconfigure. A reload that changes an agent, its `config { }` block
included, rebuilds that agent before the new routes go live, so the new
configuration arrives the same way, on the rebuilt agent's connections.
Unchanged agents keep their connections and are not sent it again.

Reverse connections (below) are registered by the agent and are sent no
configuration.

---

## Reverse Connections

Reverse connections allow agents to connect to the proxy instead of the proxy connecting to agents. This enables:

- Agents behind NAT/firewalls
- Dynamic agent scaling
- Load-based connection management

### Registration Protocol

When an agent connects via reverse connection:

```
Agent                                    Proxy
  │                                        │
  │ ──── Connect to listener socket ─────► │
  │                                        │
  │ ──── RegistrationRequest ────────────► │
  │                                        │
  │ ◄──── RegistrationResponse ─────────── │
  │                                        │
  │        (normal v2 protocol)            │
  │                                        │
```

### Registration Messages

```rust
pub struct RegistrationRequest {
    pub protocol_version: u32,       // Must be 2
    pub agent_id: String,            // Unique agent identifier
    pub capabilities: UdsCapabilities,
    pub auth_token: Option<String>,  // Optional authentication
    pub metadata: Option<Value>,     // Additional agent metadata
}

pub struct RegistrationResponse {
    pub accepted: bool,
    pub error: Option<String>,
    pub assigned_id: Option<String>, // Proxy-assigned connection ID
    pub config: Option<Value>,       // Optional pushed configuration
}
```

### Listener Configuration

```rust
pub struct ReverseConnectionConfig {
    pub handshake_timeout: Duration,      // Default: 10s
    pub max_connections_per_agent: usize, // Default: 4
    pub require_auth: bool,               // Default: false
    pub allowed_agents: Option<Vec<String>>,
}
```

---

## Message Types (Detailed)

### RequestHeaders

Sent when HTTP request headers are received.

```rust
pub struct RequestHeadersMessage {
    pub request_id: u64,              // Unique ID for this request
    pub metadata: RequestMetadata,
    pub method: String,
    pub uri: String,
    pub headers: Vec<(String, String)>,
    pub has_body: bool,               // Whether body chunks will follow
}
```

#### Verified client certificate

`RequestMetadata::client_cert_chain` is the client certificate chain the
listener verified on the connection, leaf first, each certificate
base64-encoded DER (standard alphabet, with padding). It is set only on a
listener with `client-auth`, where the TLS handshake checked the chain against
the listener's `ca-file`, and is `None` everywhere else. It comes from the
connection, never from a request header, so an agent can take an identity
from it, such as a SPIFFE ID in the leaf's URI SAN.

Over JSON (Unix sockets, reverse connections) the field is left out when there
is no chain, and an agent that predates it ignores it. Over gRPC it is
`repeated string client_cert_chain = 12` in `RequestMetadata`, empty when
there is no chain.

### RequestBodyChunk

Sent for each chunk of the request body. `chunk_index` counts from 0, and
`is_last` is set on the final chunk, which is sent once. In `request-body-mode
"stream"` the final chunk is empty when the body ends without data of its own:
a chunked body ends with a chunk that has none, and HTTP/2 can end a stream
with an empty DATA frame. An agent that was sent no chunk of a request body is
not sent an empty one.

```rust
pub struct RequestBodyChunkMessage {
    pub request_id: u64,
    pub chunk_index: u32,
    pub data: String,                 // Base64-encoded bytes
    pub is_last: bool,
}
```

### ResponseHeaders

Sent when response headers are received from upstream.

```rust
pub struct ResponseHeadersMessage {
    pub request_id: u64,
    pub status_code: u16,
    pub headers: Vec<(String, String)>,
    pub has_body: bool,
}
```

**Header values.** A header value is bytes, and the `headers` of both messages
are strings. A value that is valid UTF-8 (`café`) is sent as that text. Any
other value is sent with each byte as the Unicode code point of the same value
(U+0000 to U+00FF, as if read as ISO-8859-1): the byte `0xE9` is sent as
`é`. The choice is made for the value as a whole: `caf\xC3\xA9\xFF` is not
valid UTF-8, so all its bytes are mapped one by one and it is sent as `cafÃ©ÿ`.
A value is never sent as an empty string because of its bytes. The upstream and
the client receive the original bytes, unless an agent changes that header.

The mapping is not reversible. The values `caf\xE9` (ISO-8859-1) and
`caf\xC3\xA9` (UTF-8) are different bytes, and both are sent as `café`. From
the string alone, an agent cannot tell which bytes the client or the upstream
sent, and cannot detect that a value was not valid UTF-8.

A value an agent writes in a header change is a string, and is written as its
UTF-8 bytes: an agent that writes back the `café` it received for `caf\xE9`
makes the upstream receive `caf\xC3\xA9`.

### ResponseBodyChunk

Sent for each chunk of the response body.

```rust
pub struct ResponseBodyChunkMessage {
    pub request_id: u64,
    pub chunk_index: u32,
    pub data: String,                 // Base64-encoded bytes
    pub is_last: bool,
}
```

### Decision

Agent's processing decision for a request.

```rust
pub struct DecisionMessage {
    pub request_id: u64,
    pub decision: Decision,
    pub request_headers: Vec<HeaderOp>,
    pub response_headers: Vec<HeaderOp>,
    pub audit: Option<AuditMetadata>,
}

pub enum Decision {
    Allow,
    Block { status: u16, body: Option<String>, headers: Option<HashMap<String, String>> },
    Redirect { url: String, status: u16 },
    Challenge { challenge_type: String, params: HashMap<String, String> },
}
```

#### How the proxy answers a decision in the request phases

In the request-headers and request-body phases (streamed or buffered),
every decision but `Allow` stops the request: it is never proxied, and the
proxy answers the client itself.

| Decision | Response |
|----------|----------|
| `Allow` | The request is proxied, with the agent's header changes. |
| `Block` | `status`, with the agent's `body` and `headers`. Without a body, the route's error page for the status, or the default refusal. |
| `Redirect` | `status` with `Location: <url>`. The status must be 301, 302, 303, 307 or 308; any other is answered as 302. A `url` that is not a valid header value is refused with 500. |
| `Challenge` | See below. |

The proxy cannot run a challenge itself, so a `Challenge` fails closed:
the client gets a response built from the challenge's `params` (names
matched case-insensitively), and the upstream is never contacted.

| Param | Effect |
|-------|--------|
| `www-authenticate` | An HTTP authentication challenge: `401 Unauthorized` with this value as the `WWW-Authenticate` header. Without it the status is `403 Forbidden` (CAPTCHA, JavaScript, proof-of-work and other challenges). |
| `body` | The response body, e.g. the challenge page. Without one, the route's error page for the status, or the default refusal. |
| `content-type` | The `Content-Type` of `body`; ignored without a `body`. |

Other params (`token`, `challenge_url`, ...) are not sent to the client;
an agent that wants the client to see them puts them into `body`. The proxy
logs the challenge type (and the param names, not their values) at INFO.

#### When an agent gets the request body

An agent gets `RequestBodyChunk` events when it subscribes to them
(`events "request_body"`), its route filter does not set `inspect-body
#false`, and `waf { body-inspection { inspect-request-body #false } }` is
not set. No `waf` block is needed (one used to be, and without it no
agent got a request body). Without a `waf` block, bodies of every content
type are sent; with one, those in its `body-inspection { content-types }`
(an entry also covers `type/<name>+subtype`, as `application/json` covers
`application/vnd.api+json`), and those of a request that has a body and no
`Content-Type` unless `inspect-untyped-bodies #false` is set there. A
`Content-Type` with a byte outside visible ASCII is sent either way.

In `request-body-mode "buffer"` an agent is sent the whole body in one
`RequestBodyChunk` event with `is_last` set, or none of it. A body longer
than `body-inspection { max-inspection-bytes }` (1 MiB by default, counted
as received) is not sent in part: the filter's
`failure-mode` applies, as for a body over the agent's own
`max-request-body-bytes` -- `closed` refuses the request with 413, `open`
skips the agent. A body of exactly `max-inspection-bytes` is sent whole.
With `max-inspection-bytes 0` every body that is not empty is over the limit;
`inspect-request-body #false` keeps bodies from the agents instead. The
upgrade note and the ways to accept larger bodies are in the config
reference ([BodyInspectionPolicy](../../../config/docs/schema.md#bodyinspectionpolicy)).

A request body in a `Content-Encoding` is sent to the agent decoded, when
it is in one supported coding (`gzip`, `deflate`, `br`),
`body-inspection { decompress }` (on by default) is on, and the body is
held whole: not with `request-body-mode "stream"`, and, with `"hybrid"`,
not past its threshold. The `Content-Encoding` header in the request
headers event is as the client sent it. Any other coded body cannot be
inspected as sent, and the filter's `failure-mode` applies -- `closed`
refuses the request with 415, `open` skips the agent, which is sent none of
the body, with a warning. A body that cannot be decoded (invalid data, over
the ratio limit) is refused with 400 or skipped the same way. A body that
decodes to more than `max-inspection-bytes` is over the limit above: 413 or
skipped, in every mode that decodes it (`buffer`, `hybrid` within its
threshold, `inspect-first`), though only `buffer` stops a body that is not
coded at that size (the agent's own `max-request-body-bytes` applies in every
mode). One that reaches `max-decompression-ratio` first fails to decode, as
above. See
[Content-coded request bodies](../../../config/docs/schema.md#content-coded-request-bodies).

#### What the upstream sees of a request refused on its body

The proxy connects to the upstream and sends the request line and headers
before it reads the client's body, so a request refused in the
request-body phase has already been *started* upstream: the upstream sees
its headers, then the connection closes without the body. In
`request-body-mode "buffer"` (and for the part `hybrid` buffers) no byte
of the body is forwarded until the agents have decided on it, so a refused
body never reaches the upstream. In `stream` mode each chunk is forwarded
once the agents have allowed it; a refused chunk is never forwarded, but
the chunks allowed before it have been.

`request-body-mode "inspect-first"` (zentinelproxy/zentinel#608) avoids
even that: the proxy reads the whole body and has the agents decide on it
*before* it chooses or contacts an upstream. A refused request never
reaches the upstream at all, and the agents' request-header changes on the
body are applied. It is bounded by the route's body-size limit (413 above
it) rather than the inspection limit, holds the whole body in memory, and
the upstream request starts only after the full upload -- which is why it
is opt-in. It is a request mode only.

When several body agents on one route ask for different modes, one mode
is used for all of them, the most conservative: `inspect-first`, else
`buffer`, else `hybrid` with the largest threshold, else `stream`.

#### Header changes on an allowed request

`request_headers` and `response_headers` of an `Allow` decision are
applied as follows (zentinelproxy/zentinel#596):

| Phase | `request_headers` | `response_headers` |
|-------|-------------------|--------------------|
| Request headers | Applied to the request sent upstream. | Applied to the response sent to the client. |
| Request body (buffered or streamed) | **Dropped**, with a warning logged once per agent. | Applied to the response sent to the client. |
| Request body (`inspect-first`) | Applied to the request sent upstream. | Applied to the response sent to the client. |
| Response headers | -- | Applied to the response sent to the client. |

Response-header changes from the request phases are applied first, so an
agent consulted on the response headers has the last word on a header.
On a streamed body, a change made after the upstream has already answered
comes too late and is not applied.

Request-header changes from the request-body phase cannot be applied: the
proxy sends the upstream request's header before it reads the client's
body, in every `request-body-mode` but `inspect-first`, so the header is
gone by the time any body decision is made. An agent that needs to change
request headers does it on `RequestHeaders`, or uses `inspect-first`.

In the response phases, only `Block` is acted on so far; `Redirect` and
`Challenge` there are tracked in zentinelproxy/zentinel#588.

### CancelRequest

Cancels processing for a specific request.

```rust
pub struct CancelRequestMessage {
    pub request_id: u64,
    pub reason: Option<String>,
}
```

---

## Request Lifecycle

### Normal Flow

```
┌─────────┐    RequestHeaders     ┌─────────┐
│  Proxy  │ ───────────────────► │  Agent  │
│         │                       │         │
│         │    RequestBodyChunk   │         │
│         │ ───────────────────► │         │
│         │    (repeat)           │         │
│         │                       │         │
│         │    Decision           │         │
│         │ ◄─────────────────── │         │
│         │                       │         │
│         │    ResponseHeaders    │         │
│         │ ───────────────────► │         │
│         │                       │         │
│         │    Decision           │         │
│         │ ◄─────────────────── │         │
└─────────┘                       └─────────┘
```

### Cancellation Flow

```
┌─────────┐    RequestHeaders     ┌─────────┐
│  Proxy  │ ───────────────────► │  Agent  │
│         │                       │         │
│         │    CancelRequest      │         │
│         │ ───────────────────► │         │
│         │                       │         │
│         │    (agent cleans up)  │         │
└─────────┘                       └─────────┘
```

---

## Protocol Guarantees

### Ordering

1. Messages for a single `request_id` are delivered in order
2. Messages for different requests may be interleaved
3. `CancelRequest` is processed immediately, discarding pending messages

### Reliability

1. Each message must be acknowledged (Decision for requests)
2. Timeouts are enforced per-message and per-request
3. Connection failures trigger reconnection with backoff

### Concurrency

1. Multiple requests can be in-flight simultaneously
2. `max_concurrent_requests` in capabilities limits concurrency
3. Backpressure via flow control (gRPC) or queue bounds (UDS)

---

## Compatibility

### Version Negotiation

- gRPC: Service name includes version (`AgentProcessorV2`)
- UDS: `protocol_version` field in handshake
- Reverse: `protocol_version` field in registration

Agents should reject connections with incompatible versions.

---

## Performance Considerations

### gRPC

- Use HTTP/2 connection pooling
- Enable flow control for backpressure
- Consider TLS session resumption

### UDS Binary

- Pre-allocate message buffers
- Use vectored I/O for large bodies
- Batch small messages when possible

### Reverse Connections

- Maintain connection pool per agent
- Implement health checking
- Use least-connections load balancing
