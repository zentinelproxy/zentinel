# WebSocket Inspection

How Zentinel passes WebSocket connections through, and what it does with the
frames of a route that inspects them.

## Overview

A route with `websocket #true` accepts WebSocket upgrades and tunnels the
connection to the upstream. The proxy does not read the frames.

A request that asks for an upgrade is handled like any other until the
upstream answers it with `101 Switching Protocols`. A body sent with it goes
to the route's body agents and inference checks, and counts towards
`max-body-size`. If the upstream answers with another status, the response
goes to the agents that subscribe to the response body, as any response
does. Only what follows a 101 is the connection's data. If the upstream
answers with a 101 before such a body is complete, what follows is read as
the connection's data: the part of the body held for agents that decide on
the whole body is not forwarded, and the proxy logs a warning.

A route that also sets `websocket-inspection #true` has the proxy decode the
frames of each connection, in both directions, and send them to the agents on
the route's filter chain that subscribe to `websocket_frame` events. An agent
can allow a frame, drop it, or close the connection.

```kdl
agents {
    agent "ws-filter" type="custom" {
        unix-socket "/var/run/ws-filter.sock"
        events "websocket_frame"
        timeout-ms 100
    }
}

filters {
    filter "ws-filter" {
        type "agent"
        agent "ws-filter"
        failure-mode "closed"
    }
}

routes {
    route "chat" {
        matches { path-prefix "/chat" }
        upstream "chat-backend"
        websocket #true
        websocket-inspection #true
        websocket-max-frame-size "4MB"   // default 1MB
        filters "ws-filter"
    }
}
```

| Option | Default | Description |
|--------|---------|-------------|
| `websocket` | `false` | Accept WebSocket upgrades on the route |
| `websocket-inspection` | `false` | Decode the route's frames and send them to its agents |
| `websocket-max-frame-size` | `1MB` | Largest frame payload that is decoded. A byte count or a size such as `"4MB"`, from 1 byte to 16MB |

Agents that subscribe to the response body (`events "response_body"`) are
not used on a WebSocket connection: a `101 Switching Protocols` has no body.
The 101 is sent without the `Connection: close` and chunked framing the
proxy gives a response whose body agents inspect, so a route with such an
agent still accepts upgrades. An agent that subscribes to `response_headers`
sees the 101's headers. Frames go to an agent only on a route with
`websocket-inspection`, and only if it subscribes to `websocket_frame`.

A route without `websocket-inspection` is not affected by anything else on
this page: its upgrade request is passed on as it came, and its frames are
not read. `zentinel lint` warns about a route that sets
`websocket-max-frame-size` without `websocket-inspection`, since the limit
is not used there.

## Agent transports

Frames go only to an agent on a `unix-socket`. The proxy does not send frames
to a `grpc` agent: the gRPC `AgentResponse` message has no WebSocket decision,
so an agent's answer to a frame could not be carried back.

A `grpc` agent that lists `websocket-frame` (or `websocket_frame`) in its
`events` makes the configuration invalid. It is refused at startup and on a
reload, and `zentinel test` reports it, with a message that names the agent.
This holds whether or not a route that inspects frames uses the agent. Remove
the event from the agent, or serve it over a Unix socket. A `grpc` agent is
still used for the other events it lists.

## Extensions

The proxy decodes frames itself and implements no WebSocket extension. An
extension that was negotiated would change what a frame looks like. For
example, `permessage-deflate` sets the RSV1 bit on a compressed frame and
compresses its payload, and the proxy could neither decode the frame as
specified nor show an agent the data inside.

So on a route with `websocket-inspection #true`, the proxy removes the
`Sec-WebSocket-Extensions` header from the upgrade request before it goes to
the upstream, whatever extensions it offered and however many header lines it
came in. The upstream has nothing to accept, and the connection runs without
extensions. Compression is not used on the route.

Removing every extension, and not only `permessage-deflate`, keeps this rule
independent of how the header is written, and of extensions that use RSV bits
other than RSV1.

This applies to every route with `websocket-inspection #true`, whether or not
an agent subscribes to frame events.

## Frames that cannot be decoded

A frame cannot be decoded when:

| Cause | Close status | Reason text |
|-------|--------------|-------------|
| The payload is larger than `websocket-max-frame-size` | 1009 (message too big) | `frame too large` |
| An RSV bit is set | 1002 (protocol error) | `unsupported RSV bits` |

The limit is checked when the frame header has been read, before the payload
arrives. No agent is shown such a frame.

The bytes of a frame that cannot be decoded are **not forwarded**, in either
direction, and neither is anything that follows: with the frame unread, the
position of the next one in the stream is not known. Frames that arrived in
the same read before it, and that the agents allowed, are forwarded first (for
a frame from the client, see the caveat below). The proxy then closes the
connection:

- **A frame from the client.** The client is sent a close frame with the
  status above, and the connection to the upstream is closed. The upstream
  receives none of the frame. If frames before it were forwarded, the
  connection to the upstream is closed when the client answers the close
  frame or sends more data, or when the upstream sends data. Those frames
  are handed to the upstream when the close frame is sent, so if the
  client's answer, or other data from it or from the upstream, is read
  before they have been written to the upstream, the connection ends first
  and they do not reach it.
- **A frame from the upstream.** The client is sent a close frame with the
  status above after any frames that came before it, and nothing more from
  the upstream is forwarded. The connection ends when the client answers the
  close frame, or when the upstream sends more data after the close frame has
  been written, whichever comes first. If neither happens, the connection
  stays open until a timeout of the route ends it.

A client that is still writing a frame larger than the limit when the proxy
closes the connection may see the connection reset before it has read the
close frame.

Each time this happens the proxy logs a warning,
`WebSocket frame could not be decoded, closing the connection`, with the
`correlation_id` (the agent correlation ID of the upgrade request, as in the
other WebSocket frame logs), the `direction` (`c2s` or `s2c`), the close
`code` and the decode `error`, and counts it in
`zentinel_blocked_requests_total` with the reason `websocket_frame_undecodable`.

### Relation to `failure-mode`

The `failure-mode` of an agent filter says what a failed call to the agent
means: `open` lets the frame through, `closed` closes the connection.

A frame that cannot be decoded is never sent to an agent, so there is no call
to fail, and `failure-mode` does not apply. The connection closes under either
setting. Raise `websocket-max-frame-size` if the route carries larger frames
legitimately.

### Frames too large for an agent

`websocket-max-frame-size` bounds what the proxy decodes. What an agent can be
sent is bounded by its transport (see [Agent transports](#agent-transports)):
one message over a Unix socket is at most 16MiB. A frame is sent to the agent
base64-encoded, which makes it about 1.33 times as large, so a frame of about
12MiB is already too large.

A frame that is within `websocket-max-frame-size` and too large for the agent's
transport is a failed call to the agent, and follows the agent filter's
`failure-mode`: `open` forwards the frame without the agent having seen it,
`closed` closes the connection. Over a Unix socket, and a reverse connection,
which uses the same framing, the proxy refuses the message before it sends it,
and logs `V2 agent WebSocket frame call failed` with the error `Message too
large`. Only that call fails: the connection to the agent stays open, and
the call is not counted toward the failures in a row that take a connection
out of use, as an error of the connection, or toward the agent's circuit
breaker, so other calls to the agent are not affected. It is still counted as
a request and in the agent's failed calls. Keep `websocket-max-frame-size`
below what the agents' transport carries if every frame must be seen.

### Memory

A frame is held whole until it can be decoded, so a connection can hold one
frame of up to `websocket-max-frame-size` bytes in each direction. A frame at
the limit is also alive as a decoded copy of its payload, as base64, and as
the message to the agent. As a rough budget, plan for

    connections x 2 directions x websocket-max-frame-size x 5

bytes in the worst case, and choose the limit with the number of concurrent
connections on the route in mind.

## Decisions of agents

| Agent decision | Effect |
|----------------|--------|
| Allow | The frame is forwarded |
| Drop | The frame is not forwarded; the connection stays open |
| Close | The connection is closed |
| Failed call, `failure-mode "open"` | The frame is forwarded |
| Failed call, `failure-mode "closed"` | The connection is closed |

See [Agents](agents.md) for how a filter's `failure-mode` and timeout are
chosen.

### Closing the connection

When an agent closes the connection, the client is sent a close frame with the
agent's status and reason, changed only where a client would not accept them
(see below). Under `failure-mode "closed"`, a frame the agent could not decide
on closes the connection the same way, with 1011 and the
reason `Agent error` (the call failed), `Gateway timeout` (it timed out) or
`Service unavailable` (the agent is not loaded, or its circuit breaker is
open). The frame the decision was made on is not forwarded, and nor is
anything after it. Frames that arrived in the same read before it, and that
the agents allowed, are forwarded first, as before a frame that cannot be
decoded:

- **A frame from the client.** The client is sent the close frame. If no
  frames before it were forwarded, the connection then ends, the connection
  to the upstream included; a client that is still sending may see the
  connection reset before it has read the close frame. If frames before it
  were forwarded, the connection to the upstream is closed when the client
  answers the close frame or sends more data, or when the upstream sends
  data, with the same caveat as for a frame that cannot be decoded: if one of
  these is read before those frames have been written to the upstream, they
  do not reach it.
- **A frame from the upstream.** The client is sent any frames that came
  before it, then the close frame, and nothing more from the upstream is
  forwarded. The connection ends when the client answers the close frame, or
  when the upstream sends more data after the close frame has been written,
  whichever comes first. If neither happens, the connection stays open until
  a timeout of the route ends it.

The client is sent nothing after the close frame.

A client fails the connection on a close frame with a status it does not
accept, or with a payload longer than 125 bytes (RFC 6455, sections 5.5 and
7.4), instead of reporting the close. So the agent's status and reason are
changed where they would not fit:

- A status other than 1000-1003, 1007-1013 and 3000-4999 is sent as 1008
  (policy violation). 1005, 1006 and 1015 must not be sent in a close frame,
  the others outside these ranges are reserved or not used, and clients such
  as tungstenite also reject 1014.
- A reason longer than 123 bytes is cut to 123 bytes at a character boundary.

When it changes either, the proxy logs the warning
`Agent's WebSocket close is not valid in a close frame, sending it adjusted`,
with the `correlation_id`, the `direction` (`c2s` or `s2c`), the agent's
status (`agent_code`) and the length of its reason (`agent_reason_len`), and
the `code` and `reason_len` it sends.

When it closes the connection, the proxy logs the warning
`WebSocket connection closed by agent (client->server)` or
`(server->client)`, also when `failure-mode "closed"` made the decision, with
the `correlation_id`, the `agent_correlation_id`, and the close `code` and
`reason` the client is sent. The decision is counted in
`zentinel_websocket_frames_total` with `decision="close"`.

## Frames from the upstream and the runtime

Frames from the upstream are inspected from a filter that cannot be async, so
it waits for the agent on a thread of the proxy's tokio runtime. That is only
possible on a multi-thread runtime. Where the runtime is not multi-threaded,
the frames from the upstream are forwarded without inspection, and the warning
`WebSocket frame inspection skipped (server->client)` is logged each time.
