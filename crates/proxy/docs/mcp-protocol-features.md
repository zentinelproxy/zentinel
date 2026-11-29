# MCP Protocol Features by Route Kind

An MCP route is one of two kinds:

- **Proxied**: a route with an `mcp` block and no `upstreams` inside it (or
  one upstream). Requests are checked against the route's policy and
  forwarded to the route's server; responses come back as the server sent
  them.
- **Multiplexed**: an `mcp` block with two or more `upstreams`. Zentinel is
  the MCP endpoint. It answers some requests itself, merges listings from
  every server, and proxies each tool call or prompt to the server its
  prefix names. A feature works here only if the gateway implements it.

The MCP code targets revision **2026-07-28** and accepts the earlier
Streamable HTTP revisions 2025-03-26, 2025-06-18 and 2025-11-25. The two
generations differ a lot. 2026-07-28 removed sessions, the `initialize`
handshake, the `GET` stream, `Last-Event-ID` resumption, server-initiated
requests, `ping` and `logging/setLevel`. It added `server/discover`,
`subscriptions/listen` and input requests embedded in results (multi
round-trip requests, MRTR). The table covers both generations. Each row is
tested in `crates/proxy/tests/mcp_protocol_features_test.rs` (named in the
last column).

| Feature | Revision | Proxied | Multiplexed | Test |
|---|---|---|---|---|
| `GET` stream for server messages | ≤ 2025-11-25 | Passes through | `405 Method Not Allowed`, `Allow: POST` | `a_get_stream_and_its_resumption` |
| Resuming a stream: `GET` with `Last-Event-ID` | ≤ 2025-11-25 | Passes through; the server replays | `405`: streams are not resumable | `a_get_stream_and_its_resumption` |
| `DELETE` to end a session | ≤ 2025-11-25 | Passes through | `405` | `a_session_delete` |
| Client notifications (`notifications/initialized`, `notifications/roots/list_changed`) | all | Pass through | `202 Accepted`, no body; not forwarded | `a_client_notification` |
| `notifications/cancelled` from the client | ≤ 2025-11-25 | Passes through | `202`; sent to every server the client holds a session with | `a_cancellation_notification` |
| Cancelling by closing the call's stream | 2026-07-28 | The close reaches the server | The close reaches the server (calls are proxied) | `closing_a_streamed_call_reaches_the_server` |
| Server-to-client requests (`sampling/createMessage`, `elicitation/create`, `roots/list`) sent on a stream | ≤ 2025-11-25 | Pass through, and so does the client's answer | Not offered: servers are initialised with no client capabilities, so a conforming server sends none. A client's answer is refused with `400` | `the_gateway_declares_no_client_capabilities_upstream`, `a_client_response_to_a_server_request` |
| Input requests embedded in a result (MRTR: `InputRequiredResult`, retry with `inputResponses` / `requestState`) | 2026-07-28 | Pass through | Pass through; the retry goes to the same server by its prefix, with the client's `_meta` capabilities | `input_required_results_and_their_retry` |
| Progress and log notifications on a call's stream (`notifications/progress`, `notifications/message`), SSE event ids | all | Pass through | Pass through | `progress_notifications_on_a_streamed_call` |
| Change notifications (`tools/list_changed`, `prompts/list_changed`, resource updates) via `subscriptions/listen` | 2026-07-28 | Pass through | Not implemented: `-32601`, HTTP `404` | `subscriptions_listen` |
| Change notifications on the `GET` stream | ≤ 2025-11-25 | Pass through | Not available (`GET` gets `405`). `listChanged` is not advertised | `a_get_stream_and_its_resumption`, `initialize_and_version_negotiation` |
| `server/discover` | 2026-07-28 | Passes through | Answered by the gateway: supported revisions, `tools` and `prompts` | `server_discover` |
| `initialize` and version negotiation | ≤ 2025-11-25 | Passes through | Answered by the gateway with the client's own revision when it is one of the four above, otherwise 2026-07-28 | `initialize_and_version_negotiation` |
| `ping` | ≤ 2025-11-25 | Passes through | Answered by the gateway (`{}`) | `ping` |
| `logging/setLevel` | ≤ 2025-11-25 | Passes through | Not implemented: `-32601` | `methods_the_gateway_does_not_implement` |
| `completion/complete` | all | Passes through | Not implemented: `-32601` | `methods_the_gateway_does_not_implement` |
| `resources/subscribe` and all `resources/*` | ≤ 2025-11-25 | Pass through | Refused: `-32601` (a resource URI cannot carry a server prefix) | `methods_the_gateway_does_not_implement` |
| Caching hints on listings (`resultType`, `ttlMs`, `cacheScope`) | 2026-07-28 | Pass through | Merged listings carry `resultType: "complete"`, `ttlMs: 0`, `cacheScope: "private"` | `a_first_listing_reaches_upstreams_on_both_generations` (in `mcp_upstream_revisions_test.rs`) |

## Servers behind a multiplexed route

The gateway speaks to each server on that server's revision, not the
client's. The tests are in `crates/proxy/tests/mcp_upstream_revisions_test.rs`,
against a strict 2025-06-18 server and a server that speaks only 2026-07-28.

| Server speaks | How the gateway finds out | Handshake | Every request carries | Test |
|---|---|---|---|---|
| 2025-03-26 to 2025-11-25 | `server/discover` is refused with a `4xx` that is not a 2026-07-28 error, or answered with an error in a `200` | `initialize` (no `MCP-Protocol-Version` header), then `notifications/initialized` | `MCP-Protocol-Version` set to the revision the server answered `initialize` with; its `Mcp-Session-Id` | `a_first_listing_reaches_upstreams_on_both_generations`, `tool_calls_reach_upstreams_on_both_generations` |
| 2026-07-28 | `server/discover` succeeds, or is refused with a 2026-07-28 error (`-32020`, `-32021`, `-32022` naming 2026-07-28, or `-32601` with `404`) | None | `_meta` with `io.modelcontextprotocol/protocolVersion`, `clientCapabilities` (the client's own on a proxied call from a 2026-07-28 client, otherwise `{}`) and `clientInfo`; `MCP-Protocol-Version`, `Mcp-Method`, and `Mcp-Name` for `tools/call` and `prompts/get`; no session | `a_first_listing_reaches_upstreams_on_both_generations`, `tool_calls_reach_upstreams_on_both_generations` |

- **Detection** follows 2026-07-28, Streamable HTTP, Backward Compatibility:
  a client "MAY detect which era the server implements by attempting a
  modern request first". On `400` it inspects the body: "If the body contains
  a recognized modern JSON-RPC error, the server speaks a modern version of
  MCP [...] If the body is empty or is not a recognized modern JSON-RPC error,
  fall back to `initialize`". A `-32022` whose `supported` list names only
  earlier revisions is a dual-era server that does not speak 2026-07-28, and
  gets `initialize`. A `5xx` or no answer is not cached and fails the request.
- **The result is cached** per server URL for the life of the process
  ("Clients SHOULD cache the result for the lifetime of the [...] origin
  (HTTP) [...] re-probing if the cached assumption later fails"), and what was
  agreed with each server (revision and session) is kept in the client's
  session token.
- **Proxied calls** have the client's `MCP-Protocol-Version`, `Mcp-Method`,
  `Mcp-Name` and `Mcp-Session-Id` replaced with the ones for the server's
  revision. `Mcp-Name` then names the tool without its prefix, as the
  rewritten body does. `Mcp-Param-*` headers pass through: the arguments are
  not rewritten.
- **Listings** are sent to every server at once. A server the client holds
  nothing for is connected to first, because a 2025 server "that require[s] a
  session ID SHOULD respond to requests without an `MCP-Session-Id` header
  (other than initialization) with HTTP 400 Bad Request" and some refuse
  requests before `notifications/initialized`. If a server answers a listing
  with `400` or `404` (other than `404` with `-32601`), the gateway probes it
  again, reconnects and asks once more; 2025-11-25: a client receiving `404`
  for its session "MUST start a new session". The client's response carries
  the updated token (`a_listing_reopens_a_session_the_upstream_ended`). A
  server that has no prompts is left out of `prompts/list` without a retry
  (`a_prompt_listing_skips_an_upstream_without_prompts`).
- **The session token** records, per server, the revision and the session.
  A token from before this was recorded is not read, and its servers are
  initialised again.

## How the multiplexed route refuses

- **Methods the gateway does not implement** get JSON-RPC error `-32601`.
  On a 2026-07-28 request the HTTP status is `404`, which that revision
  requires: "If the server does not implement the requested RPC method, it
  MUST respond with `404 Not Found` and a JSON-RPC error with code
  `-32601`". On earlier revisions the error comes in a `200`, which is what
  their clients expect.
- **`GET` and `DELETE`** get `405` with `Allow: POST`, which both
  generations allow. 2025-11-25 says the server "MUST either return
  `Content-Type: text/event-stream` in response to this HTTP GET, or else
  return HTTP 405 Method Not Allowed", and it "MAY respond" to a `DELETE`
  with 405. 2026-07-28 says: "HTTP GET or DELETE to the MCP endpoint:
  respond with `405 Method Not Allowed`". The gateway does not offer
  resumption. When a server ends a proxied call's stream early, the client's
  `GET` with `Last-Event-ID` is refused rather than routed: an event id
  names a point in one server's stream, and the gateway does not track which
  server issued it. The client sends the request again. 2026-07-28 requires
  the same ("A broken response stream loses the in-flight request").
- **A client's JSON-RPC response** (a body without a method) gets `400` and
  a JSON-RPC error with no `id`, as 2025-11-25 allows. A proxied call
  forwards the client's request with its id unchanged, so a server request
  on that call's stream reaches the client under the server's own id. The
  gateway does not track which server sent it and cannot forward the
  answer.

Each of these is logged and counted in `zentinel_mcp_calls_total` with
`decision="unsupported"`.

## Notes

- **Bodyless `GET` and `DELETE` on proxied routes.** They carry no JSON-RPC
  message, so the route's method and tool policy has nothing to apply to.
  They are forwarded without being judged as an uninspectable body. Before
  #795 the default `on-uninspectable-body deny` refused them with `403`. A
  `GET` or `DELETE` that does carry a body is still judged.
- **Client capabilities on multiplexed routes.** A client on 2025-11-25 or
  earlier declares its capabilities to the gateway, and they are not passed
  to the servers. A client on 2026-07-28 sends them in `_meta` with each
  request, so the servers see them on every proxied call. A server on
  2026-07-28 is sent `{}` for a client on an earlier revision and on the
  gateway's own listings.
- **`notifications/cancelled`** goes only to servers that hold a session.
  2026-07-28 "defines no client-to-server notifications over Streamable
  HTTP"; there, closing the call's stream cancels it.
