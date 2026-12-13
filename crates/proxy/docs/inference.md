# Inference Module

Token-based rate limiting and management for LLM/AI routing.

## Overview

The inference module provides specialized handling for LLM inference endpoints:

- **Token-based rate limiting** - Limits based on token consumption, not just requests
- **Token budgets** - Daily/monthly cumulative usage limits
- **Cost tracking** - Dollar cost attribution per model
- **Guardrails** - Prompt injection and PII detection
- **Model routing** - Route to different providers based on model
- **Fallback** - Automatic failover between providers
- **Streaming support** - Token counting for SSE responses
- **Response caching** - Identical requests answered from memory, per tenant

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                     Inference Pipeline                               │
└─────────────────────────────────────────────────────────────────────┘

     Request
        │
        ▼
┌───────────────────┐
│   Extract Model   │  Parse model from request body
│   & Estimate      │  Count input tokens (tiktoken)
└─────────┬─────────┘
          │
          ▼
┌───────────────────┐
│   Token Rate      │  Check tokens-per-minute limit
│   Limit Check     │  (separate from request rate limit)
└─────────┬─────────┘
          │
     ┌────┴────┐
     │ Limited?│───Yes──▶ Return 429 + retry-after
     └────┬────┘
          │ No
          ▼
┌───────────────────┐
│   Budget Check    │  Check daily/monthly token budget
│                   │
└─────────┬─────────┘
          │
     ┌────┴────┐
     │Exhausted│───Yes──▶ Return 429 + budget error
     └────┬────┘
          │ No
          ▼
┌───────────────────┐
│   Guardrails      │  Prompt injection detection
│   (optional)      │  PII detection (action "block")
└─────────┬─────────┘
          │
     ┌────┴────┐
     │ Blocked?│───Yes──▶ Return 400 + violation details
     └────┬────┘
          │ No
          ▼
┌───────────────────┐
│   Model Routing   │  Select upstream by model pattern
│                   │  gpt-4* → OpenAI, claude-* → Anthropic
└─────────┬─────────┘
          │
          ▼
┌───────────────────┐
│   Upstream Pool   │  Least-tokens-queued balancing
│   Selection       │  Inference-aware health checks
└─────────┬─────────┘
          │
          ▼
┌───────────────────┐
│   Forward         │  Stream response, count output tokens
│   Request         │
└─────────┬─────────┘
          │
          ▼
┌───────────────────┐
│   Cost Tracking   │  Calculate $ cost from token usage
│   & Metrics       │  Update budget, emit metrics
└───────────────────┘
```

## Request body

The token rate limit, the token budget, cost attribution and model routing
work from the request body, so on a route that needs it the whole body is
read in `request_filter`, before an upstream is chosen:

- On a route with `service-type "inference"` and a `rate-limit`, a `budget`,
  `cost-attribution` or a `response-cache`, the body of every request is
  read. On a route with
  `model-routing`, it is read when no `x-model` / `x-model-id` header names
  the model. Other routes are not affected.
- It is read up to the route's body-size limit (`policies { max-body-size }`,
  or the global `limits { max-body-size }`); a body over it is refused with
  `413`, and the upstream is not contacted. It is held in memory, then
  forwarded to the upstream byte for byte.
- It is read once: the prompt check, API schema validation and
  `request-body-mode "inspect-first"` are given the same body.
- The request's tokens are estimated from it (`estimation-method`), and the
  token rate limit and the budget are checked with that estimate. That
  estimate is also the input side of the reconciliation with the count the
  response reports, and of the cost.
- The model is the `x-model` header, else the `x-model-id` header, else the
  top-level `model` string of a JSON body (the OpenAI and Anthropic request
  shape). A header takes precedence over the body. The same model is used for
  routing, for the estimate and for cost attribution. The `model` of a body
  with a `Content-Encoding` other than `identity` is not read (the body is
  not decompressed).
- A proxied MCP tool call is not read. A WebSocket upgrade request is read
  like any other when it carries a body (see
  [WebSocket Inspection](websocket.md)).

The token checks run after the route's other request checks that do not need
the body (request rate limits, geo filters, route filters) and before the
prompt check. On a route with a `response-cache` they run after the prompt
and PII checks and the cache lookup instead (see
[Response caching](#response-caching)).

## Token Rate Limiting

Unlike request-based rate limiting, token rate limiting accounts for the actual computational cost of LLM requests.

### Configuration

```kdl
route "/v1/chat/completions" {
    service-type "inference"
    inference {
        provider "openai"

        rate-limit {
            // Token-based limits
            tokens-per-minute 100000
            burst-tokens 10000

            // Can also combine with request limits
            requests-per-minute 100

            // Per client address (the default) or per header value,
            // see "Keys" below
            key "client-ip"
        }
    }
}
```

### How It Works

1. **Request arrives** - Parse the `model` and `messages` from the request body
2. **Count input tokens** - Use tiktoken (or estimation) to count tokens
3. **Check rate limit** - Verify tokens-per-minute not exceeded
4. **Track response tokens** - For streaming responses, count tokens in SSE events
5. **Update usage** - Add input + output tokens to usage counter

### Token Counting

The module supports multiple token counting strategies:

```rust
pub enum TokenCounter {
    // Exact counting using tiktoken (requires feature)
    Tiktoken(TiktokenEncoder),

    // Estimation based on character/word count
    Estimation(EstimationConfig),

    // Provider-specific counters
    OpenAI(OpenAICounter),
    Anthropic(AnthropicCounter),
}
```

**Tiktoken Feature:**

```toml
[features]
tiktoken = ["tiktoken-rs"]
```

## Token Budgets

Cumulative token usage limits over time periods.

### Configuration

```kdl
route "/v1/chat/completions" {
    inference {
        budget {
            // "hourly", "daily", "monthly", or a number of seconds
            period "daily"

            // Tokens allowed in the period
            limit 1000000

            // Enforce budget (reject requests when exhausted)
            enforce #true

            // Alert when reaching these fractions of the limit
            alert-thresholds 0.8 0.9

            // Carry unused tokens into the next period
            rollover #false
        }
    }
}
```

With `rollover #true`, the tokens a key leaves unused in a period raise its
allowance for the next period: that period allows `limit` plus the unused
tokens. At most one period's `limit` carries over, so a period never allows
more than twice the limit. A period in which the key sent no request carries
the whole `limit`. The alert thresholds, the burst allowance and the
remaining-budget figures count against the raised allowance. A key whose
state was evicted (see Tenant Bounds) starts its next period without a
carry-over.

### Keys: Per Client or Per API Key

The token rate limit and the budget count each request against a key. By
default it is the client address (an IPv6 client by its network prefix), so
clients behind one NAT share a bucket and a budget. With `key "header:<name>"`
a block counts against the value of that request header instead, such as an
API key or a tenant id: two keys from one address are counted apart, and one
key from several addresses is counted once.

```kdl
route "/v1/chat/completions" {
    service-type "inference"
    inference {
        provider "openai"
        rate-limit {
            tokens-per-minute 100000
            key "header:X-API-Key"     // a bucket per API key
            missing-key "reject"       // no X-API-Key: 401
        }
        budget {
            period "monthly"
            limit 10000000
            key "header:X-Org-Id"      // a budget per organization
            // missing-key "client-ip" (the default): no X-Org-Id, the
            // request counts against its client address
        }
    }
}
```

| Setting | Values | Default |
|---------|--------|---------|
| `key` | `"client-ip"`, `"header:<name>"` | `"client-ip"` |
| `missing-key` | `"client-ip"`, `"reject"` | `"client-ip"` |

- The first value of the header is the key; a request without the header or
  whose first value is empty (or only whitespace) has no key.
- A request without a key is counted against its client address, or with
  `missing-key "reject"` refused with `401 Unauthorized` and the body
  `Missing <header> header` before any token is counted (the status the
  proxy uses for an authentication challenge). The response has no
  `WWW-Authenticate` header, as the proxy does not know the scheme.
- The header's value is never kept: the key is `key:` followed by the first
  16 hex digits of the SHA-256 of the value, and that is what the buckets and
  budgets are held under and what logs show (`limit_key`). No raw value
  reaches a log line or a metric label.
- The key the request was checked against is the key its actual usage is
  recorded against when the response is in.
- An empty header name (`key "header:"`), a name that is not a header name
  and an unknown `key` or `missing-key` are configuration errors.
- `max-tenants` bounds the number of keys a budget holds; a rate limit holds
  at most 100000 buckets.

### Virtual keys

A route can issue its own keys (#940). Each `key` maps a key clients present
to a tenant (its name), the provider credential the proxy sends upstream in
its place, and what that tenant may do. Clients never hold a provider key.

```kdl
route "openai" {
    matches { path-prefix "/v1/" }
    upstream "openai"
    service-type "inference"
    inference {
        provider "openai"
        rate-limit { tokens-per-minute 200000 }   // for keys without their own
        keys {
            key "team-search" hash="sha256:<64 hex>" {
                credential { bearer-env "OPENAI_KEY_SEARCH" }   // or bearer-file "/path"
                models "gpt-4o-mini" "gpt-4o"                  // optional allowlist
                rate-limit { tokens-per-minute 50000 }          // optional
                budget { limit 5000000; period "monthly"; }     // optional
            }
            key "team-chat" hash="sha256:<64 hex>" {
                credential { bearer-file "/run/secrets/openai-chat" }
            }
        }
        unknown-key "reject"   // the default
    }
}
```

The configuration holds a hash of each key, never the key. To issue a key,
generate a random one, give it to the client, and write its hash:

```sh
KEY="zk-$(openssl rand -hex 24)"
printf %s "$KEY" | shasum -a 256     # sha256sum on Linux
# hash="sha256:<the 64 hex digits printed>"
```

**The client's key.** It is read from `Authorization: Bearer <key>`, else
from `x-api-key` (Anthropic clients), else from `api-key` (Azure OpenAI
clients). It is hashed with SHA-256 and looked up among the route's hashes.
It is never stored, logged, audited or echoed; logs, metrics and audit
records name the key by its `name`.

**No known key.** With `unknown-key "reject"` (the default), a request that
presents no key, or one the route does not list, is answered `401` with
`WWW-Authenticate: Bearer` and the body
`{"error":{"type":"invalid_api_key","message":"Missing or unknown API key"}}`,
before its body is read and before any upstream is contacted. It is counted
in `zentinel_blocked_requests_total{reason="inference_unknown_key"}` and
audited as `Blocked`.

**The provider refuses the key's credential.** A provider that answers `401`
to a request sent with a key's credential is refusing the credential the proxy
holds, not the client's key, which was checked and replaced. The client gets
`502 Bad Gateway` without the provider's `WWW-Authenticate`, the proxy logs a
warning naming the route, the key and where its credential was read from
(never the credential), and the response is counted in
`zentinel_blocked_requests_total{reason="inference_upstream_unauthorized"}`.
Check the credential source the warning names.

With `unknown-key "pass"`, such a request is forwarded as if the route had no
keys: the client's own credential goes upstream unchanged, and the route's
limits count it by client address. This is meant only for moving clients to
virtual keys; it lets any client that holds a provider key use the route.
The proxy logs a warning for it at load.

**The credential.** A request with a known key has every client credential
header (`Authorization`, `x-api-key`, `api-key`) removed as soon as the key
is found, so the route's agents never see it, and the key's credential set on
every attempt to the upstream, after the route's header policy and filters:

| `provider` | Sent as |
|------------|---------|
| `openai`, `generic` | `Authorization: Bearer <token>` |
| `anthropic` | `x-api-key: <token>` |
| any, with `credential { header "api-key" }` (Azure OpenAI) | `api-key: <token>` |

`header` names any other header; the token is sent as it is, except in
`Authorization`, where it follows `Bearer `. The token is read from
`bearer-env` or `bearer-file` when the configuration is loaded and on every
reload, by the same code as an MCP upstream's `credentials`: an unset
variable, or a file that cannot be read or is empty, stops startup and
rejects a reload (the running configuration stays). A rotated file or
variable is picked up by `SIGHUP`. The token is never logged.

Retries and fallbacks send the same credential. A fallback goes to an
upstream of the same provider; a route with `keys` whose `fallback-upstream`
or `model-routing` rule names another `provider` is refused at load, because
the key's credential is for the route's provider. A credential per provider
is future work. A shadowed request is sent without the credential.

**The tenant.** The key's name is the tenant. The route's token rate limit,
budget and cost attribution count a request with a key against its name: a
key with its own `rate-limit` or `budget` is counted by that, in place of the
route's; a key without is counted by the route's, apart from every other key.
With `keys`, `key` and `missing-key` cannot be set in the route's `rate-limit`
or `budget`, nor in a key's: the key already names the tenant. With cost
attribution, each key's cost and tokens are counted in
`zentinel_inference_key_cost_total{route, key, currency}` and
`zentinel_inference_key_tokens_total{route, key, direction}`.

**Models.** With `models`, every model the request names must be listed, by
exact name: the `x-model` / `x-model-id` header (what model routing reads
first) and the `model` of the body (what the provider reads). Otherwise the
request is answered `403` with
`{"error":{"type":"model_not_allowed","message":"The model is not allowed for this API key"}}`
before any upstream is contacted, and counted in
`zentinel_blocked_requests_total{reason="inference_model_not_allowed"}`. A
request with a body that names no model the proxy can read (no `model`, not
JSON, or a `Content-Encoding`) is refused too, as it cannot be checked; one
without a body and without a model header (`GET /v1/models`) is not. The body
is read for this as for the token limits (see [Request body](#request-body)).

**Checked at load.** `hash` is `sha256:` and 64 lowercase hex digits; key
names and hashes are unique on the route; a credential has exactly one of
`bearer-env` and `bearer-file`; `keys` and `unknown-key` are only taken on an
inference route, and `unknown-key` only with `keys`. Every error names the
route and the key. The keys are held in a table built from the configuration;
nothing a client sends is added to it.

### Tenant Bounds

Per-tenant budget state is bounded by `max-tenants` (default `10000`).
When a new tenant arrives at the cap, tenants whose period has expired are
evicted first (with `rollover`, one extra period is kept); if all tenants
are active, the oldest periods are evicted down to 90% of the cap with a
warning log. Observability:

```
zentinel_inference_budget_tenants{route="chat"} 4210
zentinel_inference_budget_tenant_evictions_total{route="chat"} 0
```

### Budget Tracking

```rust
pub struct TokenBudgetTracker {
    daily_usage: AtomicU64,
    monthly_usage: AtomicU64,
    daily_limit: Option<u64>,
    monthly_limit: Option<u64>,
    last_daily_reset: AtomicU64,
    last_monthly_reset: AtomicU64,
}

impl TokenBudgetTracker {
    pub fn check(&self, tokens: u64) -> BudgetResult;
    pub fn record_usage(&self, tokens: u64);
    pub fn remaining_daily(&self) -> Option<u64>;
    pub fn remaining_monthly(&self) -> Option<u64>;
}
```

### Budget Response

When budget is exhausted:

```json
{
  "error": {
    "type": "budget_exceeded",
    "message": "Daily token budget exhausted",
    "budget_type": "daily",
    "limit": 1000000,
    "used": 1000000,
    "resets_at": "2024-01-16T00:00:00Z"
  }
}
```

## Cost Tracking

Calculate dollar costs based on token usage and model pricing.

### Configuration

```kdl
route "/v1/chat/completions" {
    inference {
        cost-attribution {
            enabled #true

            pricing {
                model "gpt-4*" {
                    input-cost-per-million 30.0
                    output-cost-per-million 60.0
                }
                model "gpt-3.5-turbo*" {
                    input-cost-per-million 0.5
                    output-cost-per-million 1.5
                }
                model "claude-3-opus*" {
                    input-cost-per-million 15.0
                    output-cost-per-million 75.0
                }
                model "claude-3-sonnet*" {
                    input-cost-per-million 3.0
                    output-cost-per-million 15.0
                }
            }
        }
    }
}
```

### Cost Calculator

```rust
pub struct CostCalculator {
    pricing: HashMap<GlobPattern, ModelPricing>,
}

pub struct ModelPricing {
    input_cost_per_million: f64,
    output_cost_per_million: f64,
}

impl CostCalculator {
    pub fn calculate(&self, model: &str, input_tokens: u64, output_tokens: u64) -> f64;
}
```

### Metrics

Cost metrics are exported for monitoring:

```
# Total cost in dollars
zentinel_inference_cost_dollars_total{route="chat", model="gpt-4"} 1.23

# Cost per request
zentinel_inference_cost_per_request{route="chat", model="gpt-4", quantile="0.5"} 0.05
```

## Guardrails

Semantic inspection for prompt injection and PII detection.

### Configuration

```kdl
route "/v1/chat/completions" {
    inference {
        guardrails {
            prompt-injection {
                enabled #true
                agent "guardrail-agent"
                action "block"
                // Or "warn" to log but allow
            }

            pii-detection {
                enabled #true
                agent "pii-agent"
                action "block"
                // Or "log" to only log and count detections
                // Categories: ssn, credit-card, email, phone, etc.
                categories "ssn" "credit-card"
            }
        }
    }
}
```

### Guardrail agents

The `agent` of a guardrail must be served over a `unix-socket`. The proxy does
not send guardrail events to a `grpc` agent: the gRPC `AgentResponse` message
has no field for the guardrail's answer, so an agent's answer could not be
carried back, and every call would fail.

A configuration in which an enabled `prompt-injection` or `pii-detection` names
a `grpc` agent is refused when it loads, at startup, on a reload and by
`zentinel test`, at the top level and in a namespace or a service. The message
names the route, the guardrail and the agent. Such a configuration used to
load: each check then failed, with an error in the log, and followed the
guardrail's `failure-mode`, so `closed` refused every request the guardrail
checks with `503` and `open` forwarded it without the check (a `pii-detection`
with `action "log"` checked no streamed response, and its `failure-mode` does
not apply), and nothing said so when the configuration was loaded. To fix it,
serve the agent over a `unix-socket`:

```kdl
agent "guardrail-agent" {
    type "guardrail"
    unix-socket "/var/run/guardrail.sock"
}
```

A guardrail that is not enabled is not checked, and an agent that only an
agent filter uses may stay on `grpc`. The agent protocol documents the
transports: [Transport Options](../../agent-protocol/docs/v2/transports.md).

### Prompt check

The `prompt-injection` check is made on the request body. On a route that
has it enabled, the whole body is read before an upstream is chosen, and the
check is made on the body as the client sent it:

- The body is read up to the route's body-size limit
  (`policies { max-body-size }`, or the global `limits { max-body-size }`). A body
  over it is refused with `413`, and the upstream is not contacted. That
  limit is the route's setting, not the guardrail's decision: part of the
  body has been read by then, so the `413` is the same under `failure-mode
  "open"`, and a body that cannot be read is an error.
- The body is held in memory until the check passes, then sent to the
  upstream. The request reaches the upstream later than it would without
  the check, by the time the body takes to arrive and the agent to answer.
  Memory per request can be several times the body's size: the read body,
  Pingora's copy of it for the upstream, the extracted text and the
  serialized event sent to the agent.
- The text sent to the guardrail agent, as a guardrail inspection event, is:
  the `content` of `messages` (a string, or the `text` of the parts of an
  array; other parts are left out), else `prompt`, else the first of `input`
  (a string, or an array of strings), `text`, `query` and `question` that is
  a string. Over a Unix socket only (see
  [Guardrail agents](#guardrail-agents)). A Unix socket message is at most
  16 MiB, so a body whose text is larger than that cannot be sent to the
  agent, and the check does not complete (`failure-mode` applies).
- A request without a body is forwarded and not checked. Nor is a proxied
  MCP tool call. A WebSocket upgrade request that carries a body is checked
  like any other.
- A body with no text in the shape above (not JSON, another shape, or no
  text parts), or with a `Content-Encoding` other than `identity` (the body
  is not decompressed), has no text to check.
- The route's other checks that read the whole body first (API schema
  validation, `request-body-mode "inspect-first"`) are given the same body;
  it is not read twice. A body agent in `stream` or `hybrid` mode is sent
  the body as one chunk, at the end, rather than chunk by chunk. A body agent
  that rewrites the body changes what the upstream receives: the check has
  not seen the rewritten body.

`action` decides what is done with content the agent flags: `block` refuses
the request with `block-status` (default `400`) and `block-message`, `warn`
forwards it and adds a warning header to the response, `log` forwards it and
logs the detection.

`failure-mode` decides what is done when the check cannot be made:

| Situation | `open` (default) | `closed` |
|-----------|------------------|----------|
| The guardrail's `timeout-ms` runs out before the agent answers | forwarded | refused with `504` |
| The agent's call fails (this includes the agent's own `timeout-ms` running out first), or its answer is unusable | forwarded | refused with `503` |
| The body has no text to check (see above) | forwarded as it is | refused with `block-status` |

### Guardrail Response

When blocked:

```json
{
  "error": "prompt_injection_blocked",
  "message": "Request blocked: potential prompt injection detected"
}
```

`message` is `block-message` when the agent flagged the content and
`block-message` is set. A refusal under `failure-mode "closed"` has its own
message and status, as in the table above.

A request refused because the agent flagged its content is counted in
`zentinel_blocked_requests_total{reason="prompt_injection"}`. A request
refused because the check could not be made (`failure-mode "closed"`) is
counted in `zentinel_blocked_requests_total{reason="prompt_check_failed"}`.

### PII check

`pii-detection` asks its agent (a guardrail inspection event of type
`pii_detection`, with the guardrail's `categories`) whether a text holds
personal data. What is checked, and when, depends on `action`:

| `action` | Request (the prompt) | Streamed response |
|----------|----------------------|-------------------|
| `block` | Checked before an upstream is chosen; a request with PII in it is refused | Checked after it was sent; a detection is logged and counted |
| `log` (default) | Not checked | Checked after it was sent; a detection is logged and counted |

There is no `redact`: the agent is sent the text taken from the body, not
the body, so a redacted text it returns cannot be put back into the
request, and a response is checked only after it was sent. `action
"redact"` is refused when the configuration is loaded.

**Request, `action "block"`.** The request body is read and its text taken
exactly as for the [prompt check](#prompt-check) (same body-size limit, same
fields, same requests left unchecked: no body, a proxied MCP tool call). On a
route with both checks, the prompt check runs first, on the same body, which
is read once. The upstream is contacted only once both have passed.

- PII detected: refused with `block-status` (default `400`) and
  `block-message` (default `Request blocked: personal data detected`), as
  `{"error": "pii_blocked", "message": ...}`. Counted in
  `zentinel_blocked_requests_total{reason="pii"}`, and each detection in
  `zentinel_pii_detected_total{route, category}`.
- The check cannot be made: `failure-mode` applies. `open` (default)
  forwards the request; `closed` refuses it with `504` (the guardrail's
  `timeout-ms`, default 1000, ran out), `503` (the agent's call failed or
  its answer is unusable) or `block-status` (the body has no text to
  check), counted in `zentinel_blocked_requests_total{reason="pii_check_failed"}`.

**Streamed response, any action.** A streamed (SSE) response is checked on
every route with an enabled `pii-detection`, whether or not the route also
counts tokens (`rate-limit`, `budget` or `cost-attribution`). The check runs
on the text accumulated from the stream, when the request is logged, after the
response was sent to the client. A detection is logged and counted in
`zentinel_pii_detected_total{route, category}`; it changes nothing the client
received. An agent failure or timeout is logged, and `failure-mode` does not
apply. A non-streamed response is not checked.

## Response caching

A route can answer a request identical to an earlier one from memory, without
contacting the provider (#941). It is off unless the route has a
`response-cache`:

```kdl
route "chat" {
    matches { path-prefix "/v1/" }
    upstream "openai"
    service-type "inference"
    inference {
        provider "openai"
        response-cache {
            ttl-seconds 600          // default 300
            max-entry-bytes 1048576  // default 1 MiB
            cache-sampled #false     // default
        }
    }
}

inference-cache { max-size-bytes 67108864; }  // default 64 MiB
```

All inference routes share one in-memory store, sized by the top-level
`inference-cache` block. It holds at most `max-size-bytes` (each entry counted
as its body, its two headers and 128 bytes); the least recently used entries
are evicted to make room. Each entry is served for its route's `ttl-seconds`.

**Identical.** The key of an entry is the SHA-256 of the route, the provider,
the request path (with its query), the model as requested (the `x-model` /
`x-model-id` header, else the body's `model`, before any model mapping), the
tenant, the request headers that change the provider's answer, and the body
with the keys of every JSON object sorted and whitespace removed. Key order and
spacing do not matter; every field of the body does, including `user`, `seed`
and `tools`. Tenants never share an entry: two keys asking the same thing each
get their own answer.

The tenant is the virtual key's name on a route with [keys](#virtual-keys).
Without one (a route without `keys`, or a request let through by
`unknown-key "pass"`), it is the client address (an IPv6 client by its
network, as the per-client limits count it) and a SHA-256 of the credential
the client presented (`Authorization`, `x-api-key` and `api-key`). Clients
behind one address (NAT, a load balancer) with different provider keys get
different entries, and a hit never answers a credential the provider has not
seen. A request presenting no credential is not cached on such a route (a
bypass).

The headers that are part of the key depend on the provider:

| `provider` | Headers |
|------------|---------|
| `anthropic` | `anthropic-version`, `anthropic-beta` |
| `openai` | `openai-organization`, `openai-project` |
| `generic` | all four |

Azure OpenAI's `api-version` is a query parameter, which the path includes.

**Cached requests.** A `POST` whose body is a JSON object, without a
`Content-Encoding`, with `stream` absent or `false`, and with `temperature`
set to `0`. A request without `temperature` samples (the OpenAI and Anthropic
default is `1`, and a `generic` provider's is not known), and so does one with
a `temperature` above `0`: such a request is not meant to give the same answer
twice, and is cached only with `cache-sampled #true`. Every other request
bypasses the cache and is sent to the provider as before.

**Stored responses.** A `200` from the route's own upstream (not a fallback)
with a JSON content type (`application/json` or `*/*+json`) that is not an
event stream, whose body is at most `max-entry-bytes` and, unless it is coded,
parses as JSON. It is stored as the client received it, after the route's
response agents, so a hit answers what the miss did. Only its `content-type`
and `content-encoding` are kept: `set-cookie`, the provider's rate-limit
headers and request ids are not. A response with a `content-encoding` is
served from the cache only to a client whose `Accept-Encoding` allows that
coding; for any other client the request is a miss. Streamed (SSE) responses
are not cached yet.

**Order of checks.** A hit never skips a check that would refuse the same
body. On a route with a `response-cache` the request goes through:

1. the virtual key (`401` without a known one),
2. reading the body (see [Request body](#request-body)),
3. the key's `models` allowlist,
4. the prompt and PII guardrails,
5. the cache lookup,
6. on a miss or a bypass only, the token rate limit and the budget,
7. API schema validation and the route's agents.

A hit is answered once all of these have allowed the request. On these routes
the guardrails therefore run before the token limits; routes without a
`response-cache` keep the order described above. A client refused by its token
limit on a cache route has still been through the prompt and PII guardrails,
so their agents are called for it. A route with a
`response-cache` whose filters send request bodies to agents is refused at
load unless those agents use `request-body-mode "inspect-first"`: in the other
modes an agent sees the body only as it is forwarded upstream, which a hit
never is.

**A hit** is answered with `200`, the stored body and headers,
`x-zentinel-cache: hit` and `X-Correlation-Id`, with the route's
response-header policy and response filters applied. No upstream is
contacted, no provider credential is set, and nothing is counted against the
token rate limit, the budget or cost attribution. Responses to other requests
on the route that reach the provider carry `x-zentinel-cache: miss` or
`bypass`. Responses the proxy writes itself (a refusal by a key, a guardrail, a
limit or an agent, or an error when no upstream answers) carry no
`x-zentinel-cache`. The access log has `cache` (`hit`, `miss` or `bypass`) on
the requests the cache looked up, and none on a refused one.

**Reload.** Every reload, and every rollback, empties the store, so a changed
guardrail, key or route never serves an answer stored under the old
configuration. A response that is still in flight when the reload swaps is not
stored.

Two identical requests that miss at the same time both go to the provider;
there is no request coalescing.

**Metrics.** `zentinel_inference_cache_hits_total{route}` and
`zentinel_inference_cache_misses_total{route}` count the cacheable requests
(a bypass is neither), `zentinel_inference_cache_stores_total{route}` the
responses stored, and `zentinel_inference_cache_not_stored_total{route,
reason}` the responses to misses that were not: `status` (not `200`),
`streamed` (an event stream), `content_type` (not JSON), `too_large` (over
`max-entry-bytes`, or larger than the whole store), `fallback` (it came from a
fallback upstream, which the key does not name), `reload` (the configuration
was reloaded while it was in flight), `incomplete` (the response did not
finish, or an uncoded body is not valid JSON) or `ttl` (its expiry cannot be
represented). `zentinel_inference_cache_evictions_total` counts
the entries evicted to make room, and `zentinel_inference_cache_bytes` is what
the store holds.

## Model Routing

Route requests to different upstreams based on the model.

### Configuration

```kdl
route "/v1/chat/completions" {
    inference {
        model-routing {
            // Pattern-based routing
            model "gpt-4*" upstream="openai"
            model "gpt-3.5*" upstream="openai"
            model "claude-*" upstream="anthropic" provider="anthropic"
            model "llama-*" upstream="local-llama"

            // Default if no pattern matches
            default-upstream "openai"
        }
    }
}
```

The model is taken from the `x-model` or `x-model-id` request header; when
neither is sent, from the `model` field of the JSON request body (see
[Request body](#request-body)). A header takes precedence over the body. A
request that names no model goes to `default-upstream`, or to the route's
`upstream` when there is none.

### Model Mapping for Fallback

Map models between providers when falling back:

```kdl
route "/v1/chat/completions" {
    // `fallback` is a block of the route, beside `inference`
    fallback {
        triggers {
            on-health-failure #true
            on-budget-exhausted #true
            on-error-codes 429 503
        }

        fallback-upstream "anthropic" {
            provider "anthropic"
            model-mapping {
                "gpt-4" "claude-3-opus"
                "gpt-4-turbo" "claude-3-opus"
                "gpt-3.5-turbo" "claude-3-sonnet"
            }
        }
    }
}
```

The model is the one the request names: the `x-model` / `x-model-id` header,
else the `model` field of the JSON request body, which is read before the
upstream is chosen on any route whose fallback has a `model-mapping` (with or
without token limits). Keys are exact names or `*` glob patterns, exact names
first.

When the request falls back to an upstream whose mapping matches, the body
sent to that upstream names the mapped model: the string value of the body's
top-level `model` is replaced, and every other byte of the body is forwarded
as the client sent it. `Content-Length` is set to the new length. The response
carries `X-Model-Mapping: <original> -> <mapped>`, and
`zentinel_fallback_model_mapping_total` counts it.

The body is not rewritten (and is forwarded unchanged) when it has a
`Content-Encoding` (it is not decompressed), is not a JSON object, or has no
top-level `model` string naming the original model (e.g. the model was named
only in a header). A retry of a fallback attempt is sent the rewritten body
again.

## Streaming Support

Token counting for Server-Sent Event (SSE) streaming responses.

### How It Works

1. **Detect streaming** - Check for `stream: true` in request
2. **Proxy SSE** - Forward events from upstream to client
3. **Parse events** - Extract token chunks from SSE data
4. **Count tokens** - Accumulate output tokens from chunks
5. **Final count** - Get final token count from `usage` field or sum

### SSE Event Parsing

```rust
pub struct StreamingTokenCounter {
    accumulated_tokens: AtomicU64,
}

impl StreamingTokenCounter {
    pub fn process_event(&self, event: &SseEvent) {
        if let Some(choice) = event.data.get("choices").and_then(|c| c.get(0)) {
            if let Some(delta) = choice.get("delta").and_then(|d| d.get("content")) {
                let tokens = estimate_tokens(delta.as_str().unwrap_or(""));
                self.accumulated_tokens.fetch_add(tokens, Ordering::Relaxed);
            }
        }
    }

    pub fn finalize(&self, usage: Option<&Usage>) -> u64 {
        usage.map(|u| u.completion_tokens)
            .unwrap_or_else(|| self.accumulated_tokens.load(Ordering::Relaxed))
    }
}
```

## Load Balancing for Inference

Special load balancing algorithm for LLM endpoints.

### Least Tokens Queued

An upstream with `load-balancing "least_tokens_queued"` sends each request to
the target with the shortest estimated queue: the tokens of the requests it is
working on, divided by its measured throughput (tokens per second, a moving
average, 100 to start with).

```kdl
upstream "llm" {
    target "gpu-1:8000"
    target "gpu-2:8000"
    load-balancing "least_tokens_queued"
}
```

A request's tokens are the estimate of its body: the one the token rate limit,
budget or cost attribution makes, or, on a route without them, one made the
same way (four characters a token) for this balancer. The tokens are queued on
the chosen target when it is selected, and taken off when the request ends,
whichever way: answered, failed, retried on another target (where they move
with it), or abandoned by the client. An answered request also updates the
target's throughput. A request with no body queues nothing, and
targets with equal queues go to the first.

`zentinel_least_tokens_queued_tokens{target}` shows the tokens queued on each
target. The queues are kept per configured target (`gpu-1:8000`), not per
address it resolves to.

The route-level `inference { routing { strategy ... } }` block plays no part:
an upstream's strategy is its `load-balancing` setting.

### Inference Health Checks

Specialized health checks for inference endpoints:

```kdl
upstream "openai" {
    health-check {
        type "inference" {
            // Query this path (default /v1/models)
            endpoint "/v1/models"

            // Healthy only while every listed model is in the answer
            expected-models "gpt-4" "gpt-3.5-turbo"
        }

        interval-secs 30
        timeout-secs 10
    }
}
```

`endpoint` and `expected-models` are the settings of `type "inference"` that
the check applies. A `readiness { ... }` block inside it (`inference-probe`,
`model-status`, `queue-depth`, `warmth-detection`) is read when the
configuration is loaded, but the active health check the proxy runs does not
use it: there is no completion probe.

## Reload

A reload (`SIGHUP`, or a change to the configuration file) reads the
`provider`, `rate-limit`, `budget` and `cost-attribution` of every inference
route again, and so does a rollback to the previous configuration. They apply
from the moment the new routes go live:

- A route the reload adds has the token limits its `inference` block lists.
- A route whose block changed has the new ones.
- A route that no longer has a `rate-limit`, a `budget` or `cost-attribution`
  (the settings were taken out, or it is no longer `service-type "inference"`)
  is no longer limited, and so is a route the new configuration no longer lists.

A rollback brings back the limits of the previous configuration, not what they
had counted: it is a reload to that configuration, so a block that the
rolled-back configuration had changed is built anew, with full buckets or a new
period.

What a limit has counted stays or starts anew by block:

| Block | Same in the new configuration | Changed |
|-------|-------------------------------|---------|
| `rate-limit` | The buckets stay: what each client has used is still counted | New, full buckets |
| `budget` | The usage of the period stays | A new period, with nothing used by any tenant |
| `cost-attribution` | Holds no state | Applies to the next request |

A block is the same when every setting in it is equal to what it was. Changing
another part of the route (`provider`, `routing`, `model-routing`,
`guardrails`, another block, the route's match or upstream) does not reset a
`rate-limit` or `budget` that was left as it was. A block that changed starts
as it would after a restart, which also begins with full buckets and an empty
period: to keep the usage of a budget's period, leave the `budget` block as it
is.

A request that was checked before the reload and finishes after it records its
tokens against what the route has by then. If the route no longer has token
limits (or is gone), nothing is recorded for that request: not its tokens, its
budget usage or its cost. If its `rate-limit` changed, the new buckets get only
the difference between the tokens the response reports and the estimate, which
was taken from the old buckets. This affects only the requests that are in
flight when the reload swaps.

A reload also empties the response cache of every route (see
[Response caching](#response-caching)), whatever it changed, and takes the
new `inference-cache { max-size-bytes }`.

The reload logs one `Inference rate limiters reloaded` line with the number of
routes added, replaced, removed and left as they were. The per-route
`Registered ...` lines are logged for a route that is added or replaced, and
only for the parts it creates; a route left as it was logs none.

## Metrics

Inference-specific metrics:

```
# Token rate limiting
zentinel_inference_rate_limit_tokens_allowed_total{route="chat"}
zentinel_inference_rate_limit_tokens_limited_total{route="chat"}
zentinel_inference_rate_limit_current_tokens{route="chat"}

# Token budgets
zentinel_inference_budget_tokens_used{route="chat", period="daily"}
zentinel_inference_budget_tokens_remaining{route="chat", period="daily"}
zentinel_inference_budget_exhausted_total{route="chat", period="daily"}

# Token usage
zentinel_inference_input_tokens_total{route="chat", model="gpt-4"}
zentinel_inference_output_tokens_total{route="chat", model="gpt-4"}
zentinel_inference_tokens_per_request{route="chat", model="gpt-4", quantile="0.5"}

# Cost
zentinel_inference_cost_dollars_total{route="chat", model="gpt-4"}

# Virtual keys
zentinel_blocked_requests_total{reason="inference_unknown_key"}
zentinel_blocked_requests_total{reason="inference_model_not_allowed"}
zentinel_inference_key_cost_total{route="chat", key="team-search", currency="USD"}
zentinel_inference_key_tokens_total{route="chat", key="team-search", direction="input"}

# Response caching
zentinel_inference_cache_hits_total{route="chat"}
zentinel_inference_cache_misses_total{route="chat"}
zentinel_inference_cache_stores_total{route="chat"}
zentinel_inference_cache_not_stored_total{route="chat", reason="too_large"}
zentinel_inference_cache_evictions_total
zentinel_inference_cache_bytes

# Guardrails
zentinel_blocked_requests_total{reason="prompt_injection"}
zentinel_blocked_requests_total{reason="prompt_check_failed"}
zentinel_blocked_requests_total{reason="pii"}
zentinel_blocked_requests_total{reason="pii_check_failed"}
zentinel_pii_detected_total{route="chat", category="ssn"}

# Model routing
zentinel_inference_model_requests_total{route="chat", model="gpt-4", upstream="openai"}
zentinel_inference_fallback_total{route="chat", from="openai", to="anthropic"}
```

## Example Configuration

Complete inference route configuration:

```kdl
upstreams {
    upstream "openai" {
        target "api.openai.com:443"
        tls {
            sni "api.openai.com"
        }
        health-check {
            type "inference" {
                endpoint "/v1/models"
            }
            interval-secs 30
        }
    }

    upstream "anthropic" {
        target "api.anthropic.com:443"
        tls {
            sni "api.anthropic.com"
        }
    }
}

agents {
    agent "guardrail-agent" {
        type "custom"
        unix-socket "/var/run/guardrail.sock"
        events "request-body"
        timeout-ms 100
    }
}

routes {
    route "chat" {
        matches {
            path-prefix "/v1/chat/completions"
        }

        service-type "inference"
        upstream "openai"

        inference {
            provider "openai"

            rate-limit {
                tokens-per-minute 100000
                burst-tokens 10000
                requests-per-minute 100
            }

            budget {
                period "daily"
                limit 1000000
                enforce #true
                alert-thresholds 0.8
            }

            cost-attribution {
                enabled #true
                pricing {
                    model "gpt-4*" {
                        input-cost-per-million 30.0
                        output-cost-per-million 60.0
                    }
                    model "gpt-3.5-turbo*" {
                        input-cost-per-million 0.5
                        output-cost-per-million 1.5
                    }
                }
            }

            guardrails {
                prompt-injection {
                    enabled #true
                    agent "guardrail-agent"
                    action "block"
                }
            }

            model-routing {
                model "gpt-4*" upstream="openai"
                model "claude-*" upstream="anthropic" provider="anthropic"
                default-upstream "openai"
            }
        }

        // `fallback` is a block of the route, beside `inference`
        fallback {
            triggers {
                on-health-failure #true
                on-budget-exhausted #true
                on-error-codes 429 503
            }
            fallback-upstream "anthropic" {
                provider "anthropic"
                model-mapping {
                    "gpt-4" "claude-3-opus"
                    "gpt-3.5-turbo" "claude-3-sonnet"
                }
            }
        }
    }
}
```
