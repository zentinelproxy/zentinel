# Changelog

All notable changes to Zentinel are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Zentinel uses [CalVer](https://calver.org/) (`YY.MM_PATCH`) for releases and
[SemVer](https://semver.org/) for crate versions on crates.io. CalVer is the
primary, operator-facing version. See [Versioning](https://docs.zentinelproxy.io/appendix/versioning/)
for details.

## Release Overview

> **Crate Version** is the version actually **published to crates.io** for that
> release — the version you can depend on. It is *not* the version present in
> `Cargo.toml` at the tagged commit: the Release workflow reads that value and
> publishes it **plus one**. Rows from 26.04_1 onward were reconciled against
> crates.io on 2026-08-08; rows before 26.04_1 have not been verified.

| CalVer | Crate Version | Date | Highlights |
|--------|---------------|------|------------|
| [26.12_26](#261226---2026-12-29) | 0.6.93 | 2026-12-29 | **MCP routes judge `resources/read` by the `uri` the server reads**: a `name` next to it was used instead, so a client could read resources that the route's `tools` lists or a caller's grants refuse (**update if you restrict resources on an MCP route**, GHSA-q3qh-f769-v5cp); calls that do not name what they act on no longer pass the lists |
| [26.12_25](#261225---2026-12-27) | 0.6.92 | 2026-12-27 | **A request that is sent to an upstream again is judged as it was the first time**: a retry no longer counts and inspects the body twice, which could refuse a request with 413 or 403, or send a held part of its body twice (**update if you use body limits, body agents, or MCP or A2A routes**; it can happen without a `retry-policy` too, for example with a fallback upstream); builtin routes no longer log their answers as errors |
| [26.12_24](#261224---2026-12-25) | 0.6.91 | 2026-12-25 | **Body agents in `request-body-mode "stream"` are told when a chunked request body ends**, so agents that decide on the last chunk, such as the WAF and AI Gateway agents, now decide on chunked bodies too (**update if you use that mode**); a chunked body with nothing left to forward is ended once, not twice |
| [26.12_23](#261223---2026-12-23) | 0.6.90 | 2026-12-23 | **The bundle pins ZentinelSec 0.12.0**, built on zentinel-modsec 0.20.0: XML request bodies are no longer in `ARGS` unless the rules say `SecParseXmlIntoArgs On`, as in ModSecurity v3; stock CRS still blocks attacks in XML bodies (**read the changelog entry if you have rules of your own**) |
| [26.12_22](#261222---2026-12-21) | 0.6.89 | 2026-12-21 | **The bundle pins Auth 0.3.4**, which refuses SAML responses crafted to be slow to parse, before parsing them; update if you use SAML login |
| [26.12_21](#261221---2026-12-21) | 0.6.88 | 2026-12-21 | **The bundle pins AI Gateway 0.4.0**, which refuses bodies it cannot read and model names that only partly match `allowed-models` (**read the upgrade notes**), and WAF, SOAP, Transform, Audit Logger, WebSocket Inspector 0.5.2 and Auth 0.3.3: the agents release what they hold for requests that end early |
| [26.12_20](#261220---2026-12-20) | 0.6.87 | 2026-12-20 | **`zentinel bundle install mcp-server`** installs zentinel-mcp-server, which serves HTTP APIs and databases as MCP tools; `zentinel bundle update` says to upgrade Zentinel to get newer agents, instead of suggesting a reinstall of the same versions |
| [26.12_19](#261219---2026-12-19) | 0.6.86 | 2026-12-19 | **The `mcp` health check no longer takes conforming MCP servers out of rotation**: it sends a request that is valid for revision 2026-07-28, and the full handshake to servers of earlier revisions, so their routes no longer answer 503 |
| [26.12_18](#261218---2026-12-18) | 0.6.85 | 2026-12-18 | **WebSocket sessions no longer open the circuit breaker of a healthy upstream**: a granted upgrade counts as a success, so ordinary reconnects no longer get every request to the upstream refused with 503; a half-open breaker lets the next trial in as soon as one succeeds |
| [26.12_17](#261217---2026-12-16) | 0.6.84 | 2026-12-16 | **PROXY protocol on listeners** (`proxy-protocol`, v1 and v2): the client behind a TCP load balancer is the connection's client; **upstream hostnames resolved through nameservers of your choice** (`system { resolvers }`); HTTP/2 cookies reach HTTP/1.1 upstreams as one header; a configuration with an agent served over `http`, or a guardrail agent served over `grpc`, no longer loads (**read the upgrade notes**) |
| [26.12_16](#261216---2026-12-11) | 0.6.83 | 2026-12-11 | **Bundle pins agent security fixes:** SPIFFE 0.5.0 authenticates from the certificate the listener verified, never a header; Auth 0.3.2 binds SAML logins to the browser that started them; ZentinelSec 0.11.0 is built on zentinel-modsec 0.19.0 (`@within` as in ModSecurity v3) |
| [26.12_15](#261215---2026-12-10) | 0.6.82 | 2026-12-10 | **Agents are told which client certificate a `client-auth` listener verified** (`RequestMetadata::client_cert_chain`), so an identity agent no longer has to trust a client-set header. See the upgrade notes |
| [26.12_14](#261214---2026-12-10) | 0.6.81 | 2026-12-10 | **The response cache honours `s-maxage`** and reads every `Cache-Control` line; an agent message over the Unix socket limit fails only its own call; a `grpc` agent subscribed to `websocket-frame` is refused at load. See the upgrade notes |
| [26.12_13](#261213---2026-12-10) | 0.6.80 | 2026-12-10 | **Reloads drop the purges of removed namespaces and services**; a namespace or service a reload adds starts with nothing cached from before. The bundle pins ZentinelSec 0.10.0 (JSON bodies that fail to parse are still inspected). See the upgrade notes |
| [26.12_12](#261212---2026-12-09) | 0.6.79 | 2026-12-09 | **Wildcard purges are matched without a regex**: no per-thread search cache (up to about 110 MiB per scope and thread before), about a fifth of the memory for the globs; globs with many wildcards are recorded instead of refused |
| [26.12_11](#261211---2026-12-09) | 0.6.78 | 2026-12-09 | **Cache purges are scoped by namespace and host**: a purge covers only the namespace (or service) of its route and the host of its request; `purge-scope "all"` and `X-Purge-All-Hosts: true` widen it; per-scope purge limits. See the upgrade notes |
| [26.12_10](#261210---2026-12-08) | 0.6.77 | 2026-12-08 | **Eleven metrics that were registered but never recorded are recorded** (agent timeouts and latency, body sizes, TLS handshakes, open connections, process memory and CPU), the connection pool metrics removed; the response cache remembers responses it refused for their size |
| [26.12_9](#26129---2026-12-08) | 0.6.76 | 2026-12-08 | **Gateway API: HTTPS listeners serve the Gateways' certificates** (by SNI) and headless Services work as backends; the conformance suite passes; a reload applies a listener's new certificates; `serde_json` and `wasmtime` updated for RUSTSEC advisories |
| [26.12_8](#26128---2026-12-07) | 0.6.75 | 2026-12-07 | Bundle pins **ZentinelSec 0.9.0** (zentinel-modsec 0.17.0): ModSecurity's unicode map loaded by default, `SecRuleUpdateActionById` takes effect, `@rx` matches per line (**read the upgrade notes**: an unloadable `SecUnicodeMapFile` now fails the load) |
| [26.12_7](#26127---2026-12-07) | 0.6.74 | 2026-12-07 | **Exact-match response cache on inference routes**, off by default; cache `max-size-bytes` applied, purges last the process's life; redirects keep scheme, host and port; bundle pins ZentinelSec 0.8.0 (**read the upgrade notes**: responses over 10 MiB are no longer cached by default, and redirect ports and the purge route changed) |
| [26.12_6](#26126---2026-12-05) | 0.6.73 | 2026-12-05 | **Virtual keys on inference routes**: Zentinel-issued keys mapped to a tenant, a provider credential, a model allowlist and its own limits; bundle pins ZentinelSec 0.7.0 (**read its upgrade notes**: body directives in rule files now take effect) |
| [26.12_5](#26125---2026-12-04) | 0.6.72 | 2026-12-04 | Frames an agent allowed before its WebSocket close are forwarded; an agent's close is sent in a frame clients accept; bundle pins ZentinelSec 0.6.4 |
| [26.12_4](#26124---2026-12-03) | 0.6.71 | 2026-12-03 | **Security fix: requests with `Upgrade: websocket` on WebSocket routes no longer skip body inspection** |
| [26.12_3](#26123---2026-12-03) | 0.6.70 | 2026-12-03 | **The bundle pins agents built on protocol 0.6.69**, with ModSecurity 0.4.5 and ZentinelSec 0.6.3 faster under load; routes with response body agents accept WebSocket upgrades |
| [26.12_2](#26122---2026-12-02) | 0.6.69 | 2026-12-02 | **Agents handle the calls on one connection concurrently** (rebuild agents against this protocol crate to get it); `connections` on agent blocks; agent WebSocket closes reach the client cleanly; config checks in deploy tooling use `zentinel test` |
| [26.12_1](#26121---2026-12-01) | 0.6.68 | 2026-12-01 | **An `api-schema` that cannot be built stops startup; request header and HTTP/2 idle timeouts on by default; body agents' drops and replacements apply in buffered modes** (read the upgrade notes); paused or unhealthy agents are taken out of selection; 503 when every target's breaker is open; route cache and inference limits apply on reload; agent pool idle cleanup; bundle pins ZentinelSec 0.6.2 and Content Scanner 0.6.1 |
| [26.11_13](#261113---2026-11-30) | 0.6.67 | 2026-11-30 | **MCP authorization: routes as OAuth protected resources, per-caller tool grants, static and client-credentials upstream credentials, caller-bound sessions; fallback on failed attempts and on upstreams with no target to select** (read the upgrade notes); per-call MCP audit trail; MCP transport rules and per-upstream protocol revisions on multiplexed routes; response bodies streamed to agents; idle metric families recorded; budget rollover carries tokens over |
| [26.11_12](#261112---2026-11-28) | 0.6.66 | 2026-11-28 | **Security fix: route agents run for `initialize` and listings on multiplexing MCP routes; circuit breakers and load-balancer state now work for hostname targets** (read the upgrade notes); inference limits and budgets keyed by a header; fallback model mapping and least-tokens balancing take effect; A2A per-method limits, metrics, agent-card handling and health check |
| [26.11_11](#261111---2026-11-27) | 0.6.65 | 2026-11-27 | **Security fix: tool calls on multiplexing MCP routes go through body agents and per-tool rate limits; inference token limits, budgets and cost count real usage; PII `block` works** (read the upgrade notes); MCP routes accept earlier protocol revisions by default; model routing reads the body's `model` |
| [26.11_10](#261110---2026-11-26) | 0.6.64 | 2026-11-26 | **Security fixes in two bundled agents: Content Scanner 0.6.0 scans uploads without a `Content-Type`, MQTT Gateway 0.6.0 checks every packet in a WebSocket frame** (read the upgrade notes); `chunk-timeout-ms` applies and new `body-agent-time-ms` bounds agent time per streamed body; streamed-body metrics; a replacement chunk of another length is refused when the length was declared |
| [26.11_9](#26119---2026-11-26) | 0.6.63 | 2026-11-26 | **Security fixes in two bundled agents: WAF 0.5.0 matches encoded headers and bodies, GraphQL Security 0.6.0 analyzes named fragments** (read the upgrade notes); a streaming request chunk replacement reaches the upstream as its bytes |
| [26.11_8](#26118---2026-11-25) | 0.6.62 | 2026-11-25 | **Requests over the header limits get 431, not 500** (read the upgrade notes); **`bundle install --skip-verify` refuses an archive whose readable checksum does not match**; the ZentinelSec agent is pinned at 0.6.0; geo databases are read off the async workers; the Gateway API controller asks GRPCRoute backends for the whole server's health |
| [26.11_7](#26117---2026-11-23) | 0.6.61 | 2026-11-23 | **A busy agent can hold a request for at most its `timeout-ms`**; **a geo database cut short or failing its trial lookups stops startup** (read the upgrade notes); replaced geo databases are re-read every time |
| [26.11_6](#26116---2026-11-23) | 0.6.60 | 2026-11-23 | Geo filter lookup cache and inference rate limit buckets are bounded; stale `cargo audit` ignores removed |
| [26.11_5](#26115---2026-11-23) | 0.6.59 | 2026-11-23 | **Wrong-typed values, `tls` on an `http` listener, unknown TLS versions, out-of-range integers and unresolvable upstream/agent references are configuration errors** (**read the upgrade notes**); **a TLS listener or geo database that cannot be loaded stops startup**; **non-idempotent requests are not retried after an upstream error, and `max-attempts` bounds every retry**; **compressed request bodies are decoded for agents by default**; **filters on builtin routes apply**; **the inference prompt check runs**; geo filters read every country and follow reloads; ACME issues for `h2` listeners; **an undecodable WebSocket frame on an inspected route closes the connection**; the response cache key includes route and host (the cache starts cold); the access log records the query string and HTTP version; a certificate whose key does not match is refused; the Helm charts pull a published image, their config parses and the probes reach a health listener; systemd restarts back off to 120 s |
| [26.11_4](#26114---2026-11-22) | 0.6.58 | 2026-11-22 | **Security: request bodies whose `Content-Type` has a byte outside visible ASCII are inspected** (they bypassed body agents with the default `waf` allowlist); **duplicate config nodes, wrong-typed values and repeated ids are errors** (**read the upgrade notes**); metrics and health only on the admin listener; bodies over `max-inspection-bytes` hit the filter's failure-mode; IPv6 clients grouped by /64; caching honours `Authorization`, `Set-Cookie` and `Vary`; forwarding headers from untrusted peers stripped; `query-param` route matches work; agents get a proxy-generated correlation id |
| [26.11_3](#26113---2026-11-14) | 0.6.57 | 2026-11-14 | **Agent gRPC TLS options are applied** (`ca-cert`, `client-cert`/`client-key`; TLS options on a non-`https://` agent and `tls-insecure` are now configuration errors, **read the upgrade notes**); agents receive `RequestComplete` at the end of every request; **Hetzner DNS-01 works again** on the Hetzner Cloud API (**needs a new token**); WAF body-inspection content types matched case-insensitively; release binaries no longer report `-dirty`; Gateway API controller on kube 5 / gateway-api 0.23 |
| [26.11_2](#26112---2026-11-12) | 0.6.56 | 2026-11-12 | Pingora fork rebased on upstream **Pingora 0.9.1** (`zentinel-pingora-core` 0.9.3); no behaviour or configuration change |
| [26.11_1](#26111---2026-11-07) | 0.6.55 | 2026-11-07 | Security: `rustls-webpki` 0.103.16 (distrusted intermediates), `zstd` 0.13.4; building from source needs **Rust 1.99** (**read the upgrade notes**); `wasmtime` 50.0.1 in the unshipped WASM runtime crate (five advisories); `sysinfo` 0.40, rust-minor batch (10 updates) |
| [26.10_11](#261011---2026-10-31) | 0.6.54 | 2026-10-31 | **OCSP stapling works** (it is on by default, so the proxy now contacts each certificate's OCSP responder); **the `compress` filter no longer breaks every response it applies to**, applies its `algorithms`, and produces gzip/zstd only; **WebSocket frames reach the route's agents** and the agent-level `failure-mode` is deprecated; a body an agent refuses no longer trips the upstream's circuit breaker; response-phase Redirect/Challenge, filter `timeout-ms` on every path; reloads rebuild route error pages, schemas and static files; `request-body-mode "inspect-first"`; h2c on listeners and upstreams (**read the upgrade notes**) |
| [26.10_10](#261010---2026-10-30) | 0.6.53 | 2026-10-30 | **A `graceful-shutdown-timeout-secs` above 300 s is no longer cut short** by Pingora's 300 s grace period; the shipped systemd unit has `TimeoutStopSec=40` (**read the upgrade notes**); `bundle install` no longer writes a `failure-mode` on the generated agents that `--strict` rejects; TLS accepts no longer scan every pending handshake |
| [26.10_9](#26109---2026-10-28) | 0.6.52 | 2026-10-28 | **A reload loads added, renamed and reconfigured agents** (their filters used to call nothing); **SIGTERM/SIGINT drain open connections** before exiting; **SIGUSR1 reopens the log files** and SIGUSR2 no longer kills the proxy (**read the upgrade notes**); `cargo install` builds work with tokio 1.54; bundle `26.10_03` pins zentinelsec 0.4.1 |
| [26.10_8](#26108---2026-10-22) | 0.6.51 | 2026-10-22 | **Agents get their `config { }` block and are acted on in every phase** (config delivered on every connection, response-phase blocks enforced, Challenge fails closed, request bodies reach subscribed agents and are held back until allowed; **read the upgrade notes**); a silent agent no longer holds up startup; daemon mode works; **every bundled agent is rebuilt from its tag and smoke-tested** (most published agents could not complete a v2 handshake over a socket) |
| [26.10_7](#26107---2026-10-20) | 0.6.50 | 2026-10-20 | **Namespaces and services served end to end** (namespace routes without a listener of their own are now live on the global listeners; **read the upgrade notes**); error pages replace the proxy's own refusals; agent filter body settings apply; host-name targets fall back across addresses without blocking DNS |
| [26.10_6](#26106---2026-10-20) | 0.6.49 | 2026-10-20 | Concurrency and connection limits enforced (**`max-connections-per-client` from old starter configs now applies; read the upgrade notes**); custom error pages work; directory configs load from the CLI; Redis/memcached rate limiting actually used; hostname targets health-checked |
| [26.10_5](#26105---2026-10-19) | 0.6.48 | 2026-10-19 | **Failing health checks take targets out of rotation**; rate limits count each client separately and `default-rps`/`burst` apply; Zentinel sends `X-Forwarded-*` and trusts incoming ones only from `trusted-proxies`; upstream error responses pass through unchanged; body limits answer 413; **read the upgrade notes** |
| [26.10_4](#26104---2026-10-19) | 0.6.47 | 2026-10-19 | **An agent that restarts while the proxy runs is reconnected** (with `failure-mode "closed"` its routes returned 503 until the proxy restarted); **API schema validation works**: a schema that does not compile is a configuration error instead of silently disabling validation, and requests that pass validation reach the upstream instead of timing out; `service-type` is applied |
| [26.10_3](#26103---2026-10-18) | 0.6.46 | 2026-10-18 | Security and dependency maintenance: `wasmtime` 49 for the WASM agent runtime (23 advisories, one critical), `rustls` 0.23.46 (4 advisories), OpenTelemetry 0.33; Cloudflare DNS-01 finds zones registered at a parent domain; building from source needs **Rust 1.96** |
| [26.10_2](#26102---2026-10-11) | 0.6.45 | 2026-10-11 | ACME certificates renew in the window the CA suggests (ACME Renewal Information, RFC 9773), with `renew-before-days` kept as a hard floor; renewal orders name the certificate they replace |
| [26.10_1](#26101---2026-10-10) | 0.6.44 | 2026-10-10 | Dependency maintenance: `rustls` 0.23.45 (stricter HelloRetryRequest handling), `maxminddb` 0.32 (bounded decoding of crafted GeoIP databases), `jsonschema` 0.56, rust-minor batch (12 updates) |
| [26.09_6](#26096---2026-09-15) | 0.6.43 | 2026-09-15 | **Pingora 0.9.0**: request-target and authority hardening, hop-by-hop request headers stripped before the upstream, no HTTP/1 upstream reuse after an incomplete response; gRPC-Go advisory in the conformance suite; dependency maintenance |
| [26.09_5](#26095---2026-09-04) | 0.6.42 | 2026-09-04 | **`zentinel bundle install` failed for every non-root user**, so no agent could be installed by following the documented instructions |
| [26.09_4](#26094---2026-09-03) | 0.6.41 | 2026-09-03 | **An agent the proxy could not reach at startup was lost until the proxy restarted**, silently — including any agent that restarts; multiplexed MCP tool calls are now proxied rather than originated, so they use the connection pool and retry policy |
| [26.09_3](#26093---2026-09-03) | 0.6.40 | 2026-09-03 | **Agents in the container images could not create their sockets**, so agent routes silently failed open; one route can now also front several MCP servers as a single endpoint, merging their listings and routing calls by tool |
| [26.09_2](#26092---2026-09-02) | 0.6.39 | 2026-09-02 | **Health checks never probed anything** — every `health-check` block in every configuration was inert, so failover was an appearance rather than a fact; MCP gateway: per-tool metrics, per-tool rate limiting, tool-list filtering, and an MCP-native health check |
| [26.09_1](#26091---2026-09-01) | 0.6.38 | 2026-09-01 | Dependency updates only; the XML parser in the data-masking agent was ported to quick-xml 0.42 |
| [26.08_14](#260814---2026-08-29) | 0.6.37 | 2026-08-29 | `zentinel` with no configuration starts instead of retrying port 9090 forever; `logging { timestamps }` is read |
| [26.08_13](#260813---2026-08-29) | 0.6.36 | 2026-08-29 | `dns-srv` discovery reads SRV records: the port and weight come from the record, where it previously resolved the bare domain on port 80 |
| [26.08_12](#260812---2026-08-29) | 0.6.35 | 2026-08-29 | `Cache-Status` no longer erases what an upstream cache reported, so a Zentinel placed in front of another cache shows the whole path rather than only its own member |
| [26.08_11](#260811---2026-08-29) | 0.6.34 | 2026-08-29 | Upstream `discovery` blocks now reach the proxy: targets are resolved from DNS, Consul, Kubernetes or a file before serving and refreshed in the background, where previously the block parsed into nothing and the upstream routed nowhere |
| [26.08_10](#260810---2026-08-28) | 0.6.33 | 2026-08-28 | `tracing { enabled #false }` now actually disables tracing, having previously been read by nothing; the access log's `include-trace-id` is honoured |
| [26.08_9](#26089---2026-08-28) | 0.6.32 | 2026-08-28 | Configuration checking now covers the observability blocks, completing #365; three settings the documentation describes and no parser reads are removed from the shipped configs |
| [26.08_8](#26088---2026-08-28) | 0.6.31 | 2026-08-28 | Configuration checking reaches the remaining blocks and the browser playground, which was running a different set of checks entirely; agent `type` is read as a child node as well as a property |
| [26.08_7](#26087---2026-08-27) | 0.6.30 | 2026-08-27 | `zentinel lint` now reports settings that parse but are read by nothing: run-together lines, and keys written into the wrong one of two same-named blocks |
| [26.08_6](#26086---2026-08-27) | 0.6.29 | 2026-08-27 | Listener `namespace` isolation and per-listener timeouts now work on wildcard binds — both were silently ignored on `0.0.0.0` listeners; certificate reloads report what changed instead of only counts |
| [26.08_5](#26085---2026-08-24) | 0.6.28 | 2026-08-24 | MCP and A2A policy is now enforced — it was parsed and ignored in 26.08_4; `cargo install zentinel-proxy` works again; unknown-key checking extended to `route` and `system`; **breaking**: dead buffering fields removed |
| [26.08_4](#26084---2026-08-23) | 0.6.27 | 2026-08-23 | Native MCP and A2A support; settings that were parsed and discarded now take effect (upstream timeouts, route policies, `failure-mode`); agent and mTLS authentication hardening |
| [26.08_3](#26083---2026-08-22) | 0.6.26 | 2026-08-22 | Per-SNI certificates, mTLS and TLS hardening settings now reach the listener (#303) |
| [26.08_2](#26082---2026-08-22) | 0.6.25 | 2026-08-22 | ACME DNS-01 idempotency, breaking TLS config schema |
| [26.08_1](#26081---2026-08-08) | 0.6.24 | 2026-08-08 | Security: rustls 0.23.43 (ticket-age and binder arithmetic hardening); dependency maintenance: pem 4.0, base64 0.23, jsonschema 0.49, validator 0.21, async-memcached 0.7, http 1.5, redis 1.5 |
| [26.07_4](#26074---2026-07-30) | 0.6.23 | 2026-07-30 | Dependency maintenance: wasmtime 47, quinn-proto 0.11.16, maxminddb 0.30, rust-minor batch (17 updates), actions/setup-go 7 |
| [26.07_3](#26073---2026-07-18) | 0.6.22 | 2026-07-18 | Security: serde_with 3.21 (GHSA-7gcf-g7xr-8hxj); dependency maintenance: tokio-tungstenite 0.30, jsonschema 0.48, rust-minor batches (13 updates) |
| [26.07_2](#26072---2026-07-06) | 0.6.21 | 2026-07-06 | Dependency maintenance: quick-xml 0.41, rust-minor batch (4 updates), cmov 0.5.4, conformance golang.org/x/net 0.55 |
| [26.07_1](#26071---2026-07-01) | 0.6.20 | 2026-07-01 | Dependency maintenance: maxminddb 0.29, wasmtime 46, rust-minor batch (12 updates), actions/cache 6 |
| [26.06_3](#26063---2026-06-23) | 0.6.18 | 2026-06-23 | Multi-file KDL block merging, upstream circuit-breaker recovery fix, counter underflow guard, dependency maintenance |
| [26.06_2](#26062---2026-06-16) | 0.6.17 | 2026-06-16 | Manifesto hardening (agent body limits, bounded limiter/pool state, pool maintenance), route-level retry-policy parsing, Pingora 0.8.1 security bump, dependency maintenance |
| [26.06_1](#26061---2026-06-07) | 0.6.16 | 2026-06-07 | Standalone Prometheus metrics server, per-listener route sets, quickstart fixes, dep maintenance (tikv-jemallocator 0.7, openssl 0.10.80, rust-minor batches) |
| [26.05_5](#26055---2026-05-25) | — (no crate published) | 2026-05-25 | Tagged release; crates.io publish collided with an already-published version. Changes are documented under 26.06_1. |
| [26.05_4](#26054---2026-05-12) | 0.6.15 | 2026-05-12 | Dependency maintenance: OpenTelemetry 0.32, sysinfo 0.39, Rust toolchain 1.95 |
| [26.05_3](#26053---2026-05-05) | — (not released) | 2026-05-05 | Embedded and bundled KDL configs use `system` block; ACME hickory-resolver 0.26 fix |
| [26.05_2](#26052---2026-05-03) | 0.6.13 | 2026-05-03 | Install script provisions systemd unit, system user, and starter config |
| [26.05_1](#26051---2026-05-01) | 0.6.12 | 2026-05-01 | Per-SNI ACME certificates for multi-tenant TLS, dependency updates |
| [26.04_7](#26047---2026-04-28) | 0.6.11 | 2026-04-28 | Security: rand fix in `zentinel-sim` |
| [26.04_6](#26046---2026-04-25) | 0.6.10 | 2026-04-25 | Security: openssl & rand fixes, ACME schema docs, CI update |
| [26.04_5](#26045---2026-04-20) | 0.6.9 | 2026-04-20 | Configurable ACME certificate key type (ECDSA P-256/P-384) |
| [26.04_4](#26044---2026-04-19) | 0.6.8 | 2026-04-19 | Cloudflare DNS-01, custom ACME servers, EAB, SAN renewal fix |
| [26.04_3](#26043---2026-04-16) | 0.6.7 | 2026-04-16 | Security: rand unsoundness fix, dependency updates |
| [26.04_2](#26042---2026-04-10) | 0.6.6 | 2026-04-10 | Security: wasmtime 43.0.1 (critical sandbox escape fix) |
| [26.04_1](#26041---2026-04-09) | 0.6.4 | 2026-04-09 | Numeric route priorities, host extraction fix, Docker glibc fix, conformance CI restored |
| [26.03_4](#26034---2026-03-18) | 0.6.2 | 2026-03-18 | Configurable Cache-Status header name |
| [26.02_18](#260218---2026-02-26) | 0.5.10 | 2026-02-26 | Remove v1 agent protocol |
| [26.02_16](#260216---2026-02-24) | 0.5.7 | 2026-02-24 | Fix KDL parser missing agent event aliases |
| [26.02_14](#260214---2026-02-24) | 0.5.5 | 2026-02-24 | Bundle command with agent registry, API-first bundle fetch |
| [26.02_7](#26027---2026-02-16) | 0.5.0 | 2026-02-16 | Wire 18 config features into runtime, filter & config coverage tests |
| [26.02_4](#26024---2026-02-04) | 0.4.10 | 2026-02-04 | Maintenance: CI, dependency audit, Pingora fork security fix |
| [26.02_3](#26023---2026-02-03) | 0.4.9 | 2026-02-03 | First-time user smoke tests, protocol-version config, docs refresh |
| [26.02_1](#26021---2026-02-02) | 0.4.7 | 2026-02-02 | Pingora 0.7 upgrade, drop fork, major dependency sweep |
| [26.02_0](#26020---2026-01-29) | 0.4.5 | 2026-01-29 | Supply chain security: SBOM, cosign signing, SLSA provenance |
| [26.01_11](#260111---2026-01-29) | 0.4.5 | 2026-01-29 | Per-request allocation reduction in hot path |
| [26.01_10](#260110---2026-01-27) | 0.4.3 | 2026-01-27 | Security fixes, dependency updates |
| [26.01_9](#26019---2026-01-21) | 0.4.2 | 2026-01-21 | Sticky load balancing, install script UX |
| [26.01_8](#26018---2026-01-21) | 0.4.1 | 2026-01-21 | Dependency updates (prost, tonic, tungstenite, sysinfo) |
| [26.01_7](#26017---2026-01-21) | 0.4.0 | 2026-01-21 | DNS-01 ACME challenge support |
| [26.01_6](#26016---2026-01-14) | 0.3.1 | 2026-01-14 | Agent Protocol v2 connection pooling |
| [26.01_5](#26015---2026-01-13) | 0.3.1 | 2026-01-13 | Agent Protocol v2 connection pooling |
| [26.01_4](#26014---2026-01-11) | 0.3.0 | 2026-01-11 | Agent Protocol v2, WASM runtime |
| [26.01_3](#26013---2026-01-05) | 0.2.3 | 2026-01-05 | Bug fixes |
| [26.01_0](#26010---2026-01-01) | 0.2.0 | 2026-01-01 | First CalVer release |
| [25.12](#2512) | 0.1.x | 2025-12 | Initial public releases |
| [24.12](#2412) | 0.1.0 | 2024-12 | Initial development |

---

## [Unreleased]

### Fixed
- **A request the proxy or an agent refuses is no longer logged as a proxy
  error.** A request no route matches (404), a body over `max-body-size`
  (413), headers over the header limits (431), and an agent's block, redirect
  or challenge on the request body are logged where they are decided. The
  request was then logged again as a failure, with two ERROR lines,
  `Proxy error occurred` and Pingora's `Fail to proxy` (or
  `Fail to filter request`), and a WARN `Error during proxy operation` when
  the upstream had been contacted. Those are now DEBUG lines, or not written.
  On a listener open to the internet, every request for a host the proxy does
  not serve wrote the two ERROR lines. The counts in the blocked requests
  metric are unchanged.

## [26.12_26] - 2026-12-29

**Crate version:** 0.6.93

### Security

- **MCP routes judge `resources/read` by `params.uri`, the member the server
  reads.** A `name` next to the `uri` was used instead, so a client could read
  a resource that the route's `tools` lists or a caller's grants refuse, and
  the audit log recorded the other name. `resources/subscribe` and
  `resources/unsubscribe` are judged the same way. Tool calls were not affected.
  Reported by @Papya-j (GHSA-q3qh-f769-v5cp).
- On a route with `tools` lists or grants, `tools/call`, `prompts/get` and the
  three methods above are refused when they do not name what they act on.
- `resources/list` hides resources by their `uri`, not by their `name`. The
  address of a resource the lists refuse could still be listed.

### Upgrade notes

- If your `tools` lists name resources by their `name`, list their `uri`
  instead. A call was judged by the `uri` already; the listing now is too.

### Changed

- The workspace's lock files are updated past published advisories in
  `serde_json`, `url`, `anyhow` and `rustix`.

### Fixed

- **The deploy scripts start and show installed agents even when the unit list
  is long** (#1060).

## [26.12_25] - 2026-12-27

**Crate version:** 0.6.92

### Fixed
- **A request answered by a builtin handler is no longer logged as an error.**
  A builtin route without `filters` wrote its response and then logged two
  ERROR lines reporting an InternalError with status 500, for example on every
  404 from a `not-found` route, and counted a `proxy_error_500` in the blocked
  requests metric.
- **A request that is sent to an upstream again is judged as it was the first
  time.** A retry replays the request body from its start, and it was added to
  what the first attempt had counted and held (#1044):
  - A body longer than half of `max-body-size` was answered with 413 on the
    retry. The body now counts once for each attempt.
  - In `request-body-mode "buffer"`, the default, the body agents were sent the
    body again, and only the start of it, marked as the whole body, when it was
    longer than half of `max-inspection-bytes`. They are not asked again about
    a body they have decided on.
  - When the first attempt failed while a part of the body was held for the
    agents (`"buffer"` and `"hybrid"`), the agents and the upstream got that
    part twice.
  - An MCP or A2A call that the policy of its route had allowed was refused
    with 403. It is now judged once, and counts once against a rate limit by
    tool or method.

  In the modes `"stream"` and `"hybrid"` the agents are sent the body again on a
  retry, now as a body that starts again (`chunk_index` 0), so that what they
  replace in it stays replaced.

## [26.12_24] - 2026-12-25

**Crate version:** 0.6.91

### Fixed
- **A body agent in `request-body-mode "stream"` is told when a chunked request
  body ends.** The end of a chunked body arrives as a call with no data of its
  own, and the agent was sent it only if its last answer had asked for more
  (`needs_more`). An agent that decides on the last chunk (`is_last`), such as
  the WAF and AI Gateway agents, never decided on a chunked body, and the
  request went through; with a `Content-Length` it was decided on as before.
  The agent is now sent an empty last chunk with `is_last` set, once, for a
  body it was sent a chunk of. `body-agent-time-ms` and the agents' body limits
  apply to that chunk as to any other, so a `closed` filter whose agents have
  already spent their time now refuses the request at the end of the body.
  `request-body-mode "hybrid"` and `response-body-mode "stream"` already sent
  the end.
- **A chunked request body with nothing left to forward is ended once.** On a
  route with body agents, an HTTP/1.1 upstream was sent the terminating chunk
  twice when a chunked body had no data (`request-body-mode "buffer"`, the
  default, and `"hybrid"`) or when an agent dropped the last of it. An upstream
  can answer the extra one with a 400. It is now sent one.

## [26.12_23] - 2026-12-23

**Crate version:** 0.6.90

### Changed
- **The bundle pins ZentinelSec 0.12.0**, built on zentinel-modsec 0.20.0:
  an XML request body is no longer in `ARGS` or `ARGS_NAMES` unless the
  rules say `SecParseXmlIntoArgs On` (or `OnlyArgs`), as in ModSecurity v3.
  Stock CRS reads XML through `XML:/*` and still blocks attacks in XML
  bodies; rules of your own that read XML only through `ARGS` no longer see
  it until you add `SecParseXmlIntoArgs On`.

## [26.12_22] - 2026-12-21

**Crate version:** 0.6.89

### Security
- **The bundle pins Auth 0.3.4.** A SAML response with an element of more than
  100 attributes is refused before it is parsed: such a response could keep the
  agent busy for seconds, without a valid signature. The agent's XML and SAML
  libraries are updated too (RUSTSEC-2026-0194, RUSTSEC-2026-0195). If you use
  SAML login, install it with `zentinel bundle install`. No configuration
  changes.

## [26.12_21] - 2026-12-21

**Crate version:** 0.6.88

### Upgrade notes
- **AI Gateway 0.4.0 can refuse requests that 0.3.1 let through.** This applies
  once you install the new agent with `zentinel bundle install`.
  - A route that also carries bodies that are not AI requests (file uploads to
    `/v1/files`, another JSON API, embeddings sent as token ids) now gets a 400
    for them. Narrow the route to the AI endpoints. `fail-open` lets such bodies
    through instead, but it also skips every check for an AI request the agent
    cannot read, so set it only where that is acceptable.
  - In `allowed-models`, a listed name still allows longer names (`gpt-4` allows
    `gpt-4o`), but a request for a shorter one (`gpt` when `gpt-4o` is listed)
    is refused. List the names your clients send.

### Changed
- **The bundle pins AI Gateway 0.4.0, which refuses requests it let through
  before** (#1037). A request body it cannot read as an AI request is answered with a
  400 unless `fail-open` is set, and a model whose name is only part of a name
  in `allowed-models` is no longer allowed. It also reads Responses API,
  embeddings and tool-call bodies, and can redact PII in request bodies
  (`pii-action redact`).
- **The bundle pins WAF, SOAP, Transform, Audit Logger and WebSocket Inspector
  0.5.2 and Auth 0.3.3** (#1037). With AI Gateway 0.4.0, they release what they hold for
  a request when the proxy reports it complete, so requests that end early no
  longer add to their memory use. Audit Logger records a duration for every
  response, also when clients send no or repeated correlation IDs. SOAP refuses
  new requests once 10,000 wait for their body, instead of letting the waiting
  ones through unvalidated, and reads elements with very many attributes in
  linear time. All seven are built with dependencies updated for published
  security advisories.

## [26.12_20] - 2026-12-20

**Crate version:** 0.6.87

### Added
- **`zentinel bundle install mcp-server`** installs
  [zentinel-mcp-server](https://github.com/zentinelproxy/zentinel-mcp-server)
  (#443, #1033), which serves HTTP APIs and databases as MCP tools behind a Zentinel
  route. It is the bundle's first server rather than agent, in a `[servers]`
  table of the lock file: installed and uninstalled by name only, never written
  to `agents.kdl`, and started with a configuration file you write, in a
  directory of its own (`/etc/zentinel-mcp-server`). `--systemd` writes a unit
  for it.

### Fixed
- **`zentinel bundle update` says how to get newer agents** (#1034). It suggested
  `zentinel bundle install --force`, which only reinstalls the versions the
  running binary was built with. It now says to upgrade Zentinel first, then
  run `zentinel bundle install`. `--apply`, which never installed anything,
  says so and is no longer listed in the help.

## [26.12_19] - 2026-12-19

**Crate version:** 0.6.86

### Fixed
- **The `mcp` health check no longer marks a conforming MCP server
  unhealthy** (#1029). The check announced revision 2026-07-28 but sent an
  `initialize`, which that revision does not have, without the metadata it
  requires on every request. A server that enforces the revision refused it
  with 400, was taken out of rotation, and the route answered 503. An earlier
  server that refuses a revision it does not know failed the same way. The
  check now sends a conforming `server/discover`, and to a server that does not
  answer it the handshake of the earlier revisions: `initialize` and, with
  `expected-tools`, `notifications/initialized`, then `tools/list` on the
  revision agreed on. An earlier server sees one `server/discover` it does not
  know at startup and after a failed check.
- **Dependencies:** `wasmtime` 50.0.5 (RUSTSEC-2026-0691 to -0693) in the WASM
  agent runtime crate, which is not part of the `zentinel` binary.

## [26.12_18] - 2026-12-18

**Crate version:** 0.6.85

### Fixed
- **WebSocket sessions no longer open the circuit breaker of a healthy
  upstream** (#1024). A WebSocket the upstream accepted (101) that later ended
  in an upstream error, such as a reset or a read timeout on an idle session,
  counted as a failure of the target. Ordinary reconnects could therefore open
  the breaker, and every request to the upstream, WebSocket or not, was refused
  with 503 for `timeout-seconds` at a time. A granted upgrade now counts as a
  success, and its session ending does not count. An upstream that refuses or
  fails the upgrade is still counted as before.
- **A half-open circuit breaker lets the next trial in as soon as one
  succeeds** (#1024). `half-open-max-requests` limits the trials running at
  once, but a trial that succeeded kept its slot. When `success-threshold` was
  more than one above `half-open-max-requests`, the breaker refused requests to
  the recovered upstream with 503 until the half-open period started over
  `timeout-seconds` later. With the defaults (`success-threshold 2`,
  `half-open-max-requests 1`) the breaker closed as expected.

## [26.12_17] - 2026-12-16

**Crate version:** 0.6.84

### Upgrade notes
- **A configuration whose guardrail names an agent served over `grpc` no longer
  loads.** It used to load, but the proxy cannot send guardrail events over
  gRPC (the gRPC `AgentResponse` message has no field for the guardrail's
  answer), so every call to the agent failed, with an error in the log, and
  followed the guardrail's `failure-mode`: `"closed"` refused every request the
  guardrail checks with 503 and `"open"` sent it on without the check (a
  `pii-detection` that only logs checked no streamed response). `zentinel
  test`, startup and a reload now refuse an enabled `prompt-injection` or
  `pii-detection` whose agent is served over `grpc`, with a message that names
  the route, the guardrail and the agent. Serve the agent over a `unix-socket`.
  A guardrail that is not enabled, and an agent that only an agent filter uses,
  are not affected.
- **A configuration with an agent served over `http` no longer loads.** It used
  to load, but the agent protocol has no HTTP transport, so the proxy never
  connected to the agent: it logged `Failed to initialize agent` once, at
  startup or at a reload that added or changed the agent, and every call to the
  agent then failed and followed the agent filter's `failure-mode` (`"closed"`
  refused every request of the routes that used it with 503, and `"open"` sent
  them on without the agent). `zentinel test`, startup and a reload now refuse
  it, with a message that names the agent, whether or not a filter uses it.
  Serve the agent over a `unix-socket` or `grpc`.

### Added
- **Listener setting `proxy-protocol`: the client from a PROXY protocol
  header.** A listener behind a load balancer that forwards TCP (HAProxy, an
  AWS NLB, an Incus `proxy` device) can read the HAProxy PROXY protocol header,
  v1 (text) or v2 (binary), that the balancer sends ahead of the client's
  bytes: before the TLS handshake on `https` and `h2` listeners, before the
  first request on `http` and `h2c` ones. Its source address becomes the
  connection's client in access logs, `X-Forwarded-For`, `trusted-proxies`,
  rate limits, agents and the per-client connection limit. `v1`, `v2` and
  `required` (either version) close a connection without a valid header;
  `optional` serves one without a header as before. A malformed header closes
  the connection in every mode. A connection waiting for its header counts
  against `max-total-connections` (on `http` and `h2c` listeners) or as a TLS
  handshake in progress (on `https` and `h2` ones), and against
  `max-connections-per-client` once the header has named its client. Off by
  default.
- **Upstream hostname targets can be resolved through nameservers of your
  choice.** `system { resolvers "172.16.0.1" "1.1.1.1" }` sends the DNS lookups
  of `host:port` targets to those nameservers, over UDP on port 53, instead of
  the system resolver: for example to reach backends whose names only the DNS
  of a site-to-site VPN serves, without changing the host's resolver. The
  lookups of requests and of active health checks both go there; answers are
  cached, refreshed and failed over between a name's addresses as before, and
  `/etc/hosts` is still read first. The names that service discovery
  (`discovery` blocks) resolves, and ACME propagation checks, are not affected. An entry that is not an IP address is a
  configuration error. Without `resolvers` nothing changes. Like the rest of
  `system`, it is read at startup.

### Fixed
- **Cookies sent by an HTTP/2 client reach an HTTP/1.1 upstream as one
  `Cookie` header** (#1016). Browsers send each cookie as a separate field over
  HTTP/2, and the proxy passed them on as several `Cookie:` lines, which
  RFC 9113 §8.2.3 forbids. Backends that read only one of them lost the rest:
  authentik, for one, dropped its session cookie after every login and sent
  the user back to the login page. The fields are now joined with `; `, after
  the route's header policies and filters. An HTTP/2 upstream still receives
  them as sent.
- **A guardrail whose agent is served over `grpc` is refused when the
  configuration is loaded** (#1013). Guardrail events are not carried by
  gRPC, so every check failed and followed the guardrail's `failure-mode`, and
  nothing reported it when the configuration loaded. The check covers the
  guardrails of namespaces and services, and `ai-guardrails.kdl` now serves its
  guardrail agents over a `unix-socket`.
- **An agent served over `http` is refused when the configuration is loaded**
  (#1011). Nothing reported such an agent when the configuration loaded, so
  it looked attached while every call to it failed. The check covers the
  agents of namespaces and services, and the schema reference no longer shows
  an `http` transport.

## [26.12_16] - 2026-12-11

**Crate version:** 0.6.83

### Changed
- **The bundle pins ZentinelSec 0.11.0**, built on zentinel-modsec 0.19.0:
  `@within` finds the value anywhere in the list and matches an empty value,
  as ModSecurity v3 does. Stock CRS is unchanged; rules of your own that use
  `@within` or `!@within` can match differently.
- **The bundle pins Auth 0.3.2**, which accepts a SAML response only from
  the browser that started the login (a signed, short-lived request cookie),
  so a captured response cannot log someone else's browser in, and
  unauthenticated requests no longer push out real users' pending logins.
  No configuration changes.
- **The bundle pins SPIFFE 0.5.0**, which authenticates clients from the
  certificate chain Zentinel verified on a `client-auth` listener
  (`RequestMetadata::client_cert_chain`, 26.12_15, #1001) and never from a
  request header. It needs Zentinel 26.12_15 or later and a listener with
  `client-auth`; without one, requests carry no identity (or get 401 under
  `require-mtls`).

## [26.12_15] - 2026-12-10

**Crate version:** 0.6.82

### Upgrade notes
- **For code that uses the crates:** `RequestMetadata` has a new field,
  `client_cert_chain: Option<Vec<String>>`. Code that builds a
  `RequestMetadata` with a struct literal (agent tests, for example) needs
  `client_cert_chain: None`. The proxy needs `zentinel-pingora-core` 0.9.5.

### Added
- **Agents are told which client certificate the listener verified**
  (zentinelproxy/zentinel-agent-spiffe#5). On a listener with `client-auth`,
  every agent event's `RequestMetadata` carries `client_cert_chain`: the chain
  the TLS handshake checked against the listener's `ca-file`, leaf first, each
  certificate base64-encoded DER. Everywhere else it is absent. The value comes
  from the connection, never from a request header, so an agent can take an
  identity from it (a SPIFFE ID in the leaf's URI SAN, for example) instead of
  trusting a header like `X-Forwarded-Client-Cert` that a client can set. Over
  gRPC it is `repeated string client_cert_chain = 12`, empty when absent.
  Agents that predate the field ignore it.

## [26.12_14] - 2026-12-10

**Crate version:** 0.6.81

### Upgrade notes
- **For code that uses the crates:** `write_message` refuses a payload of
  exactly 16 MiB (16,777,216 bytes), which the reading side always refused.
  The `size` of the `MessageTooLarge` it returns is the size of the whole
  message, the payload plus its type byte, as `read_message` reports it. The
  errors that the calls of `AgentV2` return (`ZentinelError::Agent`) now carry
  the protocol error as their `source`; their text is unchanged, so code that
  prints the chain of causes shows it twice.
- **For code that uses the crates:** `CacheManager::parse_max_age`, and so
  `calculate_ttl`, returns the `s-maxage` when the value has one that is a
  number, and the `max-age` otherwise; it returned whichever came first. It
  also compares directive names without regard to case and reads a quoted value
  (`s-maxage="0"`), which it did not.
- **A configuration in which a `grpc` agent lists `websocket-frame` in its
  `events` no longer loads.** It used to load, and every frame of a route with
  `websocket-inspection` that used the agent failed the call to it: the agent
  filter's `failure-mode "closed"` closed the connection at the first frame,
  and `"open"` forwarded every frame without the agent having seen it.
  `zentinel test`, startup and a reload now refuse it, with a message that
  names the agent. Remove `websocket-frame` from its `events`, or serve the
  agent over a `unix-socket` (the agent protocol carries frames there). A
  `grpc` agent keeps the other events it lists.

### Fixed
- **A message the proxy sends over the 16 MiB limit of a Unix socket fails its
  own call, not the connection** (#993). Such a message (an event over about
  12 MiB of body chunk or frame data, sent base64-encoded) was queued like any
  other and refused by the connection's writer task, which then ended and
  closed its side of the socket. Every other call on that connection, of other
  requests and routes, failed with it until the pool replaced it. The call now
  fails with `MessageTooLarge` before anything is queued, and the connection
  stays open. The call is not counted toward the pool's three failures in a
  row, as an error of the connection (it does not add to the pool statistics'
  `total_errors`, but counts as a request) or toward the agent's circuit
  breaker threshold; the agent's failed calls still count it. A message the
  writer task refuses anyway is logged and dropped, and the task goes on.
  Reverse connections had the same fault and have the same fix. The limit
  counts the type byte, as the reading side does, so a payload of exactly
  16 MiB is refused too.
- **The response cache treats a response as fresh for its `s-maxage`, wherever
  it is written** (#992). It used whichever of `max-age` and `s-maxage` came
  first in `Cache-Control`, so `max-age=3600, s-maxage=60` was fresh for an
  hour, not for the 60 seconds RFC 9111 gives a shared cache. In the other
  direction, `max-age=0, s-maxage=3600` was not stored, and is now fresh for an
  hour. Directive names are now read without regard to case (`Max-Age=60` was
  ignored, and the route's `default-ttl-secs` applied), and a quoted value is
  read (`s-maxage="0"`). Every `Cache-Control` line of the response is read,
  not only the first: a lifetime on a later line was ignored too. A line with a
  byte outside visible ASCII is read like any other; `private` or `no-store` on
  it was not seen, and `public` on it did not let a response to a request with
  `Authorization` be stored. A later line that has `no-store`, `no-cache` or
  `private` anywhere in it now keeps the response out of the cache, as the
  first line already did.
- **A `grpc` agent that subscribes to `websocket-frame` is refused when the
  configuration is loaded** (#994). The proxy does not send WebSocket frames to
  a `grpc` agent: the gRPC `AgentResponse` message has no WebSocket decision,
  so an answer to a frame could not come back, and the agent pool failed every
  frame call to it. The configuration loaded all the same, and nothing reported
  the agent when it did. The check covers the agents of namespaces and
  services.
- **`config/examples/websocket.kdl` has a frame inspector that sees frames**
  (#994). `ws-inspector` was a `grpc` agent that did not list
  `websocket-frame`, so the routes with `websocket-inspection` never sent it a
  frame. It is now a `unix-socket` agent with `events "websocket_frame"`.

## [26.12_13] - 2026-12-10

**Crate version:** 0.6.80

### Upgrade notes
- **For code that uses the crates:** `CacheManager::collapse_unlisted_purges`
  is replaced by `add_listed_purge_scopes`, called with the namespaces and
  services of a configuration before its routes go live (the first call, for
  the configuration the proxy starts with, adds none), and
  `remove_unlisted_purge_scopes`, called once the routes of the configuration
  before are gone. `InvalidationReason` has two new variants, `ScopeAdded` and
  `ScopeRemoved`, so an exhaustive `match` on it needs arms for them.
- **ZentinelSec 0.10.0 inspects JSON bodies it cannot parse in full.** Every
  complete value before the parse error is in `ARGS_POST`, as in ModSecurity
  v3, so a body cut short by `ProcessPartial`, or a document followed by other
  data, can now match `ARGS` rules it passed before. A chain link inherits the
  `SecDefaultAction` of its starter's phase, not phase 2's. See the agent's
  "Upgrading to 0.10.0" notes.

### Changed
- **The purges of a namespace or service that a reload takes out are no longer
  kept for the life of the process** (follow-up to #981). They are dropped once
  its routes are no longer selected. A request matched to one of those routes
  before the reload that reaches the cache after it gets an entry of that
  namespace or service fetched again if a purge, or a reload that added a
  namespace or service, is newer than the entry (new `reason` `scope_removed`
  in `zentinel_cache_hits_invalidated_total`). In exchange, a namespace or
  service that a reload adds, compared with the configuration before it, starts
  with nothing served from before: an entry stored for its routes before the
  reload counts as purged (new `reason` `scope_added`), and the reload logs the
  namespaces and services it adds. The configuration the proxy starts with adds
  nothing, so a `disk` or `hybrid` cache still serves what it kept over a
  restart. The log line `Route cache settings reloaded` has
  `purge_scopes_added` and `purges_removed` in place of `purges_collapsed`.
- **The bundle pins ZentinelSec 0.10.0**, built on zentinel-modsec 0.18.0
  (stock CRS: 5,063 of 5,184 regression cases, unchanged). JSON arguments
  parsed before an error are inspected (zentinel-modsec#188), and the logging
  actions of chain links and of a `SecAction`'s phase defaults apply.

## [26.12_12] - 2026-12-09

**Crate version:** 0.6.79

### Upgrade notes
- **For code that uses the crates:** `MAX_GLOB_REGEX_BYTES` is removed. A
  purge glob is no longer compiled to a regex, so there is no such limit.

### Changed
- **Wildcard purges are matched without a regex** (follow-up to #981). The
  regex kept a search cache in each worker thread that had matched it, up to
  about 110 MiB for each scope and thread with the largest globs; nothing is
  kept now. The globs themselves take about a fifth of the memory, so a scope
  at both purge limits holds at most about 60 MiB (roughly 1.2 GiB for 20
  scopes), where 26.12_11 stated about 110 MiB plus those caches. In
  exchange, matching is slower than the regex with its cache: about twice for
  a glob such as `/products/7/*` and a short URL (about 50 ns), and five times
  for long URLs. The largest glob takes about 0.26 ms for each 4 KiB of URL. A
  glob with more wildcards than the regex limit of 256 KiB allowed, such as
  1024 `?`, is recorded instead of refused with 400.

## [26.12_11] - 2026-12-09

**Crate version:** 0.6.78

### Upgrade notes
- **A cache purge route in a namespace now covers only that namespace** (#958),
  and one in a service only that service. It used to cover every entry of the
  proxy. To restore that reach, add `purge-scope "all"` to the route. The
  layout the docs and `http-caching.kdl` showed needs it: with the purge route
  in an `admin` namespace and the cached routes elsewhere, a `PURGE` still
  answers 200 but purges nothing. Loading such a configuration logs a warning
  that names the route and its namespace. A top-level purge route still covers
  every namespace.
- **A cache purge now covers only the host of its request** (#958). `PURGE /p`
  used to purge `/p` for every host. Send the `Host` of the site to purge, or
  `X-Purge-All-Hosts: true` to purge the URL for every host, as before. A purge
  sent to `127.0.0.1` without either names the host `127.0.0.1`, and so purges
  no site.
- **For code that uses the crates:** `CacheManager::purge` and
  `purge_wildcard` take a `PurgeCoverage` (the scope and the host),
  `should_invalidate` and `invalidation_reason` a `StoredResponse`, and
  `active_purge_count` a scope. `CachePurgeRequest` has a new field `coverage`,
  `RouteMatch` a new field `scope`, and `RouteConfig` a new field
  `purge_scope`.

### Added
- **Cache purges are scoped by namespace and host** (#958). A purge covers the
  namespace or service of its route, and the host of its request; a route with
  the new setting `purge-scope "all"` covers every namespace and the top level,
  and a request with `X-Purge-All-Hosts: true` every host within that scope. No
  header widens the scope. `purge-scope` takes `"namespace"` (the default) or
  `"all"`, and is an error on a route without `builtin-handler "cache-purge"`.
  The limits of 10,000 exact and 256 wildcard purges now apply to each scope on
  its own: one that passes them has only the entries it covers fetched again.
  The memory they can take is per scope as well: at most about 110 MiB for each
  scope purges are made in, so roughly 2 GiB for 20, plus the buffers for
  matching the globs, about 110 MiB more for each such scope and worker thread
  with the globs that need the most. Ordinary purges take about 10 MiB for each
  scope. The answer to a purge says what it covers, in `scope`, `host` and
  `all_hosts`.

## [26.12_10] - 2026-12-08

**Crate version:** 0.6.77

### Fixed
- **A response the cache refused for its size is remembered** (#953). Since
  26.12_7, each `HEAD`, `Range` or conditional request for a response over a
  route's `max-size-bytes` fetched the whole body from the upstream. Now the
  first request does, and the proxy remembers the key (16384 at most, not
  configurable): later requests for it skip the cache and go to the upstream
  as the client sent them. An upstream that does not support ranges or
  validators then answers as it would to the client directly. These requests
  are counted in the new `zentinel_cache_too_large_predicted_total{route}`, no
  longer as `too_large` in `zentinel_cache_not_stored_total`, and show
  `detail=too-large` in `Cache-Status`, unless their response is stored.
  Raising `max-size-bytes` applies at once. A response with `Vary` is not
  remembered, and neither is a stored one that a lowered `max-size-bytes`
  refuses when the upstream answers its revalidation with a `304`.
- **Eleven registered metrics were never recorded** (#966): `/metrics` showed
  them empty or at zero, so an alert on agent timeouts never fired. Now
  recorded:
  - `zentinel_agent_timeouts_total` and `zentinel_agent_latency_seconds`, for
    every agent call on the request and response paths, WebSocket frames and
    guardrail inspections, labelled by agent id and event (`request-headers`,
    `request-body`, `response-headers`, `response-body`, `websocket-frame`,
    `guardrail`). A timeout is a call cut off by its timeout; latency is
    observed for every call that returned, with an answer or an error.
  - `zentinel_request_body_size_bytes` and `zentinel_response_body_size_bytes`,
    once per request: the body bytes read from and written to the client.
  - `zentinel_tls_handshake_duration_seconds`, for every TLS connection the
    listeners accept, by negotiated version (`TLSv1_2`, `TLSv1_3`).
  - `zentinel_open_connections`, `zentinel_memory_usage_bytes` and
    `zentinel_cpu_usage_percent`, read every 5 seconds: the client connections
    being served, and the resident memory and CPU usage (in percent of one
    core) of the Zentinel process. (The unused recorder would have reported
    the machine's total memory, and a CPU reading with no interval to
    measure over.)

  Removed, because Pingora keeps the upstream connection pools and does not
  expose their size: `zentinel_connection_pool_size`,
  `zentinel_connection_pool_idle` and `zentinel_connection_pool_acquired_total`
  (with `RequestMetrics::update_connection_pool` and
  `record_connection_acquired`). `RequestMetrics::update_system_metrics` now
  takes a `ProcessSampler`.

## [26.12_9] - 2026-12-08

**Crate version:** 0.6.76

### Changed
- **A reload applies a listener's new certificates.** When only the
  certificates of a TLS listener change (`cert-file`, `key-file`, `sni`
  entries, `cert-folder`, `allow-sni-overlaps`) and its name, address and
  protocol stay the same, a reload serves the new ones from the next
  handshake on, instead of warning that a restart is needed. Other TLS
  settings (versions, cipher suites, client authentication) are still fixed
  when the listener is bound.

### Fixed
- **Dependencies:** `serde_json` 1.0.157 (RUSTSEC-2026-0649: a `RawValue`
  deserialized from a map skipped JSON validation; RUSTSEC-2026-0650: a deeply
  nested value could overflow the stack while parsing) and `wasmtime` 50.0.4
  (RUSTSEC-2026-0633 to -0647, in the WASM agent runtime).
- **A configuration reload re-reads the listeners' certificate files.** It
  reported "All certificates reloaded successfully" with `success_count=0`:
  the listeners were registered with a certificate registry of their own,
  which only SIGHUP used, and the reload's was empty. There is now one.
- **Gateway API: an HTTPS listener without a usable certificate no longer
  takes down every route.** The controller wrote it as an `https` listener
  with no `tls` block, which the proxy refuses, and since the proxy loads its
  configuration as a whole, it kept serving the previous one (at startup,
  nothing). Such a listener is now left out and reported with
  `ResolvedRefs: False`, as before.
- **Gateway API: a route to a headless Service reaches its pods** (#967). The
  Helm chart's role could not list EndpointSlices, so such a route had no
  targets and answered 500. The role now can; the target port is the one the
  slice lists under the Service port's name; and a change to a headless
  backend's EndpointSlices rebuilds the configuration, as pod addresses are
  not kept current by cluster DNS.
- **Gateway API: HTTPS listeners serve the Gateways' certificates** (#968).
  The proxy starts with a self-signed bootstrap certificate and was never
  given the Gateways' ones, so every client got the bootstrap certificate.
  The listeners of all Gateways share the proxy's one HTTPS port: their
  certificates are now served there by SNI, for each listener's `hostname`,
  or for the names in the certificate when it has none.
- **Gateway API: a route attached to a Gateway with a listener that has no
  `hostname` keeps its own hostnames.** The route was limited to the
  hostnames of the Gateway's other listeners, so a route for `example.org` on
  a Gateway with one listener for `second-example.org` and one for any name
  matched nothing.

## [26.12_8] - 2026-12-07

**Crate version:** 0.6.75

### Upgrade notes
- **ZentinelSec 0.9.0 refuses a `SecUnicodeMapFile` it cannot load.** It was
  skipped before. A copy of `modsecurity.conf-recommended` names
  `unicode.mapping` beside it; if that file is missing, remove the line (the
  agent now loads the same map itself). See the agent's "Upgrading to 0.9.0"
  notes.

### Changed
- **The bundle pins ZentinelSec 0.9.0**, built on zentinel-modsec 0.17.0
  (stock CRS: 5,063 of 5,184 regression cases, up from 5,060). The agent loads
  ModSecurity's unicode map, so `t:urlDecodeUni` decodes `%u2019` as v3 with
  its recommended configuration does. `SecRuleUpdateActionById` now takes
  effect, `^`/`$` in `@rx` match per line, and `@verifyCC`, `@verifySSN` and
  `@verifyCPF` now match.

## [26.12_7] - 2026-12-07

**Crate version:** 0.6.74

### Upgrade notes
- **A route's `max-size-bytes` is applied, so by default responses over 10 MiB
  are no longer cached** (#937). It was read but never applied, so every
  response was stored whatever its length. Its default is 10 MiB
  (`10485760`): a response whose `Content-Length` is larger is sent to the
  client and not stored. To keep caching larger responses, raise
  `max-size-bytes` in the route's `cache` block. A value a route sets now takes
  effect too. A response without a `Content-Length` when it reaches the cache
  (a chunked one, or one the route's `compress` filter compresses) is not
  counted against the limit and is still stored. The responses left out are
  counted per route in `zentinel_cache_not_stored_total{reason="too_large"}`.
  With the cache on, `HEAD`, `Range` and conditional requests go to the
  upstream as plain `GET`s, so a response over the limit is now fetched in
  full from the upstream for each of them (the client still gets its `206` or
  `304`), where it used to be stored once.
- **A `redirect` filter with no `scheme` and no `port` now writes the port the
  listener accepted the connection on** (#951), where it wrote none: a
  redirect from a plain listener on 8080 goes to `http://host:8080/...`, which
  is right when clients connect to 8080. If they reach Zentinel on another
  port, as behind a container's published port or a Service that maps 80 to
  8080, set `authority-port #true` on the filter to take the port from the
  request's `Host`, or set `port`. The Gateway API controller sets
  `authority-port` for a `RequestRedirect` with neither `scheme` nor `port`.
  A request from a peer in `trusted-proxies` (a load balancer) gets no port,
  since the listener's port is not the one its client used; set one of these
  to write a port. A cache in front that ignores the `Host` port should not
  cache a redirect built with `authority-port`.
- **A cache purge now applies for the life of the process.** It used to be
  dropped after 60 seconds, and only an entry requested within that time was
  affected. Now every entry created before the purge is fetched again when it
  is next requested, whenever that is. Purges are kept in memory only (10,000
  exact and 256 wildcard ones), so a restart loses them, and each proxy
  needs its own `PURGE`.
- **Past those limits, every entry created before the newest dropped purge is
  fetched again, whatever its URL.** One sweep of more than 10,000 `PURGE`
  requests makes every entry older than the sweep a miss at its next request,
  the entries it did not name included, so the upstream sees a burst of
  refetches. Purge a glob (`X-Purge-Wildcard: true`) for a sweep that large.
  The log line `Cache purges dropped at the limit` and the counter
  `zentinel_cache_purges_dropped_total` show it happening.
- **The example purge route changed.** A purge names the URL of its own
  request, with its query, and no route prefix is removed, so the example's
  `path-prefix "/_cache/purge"` with `POST`/`DELETE` could only purge URLs
  under `/_cache/purge/`. It is now `path-prefix "/"` with `method "PURGE"`.
  Purges are not scoped by host or route: the route must be on an
  admin-only listener or namespace, as in the example. A route that answers
  the public listener lets any client purge every tenant's entries.
- **`CacheManager::should_invalidate` takes `(url, created_at)`.** It took a
  key string. `url` is the path and query of the request, and `created_at` is
  `CacheMeta::created()`. `purge` takes the same URL, and `invalidation_reason`
  is new. A purge URL or glob over 4 KiB is refused with 414, and a glob that
  compiles to more than 256 KiB with 400.

### Added
- **Exact-match response caching on inference routes** (#941). `inference {
  response-cache { ttl-seconds 600 } }` answers a request identical to an
  earlier one from memory, without the provider, with `x-zentinel-cache: hit`
  (`miss` or `bypass` otherwise, and `cache` in the access log). Off unless
  written. The key is the SHA-256 of the route, provider, path, requested
  model, tenant (the virtual key's name; without one, the client address and a
  hash of the credential the client presented), the provider's
  response-affecting headers (`anthropic-version`, `anthropic-beta`,
  `openai-organization`, `openai-project`) and the body with JSON keys sorted
  and whitespace removed; tenants never share an entry, and a request without a
  virtual key or a credential is not cached.
  Only non-streamed `POST`s with `temperature` set to `0` are cached
  (`cache-sampled #true` also caches sampling requests), and only `200` JSON
  responses up to `max-entry-bytes` (default 1 MiB) are stored, as the client
  received them, with only `content-type` and `content-encoding` (a fallback's
  response is not stored). A hit is
  counted against neither the token rate limit, the budget nor cost
  attribution. All routes share one store, bounded by the new top-level
  `inference-cache { max-size-bytes }` (default 64 MiB) with least-recently-used
  eviction, and emptied by every reload. Metrics:
  `zentinel_inference_cache_{hits,misses,stores,not_stored,evictions}_total`
  and `zentinel_inference_cache_bytes`. See the inference docs, "Response
  caching".

### Fixed
- **A route's `cache { max-size-bytes }` is applied.** A response whose
  `Content-Length` is larger than the limit is sent to the client and not
  stored; one exactly at the limit is stored. A response without a
  `Content-Length` is not counted against it. Responses left out for their size
  are counted in `zentinel_cache_not_stored_total` under the new reason
  `too_large`. (#937)
- **A cache purge can name a URL with a query, and it applies to every entry
  that was created before it.** `PURGE /p?x=1` purged `/p`, so no request could
  name the entry of `/p?x=1`; a host with a `:` (an IPv6 literal) broke the
  match; and a purge was dropped after 60 seconds, so an entry not requested
  within a minute was served again, while one requested within it was fetched
  again by every request. Now `PURGE /p` purges `/p` only, `PURGE /p?x=1`
  that query only, and a glob matches the path and the path with its query. A
  purged entry is fetched in full, not revalidated, so an upstream cannot
  answer 304 and keep the purged body. `zentinel_cache_purges_recorded_total`,
  `zentinel_cache_purges_dropped_total` and
  `zentinel_cache_hits_invalidated_total` count the purges and the hits they
  invalidate. (#956)

### Changed
- **On an inference route with a `response-cache`, the prompt and PII
  guardrails run before the token rate limit and budget** (#941), so that a
  cache hit never skips a guardrail; routes without one keep their order. Such
  a route whose filters send request bodies to agents is refused at load
  unless those agents use `request-body-mode "inspect-first"`.
- **An incoming trace ID is used only if it is 1 to 128 bytes of ASCII
  letters, digits and `-._:+/=@`** (#947). The `X-Trace-Id`,
  `X-Correlation-Id` or `X-Request-Id` a client sends became the request's
  trace ID as it was, and is written unquoted in the `combined` access log, so
  a space in it added a column to the line. A value with any other character,
  or longer, is now ignored (the next header is tried) and the proxy generates
  one. UUIDs, W3C trace IDs, TinyFlake IDs and base64 values are unaffected.
- **The bundle pins ZentinelSec 0.8.0**, built on zentinel-modsec 0.16.0. Stock
  CRS behaves as before; custom rules may not: `t:md5` and `t:sha1` give the
  raw digest (add `t:hexEncode` to compare with hex), and
  `SecRuleUpdateTargetByTag`/`SecRuleUpdateTargetByMsg` now take effect. See
  the agent's "Upgrading to 0.8.0" notes.
- **A `redirect` filter builds its `Location` from the request** (#951). A
  request that came in over TLS gets `https` (every HTTP/1.1 request got
  `http`), and behind a load balancer in `trusted-proxies` that ends TLS its
  `X-Forwarded-Proto` decides; one that speaks h2c and is not listed gets
  `http` where its `:scheme` used to give `https`, so list it or set `scheme`.
  The host is the HTTP/2 `:authority`, else `Host`: an HTTP/2 request is no
  longer sent to `localhost`, an IPv6 literal is kept, and an authority that
  does not parse gives `localhost` (a `Host` was copied as written). The port
  is the listener's (none for a trusted proxy's request, see the upgrade
  notes), and a `scheme` on the filter gives that scheme's well-known port, as
  Gateway API says. The query string is still not carried over.

### Removed

- `deploy/blue-green.sh`. Its error-rate checks always read 0 on the published
  image and its rollback could switch traffic to the failed deployment (#954).
  For Kubernetes, roll out with the Helm chart (`deploy/helm`) or Gateway API
  traffic splitting; for hosts, switch upstreams and hot-reload as in
  `config/examples/load-balancer.kdl`.

## [26.12_6] - 2026-12-05

**Crate version:** 0.6.73

### Upgrade notes
- **ZentinelSec 0.7.0 applies body directives that 0.6.x ignored.** If its rule
  files set `SecRequestBodyAccess Off`, request bodies are no longer inspected;
  a `SecRequestBodyLimit` now applies, and without a
  `SecRequestBodyLimitAction` a larger body is not inspected (the agent warns
  at load). Check the rule files before upgrading, and see the agent's
  "Upgrading to 0.7.0" notes.

### Added
- **Virtual keys on inference routes** (#940). `inference { keys { key
  "<name>" hash="sha256:<hex>" { credential { bearer-env "VAR" } } } }` issues
  keys the proxy checks in place of provider keys. A client presents its key
  in `Authorization: Bearer`, `x-api-key` or `api-key`; the proxy keeps only
  its SHA-256 hash. A request with a known key goes upstream with the key's
  provider credential instead of the client's (`Authorization: Bearer` for
  OpenAI and generic, `x-api-key` for Anthropic, or the header `credential {
  header }` names, such as `api-key` for Azure OpenAI), read from the
  environment or a file at startup and on reload like MCP upstream
  credentials. The key's name is the tenant of the route's token rate limit,
  budget and cost attribution (`zentinel_inference_key_cost_total`,
  `zentinel_inference_key_tokens_total`); a key can have its own
  `rate-limit` and `budget`, and a `models` allowlist (`403` for another
  model). A request without a known key gets `401` before any upstream is
  contacted (`zentinel_blocked_requests_total{reason="inference_unknown_key"}`),
  unless `unknown-key "pass"`, meant for migrations, forwards it with its own
  credential. A provider's `401` to a key's credential reaches the client as
  `502` without the provider's challenge
  (`zentinel_blocked_requests_total{reason="inference_upstream_unauthorized"}`,
  #943), since the client's key was fine. A route with keys whose fallback or
  model routing names another provider is refused at load. See the inference
  docs, "Virtual keys".

### Changed
- **The bundle pins ZentinelSec 0.7.0**, built on zentinel-modsec 0.15.0. Body
  directives in its rule files that used to be ignored now take effect:
  `SecRequestBodyAccess Off` turns body inspection off, and
  `SecRequestBodyLimit` applies (set `SecRequestBodyLimitAction` with it; the
  agent warns at load when it is missing). `block-oversized-body` also covers
  that limit. 0.7.0 also includes `block-oversized-body` (from 0.6.5): a body
  larger than the agent's `max-body-size` can be refused with 413 instead of
  passed on uninspected; off by default. See the agent's "Upgrading to 0.7.0"
  notes. (#938, #939)

## [26.12_5] - 2026-12-04

**Crate version:** 0.6.72

### Fixed
- **Frames an agent allowed before its WebSocket close are forwarded.** When an
  agent closed a connection on a frame, the frames before it in the same read,
  which the agents had allowed, were dropped with it. They are now forwarded
  first, as before a frame that cannot be decoded. `ProcessResult::Close` in
  `zentinel_proxy::websocket` is now a struct variant with the frames to
  forward. (#932)
- **An agent's WebSocket close is sent in a frame clients accept.** A status a
  client does not accept in a close frame (such as 1005, 1006 or 1015) is sent
  as 1008, and a reason longer than 123 bytes is cut at a character boundary.
  Clients failed the connection on such a frame instead of reporting the
  agent's close. The proxy logs a warning when it changes either. (#933)

### Changed
- **The bundle pins ZentinelSec 0.6.4**, built on zentinel-modsec 0.14.2. Rule
  matching is unchanged. (#934)

## [26.12_4] - 2026-12-03

**Crate version:** 0.6.71

### Security
- **A request is handled as a WebSocket only once the upstream has answered it
  with a `101 Switching Protocols`.** On a route with `websocket #true`, a
  request with `Upgrade: websocket` skipped the route's body agents, the
  inference checks that read the body and `max-body-size` on a body without a
  declared length, and the response to one that was not upgraded skipped the
  response body agents. Affected: every release since 25.12_19. Workaround for
  older releases: remove `websocket #true` from routes that do not serve
  WebSocket connections. Advisory:
  [GHSA-mhhj-ccj8-pmvj](https://github.com/zentinelproxy/zentinel/security/advisories/GHSA-mhhj-ccj8-pmvj) (medium). (#927)

## [26.12_3] - 2026-12-03

**Crate version:** 0.6.70

### Fixed
- **A route whose agents subscribe to the response body accepts WebSocket
  upgrades.** The proxy gave the `101 Switching Protocols` the `Connection:
  close` and chunked framing of a response whose body agents inspect, and
  clients that check the handshake refused it. A 101 is now sent without
  either; agents that subscribe to `response_headers` still see it. (#924)

### Changed
- **The bundle pins agent releases built on `zentinel-agent-protocol`
  0.6.69**, whose agent servers handle the calls on one connection
  concurrently (26.12_2, #921): WAF 0.5.1, Denylist 0.4.1, ZentinelSec 0.6.3,
  ModSecurity 0.4.5, IP Reputation 0.5.1, Bot Management 0.5.1, Content
  Scanner 0.6.2, AI Gateway 0.3.1, GraphQL Security 0.6.1, gRPC Inspector
  0.5.1, SOAP 0.5.1, API Deprecation 0.5.1, WebSocket Inspector 0.5.1, MQTT
  Gateway 0.6.1, Lua 0.4.1, JS 0.4.1, WASM 0.4.2, Transform 0.5.1, Audit
  Logger 0.5.1, Mock Server 0.5.1, Chaos 0.5.1, Image Optimization 0.3.1,
  SPIFFE 0.4.1 and Auth 0.3.1. ModSecurity 0.4.5 and ZentinelSec 0.6.3 also
  evaluate rules off their async workers. In local measurements with 100
  clients that took ModSecurity from about 1,400 to 3,800 requests per second,
  and ZentinelSec from about 1,900 to 3,400 on 8 KB form posts; ZentinelSec
  evaluates requests without a body as before. (#925)

## [26.12_2] - 2026-12-02

**Crate version:** 0.6.69

### Fixed
- **Agents handle the calls on one connection concurrently.** The agent
  servers in `zentinel-agent-protocol` (Unix socket and gRPC) handled one event
  at a time per connection, so the proxy's four connections to an agent let at
  most four calls run at once, whatever the agent's own capacity. A
  CPU-heavy agent such as a ModSecurity WAF topped out at about one core and
  its queue grew until calls hit `timeout-ms`. Each event now runs in its own
  task, up to 256 per connection; replies are matched by correlation id as
  before. Agents pick this up when they are rebuilt against this version of
  the crate. A handler that panics still ends the connection, so the proxy
  fails the call instead of waiting for it. (#921)
- **An agent's WebSocket close reaches the client cleanly.** When an agent
  answered a client frame with `Close`, the client got no close frame and
  instead read an HTTP 500 body inside the WebSocket stream; on a frame from the
  upstream the close frame was sent, but the client's answer got the same 500
  and every later upstream chunk another close frame. The agent's close frame is
  now sent once and the connection ends with nothing written after it. The same
  applies to the 1011 close under `failure-mode "closed"`. (#920)
- **Configuration checks in `deploy.sh`, the `config-validate` mise task, the
  Helm chart's notes and the docs run `zentinel test --config`.** They used
  `--validate` or `--dry-run`, which the CLI does not have, so each failed;
  `deploy.sh upgrade` stopped the services and did not start them again. (#918)

### Added
- **`connections` on an agent block** sets how many connections the proxy keeps
  to the agent (default 4, 1 to 64). (#921)

## [26.12_1] - 2026-12-01

**Crate version:** 0.6.68

### Security
- **An `api-schema` that cannot be built no longer lets requests through
  unchecked.** A validator that could not be built from its OpenAPI document
  was skipped, so the route forwarded every request. See the upgrade note
  below. Advisory: [GHSA-mgqj-7pcj-87mx](https://github.com/zentinelproxy/zentinel/security/advisories/GHSA-mgqj-7pcj-87mx) (medium).
- **Buffered body decisions are applied.** An agent's decision to drop or
  replace a request or response body in buffered mode was ignored and the
  original body was forwarded. Advisory: [GHSA-jmcv-v694-3rfq](https://github.com/zentinelproxy/zentinel/security/advisories/GHSA-jmcv-v694-3rfq) (medium).
- **Slow request headers and idle HTTP/2 connections are timed out.** A client
  could hold a connection open indefinitely by sending headers slowly or by
  keeping an HTTP/2 connection with no streams. Listeners now apply
  `header-timeout-secs` (default 30) and `h2-idle-timeout-secs` (default 120).
  Advisory: [GHSA-qcgh-crw2-fc22](https://github.com/zentinelproxy/zentinel/security/advisories/GHSA-qcgh-crw2-fc22) (high).
- **A request that matches no route during a reload no longer skips the new
  route's checks.** Advisory: [GHSA-8r44-m6h6-2gf7](https://github.com/zentinelproxy/zentinel/security/advisories/GHSA-8r44-m6h6-2gf7) (medium).
- **ZentinelSec 0.6.2 reads `@pmf` / `@ipMatchF` phrase files.** The rules
  treated the file name as the phrase list, so they never matched the file's
  contents. Fixed in zentinel-modsec 0.14.1, which the bundled ZentinelSec
  0.6.2 uses. Advisory: [GHSA-6fx4-3j9v-c94h](https://github.com/zentinelproxy/zentinel-modsec/security/advisories/GHSA-6fx4-3j9v-c94h) (low).

Affected: zentinel-proxy 0.6.67 and earlier (26.11_13 and earlier); upgrade to
26.12_1.

### Upgrade notes
- **An `api-schema` that cannot be built stops startup.**
  Validators are built when the configuration is loaded. One that cannot be
  built stops startup, rejects a reload (the running configuration stays)
  and fails `zentinel test` / `zentinel validate`. `schema-content` is now
  read and enforced. OpenAPI 3.0 documents are compiled as JSON Schema draft
  7 and 3.1 as 2020-12; other versions are refused. `validate-responses #true`
  is refused, as responses are not validated. Run `zentinel test` on your
  configuration before upgrading; requests whose body does not match the
  schema are now refused where they were forwarded.
- **Request header and HTTP/2 idle timeouts are on by default.**
  A client that has not sent a complete request header within
  `header-timeout-secs` (default 30) is disconnected, and an HTTP/2
  connection with no open streams is closed after `h2-idle-timeout-secs`
  (default 120). `0` turns either off. The settings are per listener, but
  the smallest non-zero value across listeners applies to all of them.
- **Buffered body decisions take effect.**
  Agents that drop or replace a body in buffered modes now change what is
  forwarded. A replacement that cannot be applied follows the filter's
  `failure-mode` (`closed` refuses with 503 or aborts the response, `open`
  forwards the original).
- **Agents that pause or report themselves unhealthy are no longer sent
  requests (#904).** A v2 agent's `FlowControl` pause and its `HealthStatus`
  were read and then dropped, so they had no effect. They now take the agent's
  connection out of selection: a request for a paused agent, or one that last
  reported itself `draining` or `unhealthy`, is not sent to it and is handled
  by the filter's `failure-mode` (`open` skips the agent, `closed` refuses the
  request) and counts as an agent failure towards its circuit breaker. A
  `degraded` agent still gets requests. The agent's resume, or a `healthy`
  report, on the same connection brings it back; the pool keeps such a
  connection open instead of replacing it. Agents that never send these
  messages are not affected.
- **An agent's request for a config reload is refused (#905).** A v2 agent's
  `ConfigUpdateRequest` of type `RequestReload` was answered as accepted, but
  no reload ever happened. It is now answered with `accepted: false` and an
  error saying agent-requested reloads are not supported: reloading the
  proxy's configuration is the operator's (SIGHUP or `auto-reload`). An agent
  that took the acknowledgement as a reload, or retries until it is accepted,
  has to stop relying on it. In `zentinel-agent-protocol`,
  `ConfigUpdateHandler::pending_count()` and `clear_old_pending()` are
  removed, as the handler no longer keeps such requests.

### Fixed
- **Body agents' drops and replacements apply in buffered modes.** With
  `request-body-mode` `buffer`, `hybrid` or `inspect-first`, or
  `response-body-mode "buffer"`, an agent's decision to drop or replace the
  body was not applied. It now is, following the rules of the streaming path;
  a replaced request body is also what a retry or fallback sends.
- **A request that matched no route is answered 404 once.** It was matched
  again when its upstream was chosen; it is now answered from the first
  match.
- **`api-schema` handles `schema-content`, `components` and templated paths.**
  `schema-content` is read and enforced; request body schemas are compiled once
  with the document's `components`, so `$ref`s resolve; templated paths
  (`/users/{id}`) match; `requestBody.required` is honoured.
- **Agent health and flow control reach the proxy (#904).** The UDS and gRPC
  agent clients stored the agent's `HealthStatus` and `FlowControl` messages
  in a copy of their state that nothing read, so `can_accept_requests()`,
  `is_paused()` and `is_healthy()` never changed. Over UDS, a `HealthStatus`
  or `FlowControlSignal` serialized from this crate's own types
  (`{"status": "unhealthy"}`, `{"type": "pause"}`) is now read as well as the
  numeric form. A flow control action other than pause or resume (a capacity
  update) no longer counts as a resume, and an agent's resume does not undo a
  drain the proxy asked for.
- **An upstream whose targets all have their circuit breaker open answers
  503, not 500.** When no target could be selected because the last one tried
  was held open by its breaker, peer selection ended with a generic upstream
  error and a route without a fallback answered `500 Internal Server Error`.
  It is now "no healthy upstream", answered `503 Service Unavailable` in the
  proxy's usual error format (or the route's error page for 503), like an
  upstream whose targets all fail their health check. A multiplexed MCP tool
  call whose upstream has no target to select also answers 503 instead of
  502. Fallback on `on-health-failure` is unchanged.
- **A route's `cache` settings apply on reload (#910).** Turning a route's
  cache on or off or changing its settings, adding a route, or removing one,
  took effect only after a restart. A reload now registers the cache
  settings of every route and drops those of removed routes.
- **Inference token limits apply on reload (#915).** An inference route's
  `rate-limit`, `budget`, `cost-attribution` and `provider` were registered
  once, at startup. A reload now adds, replaces and removes them; a
  `rate-limit` or `budget` left as it is keeps its buckets or the usage of its
  period.
- **A WASM agent is known by the id it is loaded under (#906).** In
  `zentinel-wasm-runtime`, `WasmAgentInstance::agent_id()` and
  `WasmAgentInfo::agent_id` returned the id the guest reported in `get-info`,
  which could differ from the id the runtime registered it under, so logs and
  metrics named an agent `get_agent()` did not know. They now return the
  registered id; the guest's own id is `guest_agent_id`.

### Added
- **Listener `header-timeout-secs` and `h2-idle-timeout-secs`.** Bound the
  time to receive a request header (default 30 s) and how long an HTTP/2
  connection with no open streams stays open (default 120 s). Requires
  `zentinel-pingora-core` 0.9.4. See the upgrade notes.
- **Idle cleanup for the agent connection pool (#906).** In
  `zentinel-agent-protocol`, `AgentPoolConfig` has `idle_timeout` and
  `min_connections_per_agent`. With `idle_timeout` set, maintenance closes
  connections unused for that long, oldest first, down to
  `min_connections_per_agent` (default 1, at least one). A connection with a
  request in flight, or with a sticky session or correlation affinity pinned
  to it, is not closed. The pool opens connections again, up to
  `connections_per_agent`, when every remaining one is busy. `idle_timeout`
  defaults to `None`, which keeps every connection open as before; the proxy
  does not set it.

### Changed
- The bundle pins the ZentinelSec agent at 0.6.2 (on zentinel-modsec 0.14.1:
  `@pmf` and `@ipMatchF` load their operand as a file, a self-closing XML
  element is closed) and the Content Scanner agent at 0.6.1
  (`body.content_types` is matched ignoring ASCII case).
- An MCP route's `session-key` is shown as `***` in the configuration's `Debug` and serialized output (for example the simulator's effective configuration).

## [26.11_13] - 2026-11-30

**Crate version:** 0.6.67

### Upgrade notes
- **Multiplexed MCP tool calls count towards their target's breaker (#872).**
  A tool call on a route that fronts several MCP servers is reported to the
  circuit breaker and balancer of the upstream target it went to, like any
  proxied request: its success and latency, a `5xx` answer and a refused or
  timed-out connection. The breaker of an MCP upstream now opens under its
  `circuit-breaker` settings (an upstream without the block has the default:
  5 failures in a row, open 30 s), and a tool call now counts as an attempt
  against the route's `retry-policy` `max-attempts`. The access log's
  `upstream_addr` is filled in for tool calls.
- **MCP session tokens are bound to their caller (#793).** On a route that
  fronts several MCP servers and has `authorization`, the session token now
  belongs to the caller it was issued to (`iss`, `sub` and `client_id` of its
  access token). A token issued before the upgrade is bound to nobody and is
  not used: the servers it names are initialised again on the client's next
  request, which gets a new token. A token presented by a different caller is
  likewise treated as no session. Routes without `authorization` are not
  affected.
- **An MCP upstream's `401` is a `502` when the proxy holds the credential
  (#793).** On a route with `mcp { authorization }`, or one that sends its
  upstream configured `credentials`, an upstream's `401` to a proxied request
  now reaches the client as `502 Bad Gateway` without the upstream's
  `WWW-Authenticate`, since the client did not send the upstream its own
  credential (it passed through as `401` before). It is logged and counted in
  `zentinel_blocked_requests_total{reason="mcp_upstream_unauthorized"}`. A
  route with neither still passes the `401` through.
- **MCP (#795).** On a plain MCP route a `GET` or `DELETE` without a body is
  forwarded: the `GET` that opens or resumes (`Last-Event-ID`) a server stream
  and the `DELETE` that ends a session. Under the default
  `on-uninspectable-body deny` they got `403` before. On a route that fronts
  several MCP servers, `GET` and `DELETE` get `405` (`Allow: POST`), a client
  notification gets `202` with no body, and a method the gateway does not
  implement gets `404` on a `2026-07-28` request (still `200` with the
  JSON-RPC error on earlier revisions).
- **MCP session tokens (#877).** The token a route that fronts several MCP
  servers hands its clients now records the protocol revision each server
  agreed to. Tokens issued before the upgrade are not read: the servers they
  name are initialised again on the client's next request, and the client gets
  a new token. During a rolling upgrade, instances on the previous version
  likewise re-initialise for tokens the new version issued.
- **`response-body-mode` applies (#835).** An agent's `response-body-mode
  "stream"` or `"hybrid"` was read and ignored (since #844 it was reported as
  such): response bodies always went to agents buffered. Now, on a route whose
  response-body agents all ask for it, each chunk is sent as a
  `ResponseBodyChunk` as it is read from the upstream and reaches the client
  once the agents have answered it, instead of the whole body being withheld
  until the end. Agents that kept such a line expecting one buffered chunk now
  get many (`chunk_index` counting up, `is_last` on the final one), and
  `chunk-timeout-ms` now limits each of their response chunk calls. A block on
  a chunk after the response header went out aborts the response there, so
  the chunks allowed before it may have reached the client. A route that
  mixes a `buffer` agent with `stream` ones keeps buffering for all of them.
  The setting is no longer reported as ignored.
- **A route's `fallback` now takes failed attempts (#890).** `on-connection-error`
  and `on-error-codes` were parsed and never applied: only a primary failing
  its health check (or an exhausted budget) sent requests to a fallback. Now a
  connection to the upstream that cannot be made, or fails before the upstream
  answers, and an answer with a status listed in `on-error-codes`, send the
  request to the next `fallback-upstream`, before any of the response reaches
  the client. `on-connection-error` is on by default, so **every route with a
  `fallback` block now fails over when its upstream refuses or drops the
  connection or times out**; set `on-connection-error #false` to keep the old
  behaviour. A request is sent again only when its body fits the retry buffer,
  within the route's `retry-policy` `max-attempts` (each hop is an attempt) and
  the fallback's own `max-attempts`; after a connection that may have carried
  the request, a non-idempotent method only with `retry-non-idempotent`. See
  `FallbackTriggers` in `schema.md`. `on-latency-threshold-ms` is not applied
  and is now reported as such at load (`zentinel lint`, `zentinel test
  --strict` fails on it): remove the line. The `latency_threshold` reason of
  `zentinel_fallback_attempts_total` is gone; `connection_error` and
  `error_code` now occur.
- **An upstream with no target to select now fails over (#899).** When the
  upstream a request is about to go to has every target out of rotation (its
  circuit breaker open for each one, or each failing its health check at the
  moment of selection), the request used to get an error at once, even on a
  route with a `fallback`. Now, where `on-health-failure` is on (the default),
  it goes to the next `fallback-upstream` instead, with `X-Fallback-Reason:
  no_healthy_target` and a new `no_healthy_target` reason in
  `zentinel_fallback_attempts_total`. Set `on-health-failure #false` to keep
  the old behaviour. The hop counts as an attempt (`retry-policy`
  `max-attempts`) and against the fallback's `max-attempts`.
- **A `fallback-upstream`'s `provider` and `skip-if-unhealthy` apply (#899).**
  Both were read and never applied. A fallback with `skip-if-unhealthy #true`
  whose targets all fail their health check is now passed over, on every hop
  (before the request and after a failed attempt), without counting against
  `max-attempts`. A fallback's `provider` now reads the tokens of its
  responses (the token rate limit's actual usage, streamed token counts). A
  `fallback-upstream` without `provider` keeps the route's `inference`
  `provider`; it used to stand for `generic`. The `provider` a
  `model-routing` rule names, also recorded and not used until now, takes
  effect for these counts too.

### Fixed
- A refused HTTP/2 stream (`REFUSED_STREAM`, or a stream above a `GOAWAY`'s
  last stream id) that the proxy sends again no longer counts as a failure of
  its target on the first attempt; later attempts still count (#882).
- On a reload that drops a route, its error pages, API schema validator and
  static file server are removed after the route table is swapped, so a
  request still routed to it in between is served with them (#886).
- `zentinel_fallback_exhausted_total` (#899) counts a request whose fallback
  trigger fired with no fallback left (each one tried or skipped, or the
  route's or the fallback's `max-attempts`, or a body too large to replay,
  refused the hop), once per request. It used to count only a request that
  had fallen back and then found no target to select.
- Fallback triggers on a failed attempt (#890): `on-connection-error` and
  `on-error-codes` send the request to the route's next fallback upstream (see
  the upgrade notes). The upstream the attempt failed on has the failure
  counted once against its circuit breaker, and a fallback's `model-mapping`
  applies to these hops too. A retry after a request fell back stays on the
  fallback instead of returning to the upstream it fell back from.
- MCP routes that front several servers (#877, #878, #879): the gateway sends
  each server the `MCP-Protocol-Version` it agreed to in `initialize`, on its
  own calls and on proxied tool calls (it sent `2026-07-28` to every server,
  which a strict `2025-06-18` server refuses with `400`). A server that speaks
  only `2026-07-28` is detected with `server/discover` and spoken to without a
  handshake, with the request metadata in `_meta` and the `Mcp-Method` and
  `Mcp-Name` headers; tool calls to such a server failed with "upstream is not
  reachable". A listing opens a session on servers the client holds none
  with, concurrently, opens a new one when a server answers `400` or `404`, and
  hands the client the updated token; a server that requires a session left
  its tools out of a new client's `tools/list`. Merged listings carry
  `resultType`, `ttlMs: 0` and `cacheScope: "private"`, which `2026-07-28`
  requires.
- `zentinel_scoped_requests_total` and
  `zentinel_scoped_request_duration_seconds` were exported but always empty.
  Each proxied request is now recorded in them where it is counted in
  `zentinel_requests_total`, labelled with the namespace and service of its
  route (both empty for a global route) (#891).
- The token budget status of a tenant whose period had ended kept reporting
  the old period's usage, and `exhausted` if it was spent, until its next
  request. It now shows the new period (#892).
- The static file cache's `max_age` argument was ignored: entries went stale
  after the default hour whatever it was set to (#893).
- Five metric families were registered and exported but never recorded
  (#896). Each is now recorded, unscoped and with the `namespace` and
  `service` of the request's route:
  `zentinel_active_requests` / `zentinel_scoped_active_requests` (every
  request, from its first hook to its access-log hook),
  `zentinel_upstream_attempts_total` and its scoped twin (one per selection of
  a target, retries and multiplexed MCP calls included),
  `zentinel_upstream_failures_total` and its scoped twin (once per attempt,
  where the failure counts against the target's circuit breaker; `reason` is
  one of a fixed set), `zentinel_scoped_rate_limit_hits_total` (requests a
  global, route or inference token rate limit refused; `policy` is `global`,
  `route` or `inference`) and `zentinel_circuit_breaker_state` /
  `zentinel_scoped_circuit_breaker_state` (0 closed, 1 open, 2 half-open,
  updated after a target is selected and after a result is reported). The
  circuit-breaker gauges are now labelled `upstream` and `target` instead of
  the unused `component` and `route`.
- An inference `budget` with `rollover #true` took the tokens a tenant left
  unused off the next period's budget instead of adding them: 300 of 1000
  used left 300 for the next period, not 1700. The unused tokens now raise the
  next period's allowance, capped at one period's `limit` (a period in which
  the tenant sent nothing carries the whole `limit`), and the check, alerts,
  burst allowance and budget status count against that allowance. Routes with
  `rollover` now let tenants use more tokens after a light period, not fewer
  (#897).

### Added
- MCP upstream credentials from an authorization server (#793): a
  `credentials { client-credentials { } }` block makes the proxy get access
  tokens for an upstream MCP server with the OAuth `client_credentials` grant
  (`token-endpoint`, `client-id`, `client-secret-env` or
  `client-secret-file`, optional `scope`, RFC 8707 `resource` and
  `client-auth "post"`), instead of a static `bearer-env` or `bearer-file`.
  Tokens are fetched when first needed, by one request however many arrive
  at once, cached and renewed at 80% of their lifetime; a failed renewal
  keeps the unexpired token, and without one nothing is sent to the upstream
  (`503`, or the server is left out on a route with `upstreams`). An
  upstream's `401` with `error="invalid_token"` drops the token (at most once
  every 10 seconds). A reload re-reads the client secret and keeps the token
  of an unchanged grant. Defaults: 300 s lifetime without `expires_in`, a
  refused token dropped at most every 10 s, 1–30 s backoff after a failed
  token request, and the first token fetched by the first request that needs
  it. The secret and tokens are never logged; new metric
  `zentinel_mcp_upstream_token_fetch_total{upstream,result}`.
- MCP session binding (#793): on a route with `upstreams` and
  `authorization`, the gateway's session token is bound to its caller, and
  one caller's token gives another none of its upstream sessions (see the
  upgrade notes).
- Agent `response-body-mode "stream"` and `"hybrid"` / `"hybrid:<bytes>"`
  (#835): response bodies sent to agents chunk by chunk, each chunk forwarded
  to the client once the agents have decided on it, so the proxy holds no more
  of the body than the chunk at hand. An agent can drop a chunk or replace it
  with data of any length (the client's response carries no `Content-Length`
  when agents see its body); a replacement that is not valid base64 follows
  the filter's `failure-mode`. A block, redirect or challenge on a chunk
  answers with the block response while the response header is unsent, and
  otherwise aborts the response, leaving the chunked body without its last
  chunk. A failed or timed-out chunk call follows the filter's `failure-mode`.
  When a route's agents disagree, `buffer` wins over `hybrid` over `stream`,
  as for request bodies.
- MCP routes that front several servers (#795): the gateway answers
  `server/discover` and `ping`, and answers `initialize` with the client's own
  revision when it accepts it (it answered `2026-07-28` to every client) and
  advertises `prompts`. It sends `notifications/cancelled` to the servers the
  client holds sessions with, and finishes each upstream handshake with
  `notifications/initialized`. A client's JSON-RPC response gets `400`. Refusals
  are counted in `zentinel_mcp_calls_total` with `decision="unsupported"`.
  [MCP features by route kind](crates/proxy/docs/mcp-protocol-features.md)
  lists what works on each kind of route.
- MCP routes can be OAuth protected resources (#793, phase 1): an
  `authorization` block in `mcp` (`resource`, `authorization-server`,
  `issuer`, `jwks-uri`, `algorithms`, `leeway-secs`, `scopes-supported`,
  `challenge-scope`). The route publishes its metadata (RFC 9728) at
  `/.well-known/oauth-protected-resource<path>`, answers a request without a
  token with `401` and a `WWW-Authenticate` challenge, and accepts only JWT
  access tokens (RFC 9068) signed by the issuer's keys, issued for `resource`
  and not expired. The issuer's keys are fetched in the background and kept
  fresh; when none are available the route answers `503`. The client's
  `Authorization` header is not passed on to the upstream. `none` and the
  `HS*` algorithms are refused at load. Tokens must carry the RFC 9068
  `typ` `at+jwt` unless `require-at-jwt-typ #false` is set, which many
  authorization servers (sending `typ` `JWT`) need. Two routes may not share
  a `resource`. Any valid token gets the route's
  policy unless the route has grants (below). Metrics:
  `zentinel_mcp_auth_decisions_total{route,outcome}`,
  `zentinel_mcp_auth_jwks_refresh_total{route,result}`,
  `zentinel_mcp_auth_jwks_age_seconds{route}`.
- An audit trail of MCP calls (#794): with an audit log configured, every
  `tools/call`, `resources/read` and `prompts/get` on an MCP route, plain or
  multiplexing, is written as one `mcp_call` event when the request ends,
  whether it was forwarded or refused. The event has the correlation id, the
  route, the upstream and its target, the method, the name as the client sent
  it and as the upstream knows it (without the prefix on a multiplexing
  route), a digest of the MCP session id (never the id or the gateway's
  session token), the caller of a route with `authorization` (`sub`,
  `client_id`, `iss`; never the token), the decision (`allowed`, `denied`,
  `rate_limited`, `agent_refused`, `insufficient_scope` (with the grants
  below), `unroutable`, `upstream_unavailable`), the
  upstream's status, the status the client got, and the duration. Arguments
  and results are never written; `mcp { audit { arguments "size" } }` adds
  their size, `"hash"` their size and SHA-256. Names are cut to 256 bytes.
  `log-mcp-calls #false` in `audit-log` turns the events off.
- MCP authorization grants (#793, phase 2): `grant scope="..."`,
  `grant client="..."` (`client_id`, or `azp`) and `grant subject="..."`
  in an `mcp` block with `authorization`, each with `methods` and `tools`
  allow and deny lists. A request is allowed when one grant the caller
  matches allows both its method and its tool, and no grant it matches denies
  either; grants are never pooled. A caller matching no grant can only
  `initialize`, `ping`, `server/discover` and send notifications. A call outside the caller's grants gets `403` with
  `WWW-Authenticate: Bearer error="insufficient_scope", scope="...",
  resource_metadata="..."` naming the caller's scopes and those that would
  allow it (a JSON-RPC error body on a route with `upstreams`);
  `tools/list`, `resources/list` and `prompts/list` show only what the
  caller may use, on plain and multiplexing routes, whatever
  `filter-tool-list` says. A `grant` without `authorization` is a configuration
  error, in KDL, JSON and TOML. Refusals are counted as `insufficient_scope`
  in `zentinel_mcp_auth_decisions_total` and `zentinel_mcp_calls_total`,
  and as the `mcp_call` audit decision `insufficient_scope`.
- MCP upstream credentials (#793, phase 3): `credentials { bearer-env "VAR" }`
  or `credentials { bearer-file "/path" }` in a plain route's `mcp` block, or
  in an `upstreams` entry (`upstream "github-mcp" prefix="github" {
  credentials { ... } }`) on a route with several. The token is sent as
  `Authorization: Bearer <token>` on every request to that upstream, proxied
  or made by the gateway itself (era probe, `initialize`, listings,
  notifications), in place of whatever `Authorization` the request carried;
  a shadowed copy goes without it. It is read at startup and on every reload:
  an unset variable or a missing, unreadable or empty file stops startup and
  rejects a reload. It is never logged, audited or shown by the `config`
  handler. Credentials on a route without `authorization` are allowed with a
  warning. Checked the same way in KDL, JSON and TOML.

### Documentation
- A2A streaming (#796): policy and method-keyed rate limits apply when a
  `SendStreamingMessage` or `SubscribeToTask` stream is opened (a refused call
  opens no stream), now tested end to end for both. The config schema says
  which timeouts apply to an open stream: the upstream read timeout per read
  (an agent silent for longer is cut off), the listener's
  `request-timeout-secs` only while the request is read, and nothing to its
  total duration.
- A2A skills (#796): there are no per-skill rate-limit keys or metrics,
  because an A2A v1.0 request does not name a skill (skills are only declared
  in the agent card, and the agent picks one).
- Fronting several A2A agents behind one endpoint is out of scope; the config
  schema says why (#796).

---

## [26.11_12] - 2026-11-28

**Crate version:** 0.6.66

### Upgrade notes
- **Multiplexing MCP routes.**
  On a route that fronts several MCP servers (`mcp { upstreams { ... } }`
  with two or more), the route's agent filters now run on every request,
  including `initialize`, `tools/list` and the other methods the proxy answers
  itself, before the body is read or an upstream is contacted. From 0.6.40 to 0.6.65 these
  requests were answered without consulting them, so an `auth` agent on such a
  route did not gate them. Expect agent decisions (for example `401`s) on these
  requests where there were none.
- **Hostname targets (#864).** For a target written as a hostname
  (`target "api.internal:8080"`), request results were recorded under the
  address the name resolved to, so the target's circuit breaker never counted
  a failure, `adaptive` and `peak_ewma` balancers got no latency, and an
  upstream whose targets were all held out still looked healthy (a route's
  `fallback` did not trigger). Results are now recorded under the configured
  target. The breaker of a hostname target therefore opens as configured; an
  upstream without a `circuit-breaker` block has the default one (opens after
  5 failures in a row, a status of 500 or more counts, stays open 30 s). For an
  upstream with a single hostname target, the proxy refuses requests while it
  is open. Review `failure-threshold` and `timeout-seconds` on such upstreams.
  The addresses one name resolves to share that target's breaker. Targets
  written as addresses are unchanged.
- **Inference fallback mapping (#865).** When a request falls back to another
  upstream with a `model-mapping`, the fallback upstream now receives the
  mapped model in the body; it received the original before. The mapping also
  applies on routes without token limits.
- **`least_tokens_queued` (#865).** The balancer now sees the tokens queued
  on each target and spreads load accordingly; it picked the first target
  before.
- **A2A refusals (#866).** A request refused by an `a2a` route's policy gets
  a JSON-RPC error that echoes the request `id` (`403`, `-32600`; `-32700` for
  a body that cannot be parsed); a rate-limited call gets `429`, `-32000`.

### Added
- Inference `rate-limit` and `budget` take `key "header:<name>"` (default
  `"client-ip"`) and `missing-key "client-ip" | "reject"`; a request without
  the header falls back to the client address or gets `401`. Header values are
  hashed before they are used as keys or logged (#863, closes #861).
- A2A (#866, part of #796): rate-limit filter keys `a2a-method` and
  `client-ip-and-a2a-method`; `zentinel_a2a_calls_total{route,method,decision}`;
  `on-uninspectable-body` on `a2a`; `agent-card-url` rewriting and
  `filter-agent-card` (capabilities the route refuses are turned off); a health
  check `type "a2a" { path; expected-skills }` that reads the agent card.
- `zentinel_least_tokens_queued_tokens{target}` (#865).

### Fixed
- `GET /.well-known/agent-card.json` on an `a2a` route returned `403` (#866).
- The fallback upstream's body and least-tokens queues are tested end to end;
  #792 is closed (#865).

---

## [26.11_11] - 2026-11-27

**Crate version:** 0.6.65

### Upgrade notes
- **Multiplexing MCP routes.**
  On a route that fronts several MCP servers (`mcp { upstreams { ... } }` with
  two or more), a `tools/call` is now sent to the route's body agents before an
  upstream is contacted, whatever their body mode, is checked against rate
  limits keyed `mcp-tool` or `client-ip-and-mcp-tool`, and is counted in
  `zentinel_mcp_calls_total`. From 0.6.40 to 0.6.64 these did not run for such
  calls. Expect agent decisions and `429`s on these routes where there were
  none.
- **MCP protocol revisions (#854).** A route that leaves
  `require-validated-version` unset now accepts `2026-07-28` and later, the
  earlier revisions `2025-03-26`, `2025-06-18` and `2025-11-25`, and requests
  without `MCP-Protocol-Version` (taken as `2025-03-26`), all under the same
  method and tool policy from the body; it refused all but `2026-07-28` and
  later before. Other values are refused. `#true` keeps the strict behavior and
  `#false` still accepts any version.
- **Inference limits count the prompt (#855).** On inference routes with a
  token `rate-limit`, a `budget`, cost attribution, or `model-routing` without
  a model header, the request body is read once, before an upstream is chosen
  (bounded by `max-body-size`, `413` above it), and tokens are estimated from
  it; the estimate was made from an empty body before. Large prompts that
  passed may now get `429`.
- **Inference usage is counted (#857).** The usage a provider reports in a
  JSON (non-streamed) response is counted; it was counted as 0, so budgets did
  not fill and rate limits were not corrected. Streamed Anthropic responses
  keep their input tokens. Budgets now run down at the real rate.
- **PII detection actions (#856).** `pii-detection { action "block" }` checks
  the prompt with the guardrail agent before an upstream is chosen and refuses
  a request with PII in it (new `block-status`, default `400`, and
  `block-message`; `failure-mode` applies when the check cannot be made); it
  did nothing before. `action "redact"` never took effect and is now refused
  when the configuration loads. `action "log"` is unchanged.

### Added
- Model routing takes the model from the request body's `model` field when no
  `x-model` or `x-model-id` header is sent; the headers keep precedence. Cost
  attribution uses the same model (#855).
- The inference cost metrics are exported: `zentinel_inference_cost_total`,
  `zentinel_inference_cost_per_request`,
  `zentinel_inference_input_tokens_total` and
  `zentinel_inference_output_tokens_total` (#857).
- End-to-end tests for the inference features: token limits per client,
  budgets, cost, PII in responses, model routing, streamed token counts and
  the inference health check (#857, part of #792).

### Fixed
- The inference health check reads the whole response; a models list that
  arrived in more than one read was cut off and a healthy provider was marked
  down (#857).
- PII detection on streamed responses runs whenever it is enabled; it ran only
  on routes that also had a token limit, budget or cost attribution (#857).
- Token limits and budgets are no longer charged for CORS
  preflights and geo-blocked requests (#855).

### Known issues
- The model fallback mapping reports `X-Model-Mapping` but the fallback
  upstream still receives the original model, and `least_tokens_queued` load
  balancing always picks the first target. Both have ignored tests (#792).

---

## [26.11_10] - 2026-11-26

**Crate version:** 0.6.64

### Upgrade notes
- **Content Scanner agent 0.6.0 (#850).** `zentinel bundle install
  content-scanner` installs 0.6.0. A request without a `Content-Type`, or with
  one naming no media type, is now scanned whatever `content_types` says;
  before, an upload sent without the header reached the upstream unscanned.
  Expect more bodies going to `clamd`; a detection in such a request now gets
  `403`. A marked request that sends no body no longer stays in memory.
- **MQTT Gateway agent 0.6.0 (#850).** `zentinel bundle install mqtt-gateway`
  installs 0.6.0. Every MQTT packet in a WebSocket frame is checked, including
  the continuation frames of a split message; before, only the first packet of
  each binary frame was, and the rest reached the broker unchecked. A frame
  that does not split cleanly into packets is dropped as a whole, and a
  malformed packet that crashed the agent is refused.
- **`chunk-timeout-ms` applies (#848).** In `request-body-mode "stream"` or
  `"hybrid"`, each request body chunk call is held to the smaller of
  `timeout-ms` and `chunk-timeout-ms`; it used to run under `timeout-ms` only.
  With the defaults (1000 and 5000) nothing changes; a `chunk-timeout-ms`
  below `timeout-ms` now takes effect.
- **Replacement chunks keep their length (#847).** In stream mode, when the
  request declared a `Content-Length`, an agent's replacement chunk of another
  length follows the body agents' `failure-mode` (`closed`: 503; `open`: the
  original chunk is forwarded) instead of breaking the upstream request. A
  chunked body takes a replacement of any length.
- **`response-body-mode` is reported (#844).** It is not applied (response
  bodies go to agents buffered), and a value other than `"buffer"` is now
  reported as ignored when the configuration loads and by `zentinel lint`.

### Added
- Agent setting `body-agent-time-ms`: the most time the agents may spend on
  one streamed request body, summed over its chunk calls. Once spent, a
  `closed` filter refuses the request with 504 and an `open` one sends the rest
  of the body on without the agents (#848).
- Metrics for request bodies streamed to agents, per route:
  `zentinel_agent_body_chunks_total`, `zentinel_agent_body_bytes_total`,
  `zentinel_agent_body_chunk_duration_seconds` and
  `zentinel_agent_body_time_exceeded_total{failure_mode}` (#849).

### Dependencies
- Bundle: `content-scanner` 0.5.0 → 0.6.0, `mqtt-gateway` 0.5.0 → 0.6.0 (#850).

---

## [26.11_9] - 2026-11-26

**Crate version:** 0.6.63

### Upgrade notes
- **WAF agent 0.5.0 (#840).** `zentinel bundle install waf` installs 0.5.0.
  Header values and request bodies are matched as sent and percent-decoded,
  as the path and query string already were: an encoded payload in a form
  body or a header (`id=1%27%20OR%20%271%27%3D%271`) scored nothing before and
  now scores as it does in the query string. Values that match only once
  decoded add detections on existing traffic; check detect-only logs before
  tightening thresholds.
- **GraphQL Security agent 0.6.0 (#840).** `zentinel bundle install
  graphql-security` installs 0.6.0. Up to 0.5.0, depth, complexity, alias and
  introspection checks ignored the selections inside named fragments, so a
  query moved into a fragment passed those limits; such queries can now be
  refused. Fragments that spread each other in a cycle are refused with
  `INVALID_REQUEST` instead of exhausting the agent's stack.
- **Streaming request chunk replacements (#841).** In `request-body-mode
  "stream"`, an agent's replacement of a request body chunk was sent upstream
  as the base64 text the protocol carries it in; the upstream now gets its
  bytes. A replacement that is not valid base64 follows the body agents'
  `failure-mode` (`closed`: 503; `open`: the original chunk is forwarded with
  a warning). A replacement of a different length still leaves the request's
  `Content-Length` unchanged (#842).

### Dependencies
- Bundle: `waf` 0.4.1 → 0.5.0, `graphql-security` 0.5.0 → 0.6.0 (#840).
- `kube` 5.1.0 → 5.2.0 for RUSTSEC-2026-0600 (the Gateway API controller uses
  `rustls-tls`, not the affected `openssl-tls`) (#845).

---

## [26.11_8] - 2026-11-25

**Crate version:** 0.6.62

### Upgrade notes
- **Header limits answer 431 (#832).** A request over `max-header-count` or
  `max-header-size` was refused with 500; it now gets 431 Request Header
  Fields Too Large, with the usual JSON error body and `Connection: close`.
  This applies to proxied routes, static routes and builtin routes with
  `filters`. The refusal is counted as `proxy_error_431` instead of
  `proxy_error_500`, and a route's error page for 500 no longer answers these
  requests; one for 431 does.
- **`zentinel bundle install --skip-verify` (#829).** The `.sha256` file is
  always requested now. An archive whose checksum can be read and does not
  match is no longer installed (it used to be installed and shown as
  `unverified`); a mirror with out-of-date `.sha256` files has to be
  corrected. Only when the checksum cannot be fetched or read does
  `--skip-verify` install anyway, with a warning naming the URL and the
  reason. Runs without `--skip-verify` are unaffected.
- **ZentinelSec agent 0.6.0 (#831).** `zentinel bundle install zentinelsec`
  installs 0.6.0, built on zentinel-modsec 0.13.1: a rule's `status` now sets
  the response status of a deny. With stock CRS, attacks still answer 403; the
  configuration checks 901001 and 901500 now answer 500 instead of 403.
- **Library API (`zentinel-proxy` crate).** `bundle::download_agent` takes a
  `ChecksumPolicy` instead of a bool and returns `ChecksumOutcome` in
  `DownloadResult::checksum`; `FetchError::ChecksumMismatch` gains `url` (#829).

### Fixed
- A changed geo database is read on a blocking thread, so a large MaxMind file
  no longer holds up the other tasks on the startup runtime (the configuration
  reload handler, certificate and ACME tasks), and a configuration reload no
  longer waits for a database read to finish (#830).
- The Gateway API controller writes `service ""` for a GRPCRoute backend's gRPC
  health check, which asks for the whole server's health; the proxy used to
  read the missing line as `grpc.health.v1.Health`, and a backend that reports
  only overall health was marked unhealthy (#837).

### Dependencies
- Bundle: `zentinelsec` 0.5.4 → 0.6.0 (#831).

---

## [26.11_7] - 2026-11-23

**Crate version:** 0.6.61

### Upgrade notes
- **Agent call slots (#825).** A call to an agent waited for one of the
  agent's `max-concurrent-calls` slots without a limit, and its `timeout-ms`
  started only once it had one. The call's `timeout-ms` (the filter's, else the
  agent's) now covers the wait and the call together. A call that gets no slot
  in time is not made and follows the filter's `failure-mode`: `closed`
  answers 504, `open` continues without the agent. It is logged as `No free
  agent call slot within the timeout; agent not called` and does not count
  against the agent's circuit breaker. Under load, a busy agent now produces
  504s (or skipped inspection) where requests used to queue; raise
  `max-concurrent-calls` or the agent's capacity if they appear.
- **Geo databases are checked when they open (#826).** At startup, in
  `zentinel test` and `zentinel validate`, and on a reload, an IP2Location file
  shorter than the size its header records, and any geo database that fails
  its trial lookups, is treated like a file that does not open: startup and
  the two commands fail naming the file, and a reload naming it is rejected.
  Such a file used to open, and the lookups that read its missing part applied
  `on-failure`. When the file of a filter in use is replaced by one that fails,
  the database in use stays and an error is logged.

### Fixed
- A geo database replaced by renaming a new file over it is read again every
  time, not only the first time (on Linux the watch ended with the replaced
  file). The watcher watches each database's directory, and a file changed
  without an event (a symlink into another directory, a ConfigMap swap) is
  found by a check every 5 seconds (#826).
- Two geo databases that change within the 500 ms batching window are both
  read again; the second used to be dropped (#826).

---

## [26.11_6] - 2026-11-23

**Crate version:** 0.6.60

Maintenance release on top of 26.11_5.

### Fixed
- The geo filter lookup cache keeps at most 100,000 results per filter. When
  it is full, expired entries are removed first, and a result that still finds
  no room is not cached; the lookup itself is unchanged (#822).
- The inference rate limiter (`inference { rate-limit }`) drops the buckets of
  idle clients every 5 minutes and keeps at most 100,000 per kind; its cleanup
  was never run before. A client that finds no room is checked against a
  bucket that is not kept, so one request still cannot take more than
  `burst-tokens` (#822).

### Dependencies
- Two `.cargo/audit.toml` ignore entries that no longer matched any crate are
  removed (RUSTSEC-2025-0069, RUSTSEC-2025-0057) (#819).

---

## [26.11_5] - 2026-11-23

**Crate version:** 0.6.59

Correctness release. Most of the changes come from the same contributor review
as 26.11_4 and fix settings that were accepted and then misread, or features
that did not do what their configuration said: values of the wrong type or out
of range were loaded as some other value, the inference prompt check never ran,
the response cache shared entries between hosts, a `POST` could reach the
upstream up to 16 times, a TLS listener or geo filter that failed to load was
skipped silently, and agents were sent compressed bodies. Several of them reject
configurations that used to load, and some change what reaches the upstream,
the agents and the logs: **read the upgrade notes before upgrading**, and run
`zentinel test --strict` against your configuration.

### Upgrade notes
- **Values of the wrong type are an error (#713).** A setting written with a
  value of another type than it takes (`max-connections-per-client "100"`,
  `client-auth "true"`, `min-version 1.3`, `timeout-secs "30"`, a header value
  that is not a string), with no value, or as `name=value` where it takes an
  argument (`failure-mode mode="closed"`) used to load with the setting's
  default; it now fails at load and on reload, naming the setting and the type
  it takes. A `tls { }` block on a listener with `protocol "http"`, or with no
  `protocol`, used to be dropped (plain HTTP was served); it is now an error.
  Add the quotes, remove them, or add `protocol "https"`. Three values now take
  effect where the default applied: `expected-status` written as a number
  (`expected-status 204` meant 200), a fractional `max-decompression-ratio`,
  and `cookie-ttl` as a numeric string (`"7200"` meant 3600).
- **TLS versions are checked (#750).** `min-version`/`max-version` accept only
  `1.2`, `tls1.2`, `tlsv1.2`, `1.3`, `tls1.3`, `tlsv1.3` (any case); anything
  else (`"TLS 1.3"`, `"tls13"`, `"1.0"`, `""`) was read as TLS 1.2 and is now an
  error. A `min-version` above `max-version` used to enable both versions with
  a warning and is now an error. Write `"1.2"` to keep what an unrecognised
  value did.
- **Integers outside their setting's range are an error (#777).** They were
  narrowed or clamped silently (`default-ttl-secs -1` became 2^64-1, `port 70000`
  became 4464). Status-code settings (`status-code`, `block-status`,
  `cacheable-status-codes`, `on-error-codes`, `expected-status`) take 100-599;
  `stale-while-revalidate-secs` and `stale-if-error-secs` take at most
  4294967295. Negative or overlong duration strings (`cookie-ttl "-1h"`,
  `reload-interval "-1h"`) are errors as well.
- **Upstream and agent references are checked by kind and scope (#762).**
  `shadow` upstream, `fallback-upstream`, `mcp` `upstreams`, `model-routing`
  upstreams and `default-upstream`, enabled `guardrails` agents, and the agent
  of an agent filter in a namespace or service are now checked, and a qualified
  id (`ns:name`) must name a resource of the right kind. Such a reference that
  does not resolve used to load and fail at request time (500, 502, 503, or a
  shadow that mirrored nothing); the configuration is now rejected and a
  reload of it refused.
- **`client-ipv6-prefix-length` written twice in `system` is an error** (the
  second copy was ignored) (#802).
- **Certificate and key pairs are checked (#806).** A `cert-file`/`key-file`
  pair whose key does not belong to the certificate used to load and fail every
  handshake; the listener now fails to start (or the reload is refused) with an
  error naming both files. Such a pair in a scanned certificate folder is
  skipped with a warning. A reload also refuses an expired ACME certificate and
  keeps the pair it serves; at startup an expired ACME certificate is still
  loaded so the listener can start and renew it.
- **Inference prompt check (#764).** On an inference route with an enabled
  `prompt-injection` block, the check never ran. It now does: the whole request
  body is read (up to the route's `max-body-size`, 413 above it, also under
  `failure-mode "open"`) and the agent answers before the request is
  forwarded. Flagged content is refused with `block-status`, and with
  `failure-mode "closed"` a body whose text cannot be extracted, or a check that
  fails or times out, is refused too. Such refusals are counted under
  `zentinel_blocked_requests_total{reason="prompt_check_failed"}`. Set
  `enabled #false` to keep forwarding as before.
- **WebSocket inspection (#742).** On a route with `websocket-inspection #true`,
  a frame larger than the new `websocket-max-frame-size` (default 1MB, the
  previous fixed limit) or with an RSV bit set used to be forwarded without
  inspection; it now closes the connection with 1009 or 1002 under either
  `failure-mode`, counted as `websocket_frame_undecodable` in
  `zentinel_blocked_requests_total`. `Sec-WebSocket-Extensions` is removed from
  the upgrade request on such routes, so `permessage-deflate` is no longer
  negotiated (an offer of it used to turn inspection off for that connection).
  Raise `websocket-max-frame-size` (up to 16MB) for routes that carry larger
  frames.
- **Agents built on `zentinel-agent-protocol` (#723).** `UdsAgentServerV2`
  answered an event it could not decode with `Allow`. It now logs an error and
  closes the connection, so the proxy sees a failed call and the filter's
  `failure-mode` applies (`closed`: 503/504, or close code 1011 for a WebSocket
  frame); an undecodable `Configure` is no longer taken as accepted.
  `RequestComplete` is the exception: logged, connection kept. Agents that
  decode every event are not affected. The change is in the agent-side
  server, so an agent picks it up when it is rebuilt against
  `zentinel-agent-protocol` 0.6.59.
- **Response cache key (#687).** The key now includes the route, method and
  normalised host, so two hosts or two routes no longer share an entry. Entries
  written before the upgrade are not found: the cache starts cold, and old
  disk entries age out through eviction. Purge still matches by path for every
  host and route.
- **Metric label (#695).** Requests whose method is not one of `GET`, `HEAD`,
  `POST`, `PUT`, `DELETE`, `CONNECT`, `OPTIONS`, `TRACE`, `PATCH` are counted
  under `method="<other>"` in `zentinel_requests_total`,
  `zentinel_request_duration_seconds` and the `zentinel_scoped_*` equivalents.
  Methods are case-sensitive, so `get` is `<other>`. Dashboards that select a
  non-standard method need `method="<other>"`; the access log keeps the method
  as received.
- **Access log (#780).** Entries now include the query string (`query` in JSON,
  `?query` in the combined request line), as sent by the client; set
  `access-log { fields { query #false } }` to leave it out. The combined format
  shows `HTTP/1.0` and `HTTP/2.0` where it always showed `HTTP/1.1`. The
  `fields` block is now read: a key set to `#false` is left out, and a value
  that is not `#true`/`#false`, a `fields` that is not a block, a repeated
  key, or `include-trace-id` disagreeing with `fields { trace-id }` fails the
  load.
- **More forwarding headers are removed from untrusted peers (#803):**
  `X-Forwarded-Client-Cert`, `X-Forwarded`, `Forwarded-For`,
  `X-Original-Forwarded-For` and `X-Host` (and their `_` spellings). A backend
  that reads one of them from a proxy in front of Zentinel needs that proxy in
  `trusted-proxies`.
- **Circuit breaker counting (#715).** An upstream error after the connection
  was established was reported twice, so the default `failure-threshold` of 5
  opened the breaker after about three requests that failed with an error that
  is not retried; it now takes five. Lower `failure-threshold` to keep the
  earlier sensitivity.
- **Retries after an upstream error (#738, #766).** A request that failed
  after it may have reached the upstream (the upstream closed the connection
  without answering, or a reused connection turned out to be closed) was sent
  again whatever its method, up to Pingora's limit of 16 attempts. A
  non-idempotent request (`POST`, `PATCH`, ...) is now sent again only with
  `retry-policy { retry-non-idempotent #true }`, and a body larger than the
  retry buffer is not sent again at all. An HTTP/2 upstream that says it did
  not process the request (`REFUSED_STREAM`, `GOAWAY` not covering the stream)
  still gets it again whatever the method. Every retry after an error now
  counts against the route's `max-attempts` (with `max-attempts 3` and an
  upstream that drops every request, a `GET` reached it 16 times). Refused
  retries are counted in `zentinel_upstream_retries_refused_total`.
- **TLS listeners that cannot be built stop startup (#740, #772).** An `https`
  or `h2` listener whose certificate or key file is missing or not PEM, whose
  `sni` certificate cannot be loaded, or whose `ca-file` cannot be read used
  to be skipped while the process kept running without that port; startup
  now exits non-zero, and `zentinel test` fails for such a configuration.
  The example configurations that name placeholder paths under
  `/etc/zentinel/certs` stop too until they point at real files. ACME now
  also issues and renews certificates for `h2` listeners with an `acme`
  block; before, that block was ignored.
- **Geo filters (#748, #754).** `countries "RU" "CN" "KP"` applied only to the
  first country; it now applies to all of them, so a `block` filter refuses,
  and an `allow` filter admits, every country listed. These used to load and
  are now errors: an unknown `action`, `on-failure` or `database-type`;
  `action "allow"` with no `countries`; a country that is not two letters
  (JSON and TOML: lower-case `"us"` too); a `database-path` that ends in
  neither `.mmdb` nor `.bin` without `database-type`. A geo database that
  cannot be opened stops startup (the filter used to be skipped), and
  `zentinel test` and `zentinel validate` now open the databases, so a
  pipeline that validates configurations without the database files present
  now fails at that step. A `.MMDB` file is read as MaxMind. A configuration
  reload now adds, changes and removes geo filters and refuses a reload whose
  geo database does not open; with large MaxMind City databases a reload takes
  longer, since each database is read when the new configuration is checked.
- **Compressed request bodies sent to agents (#752).** `body-inspection {
  decompress }` now defaults to `#true`: a `gzip`, `deflate` or `br` body is
  decoded for the agents instead of reaching them compressed. A body that is
  not decoded (a coding that is not supported, several codings, `decompress
  #false`, or `request-body-mode "stream"`) is refused with 415 by an agent
  filter that fails `closed` (the default) and is no longer sent to an `open`
  one. A body that decodes to more than `max-inspection-bytes` is refused with
  413 by a `closed` agent (it used to be decoded up to ten times that), and one
  that reaches `max-decompression-ratio` with 400. The `encoding` label of
  `zentinel_decompression_total` and `zentinel_decompression_ratio` is now
  `gzip`, `deflate`, `br` or `other`.
- **Body inspection content types (#756).** With a `waf` block, request bodies
  of a `+json`/`+xml` type of a listed entry (`application/vnd.api+json`,
  `application/soap+xml`, ...) and bodies with no `Content-Type` are now sent
  to the agents. With a `closed` agent, an upload with no `Content-Type` that
  is over `max-inspection-bytes` (`buffer` mode) or the agent's
  `max-request-body-bytes` is now refused with 413, and one in an encoding that
  is not decoded with 415. Set `body-inspection { inspect-untyped-bodies
  #false }` to leave bodies with no `Content-Type` to the list again.
- **Builtin routes with `filters` (#770).** The `filters` of a
  `service-type "builtin"` route were not applied. A builtin route with
  `filters` now passes the same checks as a proxied route: rate limits
  (including `rate-limits { global }` and `default-rps`), agents, geo,
  `redirect` and CORS preflight filters, the body-size and WebSocket upgrade
  checks, and the header limits. Remove `filters` from health or readiness
  routes that load balancers probe. A builtin route without `filters` is
  unchanged. `max-header-count` and `max-header-size` now also apply to static
  routes. For a request with no trace header, a builtin route's
  `X-Request-Id` is now the id the request's log lines carry.
- **Gateway API health checks (#729).** In the sidecar setup (controller
  writing a config file), the generated HTTP health check now probes `/`, as
  the controller sets it, instead of the parser default `/health`. A backend
  that answers 200 on `/health` but not on `/` leaves the rotation; check `/`
  on each backend before upgrading.
- **systemd restart backoff (#808).** The shipped proxy, echo, rate limit and
  WAF agent units and the units written by `zentinel bundle install` restart
  after about 5, 9, 18, 34, 64 s, then every 120 s (`RestartSteps=5`,
  `RestartMaxDelaySec=120s`), instead of every 5 s. Units from
  `bundle install` also get `StartLimitIntervalSec=0`. systemd before 254 logs
  `Unknown key name` for the two keys and keeps 5 s. Installed units change
  only after reinstall.
- **Helm chart (#809).** The chart's default `proxy.config.kdl` did not parse
  and its probes asked the metrics port, which answered 404. The default
  config is rewritten (one HTTP listener on 8080, one route, one upstream with
  a TCP health check; the `https` listener is no longer in it) and adds a
  `probes` namespace with a listener on `0.0.0.0:9091` serving `/health`,
  `/healthz` and `/ready`. Both probes now use the new container port `health`
  (`proxy.service.healthPort`, 9091). A release with its own
  `proxy.config.kdl` must add such a listener on that port or override the
  probes. The container command is `/zentinel` (the image's binary) instead of
  `/usr/local/bin/zentinel-proxy`.
- **Helm chart images (#811).** Both charts take their default image tag from
  `appVersion`, which named images that were never published (`zentinel:0.1.3`,
  `zentinel-gateway:0.6.1`), so a default install could not pull them.
  `appVersion` is now `26.11_5` in both charts and their versions are 0.2.0.
  A release that sets `image.tag` itself is not affected.
- **Docker Compose (#809).** The proxy `healthcheck` is removed from
  `docker-compose.yml` and `docker-compose.test.yml`; it could not pass (no
  `curl` in the distroless image, and `:9090` does not serve `/health`).
- **Library API (`zentinel-proxy` crate).** `ProcessResult` gains
  `Undecodable { reason, forward }` and `WebSocketCodec::decode_frame` returns
  `FrameError` (#742); `ScopedCircuitBreakerManager::is_allowed` is replaced by
  `admit()` and `release_half_open_slot()` (#805).

### Added
- Route setting `websocket-max-frame-size` (byte count or size string, default
  1MB, 1 byte to 16MB); `zentinel lint` warns when it is set without
  `websocket-inspection` (#742).
- `access-log { fields { ... } }` selects the fields of an entry (#780).
- The Gateway API controller writes `client-ipv6-prefix-length` into the
  generated configuration, from `CLIENT_IPV6_PREFIX_LENGTH` (default 64). A
  value outside 1-128 stops the controller at startup (#810).

- `body-inspection { inspect-untyped-bodies }` (default `#true`) (#756).
- Loading, `zentinel lint` and `zentinel test --strict` warn about settings
  that are read and not applied (`waf-enabled`, `ca-cert` in an upstream's
  `tls`, `connection-pool { max-connections max-idle max-lifetime-secs }`,
  `max-concurrent-streams`, `observability { logging { level format } }`,
  route `cache { vary-headers ignore-query-params }`, a `cache` block inside
  `policies`, and inference keys the parser does not read). An upstream used
  only as a fallback is no longer reported as unused (#768).

### Fixed
- A `Cache-Control` `max-age`/`s-maxage`, or a `default-ttl-secs`, too large
  for the system clock no longer aborts the process; the lifetime is capped
  (#733).
- `zentinel bundle install --skip-verify` prints a warning on stderr for each
  agent installed without a checksum check, and its help says what the option
  skips; the install script's errors show `sh -s -- --skip-verify` for
  `curl | sh` (#815).
- A reload adds rate limiters, starts health checks and installs upstream
  pools before it swaps the routes, and removes the old ones after it, so a
  route added or changed by the reload no longer runs briefly without its
  limiter or pool. The pool timeout warning now reads `Upstream pool update
  timed out after 10s; the new routes still go live and the previous pools
  stay`, and a new `Upstream pools reloaded` line gives added, replaced and
  removed counts (#775).
- The load balancer no longer records a health entry under the upstream's id,
  so a route with an `on-health-failure` fallback falls back once every target
  fails its health check, instead of answering 503 (#715).
- An agent call admitted as a half-open circuit-breaker trial holds its slot
  for the length of the call and gives it back when the call ends without a
  result, instead of keeping it until the breaker's timeout (#805).
- Agent filters on a static route receive `X-Correlation-Id`, as on a proxied
  route; the warnings for a body over `max-inspection-bytes` carry the agent
  correlation id like the rest of the request's agent lines (#804).
- ACME certificates, keys and metadata are written to a temporary file and
  renamed into place; the key is created with mode 0600 and written first, and
  the metadata last, so an interrupted save is renewed again (#806).
- The Gateway API controller leaves out an HTTPRoute whose header modifier
  names one header twice in different case, with a warning, instead of
  generating a configuration the proxy refuses as a whole (#807).
- The Gateway API controller writes a health check's `path`, `expected-status`,
  `host` and gRPC `service` inside the `type` node, where the proxy reads them
  (#729).
- The prompt check reads the `text` parts of a message whose `content` is an
  array, and an `input` that is an array of strings; its refusal body is valid
  JSON whatever the `block-message` contains (#764).
- Four ACME examples gain `protocol "https"` and `cors-headers.kdl` writes
  `websocket #true` (#713).

### Dependencies
- `url` 2.5.8 → 2.5.9 for RUSTSEC-2026-0592, a stack overflow in
  `Url::origin()` on nested `blob:` URLs (#817).
- `chacha20` 0.10.0 → 0.10.2 in `Cargo.lock` (0.10.0 is yanked) (#801).
- Minor and patch updates: `bytes`, `uuid`, `regex`, `brotli`, `clap`, `rand`,
  `redis`, `xxhash-rust`, `smallvec`, `sysinfo` (#812); `wasmtime-wasi`
  50.0.3 (#813); `async-memcached` 0.11 (#814).

### Documentation
- The agent protocol docs say a non-UTF-8 header value sent to an agent does
  not round-trip, and that a value an agent writes back is sent as UTF-8;
  tests pin this (#800).
- `acme.md` says one ACME `sni` certificate that can no longer be read fails
  the reload of every certificate on that listener; the embedded default
  configuration's observability comment is corrected (#810).
- `schema.md` describes TLS `session-resumption` and drops the out-of-date
  "parsed but not yet applied" notes on listener TLS settings (#750).

---

## [26.11_4] - 2026-11-22

**Crate version:** 0.6.58

Security and correctness release. Request bodies whose `Content-Type` contained
a byte outside visible ASCII skipped the body agents when a `waf` block was
configured, so attack payloads in such bodies reached the upstream uninspected;
they are now inspected. Most of the other changes come from a review of the
proxy by a contributor and fix settings that were accepted and then ignored or
misread. Several of them reject configurations that used to load: **read the
upgrade notes before upgrading**, and run `zentinel test --strict` against your
configuration.

### Security
- **Request bodies are inspected when the `Content-Type` is not visible ASCII.**
  The body-inspection allowlist read the header as text, so a value with any
  byte outside visible ASCII (`application/json; x=\xff`) counted as no
  Content-Type and the body was not sent to `request_body` agents, while the
  upstream still parsed it by its media type. The allowlist is now matched on
  the header's bytes, and an unreadable value is always inspected. Affected:
  every release with request-body inspection since 26.01_1, with a `waf` block
  (including the default allowlist). Workaround for older releases:
  `content-types ""`. (#789)
- **Forwarding headers from untrusted peers are removed** before routing, rate
  limiting and agents: about 28 client-IP, scheme, port and original-URL
  headers (`True-Client-IP`, `CF-Connecting-IP`, `X-Forwarded-Port`,
  `X-Original-URL`, ...), including spellings with `_`. From trusted peers,
  `X-Forwarded-For` is cut to start at the chosen client and `X-Real-IP` is
  rewritten to it. (#719, #727)
- **Release signatures are verified against the exact signer identity** in the
  documented cosign commands. (#744)
- **`bundle install` and `install.sh` refuse an archive whose checksum cannot
  be fetched or read.** (#746)

### Upgrade notes
- **Duplicate configuration is an error (#703).** A single-valued child written
  twice (`filters`, `matches`, `policies`, `timeouts`, `tls`, `retry-policy`,
  `health-check`, scalar settings, ...), a duplicate `upstream`/`filter` id, a
  repeated block in a `namespace`/`service`, or a duplicate key in an agent's
  `config { }` now fails at load and on reload instead of silently using one
  copy. Header names repeated in `set`/`add`/`rename` are compared without
  regard to case.
- **The proxy refuses to start when `--config` names a file that does not
  exist** instead of writing and using a default configuration (#705).
- **Metrics and health endpoints (#717).** Without an `address`, the metrics
  server binds `127.0.0.1:9090` instead of `0.0.0.0:9090`; set it explicitly
  for a remote Prometheus. The embedded default configuration no longer serves
  `/metrics` or `/health` on `:8080`; `/metrics`, `/health`, `/healthz` and
  `/ready` are on the admin listener only.
- **Bodies over `max-inspection-bytes` (#693).** In `request-body-mode
  "buffer"`, a body larger than `max-inspection-bytes` (1 MiB by default) is no
  longer sent to agents in part: with `failure-mode "closed"` (the default) the
  request gets 413, with `"open"` the agent is skipped with a warning.
- **IPv6 clients are grouped by prefix (#760).** New
  `system { client-ipv6-prefix-length }` (default 64, 1-128). Clients in the
  same /64 share per-client connection limits, rate-limit buckets and token
  budgets; set 128 for the old behaviour.
- **Caching (#699).** Responses to requests with `Authorization` are cached
  only with `public`, `s-maxage` or `must-revalidate`; responses with
  `Set-Cookie` or `Vary: *` are not cached; other `Vary` headers keep one entry
  per value.
- **systemd units restart without a start limit (#721).** The shipped units
  restart every 5 s indefinitely instead of entering `failed` after three
  failures; alert on `NRestarts`. Installed units change only after reinstall.

### Fixed
- Health probes and the token-budget lookup no longer panic (#735).
- Route cache keys are unambiguous, so a request can no longer get the route
  cached for a different request (#685).
- `query-param` route conditions, including Gateway API query matches, match
  (#711).
- Static routes run their agent filters before serving the file (#701).
- Agents receive header values with non-ASCII bytes (UTF-8, otherwise Latin-1
  per byte) instead of an empty string (#689).
- Agents receive a proxy-generated correlation id instead of the client's
  trace header; the trace id moves to the `X-Correlation-Id` header (#691).
- Dropped or timed-out agent calls no longer leak pending or in-flight counts
  (#731).
- Circuit breakers count only upstream errors and 5xx responses and give
  half-open slots back (#709).
- ACME renewals are applied to the listeners without a reload (#707).
- During a reload, a route whose filter is missing returns 503 with
  `failure-mode "closed"` (#758).
- The Gateway API controller escapes values it writes into the generated KDL
  and leaves out a resource with a control character (#725).
- Metrics no longer allocate a label string per uncommon status code (#697).

### Dependencies
- maxminddb 0.33, jsonschema 0.61, async-memcached 0.10, and a rust-minor
  batch (#678-#681).

## [26.11_3] - 2026-11-14

**Crate version:** 0.6.57

Security and correctness release. TLS settings on an agent's `grpc` transport
were parsed and then ignored, so agent connections were plaintext or failed;
they are now applied, and settings that cannot be applied stop the proxy from
starting. The proxy now sends `RequestComplete` to the agents that handled a
request, so agents can release per-request state. DNS-01 with Hetzner works
again on the Hetzner Cloud API, with a new API token.

### Upgrade notes
- **Agent `grpc` transports with TLS options must use an `https://` address.**
  TLS options (`ca-cert`, `client-cert`, `client-key`, or a `tls { }` block) on
  an `http://` agent address, and `tls-insecure`, are now configuration errors
  instead of being silently ignored. Before upgrading, run
  `zentinel test --strict` against your configuration. `https://` agents are
  verified against `ca-cert`, or the system trust store when it is unset.
- **The Hetzner DNS-01 provider needs a new token.** It now uses the Hetzner
  Cloud API (`api.hetzner.cloud`), because Hetzner shut down the DNS Console
  and its API (`dns.hetzner.com`) on 2026-05-27. Tokens from the old DNS
  Console do not work there. Create an API token with **Read & Write**
  permission in the Hetzner Console, in the project that holds the zone
  (*Security → API Tokens*), and put it where `credentials-file` or
  `credentials-env` points. The configuration itself is unchanged. With an
  old token, issuance fails with an authentication error that says this.
  (#671)

### Fixed
- **DNS-01 with `type "hetzner"` works again.** Since 2026-05-27 every
  Hetzner DNS-01 challenge failed, so wildcard certificates for zones at
  Hetzner could not be issued or renewed. The provider now finds the zone by
  name (walking up to the parent domain), adds the quoted challenge value to
  the `_acme-challenge` TXT RRSet with `add_records`, waits for the Action to
  finish, and removes only its own value with `remove_records` afterwards.
  A wildcard and an apex challenge on the same name no longer overwrite each
  other, and records left over from an earlier attempt are reused. (#671)
- The error for an unknown `dns-provider` type lists `cloudflare` among the
  valid types.
- **WAF body inspection recognises content types regardless of case.**
  `Content-Type: APPLICATION/JSON` (and surrounding whitespace) is matched
  against the `content-types` allowlist like `application/json`, as RFC 9110
  requires, so the body reaches the agent. A request is also inspected when any
  of several `Content-Type` headers matches, not only the first.
- **Agents receive `RequestComplete` when a request ends** — the proxy now sends
  the lifecycle terminator to every agent that participated in the request
  (route filters, body inspection, WebSocket inspection), deduplicated and
  without requiring a `log` event subscription. Agents use this to release
  per-request state on body-less requests. Correlation affinity is cleared
  afterward. (#664)
- **The TLS options of an agent's `grpc` transport are applied.** `ca-cert`,
  `client-cert` and `client-key` were parsed and then dropped, so the agent
  connection used none of them: an `http://` address with a `tls` block was
  plaintext, and an `https://` address could not connect at all (the agent was
  left unhealthy, and with `failure-mode "open"` requests went through
  unchecked). `https://` agents are now verified against `ca-cert` (or the
  system store) and present `client-cert`/`client-key` for mTLS. Options inside
  a `tls { }` block are read as well.
- **Agent TLS settings that cannot be applied are a configuration error**
  instead of being ignored: TLS options on an address that is not `https://`,
  `tls-insecure` (agent connections cannot skip verification; `tls-insecure
  #false` no longer turns it on), a `client-cert` without a `client-key`, and
  files that do not exist. `zentinel test --strict` no longer reports
  `ca-cert`, `client-cert`, `client-key` and `tls-insecure` directly under
  `grpc`/`http` as ignored settings.
- **Release binaries no longer report their commit as `-dirty`** (#661).
  `zentinel --version` printed `commit <sha>-dirty` for every release because
  the build rewrites the crate manifests to the published version before
  compiling. The release build now hides that rewrite from `git status`, and
  warns if anything else leaves the tree modified.

### Dependencies
- `quinn-udp` 0.5.14 → 0.5.16 in `Cargo.lock` (RUSTSEC-2026-0538, a receive
  loop that can spin after a truncated datagram). No workspace crate builds
  `quinn` with any feature or target, so the shipped binaries were not
  affected; this clears `cargo audit`.
- **Gateway API controller (`zentinel-gateway`): `kube` 3.1 → 5.1,
  `k8s-openapi` 0.27 → 0.29, `gateway-api` from a pinned git revision (0.20)
  to 0.23.0 from crates.io.** The three have to move together, which is why
  the kube 4 bump was blocked until `gateway-api` supported it. `gateway-api`
  0.23 generates one module per CRD version and drops the shared `common`
  types, so the controller now names the versions it watches explicitly:
  HTTPRoute, GRPCRoute, Gateway and GatewayClass `v1`, TLSRoute `v1alpha3`,
  TCPRoute `v1alpha2` and ReferenceGrant `v1beta1` — the same versions as
  before, so clusters with the Gateway API v1.4.1 CRDs keep working (the
  crate's default re-exports would have switched TLSRoute, TCPRoute and
  ReferenceGrant to `v1`, which v1.4.1 CRDs do not serve). `k8s-openapi`'s
  `latest` feature now targets Kubernetes 1.36, where an EndpointSlice's
  `endpoints` is optional; a slice without endpoints contributes no targets.
  kube 4 also enables client retries for non-watch requests by default and
  replaces the global read timeout with a watcher idle timeout. The proxy
  itself is unaffected; `zentinel-gateway` is not published to crates.io.
  (supersedes #663, #656)

---

## [26.11_2] - 2026-11-12

**Crate version:** 0.6.56

Maintenance release: Zentinel's Pingora fork is rebased on upstream Pingora
0.9.1. Nothing in this release changes how Zentinel routes, inspects or blocks
traffic, and no configuration change is needed.

### Dependencies
- **Pingora fork rebased on upstream Pingora 0.9.1**: `zentinel-pingora-core`
  0.9.2 → 0.9.3; `zentinel-pingora-proxy`, `-cache` and `-load-balancing`
  0.9.0 → 0.9.1; the unmodified `pingora-*` crates 0.9.0 → 0.9.1. Upstream
  0.9.1 contains the tokio 1.54 fix the fork had already shipped in core 0.9.2,
  so the fork now carries only its three Zentinel patches
  (`TlsSettings::with_server_config`, `should_retry_response`, per-request
  retry buffer size). It also requires `zstd` ≥ 0.14.3, adding `zstd` 0.14.3 /
  `zstd-safe` 8.2.0 next to the patched 0.13.4 already in the tree. No
  behaviour change; no configuration change. (zentinelproxy/pingora#16)

---

## [26.11_1] - 2026-11-07

**Crate version:** 0.6.55

Security and maintenance release: a certificate-verification fix in
`rustls-webpki`, plus toolchain and dependency updates.
Nothing in this release changes how Zentinel routes, inspects or blocks
traffic, and no configuration change is needed. Building from source now
needs Rust 1.99.

### Security
- **`rustls-webpki` 0.103.15 → 0.103.16** (RUSTSEC-2026-0382): certificate
  verification could accept distrusted intermediates. Zentinel verifies
  upstream, agent and ACME server certificates through it (Pingora uses its
  rustls backend). **`webpki-root-certs` 1.0.7 → 1.0.11** (RUSTSEC-2026-0383) removes
  trust in the distrusted emSign intermediates from the bundled roots. (#657)
- **`zstd` 0.13.3 → 0.13.4, `zstd-safe` 7.2.4 → 7.4.0, `zstd-sys` 2.0.16 → 2.1.2**
  (RUSTSEC-2026-0391, -0398, -0403, -0410). 0391 lets data from an abandoned
  stream leak into the next one on a reused compression context. Zentinel's
  `compress` filter creates a new compressor for every response, so this was
  not reachable; the update keeps the tree off the affected versions. (#657)
- `ctutils` 0.4.8 (RUSTSEC-2026-0385, non-constant-time comparisons) and
  `pulldown-cmark` 0.13.6 (RUSTSEC-2026-0414, -0433, wikilink parsing, a
  feature Zentinel does not enable) are updated as well. `cargo audit` is
  clean. (#657)

### Upgrade notes
- **Building from source needs Rust 1.99** (was 1.96). The toolchain is
  pinned to 1.99.1 in `rust-toolchain.toml`, the workspace `rust-version` is
  1.99.0, and the Dockerfile builds on `rust:1.99`. Prebuilt binaries and
  container images are unaffected. (#653)

### Dependencies
- **`wasmtime` / `wasmtime-wasi` 49.0.3 → 50.0.1** in `zentinel-wasm-runtime`
  (#617). 50.0.1 fixes five advisories (GHSA-hmmr-87qq-258j, GHSA-qw58-7h65-crq2,
  GHSA-3982-jqvv-277m, GHSA-6fr9-xmw9-5352, GHSA-h4wp-g4x3-7398). Needs Rust
  1.97, hence the toolchain bump above. **No shipped artifact contains this
  crate:** it is not published and the proxy does not link it, so this keeps
  the workspace off a vulnerable wasmtime and changes nothing for operators.
  WASM agents run in the separate `zentinel-agent-wasm` agent, which carries
  its own wasmtime. (The 26.10_3 entry for wasmtime 49 described this crate as
  the runtime for WASM agents; that was wrong for the same reason.)
- **`sysinfo` 0.39.6 → 0.40.0** in `zentinel-common`. Reading system metrics
  is fallible in 0.40; when a read fails, the CPU and memory gauges keep their
  previous values. (#655)
- **rust-minor group:** `tonic` / `tonic-health` / `tonic-prost` /
  `tonic-prost-build` 0.14.9, `aws-lc-rs` 1.19.0, `jsonschema` 0.60.2,
  `brotli` 9.1.1, `notify` 8.2.1, `h2` 0.4.20, `smallvec` 1.16.4; no code
  changes were needed. (#654)

### Documentation
- The configuration reference says that `brotli` is accepted in a `compress`
  filter's `algorithms` but skipped, as described in the 26.10_11 upgrade
  notes. (#652)

`k8s-openapi` 0.29 (#656) is not included: `kube` 3 still depends on 0.27, and
two versions in one build fail. It moves together with `kube` 4 (#331).

---

## [26.10_11] - 2026-10-31

**Crate version:** 0.6.54

A batch of "parses but does nothing" fixes. OCSP stapling, the `compress` filter's settings and agent inspection of WebSocket frames were configurable and documented but never happened; they now do. The `compress` filter itself broke every response it applied to and is fixed. A request body an agent refuses no longer counts against a healthy upstream, and a reload now rebuilds each route's error pages, schema validator and static file server. HTTP/2 over cleartext (h2c) is supported on listeners and upstreams. **Read the upgrade notes:** several configurations that used to load silently now fail, warn or behave differently.

### Upgrade notes
- **A plain upstream with an HTTP/2-only `http-version` no longer loads.**
  `http-version { min-version 2 }` on an upstream without `tls` used to be
  served over HTTP/1.1 without a word (there is no ALPN without TLS). It is
  now a configuration error that points to `h2c #true`. Add `h2c #true` if the
  backend speaks cleartext HTTP/2, or remove `min-version 2` to keep
  HTTP/1.1. (#614)
- **An `https` or `h2` listener without a `tls` block no longer loads.** It
  used to pass validation and then bind nothing at startup (an error in the
  log, no socket). The error says to add `tls`, or to use `protocol "h2c"`
  for HTTP/2 without TLS. (#614)
- **OCSP stapling now actually happens, and it is on by default**
  (`ocsp-stapling` defaults to `#true`). For each certificate whose AIA names
  an OCSP responder, the proxy now contacts that responder over HTTP from
  shortly after startup, and again at least hourly. If egress to your CA's
  responder is blocked, you will see one warning per certificate and
  `zentinel_tls_ocsp_fetch_total{result="failure"}` rising; handshakes are
  unaffected. Set `ocsp-stapling #false` to keep the old behaviour. The
  responder is found through the issuer certificate, so `cert-file` must
  contain the chain (leaf, then intermediate); a leaf-only file is warned
  about and served unstapled. (#590)
- **A `compress` filter that lists `deflate`, or sets a `level` outside 1-9,
  no longer loads.** The proxy cannot produce deflate; the entry used to be
  skipped without a word. Use `gzip` (the same DEFLATE compression; every
  client that accepts deflate accepts gzip). An unknown algorithm name is now
  an error too, where it was dropped. (#591)
- **`algorithms` and `content-types` on a `compress` filter now take effect,
  so responses may be encoded differently.** `algorithms "br" "gzip" "zstd"`,
  the documented form, used to keep only its first entry, and
  `content-types` was replaced by a fixed list of four types. Check both
  against what you want compressed. (#591)
- **The `compress` filter does not produce Brotli, and its default is now
  `gzip` alone** (was gzip, br). Pingora's Brotli encoder flushes at the end
  of the body instead of finishing the stream, so its output cannot be
  decoded. `br`/`brotli` in `algorithms` is still accepted, skipped in favour
  of the next listed algorithm the client accepts, and reported by
  `zentinel test`/`lint` as a warning. Use `zstd` alongside `gzip` for a
  stronger coding. (#591)
- **The agent-level `failure-mode` is deprecated and has no effect.**
  WebSocket frames were the last path it decided; they now follow the same
  rule as every other path: the agent filter's `failure-mode`, else the
  route's `policies { failure-mode }`, else closed. A fail-closed failure
  closes the connection with 1011. **If you relied on an agent's
  `failure-mode "open"` for WebSocket frames, set `failure-mode "open"` on
  its filter.** `zentinel test` and the startup log report the key wherever
  it is set, naming the filters and routes where the value belongs. The key
  still parses; it will be removed in a later release. (#586)
- **WebSocket frames never reached an agent.** The proxy had no dispatch
  for them: every frame was a failed call ("Unsupported event type"), so
  with the agent's default `failure-mode "open"` frames passed uninspected,
  and with `"closed"` every inspected WebSocket was closed on its first
  frame. Frames are now sent to agents over UDS and reverse connections. gRPC
  agents still cannot answer frames (the gRPC response has no WebSocket
  decision) and get an explicit error, answered by the filter's failure
  mode. (#586)
- **WebSocket frames go only to the route's agents.** Every loaded agent
  subscribed to `websocket_frame` used to see every route's frames, whether
  or not the route listed it in its `filters`, and the 100 ms per-frame
  timeout was hard-coded and failed open. Each frame now goes to the agents
  of the route's filter chain, in order, under the filter's `timeout-ms`
  (shortening the agent's) and failure mode. (#586)

### Added
- **`request-body-mode "inspect-first"` on an agent: decide on the whole
  request body before the upstream is contacted** (#608). In the other
  modes the upstream already has the request headers when the body is
  inspected, so a refused request reaches it as an aborted request, and
  request-header changes an agent asks for on the body are dropped. With
  `inspect-first` the body is read in full and decided on first: a refused
  request never reaches the upstream, and the body-phase request-header
  changes are applied. It is bounded by the route's body-size limit (413
  above it), holds the body in memory, and adds the upload time to the
  upstream's start, so it is opt-in. One agent asking for it sets the
  route's mode. Not a response mode: `response-body-mode "inspect-first"`
  is a configuration error.
- **`h2c #true` on an upstream: HTTP/2 over cleartext TCP** with prior
  knowledge, for trusted internal hops where TLS ends elsewhere (#614). There
  is no negotiation and no fallback: a backend that does not speak HTTP/2
  fails the request. `zentinel test` rejects `h2c` together with `tls`,
  `max-version 1` or `min-version 1`.
- **`protocol "h2c"` on a listener: HTTP/2 over cleartext TCP** with prior
  knowledge, for trusted internal hops (#614). A client that does not open
  with the HTTP/2 connection preface within 10 s is refused: one that sent
  something else (HTTP/1.1) gets `505 HTTP Version Not Supported`. h2c
  listeners run in a Pingora service of their own, so `http` listeners are
  unchanged and do not start accepting HTTP/2; their connections count
  against the same connection limits. A `tls` block on an h2c listener is a
  configuration error.

### Fixed
- **A route added or changed by a reload kept no error pages, API schema
  validator or static file server.** They were built once at startup: a
  static route added by a reload served without its files, a changed
  `error-pages` or `api-schema` stayed the old one, and a removed route's
  stayed loaded. They are now rebuilt with the routes on every reload
  (`Route components reloaded added=… replaced=… removed=… unchanged=…`).
  (#572)
- **A reload that changes `observability` or `cache` now says a restart is
  needed**, as it already did for `listeners` and `system`. Both are set up
  at startup, and changes to them were ignored without a word. Every
  top-level block now declares what a reload does with it, so a new block
  cannot ship without choosing. (#572)
- **OCSP stapling was parsed and never applied** (#590): no handshake ever
  carried a staple, so clients made their own OCSP lookups (slower, and a
  privacy leak to the CA) and a must-staple certificate was rejected by
  strict clients. Each listener now fetches the response for every served
  certificate (default and SNI) from the certificate's own responder,
  checks it (successful, for this serial, status `good`, within
  `thisUpdate`/`nextUpdate`), and staples it for TLS 1.2 and 1.3 clients
  that request status. Responses are refreshed in the background at half
  their validity (at least hourly) and survive certificate reloads; an
  expired or revoked response is dropped, never served. An unreachable or
  misbehaving responder never fails a handshake: it is logged and counted
  in the new `zentinel_tls_ocsp_fetch_total{listener,result}`;
  `zentinel_tls_ocsp_stapled_certificates{listener}` shows how many
  certificates currently carry a staple.
- **A `compress` filter broke every response it applied to** (since
  26.02_10): compression was switched on after Pingora's compression module
  had already passed over the response header, and the module panicked on the
  first body chunk, so clients got an empty reply or a truncated body. The
  filter now configures the module before the response header reaches it.
  (#591)
- **The `compress` filter's `algorithms` list is applied**: only the listed
  algorithms are produced (gzip and zstd), in the listed order of preference
  among those the client accepts (q=0 refusals respected), and the filter's
  `level` is used instead of a fixed 6. A response the upstream already encoded in a coding
  the client accepts is passed through as before. `zentinel lint` now checks
  a compress filter's keys. (#591)
- **`max-h2-streams` was never applied** to upstream HTTP/2 connections, so
  every one carried a single stream (Pingora's default) and concurrent
  requests each opened a connection of their own. It now reaches the
  connection (default 100). (#614)
- **Gateway API: GRPCRoute upstreams now use `h2c`.** They asked for HTTP/2
  only, on plain cluster Services, which without TLS could not take effect.
  (#614)
- **An agent filter's `timeout-ms` now applies on every event path.** It
  was honoured on request headers only; the request body, response headers
  and response body calls waited for the agent's own `timeout-ms` instead.
  A filter that tightened its route's latency budget, say to 100 ms for an
  agent with 1000 ms, waited the full 1000 ms there. The filter's value can
  still only shorten the agent's, never extend it. (#589)
- **A request an agent refuses on its body no longer counts against the
  upstream.** Pingora has already connected and sent the headers when the
  body is inspected, so the refusal abandons the upstream request, and that
  abort was reported as a connection failure (`Connection failure reported
  for target`) to the target's circuit breaker. A stream of refused uploads
  could take a healthy backend out of rotation, on purpose or not. Refused
  requests are now left out of the target's circuit breaker and
  load-balancer accounting entirely; genuine upstream failures still count.
  (#610)
- **An agent's `Redirect` or `Challenge` in a response phase is acted on.**
  Since 26.10_9 a `Block` on response headers or the response body was
  enforced (#584), but a `Redirect` or `Challenge` there was dropped and the
  upstream response sent. Both are now answered as in the request phases (a
  redirect with its `Location`, a challenge as 403, or 401 with
  `WWW-Authenticate`), replacing the upstream response while its header is
  unsent and aborting it after, as a block does. Logged and audited with the
  decision type as `action`. (#588)

---

## [26.10_10] - 2026-10-30

**Crate version:** 0.6.53

A shutdown drain configured for more than 300 s now gets its full time:
Pingora's own 300 s grace period used to end the process first, with status
0 and requests still in flight. `zentinel bundle install` writes an
`agents.kdl` that `zentinel test --strict` accepts. **Read the upgrade
notes:** the shipped systemd unit's stop timeout changed.

### Upgrade notes
- **`deploy/zentinel.service` now has `TimeoutStopSec=40`** (was 35). The
  proxy forces its own exit 5 s after `graceful-shutdown-timeout-secs`, so a
  stop timeout equal to that let systemd's SIGKILL race the proxy's logged
  exit. **If you copied the unit, keep `TimeoutStopSec` at least 10 s above
  `graceful-shutdown-timeout-secs`.** (#632, #634)

### Fixed
- **A `graceful-shutdown-timeout-secs` above 300 was cut short at 300 s**
  (#632). Pingora's own grace period (300 s unless set) ended the process
  with status 0 while the drain was still waiting, closing requests in flight
  with no response and nothing logged. For timeouts above 290 s the grace
  period is now set to the timeout plus 10 s, so the drain, and the watchdog
  after it, always end first. Shorter timeouts, including the default 30 s,
  are unchanged. This also lengthens the old process's wait in a `-u`
  upgrade for those timeouts. (#634)
- **`bundle install` no longer writes `failure-mode "open"` on the agents in
  `agents.kdl`** (#623). On an `agent` block that setting covers only
  WebSocket frames: requests follow the agent filter's `failure-mode` (then
  the route's) and are refused when neither is set, so the generated line
  said the opposite of what happened, and `zentinel test --strict` rejected
  the file as soon as a filter named the agent. The file's header now shows
  the filter with a `failure-mode` and says what each value does. Nothing
  behaves differently: the generated agents do not subscribe to WebSocket
  frames, so the line never took effect. Rerun `zentinel bundle install` to
  regenerate the file.

### Changed
- **TLS accepts no longer scan every pending handshake.** The shutdown
  drain's handshake tracker is now a map, so each accept costs the same
  however many handshakes are in progress. (#634)

---

## [26.10_9] - 2026-10-28

**Crate version:** 0.6.52

A configuration reload now loads the agents it adds, renames or reconfigures,
instead of leaving their filters calling nothing. Stopping the proxy with
SIGTERM or SIGINT lets the requests in flight finish, and logrotate's
`kill -USR1` reopens the log files instead of killing the proxy. A fresh
`cargo install zentinel-proxy` works again on tokio 1.54. **Read the upgrade
notes:** the shipped systemd unit and the log file mode changed.

### Upgrade notes
- **SIGTERM and SIGINT drain before exiting.** The proxy stops accepting,
  waits up to `graceful-shutdown-timeout-secs` (default 30) for open
  connections and TLS handshakes to finish, then exits 0. A **second**
  SIGTERM or SIGINT while draining exits at once with status **1**. A signal
  that arrives while the proxy is still starting stops it without ever
  accepting a connection. Before, the proxy logged "draining connections" and
  exited at once, cutting off requests in flight. (#565, #568)
- **`deploy/zentinel.service` no longer has `ExecStop=`** and its
  `TimeoutStopSec` is 35. systemd then sends SIGTERM once; with the old
  `ExecStop=/bin/kill -TERM $MAINPID` it sent two, and the second would now
  end the drain at once. **If you copied the unit, remove `ExecStop` and keep
  `TimeoutStopSec` above `graceful-shutdown-timeout-secs`.** (#568)
- **SIGUSR1 reopens the access, error and audit log files;** SIGUSR2 is
  ignored. Both used to terminate the proxy, so the documented logrotate
  `postrotate` `kill -USR1` stopped it. (#566, #569)
- **Log files the proxy creates are mode `0640`** (before: `0666` minus the
  umask, usually `0644`). Existing files keep their mode. With logrotate,
  `create 0640 zentinel zentinel` matches. (#569)
- **A reload now rebuilds an agent whose settings or `config { }` block
  changed**, so its connections are reopened and the new block delivered;
  unchanged agents keep their connections. See Fixed. (#567)

### Fixed
- **A reload did not load added, renamed or reconfigured agents** (#564).
  Their filters called nothing and requests passed uninspected, with the
  reload logged as successful. A reload now loads or rebuilds every agent the
  new configuration adds or changes (including its `config { }` block) before
  the new routes go live, and retires agents it no longer lists once their
  routes are gone. Unchanged agents keep their connections. A rollback loads
  the agents of the configuration it restores. Waiting for new agents is
  bounded by their `connect-timeout-ms` plus 5 s, as at startup. (#567)
- **SIGTERM and SIGINT cut off requests in flight** (#565): see the upgrade
  notes. Buffered access, error and audit lines are written out before the
  graceful exit. (#568, #569)
- **SIGUSR1 and SIGUSR2 terminated the proxy** (#566): see the upgrade
  notes. (#569)
- **`cargo install zentinel-proxy` built a proxy that panicked on every
  connection** once tokio 1.54 (released 2026-10-19) was resolved: tokio now
  rejects the zero-capacity buffered stream `zentinel-pingora-core` 0.9.1
  created for every socket. `zentinel-pingora-core` **0.9.2** carries the
  upstream Pingora fix (cloudflare/pingora@5b30d71). Release binaries and
  images were not affected (they build from `Cargo.lock`). To install an
  older version from crates.io, use `cargo install --locked`. (#624, #627)

### Changed
- The bundle lock is at `26.10_03` and pins **zentinelsec 0.4.1**, which is
  built on agent protocol 0.6.51 so it receives its `config { }` block, and
  configures idempotently. (#622)
- Dependencies: tokio 1.54, jsonschema 0.60, html-escape 0.3,
  async-memcached 0.9, parking_lot 0.13, uuid 1.29, redis 1.8 and the
  rust-minor groups. (#627, #629)

---

## [26.10_8] - 2026-10-22

**Crate version:** 0.6.51

Agents now get what they were configured with and are acted on in every phase.
An agent's `config { }` block reaches it, response-phase blocks and Challenge
decisions are enforced, request bodies reach the agents that subscribe to them
and are held back from the upstream until they allow it, and an agent that
never answers can no longer hold up startup. Daemon mode works, reload
rollbacks are applied, and the bundle installs agents that speak the current
protocol. **Read the upgrade notes:** agents that used to be passed by now
decide.

### Upgrade notes
- **An agent's `config { }` block is delivered, on every connection.** Before,
  it never reached the agent. It is now sent on the first connection, each
  pooled connection and every reconnect.
  - **Agents that ignored their config start receiving it.** Check that each
    agent's `config { }` block says what you mean: fields it leaves out can
    replace the agent's command-line flags with defaults (ai-gateway, waf,
    modsec, graphql-security, denylist), and agents that reset state on
    configure now do so per connection (ratelimit, ai-gateway,
    websocket-inspector, mqtt-gateway, waf, image-optimization).
  - **An agent that rejects its config, or does not answer it, is not used.**
    The connection fails with an ERROR log and is retried; meanwhile its
    filters' `failure-mode` applies (`closed` answers 503).
  - **Recommended:** waf and modsec **0.4.1**, which configure idempotently
    and merge a partial block instead of replacing everything (modsec 0.4.0
    loaded zero rules from a partial config and reported success). The bundle
    now pins them.
  - **The auth agent refuses configs that enable SAML, mTLS or token exchange**
    (zentinelproxy/zentinel-agent-auth#7), which it cannot verify yet. Such an
    auth agent is not used, and its routes follow their `failure-mode`.
  - **Transports:** UDS agents built on any released Rust SDK get their config
    as soon as the proxy is upgraded. gRPC agents need a rebuild against this
    release's `zentinel-agent-protocol`.

  (#593, #603)
- **Agent Challenge decisions fail closed.** The request is never proxied: a
  `www-authenticate` parameter gives `401` with that `WWW-Authenticate`,
  otherwise `403`. Before, a headers-phase Challenge was proxied as if allowed.
  **Redirect decisions now redirect** with the agent's `Location` (301, 302,
  303, 307 and 308 keep their status, any other becomes 302); they used to
  answer 500. (#594, #595, #601)
- **Agent blocks in the response phase are enforced.** A block on the response
  headers sends the block response and no upstream byte; a block on a body
  chunk after the status has gone out aborts the connection. Responses
  inspected by body agents are now chunked, with no `Content-Length`.
  - **Stricter by default:** the filter's `failure-mode` (else the route's,
    default `closed`) now decides on every path. An agent with no filter
    `failure-mode`, on a route at the default, now refuses on body and response
    failures where it used to pass them when the agent itself was `open`.

  (#584, #587)
- **Request bodies go to agents subscribed to `request_body` without a `waf`
  block.** Before, request bodies reached agents only with `waf {
  body-inspection { inspect-request-body } }`. Set `inspect-request-body
  #false` to keep bodies from agents. (#609)
- **In buffer and hybrid mode the request body is held back from the upstream
  until the agents allow it.** Before, a refused body could reach the upstream
  whole. The upstream still sees the request line and headers before the body
  decision (#608 tracks an opt-in mode that avoids it). (#602, #609)
- **`request-body-mode "stream"` / `"hybrid:N"` are honored.** Every body used
  to be buffered whole. When a route's body agents disagree, the most
  conservative mode applies. (#602, #609)
- **A request body that cannot be decompressed follows the filters'
  `failure-mode`:** any closed body agent's filter (else the route) answers
  `400`. A request-headers dispatch failure now answers `503` instead of
  `500`. (#597, #609)
- **New agent setting `connect-timeout-ms`** (default 5000) bounds the connect
  and handshake. Startup no longer waits on silent agents: it waits at most the
  longest connect timeout plus 5 s; an agent that has not answered is not used,
  its filters follow their `failure-mode`, and it is used once it answers.
  (#599, #606)
- **Daemon mode works.** With `-d` or `system { daemon #true }`, `SIGHUP`,
  `SIGTERM`, agents, health checks and the metrics server now work in the
  daemon. A `user` without a `group` now also switches to that user's primary
  group, and a broken config exits 1 in the foreground. (#573, #582)
- **Logging:**
  - **A configured audit log that cannot be opened stops startup**
    (`Failed to open audit log "<path>"`).
  - Each log file is opened on its own: an access or error log that cannot be
    opened is reported at ERROR and only that log is off. Before, one failure
    turned off all file logging.
  - **A config without an `error-log` block no longer writes
    `/var/log/zentinel/error.log`.** The same entries still go to stdout;
    `error-log {}` keeps the documented path. The shipped configs set it
    explicitly.

  (#574, #579)
- **A reload with an invalid `path-regex` is rejected**, and the running config
  stays as it was; before, it was half applied. A rollback now re-applies the
  previous config to every subsystem. A listener scope whose routes do not
  compile now fails startup. (#577, #583)
- **A filter that references an agent that is not loaded fails** on every
  event path (ERROR log, counted in `calls_failed`, then its `failure-mode`).
  Before, it was silently allowed. A removed agent is closed when its last
  in-flight call finishes. (#570, #571, #585)
- **License metadata is `Apache-2.0`,** matching `LICENSE`. It said `MIT OR
  Apache-2.0`; already-published versions keep theirs. (#605)

### Fixed
- **An agent's `config { }` block never reached the agent** (#593). The UDS
  handshake hardcoded no config and `GrpcAgentServerV2` dropped Configure.
  Config is now sent in the handshake and followed by a Configure (UDS) or a
  `ConfigureEvent` and Ping (gRPC), whose reply confirms it was handled.
  `AgentV2::send_configure` and `send_configuration`, which ignored their
  payload, are removed, along with their false "sent on next connection" log.
  Reverse connections are not wired into the proxy and get no config. (#603)
- **Request-phase Challenge decisions were proxied** (headers phase) or turned
  into a bare 403 (body phase), and **Redirects answered 500 with no
  `Location`** (#594, #595). A Challenge's `body` parameter is sent as the
  response body (with `content-type` if given); otherwise the route's error
  page is used, as for Block. Other parameters stay server-side and are logged
  by name only. A redirect URL that is not a valid header value gets 500.
  Body-phase refusals are now audited. (#601)
- **Response-phase agent decisions were ignored** (#584): CRS outbound rules in
  the WAF agents never blocked anything. Also fixed: a response body an agent
  left unchanged was dropped except for its last chunk; the response-body
  buffer had no size limit (it now stops at the route agents' largest
  `max-response-body-bytes`); an error was written into an interrupted body
  after its header had gone out. Audited as `AgentDecision` with a `phase`;
  new blocked-request reasons `agent_response_blocked` and
  `agent_response_body_blocked`. (#587)
- **A filter referencing an agent that is not loaded was silently allowed** on
  the request headers, request body and response paths (#571). (#585)
- **A removed agent's pool was never closed** (#570). It now closes when the
  last call holding it finishes, bounded by max(`timeout-ms`,
  `chunk-timeout-ms`) + 1 s, logged as `Retired agent closed`. (#585)
- **Daemon mode lost its signal handling and background tasks** (#573). The
  runtime, agent pools, health checks, reload task and signal thread were
  started before Pingora forked, and a fork keeps only the calling thread. The
  proxy now forks first, while it has one thread; the config is still read and
  validated before the fork, and privileges are dropped just before serving,
  as before. (#582)
- **One log file that could not be opened turned off all file logging**
  (#574), including configured access and audit logs, because the default
  config brought in an error log under `/var/log/zentinel/`. (#579)
- **With stdout and stderr on a broken pipe, `SIGTERM` did not stop the
  proxy** (#576): every log call panicked its thread, including the signal
  thread, and Pingora waited out its 300 s grace period. A failed log write is
  now dropped instead. (#580)
- **Reload rollbacks were never applied, and a reload whose routes could not
  compile was stored and half applied** (#577). Every route set is compiled
  before the config is stored, and the error names the scope and pattern.
  (#583)
- **An agent that accepted the connection but never answered the handshake
  kept the proxy from starting** (#599): the listener never opened, whatever
  the agent's `failure-mode`. The connect and handshake of every agent
  connection are now bounded by `connect-timeout-ms`, the pool opens an
  agent's connections at once rather than one after another, and agents are
  initialised in parallel. The pool keeps reconnecting in the background.
  (#606)
- **Agent response-header changes made in the request phases never reached
  the client** (#596). An allowed request's `response_headers` from the
  request-headers or request-body phase were discarded, so e.g. the
  api-deprecation agent's `Deprecation` / `Sunset` headers were never sent.
  They are now applied to the client's response, before the response-headers
  phase's own changes. Request-header changes made on the request body cannot
  be applied (the upstream request's header is already sent by then); they
  are dropped with a warning logged once per agent, and documented. (#609)
- **A request body that could not be decompressed for agent inspection was
  decided by the route's `failure-mode` alone** (#597), ignoring the agent
  filters'. It now follows the same rule as every other failure on the body:
  any body agent whose filter (else route) is `closed` refuses it with 400;
  otherwise it is inspected as sent. The unreachable route-policy fallbacks
  on agent dispatch errors use the same rule (the request-headers one now
  answers 503 instead of 500). (#609)
- **`request-body-mode "stream"` / `"hybrid:N"` were parsed and then ignored**
  (#602): every request body was buffered whole before any agent saw it. The
  mode is now taken from the route's body agents. When they disagree, the
  most conservative applies: `buffer` over `hybrid` (largest threshold) over
  `stream`, so no agent gets less of the body at once than it asked for.
  Decisions on streamed chunks (Block, Challenge, Redirect) are answered as on
  a buffered body. (#609)
- **A request body the agents refused could still reach the upstream whole**
  (found while fixing #602). In buffer mode the body was forwarded chunk by
  chunk while it was being buffered for inspection, and the agents were asked
  only at its end; a chunked body's end arrives apart from its last bytes, so
  the client got the agent's 403 / 429 and the upstream got the complete
  request. The body is now held back until the agents have decided, in buffer
  mode and for hybrid mode's buffered part. The upstream still sees the
  request's headers (they are sent before the body is read); see the agent
  protocol docs. Also fixed: a hybrid-mode body under the threshold whose end
  arrived on its own was never inspected, and a streamed chunk an agent
  dropped ended the upstream body instead of being left out. (#609)
- **Agents subscribed to `request_body` never got a body without a `waf`
  block.** Request-body inspection was enabled only by `waf { body-inspection
  { inspect-request-body } }`, so with no `waf` block such an agent could not
  see or block any body, while response bodies went to their agents
  regardless. Request bodies now go to every route agent that subscribes to
  them unless `inspect-request-body #false` is set. Without a `waf` block,
  every content type is sent. (#609)
- **`zentinel bundle install` installed agents that could not protect anything**
  (#598). The bundle pinned waf, modsec and zentinelsec 0.3.0: waf and modsec
  0.3.0 speak the v1 agent protocol, so the v2 handshake failed and every
  request got a 503 (or skipped the agent under `failure-mode "open"`), and
  zentinelsec 0.3.0 exits at startup on current CRS. A survey of every pinned
  release found the same for nearly all of them: only waf, modsec and
  zentinelsec worked over a Unix socket, most others spoke the v1 framing or
  never listened, and 17 of 23 were not built from their tag. Every agent now
  releases through one shared workflow (`zentinelproxy/.github`
  `agent-release.yml`) that builds from the tag with `--locked` and smoke-tests
  the binary behind a real Zentinel on every platform before publishing it
  with a `.sha256`. The bundle (now `26.10_02`) pins only such releases: waf
  and modsec 0.4.1; denylist, lua, js, wasm, spiffe and zentinelsec 0.4.0;
  ip-reputation, bot-management, content-scanner, graphql-security,
  grpc-inspector, soap, api-deprecation, websocket-inspector, mqtt-gateway,
  transform, audit-logger, mock-server and chaos 0.5.0; image-optimization
  and, new to the bundle, **ai-gateway** and **auth** 0.3.0. `policy` and `data-masking`
  stay out (no release). Binaries up to 0.6.50 keep their compiled-in lock
  and still install the old releases. (#604, #611)
- On a platform an agent is not published for (no agent is built for
  `darwin-x86_64`), `bundle install` says so instead of reporting a 404.
  (#604)
- **An agent installed with `zentinel bundle install` did not listen where
  the proxy looked for it.** The install wrote a YAML file per agent with a
  `socket:` block and a systemd unit running `<agent> --config <that file>`,
  but agents take their socket on the command line and none reads that file,
  so each listened on its built-in default (`/tmp/...`) while the documented
  KDL pointed at `/var/run/zentinel/...`. The install now starts every agent
  with `--socket <path>`, or `--grpc-address 127.0.0.1:<port>` for agents
  whose release only serves gRPC (zentinelsec), and writes `agents.kdl` next to it: the `agents { }` block for
  every installed agent, on the same socket or address, ready for
  `include` from `zentinel.kdl`. The per-agent YAML files are no longer
  written (the install points out old ones; delete them). Agents whose
  release needs a file of its own (`--script` for lua and js, `--module` for
  wasm) are started with that flag and a path in the config
  directory, and the install says to create it.
- **`bundle install --systemd` units could not start for a non-root
  install** (`User=zentinel` in a user unit, `ProtectHome=` hiding
  `~/.local/bin`), and as root they were bound to a `zentinel.target` nothing
  installs and started after the proxy that connects to them. Root installs
  now get system units running as `zentinel` with a shared, preserved
  `/run/zentinel-agents` socket directory (not the proxy's own
  `RuntimeDirectory`, which systemd deletes whenever the proxy stops),
  ordered before `zentinel.service`; other installs get user units. User and
  prefix installs keep sockets in a `0700` directory they create
  (`~/.local/state/zentinel/run`, `<prefix>/run/zentinel`). (#611)

### Changed
- **The `ratelimit` agent is no longer in the bundle**: rate limiting is
  built into Zentinel (`policies { rate-limit { ... } }`). `zentinel bundle
  install ratelimit` says so instead of installing it; `zentinel bundle
  uninstall ratelimit` still removes a copy installed earlier.
- `bundle-versions.lock` has three optional per-agent tables, so older lock
  files still parse: `[transports]` (`"uds"`, the default, or `"grpc"`),
  `[grpc_ports]` and `[required_files]`. The binary and
  `scripts/check-bundle-lock.py` reject inconsistent entries.
  `ZENTINEL_BUNDLE_DOWNLOAD_URL` replaces `https://github.com` in asset URLs,
  for a mirror of the releases. `bundle list --verbose` shows each agent's
  transport and required file.
- `bundle-versions.lock` lists the platforms each agent is released for
  (`[bundle] platforms`, per-agent `[platforms]`), and the two copies in the
  repository must be identical. CI (`Bundle lock`) requests every asset the
  lock points at and fails if one is missing, so the lock can no longer name a
  release that does not exist. api.zentinelproxy.io serves `/v1/bundle/` from a
  vendored copy of the same file. The lock is now at bundle version
  `26.10_02`. (#604)
- **CI runs the integration tests a PR adds or changes** (#575). They used to
  run only after merge, so the test proving a fix never ran before it was
  merged. A new `PR Integration Tests` job maps the changed files to test
  targets with `cargo metadata`. (#578)
- The P2C load-balancer distribution tests are seeded, so they can no longer
  fail by chance. (#581)
- The README follows the shared Zentinel format; claims that did not match the
  code (WAF throughput, ML scoring, agent status, OpenTelemetry in release
  binaries) are corrected. (#592)

### Added
- **Agent SDK conformance harness** (`sdk-conformance/`): one
  language-neutral test that runs a real `zentinel`, a fixture upstream and an
  agent, and checks the handshake, Configure, header mutations, Block, request
  body inspection and reconnect, over UDS and gRPC. SDK CI uses it as the
  `zentinelproxy/zentinel/sdk-conformance` action; a reference agent built on
  the protocol crate runs it on PRs here. (#600, #607)

Still open: the upstream sees a request's headers before agents decide on its
body (#608); response-phase Redirect and Challenge decisions are ignored (#588);
WebSocket frames still use the agent's own `failure-mode` (#586); reload does
not rebuild agents, so a changed `config { }` block needs a restart (#564).

---

## [26.10_7] - 2026-10-20

**Crate version:** 0.6.50

Namespaces and services are served end to end. Custom error pages also replace
the proxy's own refusals. Agent filter body settings apply, and host-name
targets fall back across their addresses. **Read the upgrade notes:**
namespace routes that were never served are now live.

### Upgrade notes
- **Namespaces without a listener of their own are now served on the global
  listeners.** Before, their routes were never matched.
  - **What to do:** if a namespace must not be public, give it a listener of
    its own (in its `listeners` block, or a top-level listener with
    `namespace "..."`). A scope with its own listener is served only there.

  (#548, #561)
- **Listeners declared inside namespaces and services are bound.** They are
  bound under the ids `ns:id` and `ns:svc:id`.
  - **Can stop startup:** a privileged port, or a failing first ACME issuance
    on such a listener, now stops startup.
  - **Still loads:** a listener with an invalid or duplicate address, or a
    colliding id, is reported as "is being ignored", and `test --strict`
    fails. Its scope's routes are then not served.

  (#548, #561)
- **Scoped route and upstream ids are qualified** in logs and metrics
  (`ns:route`, `ns:svc:route`). Update dashboards and alerts that match them.
  (#548, #561)
- **Service `limits` apply,** within the namespace's limits; the smallest
  value wins. (#548, #561)
- **Route `error-pages` also replace the proxy's own refusals** on that
  route:
  - rate limits (`429`, including inference token limits and budgets)
  - `max-in-flight-requests` (`503`)
  - geo and prompt-injection blocks
  - a WebSocket upgrade on a route without `websocket` (`403`)
  - a route without a usable upstream (`500`)
  - agent blocks that carry no body

  `Retry-After` and `X-RateLimit-*` are kept. Clients that parsed the old
  refusal bodies get the page instead. (#557, #559)
- **An agent block that carries its own body** is sent as `text/plain` in the
  request-body phase too, instead of the generic JSON. (#557, #559)
- **Agent filter `inspect-body #false` and `max-body-bytes` apply.** A body over
  `max-body-bytes` gets `413` from a fail-closed agent. (#553, #560)
- **The top-level `cache` block reads `max-size-bytes` and `lock-timeout-secs`.**
  Before, these spellings were dropped and the defaults applied. (#553, #560)

### Fixed
- **Namespaces and services are served end to end.**
  - Service routes are served.
  - Routes that use a namespace's or service's own upstream work; they got
    `500 "Upstream pool not found"`.
  - Scoped filters and agents are registered.
  - Rate-limit filters in different scopes count separately.
  - `ScopedRouteMatcher`, `ScopedRateLimitManager` and the duplicate scoped
    pool registry, which no request used, are removed.

  (#548, #561)
- **Host-name targets fall back across their addresses.**
  - **Fallback:** without a health check, an address that refuses a connection
    is skipped for 30 s and the request is retried on the name's other
    addresses. `target "localhost:8080"` now reaches a backend that listens
    only on `127.0.0.1`.
  - **No blocking DNS:** names are resolved without blocking a worker thread
    and cached, refreshed in the background every 5 s.

  (#554, #558)
- **Response-body and WebSocket agent calls can no longer panic** on a
  current-thread runtime. (#554, #558)
- **A pool's active-request count no longer drifts upwards** on retries.
  (#554, #558)
- **An include "diamond" loads.** Two files that both include a third used to
  be rejected as circular; each file is now read once. A real cycle is still an
  error, and the message names the chain. (#553, #560)
- **Auto-reload reloads once per edit.** It also notices included files outside
  the watched directory, and no longer reloads on a save without changes.
  (#553, #560)

### Changed
- **Lint reports agent filter body settings that can't apply.** (#553, #560)

Still open: release binaries are built without the Redis/memcached
rate-limit backends; the `zentinel_scoped_*` metrics are not emitted.

---

## [26.10_6] - 2026-10-20

**Crate version:** 0.6.49

Concurrency and connection limits are enforced, custom error pages work,
directory configurations load from the command line, and the Redis and
memcached rate-limit backends are actually used. **Read the upgrade notes:**
limits that used to be ignored now apply.

### Upgrade notes
- **`max-connections-per-client` is enforced.** It used to be ignored, together
  with `max-total-connections` and `max-in-flight-requests`. The starter
  configuration installed by earlier releases sets `max-connections-per-client
  100`, and existing installs keep that file. The client is the TCP peer, so
  behind a load balancer or NAT the balancer counts as one client.
  - **Exemption:** peers listed in the listener's `trusted-proxies` are exempt
    from the per-client limit.
  - **Startup note:** a listener with a per-client limit and no
    `trusted-proxies` logs an INFO note at startup.
  - **What to do:** list your load balancer, or remove the line.

  (#542, #552)
- **`max-in-flight-requests` and `max-total-connections` are enforced.** Only
  values you wrote apply; unset means unlimited. A request over the in-flight
  limit gets `503` with `Retry-After: 1`. Built-in handlers such as the health
  endpoint are never refused. (#542, #552)
- **Namespace `limits` apply** to the namespace's routes. The smallest of
  global, namespace and route wins. Service `limits` are reported as ignored,
  because services are not served yet (#548). (#542, #552)
- **`error-pages` on a route now takes effect.** A configured page replaces both
  the upstream's error and the proxy's own for that status; statuses without a
  page behave as before. (#542, #550)
- **An agent filter's `timeout-ms` applies.** It can only shorten the agent's
  own timeout. (#542, #550)

### Fixed
- **Directory configurations load from the CLI.**
  - **Entry points:** `zentinel -c <dir>` and `ZENTINEL_CONFIG=<dir>` work for
    `run`, `test`, `lint`, `validate` and reload; this used to fail with "Is a
    directory".
  - **Parser:** the directory loader had its own parser for an older format,
    which silently dropped listener TLS, route policies, filters and most
    matches. Directories now use the same parser as single files.
  - **Includes:** `zentinel test --strict` and `lint` check every file read,
    including included files, and name the file.
  - **Auto-reload** watches the directory.

  (#541, #547)
- **Redis and memcached rate limiting are used.** Before, every rate-limit pool
  was in memory, so a "shared" limit was enforced separately on each instance.
  - **Token buckets everywhere:** the distributed backends use the same token
    bucket as the local limiter, with `burst`. Redis runs it as an atomic
    script; memcached uses compare-and-swap.
  - **IP addresses:** a memcached URL with an IP address
    (`memcache://127.0.0.1:11211`) now connects; it used to fail and fall back.
  - **Feature flags:** they compiled one backend out each; both now build.
  - **Release binaries:** the official binaries are built without these
    features and keep enforcing per instance, logging a warning. Build from
    source with `--features distributed-rate-limit` for shared limits.

  (#543, #549)
- **Rate limiters are rebuilt on reload.** A changed `default-rps`, route limit
  or `global` limit takes effect on `SIGHUP`; unchanged limiters keep their
  counts. (#543, #549)
- **Hostname targets are health-checked.**
  - **Probing:** targets such as `localhost:8080` are resolved on every probe
    cycle and each address is probed, so a failing hostname target leaves
    rotation like an IP target.
  - **Connecting:** with a health check configured, the proxy now dials the
    first healthy address. Before, it always dialled the first resolved one
    (`::1` for `localhost`).

  (#544, #551)
- **An early `SIGHUP` no longer kills a starting proxy.** It is queued, and the
  reload runs once the proxy is ready. (#544, #551)
- **Consistent hashing could panic** when its pool was rebuilt on a reload or
  a discovery refresh. (#544, #551)
- **Generated HTML and XML error pages are escaped.** A static route's error
  message includes the request path, which was inserted unescaped. (#550)

### Changed
- **More values are reported when ignored:** an agent filter's `phase` (the
  agent's `events` decide), unknown sticky-session `fallback` and
  `cookie-same-site` values, invalid `error-pages` values, and a limit of `0`.
  (#550, #552)
- **A file reached by two entry files, or a circular include, is an error** in
  a directory configuration. (#547)
- **CI runs the Redis and memcached tests against real servers.** They used to
  skip, and pass, when no server answered; that is how the unused backends went
  unnoticed. (#549)

Still open: namespace and service routing is largely not wired (#548); a few
settings are still parsed and not applied (#553); hostname targets without a
health check use only their first address, and DNS is resolved with a blocking
call on the request path (#554).

---

## [26.10_5] - 2026-10-19

**Crate version:** 0.6.48

Health checks steer routing, rate limits count each client separately, and
Zentinel sends and protects forwarded headers. Several settings that were
parsed and ignored now take effect. **Read the upgrade notes before deploying:**
some of these change what your backends and clients see.

### Upgrade notes
- **Behind a load balancer? List it in `trusted-proxies`.** Zentinel now sends
  `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host`.
  - **From an untrusted peer:** client-sent `X-Forwarded-*` headers are
    replaced, and `Forwarded` and `X-Real-IP` are dropped.
  - **From a listed peer:** they are kept.
  - **Without the setting:** if your backends read the headers your load
    balancer sets, they now see the load balancer's address instead.

  ```kdl
  listener "public" {
      address "0.0.0.0:8080"
      protocol "http"
      trusted-proxies "10.0.0.0/8"
  }
  ```

  (#515, #539)
- **Failing health checks now take targets out of rotation.** Until now probe
  results were never consulted: a target failing its checks kept receiving
  traffic. When every target of an upstream fails, requests get `503`. Check
  that your `health-check` paths answer `expected-status` (default 200), and
  that the `Host` header they now send is accepted. (#540)
- **Rate limits apply as configured.** Three changes can produce `429`s that
  were not produced before:
  - **`default-rps`:** `rate-limits { default-rps default-burst }` now limits
    every route without a limit of its own.
  - **`burst`:** now enforced as the token-bucket size. Its default is 10, so
    `max-rps 100` without `burst` admits 10 at once, then 100 per second.
  - **Per-client counting:** `client-ip` limits count each client separately.
    Before, all clients shared one bucket.

  (#518, #540, #539)
- **Body limits apply as configured.**
  - A route's `policies { max-body-size }` is now enforced.
  - Exceeding a body limit answers `413` (was `500`).
  - In a single-file configuration only `max-body-size`, `max-header-size` and
    `max-header-count` are read: the `-bytes` spellings were silently ignored
    and are now reported by `zentinel lint` and `zentinel test`.
  - The shipped example configurations used the `-bytes` names; their limits
    now take effect.

  (#517, #537)
- **Upstream error responses pass through unchanged.** A backend's own
  4xx/5xx now reaches the client with its own `Content-Type`. Zentinel used to
  relabel it `text/html`, or `application/json` on API routes. (#522, #537)
- **An agent `failure-mode` typo in a multi-file configuration is a load
  error.** Any value other than `"closed"` used to mean open, so a typo ran a
  security agent fail-open. (#529, #538)

### Fixed
- **Health checks follow reloads, and each target is probed once per
  interval.**
  - **Reloads:** a `SIGHUP` reload now starts, restarts and stops health checks
    for the upstreams it changes. Before, a check added by reload never probed,
    and a removed one kept probing.
  - **Double probing:** every target was probed twice per interval.
  - **Discovery:** discovery-backed upstreams are now probed at their
    discovered addresses.
  - **HTTP check:** it sends `Host`, and honours `expected-status` and
    `timeout-secs`.

  (#516, #540)
- **Rate limiting:**
  - **Client IP:** the client IP was read before it was set, so every client
    shared one bucket.
  - **`global { key }`:** now honoured; it was hardcoded to the client IP.
  - **`header:<name>` keys:** they received no headers and all shared one
    bucket.

  (#539, #540)
- **`ip-hash` and consistent hashing spread clients; sticky sessions work.**
  Peer selection received no client address and no headers, so every client
  hashed to the same target and sticky-session cookies were never read.
  (#539)
- **Proxy-generated errors carry the right reason.** A no-route request
  answered `404` with body `"404 Internal Server Error"` and an empty trace id.
  It now reads `"404 Not Found"`, with a trace id. (#525, #537)
- **A chunked request body over a route's limit reached the backend empty.**
  It is now refused with `413`. A client sending oversized bodies could also
  open the circuit breaker of a healthy upstream; client-caused errors no
  longer count against the upstream. (#537)
- **Request bodies over 64 KiB are forwarded on API-schema-validated routes
  and MCP multiplexing.** 26.10_4 refused them with `413`; before that they
  hung. Requires `zentinel-pingora-core` 0.9.1. (#531, #536)
- **A listener address that is not `IP:PORT` fails `zentinel test`.**
  `address "${PORT}"` passed the test, then panicked at start; the message now
  says environment variables are not substituted. (#520, #539)
- **`method "GET" "POST"` matches every listed method;** it kept only the
  first. Hyphenated `load-balancing` names (`"least-connections"`) are
  accepted. (#521, #538)
- **`system { daemon #true }` daemonizes;** only the `-d` flag did. (#527,
  #538)

### Changed
- **`zentinel test` reports settings that are being ignored**, as `zentinel
  lint` does, without changing its exit code. **`zentinel test --strict`**
  fails on them, for CI. (#523, #538)
- **More values are reported when ignored:** an unknown `priority`,
  `builtin-handler`, health-check `type` or `load-balancing` algorithm, a
  condition run into another on one line inside `matches`, an agent block's
  `failure-mode` that does not decide request headers, an unknown filter
  `failure-mode`, and `system { max-connections }` (Zentinel has no client
  connection limit). Each keeps its previous behaviour. (#521, #527, #529,
  #538)
- **Stale "Unwired feature" warnings removed** for listener TLS
  `cipher-suite`, `min-version` and `max-version`, which have worked since
  26.08_3. (#526, #538)
- **New listener setting `trusted-proxies`** (addresses or CIDR networks). (#539)
- **Agent circuit breakers log their name and the failure count** that opened
  them. (#539)
- **`zentinel-pingora-core` 0.9.1.** (#536)

Still open: directory (multi-file) configurations cannot be loaded from the
CLI (#541); several settings are still parsed and not applied (#542); Redis
and memcached rate limiting ignore `burst`, and limiters are not rebuilt on
reload (#543); hostname targets are not health-checked (#544).

---

## [26.10_4] - 2026-10-19

**Crate version:** 0.6.47

Agents that restart are reconnected, and API schema validation works. Both were
broken in ways that looked fine from the outside. **If you run agents, or use
`api-schema`, upgrade.** One configuration change may be needed: an inline
schema that does not compile is now a configuration error (see below).

### Fixed
- **An agent that restarts while the proxy keeps running is reconnected.** An
  agent restarted under a running proxy (a deploy, a crash, an OOM kill) was
  never reconnected. With `failure-mode "closed"`, its routes returned 503 until
  the proxy was restarted. With `"open"`, traffic passed uninspected. 26.09_4
  fixed agents that were down when the proxy *started*; its entry also claimed
  restarts, which was not true.
  - **Cause:** a connection never learned that its agent had gone. The gRPC and
    Unix-socket clients cleared their "connected" state only when the proxy
    closed them, so pool maintenance found nothing to repair. The pool's other
    signal, three consecutive errors, never fired either, because the proxy's
    circuit breaker stops calling an agent after its first failure.
  - **Fix:** both clients now notice the stream ending and fail pending calls at
    once. Maintenance replaces the dead connection, and requests recover within
    one maintenance interval (5 s by default), over gRPC and Unix sockets.
  - **Also fixed:** a race in the pool's correlation-affinity cleanup could
    underflow. In debug builds that panicked and stopped maintenance; in release
    builds the `affinity evictions` metric jumped by about 2^64. (#528, #530)
- **An API schema that does not compile is a configuration error.** It used to
  cost only a startup warning, after which the route ran with **no request
  validation at all**, while `zentinel test` reported the file as valid.
  `test`, startup and reload now refuse it and name the route. (#524, #532)
- **`required` with a single name works in inline schemas.**
  `required "email"` was converted to a string rather than a list, which JSON
  Schema rejects. That was the most common way to hit the problem above.
  `required`, `enum` and `examples` are now always lists. (#524, #532)
- **Requests that pass API schema validation reach the upstream.** On a
  validated route, every request whose body *passed* validation hung for 30 s
  and returned 504: the body was consumed for validation and never forwarded.
  - It is now forwarded unchanged.
  - The whole body is validated, not only its first chunk.
  - Bodies larger than 64 KiB on a validated route get `413` until the
    underlying limit is lifted (#531).

  (#532)
- **`service-type` is applied.** It was accepted, and lint passed it, but the
  parser never read it: a route's type came only from its blocks, so
  `service-type "api"` alone left the route `web`.
  - An explicit value now applies where the route's blocks allow it.
  - A value that is not a service type, or that contradicts the route's blocks,
    keeps the inferred type as before and is reported by `zentinel lint` as
    being ignored. Configurations that loaded before still load.

  (#514)
- **Release archives contain executable binaries.** `zentinel`,
  `zentinel-gateway` and `zentinel-echo-agent` were archived with mode `0644`,
  so a manual install from an archive failed with "permission denied". (#519,
  #533)
- **`zentinel --version` reports the published crate version.** 26.10_3's
  binaries printed `0.6.45`. (#513)

### Changed
- **The browser playground runs the proxy's own validation.** It only parsed
  the configuration before, so a route pointing at an upstream, filter or agent
  that does not exist, duplicate IDs and the other checks the proxy runs before
  starting all showed as valid. The playground on zentinelproxy.io picks this
  up once its payload is rebuilt for this release. (#514)

---

## [26.10_3] - 2026-10-18

**Crate version:** 0.6.46

Security fixes in dependencies and one bug fix. Nothing in this release changes
how Zentinel routes, inspects or blocks traffic, and no configuration change is
needed. Building from source now needs Rust 1.96.

### Security
- **`wasmtime` 48.0.0 → 49.0.3** in `zentinel-wasm-runtime`, the runtime for WASM
  agents. Fixes 23 advisories (RUSTSEC-2026-0314 to -0364), among them a critical
  native stack buffer overflow from an unvalidated async-lifted callback result
  count (RUSTSEC-2026-0327), a WASI filesystem sandbox escape when renaming
  symlinks with trailing slashes (RUSTSEC-2026-0352), fuel accounting that guests
  could bypass, and several ways for a guest to panic the host. Only relevant if
  you run WASM agents. (#507, supersedes #488)
- **`rustls` 0.23.45 → 0.23.46.** Fixes RUSTSEC-2026-0346 to -0349, which mostly
  concern rustls as a TLS client, the role Zentinel has toward upstreams, agents
  and the ACME server: an unauthenticated ServerHello could downgrade later
  connections, `Debug` output of client session values exposed TLS secrets,
  buffered data could reach the outer server after an ECH rejection, and Brotli
  certificate decompression could allocate up to 1 GiB before authentication.
  (#507)
- **`h2` 0.3.27 is gone** from the dependency tree (RUSTSEC-2026-0258, unbounded
  empty DATA frames): `async-memcached` 0.8 no longer pulls in `toxiproxy_rust`,
  and with it reqwest 0.11 and hyper 0.14. (#507, supersedes #501)
- **`crossbeam-epoch` 0.9.18 → 0.9.21** (RUSTSEC-2026-0204, an invalid pointer
  dereference in its `fmt::Pointer` implementation). (#507)
- `quinn-proto` 0.11.19 (RUSTSEC-2026-0338 to -0342) is updated in the lockfile
  as well; it is not built into Zentinel. `cargo audit` is clean.

### Fixed
- **Cloudflare DNS-01 challenges for subdomains.** The Cloudflare provider looked
  up only a zone named exactly like the certificate's domain, so a certificate
  for `app.example.com` could not be issued when the zone is `example.com`. It
  now tries the domain and then each parent domain, uses the most specific zone
  that exists, and still reports API and authentication errors as errors rather
  than as a missing zone. (#499, thanks to @Curious-r)

### Changed
- **Minimum Rust version 1.96** (was 1.95), required by `wasmtime` 49. The
  toolchain file, `rust-version` and the Docker build image move together.
  Prebuilt binaries and container images are not affected. (#507)
- **OpenTelemetry 0.33** (`opentelemetry`, `opentelemetry_sdk`,
  `opentelemetry-otlp`, `opentelemetry-semantic-conventions`); no code changes
  were needed. (#507, supersedes #503 to #506)
- **`jsonschema` 0.56 → 0.58** in the config and proxy crates, and
  **`async-memcached` 0.7 → 0.8** for the memcached-backed distributed rate
  limiter; no code changes were needed. (#507, supersedes #502 and #501)
- **rust-minor group:** `tokio` 1.53.3, `hyper` 1.12.0, `uuid` 1.28.0, `toml`
  1.1.8, `time` 0.3.55, `libc` 0.2.191, `signal-hook` 0.4.5, `insta` 1.49.0.
  (#507, supersedes #500)

`kube` 4 (#331) is not included: the matching `gateway-api` crate uses TLSRoute
and ReferenceGrant `v1`, which Gateway API only serves from v1.5, while the
Zentinel gateway controller targets v1.4.1.

---

## [26.10_2] - 2026-10-11

**Crate version:** 0.6.45

> **ACME Renewal Information (RFC 9773).** When the ACME server supports ARI (Let's
> Encrypt does), Zentinel renews certificates inside the renewal window the CA
> suggests instead of only at a fixed number of days before expiry. No configuration
> change is needed: ARI is detected from the CA's directory, and `renew-before-days`
> still applies, both as the fallback and as a deadline ARI can never push back.

### Added
- **ARI-guided renewal.** For each managed certificate Zentinel asks the CA for its
  `suggestedWindow` and renews at a uniformly random point inside it (RFC 9773 §4.2),
  so a fleet of proxies does not renew at the same moment. The window is re-checked
  on the CA's `Retry-After` schedule, clamped to between 1 minute and 24 hours. If
  the CA moves the window, for example to revoke and reissue early, Zentinel picks a
  new time inside it. The CA's `explanationURL`, if any, is logged when the window
  changes. (#492, thanks to @Curious-r)
- **Renewal orders name their predecessor** (`replaces`), which lets the CA link the
  new certificate to the old one and, at Let's Encrypt, exempts the renewal from
  rate limits. If the CA rejects the field, for instance with `alreadyReplaced` after
  a crash between issuance and saving, the order is retried once without it. (#492)

### Changed
- **`renew-before-days` remains a hard floor.** A certificate within
  `renew-before-days` of expiry is renewed regardless of what the CA's window says,
  so a late or malformed window can make renewal earlier but never later.
- **CAs without ARI behave as before**: renewal at `renew-before-days`, checked every
  12 hours. Transient ARI errors back off (1, 2, 4 minutes, then every 6 hours) and
  fall back to `renew-before-days` meanwhile.
- **A certificate is not renewed through ARI until it is 24 hours old**, which bounds
  how often a CA that keeps returning past windows can trigger reissuance.
  Expiry-based renewal is exempt.
- If the certificate store cannot be read, the scheduler waits an hour between
  attempts instead of retrying continuously.

Verified against Let's Encrypt staging: issuance, then a live ARI query returning a
valid `suggestedWindow`, from which the next renewal was scheduled.

---

## [26.10_1] - 2026-10-10

**Crate version:** 0.6.44

Dependency updates only. Nothing in this release changes how Zentinel routes,
inspects or blocks traffic, and no configuration change is needed.

### Security
- **`rustls` 0.23.44 → 0.23.45.** Stricter handshake handling after a
  HelloRetryRequest: a second ClientHello that changes the cipher suite or drops
  `pre_shared_key` is rejected, and the server no longer negotiates TLS 1.2
  after an HRR. Private key DER is zeroized in the providers. Also
  `tokio-rustls` 0.26.6 and `hyper-rustls` 0.27.10. (#490)
- **`maxminddb` 0.30.3 → 0.32.0** for the GeoIP filter. 0.31 bounds the work
  done when decoding records and metadata, so a crafted database can no longer
  cause excessive CPU and memory use by repeatedly referencing shared data;
  lookups that exceed the limits return an error instead. The database is
  operator-supplied, so this only matters if its source is not fully trusted.
  (#487)
- **`xxhash-rust` 0.8.19 in the `zentinel-sim` crate**
  ([GHSA-6g2r-675j-hx59](https://github.com/advisories/GHSA-6g2r-675j-hx59), low:
  the xxh3 custom-secret API accepted a too-short secret in release builds).
  `crates/sim` keeps its own lockfile outside the workspace, so the workspace
  bump did not reach it. Closes Dependabot alert #66. (#495)

### Changed
- **`jsonschema` 0.53 → 0.56** in the config and proxy crates; no code changes
  were needed. (#486)
- **rust-minor group (12 updates):** `thiserror` 2.0.21, `clap` 4.6.7,
  `rand` 0.10.3, `tiktoken-rs` 0.12.1, `redis` 1.7.1, `xxhash-rust` 0.8.19,
  `hyper-util` 0.1.21, `smallvec` 1.16.2, `tokio-test` 0.4.6, plus the rustls
  crates above. (#490) `xxhash-rust` 0.8.19 in the browser playground. (#493)

---

## [26.09_6] - 2026-09-15

**Crate version:** 0.6.43

> **Pingora 0.9.0.** The proxy engine under Zentinel moves from 0.8.1 to 0.9.0.
> No configuration changes are needed, but one forwarding behaviour changes:
> hop-by-hop request headers no longer reach the upstream. See *Changed*.

### Security
- **Bump Pingora 0.8.1 → 0.9.0**
  ([cloudflare/pingora release](https://github.com/cloudflare/pingora/releases/tag/0.9.0)).
  The fork was rebased in
  [zentinelproxy/pingora#10](https://github.com/zentinelproxy/pingora/pull/10)
  and republished as `zentinel-pingora-* 0.9.0`; both fork patches
  (`TlsSettings::with_server_config`, `should_retry_response`) carry over
  unchanged in behaviour. What 0.9.0 brings that matters here:
  - **HTTP request-target hardening.** Path and authority validation share one
    parser; ambiguous request authorities are rejected on ingress and egress,
    CR/LF bytes in an HTTP/2 `:path` are rejected, and non-origin-form request
    targets are preserved without mangling the URI.
  - **Hop-by-hop request headers are stripped before the upstream sees them**
    (`Connection`, `Keep-Alive`, `Proxy-Connection`, `Proxy-Authenticate`,
    `Proxy-Authorization`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`,
    `HTTP2-Settings`), along with any header the client nominates in
    `Connection`. A request that nominates `Host`, a forwarding header or a
    pseudo-header-shaped name is rejected rather than forwarded with the
    protection removed.
  - **HTTP/1 upstream connections are never reused after an incomplete response
    or a failed write**, which previously could leave a reused connection out of
    step with the next request.
  - Obsolete line folding in upstream response headers is normalized before the
    response is forwarded.
  - Default HTTP/2 server limits are bounded rather than unbounded (memory
    exhaustion).
  - The unmaintained `daemonize` crate is replaced by `daemonix`; `nix` 0.31,
    `lru` 0.18, `h2` ≥ 0.4.16.

  (#482)
- **`google.golang.org/grpc` 1.83.2 in the conformance suite**
  ([GHSA-2v4p-qf9q-27wj](https://github.com/advisories/GHSA-2v4p-qf9q-27wj),
  xDS server crash on missing `:authority`/`Host`). Closes Dependabot alert #64.
  The conformance harness is the only Go code in the repository; the proxy is
  unaffected. (#480)

### Changed
- **Forwarding behaviour: WebSocket upgrades still work, other HTTP/1 upgrades
  are no longer forwarded.** Pingora 0.9.0 forwards a normalized `Upgrade:
  websocket` handshake and drops every other `Upgrade` (for example `h2c`),
  as part of the hop-by-hop stripping above. `Proxy-Authorization` is likewise
  not passed on. Nothing in Zentinel's configuration turns the legacy
  pass-through back on; if you depended on it, open an issue.
- **Cache storage moved to the 0.9.0 `Storage` API.** The disk and hybrid
  caches take a `PurgeTarget` and report a `PurgeOutcome` instead of a bool;
  `CacheKey` no longer has a namespace argument. Zentinel always passed an
  empty namespace, so cache keys and on-disk hashes are unchanged and no cache
  goes cold. (#482)
- **Dependency maintenance:** `brotli` 9.0 (#479), `jsonschema` 0.53 (#478),
  and the rust-minor group of 13 — `rustls` 0.23.44, `hyper` 1.11.1,
  `aws-lc-rs` 1.18.1, `reqwest` 0.13.5, `hickory-resolver` 0.26.3,
  `tokio-rustls` 0.26.5, `smallvec` 1.16, `redis` 1.7, `uuid` 1.26.1,
  `flate2` 1.1.10, `toml` 1.1.6, `rcgen` 0.14.10, `aes` 0.9.3 (#481).

---

## [26.09_5] - 2026-09-04

**Crate version:** 0.6.42

> **If you install agents with `zentinel bundle install`, upgrade.** It could not
> succeed for a non-root user on a standard Unix system.

### Fixed
- **`zentinel bundle install <agent>` failed for every non-root user**, which is
  the documented first step for installing any agent:

  ```
  Install path:   /usr/local/bin
  Mode:           system-wide (requires root)
  Error: Failed to create installation directories
  Caused by: Permission denied: /etc/zentinel/agents
  ```

  The writability check asked the wrong question. It used
  `Permissions::readonly()`, which on Unix is `mode & 0o222 == 0` — *"can anyone
  write here?"*, not *"can I?"*. `/usr/local/bin` is `root:wheel drwxr-xr-x` on a
  standard install, so the owner's write bit made it look writable to every user
  on the machine. The installer therefore chose a system-wide install for
  everyone and then failed creating `/etc/zentinel/agents`, and the user-local
  fallback beneath it was unreachable.

  It now uses `access(2)`, and checks every directory the install creates rather
  than only the binary one — a check narrower than the operation it guards is a
  check that passes and then fails.

  A user-local install places the binary in `~/.local/bin` and its configuration
  in `~/.config/zentinel/agents/`. Use `--prefix` to choose somewhere else, or
  run as root for the system-wide install.

  Reported by [@alanorth](https://github.com/alanorth) at
  [registry.zentinelproxy.io#3](https://github.com/zentinelproxy/registry.zentinelproxy.io/issues/3),
  who also spotted that the registry pages named a path — `~/.zentinel/agents/` —
  that the installer has never used. All 23 agent pages have been corrected.

---

## [26.09_4] - 2026-09-03

**Crate version:** 0.6.41

> **If you run agents, upgrade.** An agent that restarts was lost until the
> proxy restarted, and with `failure-mode "open"` nothing reported it.

### Fixed
- **An agent the proxy could not reach at startup was lost for the life of the
  process.** With `failure-mode "open"` — the default in the shipped examples —
  this was silent: requests were forwarded unprocessed, the agent process looked
  healthy, and nothing anywhere reported it.

  Three ordinary situations produced it: an agent slower to start than the
  proxy, **an agent that restarts** (a crash, an upgrade, a rolling deploy), and
  a socket on a volume that is not ready yet.

  Four things had to change, each of which alone kept the agent dead:

  - Registration **refused** an unreachable agent instead of recording it. The
    pool reconnects the agents it holds, so one never added had nothing to
    reconnect it. It is now registered and marked unhealthy.
  - Pool maintenance was started **after** registration and behind it, so a
    failed registration also took down the loop meant to recover it.
  - Reconnection **gave up permanently** after three attempts — roughly fifteen
    seconds — which covers most restarts. Attempts now bound the retry
    *interval*, capped at two minutes, rather than stopping the retrying.
  - Reconnection never learned the agent's capabilities, which the first three
    hid; without it a recovered agent would answer calls while the proxy
    believed it supported nothing, and configuration push would never reach it.

  No configuration change is needed. If you added start-ordering to work around
  this, it is no longer required — though ordering agents before the proxy is
  still sensible.

### Changed
- **Multiplexed MCP tool calls are proxied rather than originated.** A route
  fronting several MCP servers answered every request itself, so tool calls used
  neither the connection pool, nor the route's retry policy, nor the upstream's
  TLS settings. A tool call goes to exactly one upstream, so it now takes the
  normal proxy path and gets all three.

  Listings still cannot be: merging several answers into one is composition, not
  proxying. Nor can the single `initialize` handshake per upstream, which
  happens before the client's own request. So the first call to an upstream
  costs one extra round trip and every call after it is proxied.

---

## [26.09_3] - 2026-09-03

**Crate version:** 0.6.40

### Added
- **A route can front several MCP servers and present them as one endpoint.**
  `tools/list` is answered by asking every upstream and merging the results,
  with each tool carrying its upstream's prefix; a call is routed to the server
  its prefix names, with the prefix stripped before the upstream sees it.

  ```kdl
  mcp {
      upstreams {
          upstream "docs" prefix="docs"
          upstream "warehouse" prefix="warehouse" path="/mcp"
      }
      session-key "…64 hex chars…"
  }
  ```

  Three things worth knowing before configuring it:

  - **Prefixes are declared, never derived.** A tool's name is what a model
    reasons about, so it must not change because an unrelated upstream was added
    or an existing one renamed. Duplicate prefixes, and prefixes containing `.`,
    are refused at load.

  - **`session-key` is required with two or more upstreams, and must be
    configured rather than generated.** A client session spans several upstream
    sessions, and that mapping travels in an encrypted `Mcp-Session-Id` rather
    than in the proxy. A key generated at startup would rotate on every reload
    and drop every live session, and two Zentinel instances could not read each
    other's tokens — which would force session affinity onto the load balancer.
    Generate one with `openssl rand -hex 32`.

  - **Policy applies to the name the client sees.** Write
    `deny "warehouse.execute_sql"`, not `deny "execute_sql"`. Denied tools are
    both hidden from the merged listing and refused when called.

  Upstream sessions are opened lazily, the first time a call routes to that
  upstream.

  **When an upstream is down**, its tools are omitted from the merged listing
  rather than the listing failing — one unreachable server costs its own tools
  and no others — and a call routed to it fails fast with
  `upstream is not reachable` rather than hanging. Measured with one of two
  upstreams stopped: the listing came back in 58 ms, the call was refused in
  17 ms.

  Configuring an MCP health check on the upstreams improves this further, since
  an upstream already known to be unhealthy is skipped rather than tried. That
  matters most for a server that accepts connections but never answers, where
  there is no refused connection to fail fast on.

  There is no *failover* in the sense of retrying the call elsewhere: a tool
  lives on one upstream, so there is nowhere else to send it. Telling a
  connected client that the tool list changed, via
  `notifications/tools/list_changed`, needs the server-to-client SSE channel
  that Streamable HTTP defines and Zentinel does not implement yet.

  These routes originate rather than forward — merging a listing is composition,
  not proxying — so their upstream calls use neither the connection pool nor the
  route's retry policy. They do go through the upstream's own load balancing,
  service discovery and health checking.

  **Resources are not served on a multiplexing route**, and `resources/*` is
  refused there with a reason. They are identified by URI, and a URI cannot
  carry an upstream prefix — `docs.file:///a.txt` is not a URI — so a merged
  listing would show the same URI from two servers with no way to tell them
  apart and no way to read either. Tools and prompts, which have bare names,
  merge and route normally. A route with a single upstream is unaffected and
  serves resources as before.

### Fixed
- **JSON-RPC response ids preserve their type.** A request with `"id": 42` was
  answered with `"id": "42"`, because ids are normalised to strings internally
  for policy and audit. The specification requires the response id to equal the
  request id including its type, and a strict client is entitled to reject the
  mismatch.

- **Agents could not create their sockets in the container images.**
  `/var/run/zentinel` — where agents place their listening sockets and where the
  proxy looks for them — was not created in any image. Mounted there, a Docker
  named volume is created **root-owned**, and the agent images run as
  `nonroot`, so the bind failed. The proxy then had nothing to connect to and
  every agent route silently failed open.

  **If you run the published images with agents over a shared socket volume,
  this affected you**, and the symptom was agents appearing to do nothing rather
  than any error.

  The images now create the directory, but that alone is not a reliable fix and
  should not be relied on: both the Debian and distroless bases have `/var/run`
  as a symlink to `/run`, so a directory placed at `/var/run/zentinel` is not
  necessarily where Docker looks when initialising a volume mounted there, and
  whichever container starts first decides whose layout is used. **If you write
  your own Compose file, prepare the volume explicitly**, as the one shipped in
  this repository now does:

  ```yaml
  socket-init:
    image: busybox
    user: "0:0"
    command: ["sh", "-c", "mkdir -p /sockets && chmod 1777 /sockets"]
    volumes:
      - agent-sockets:/sockets
  ```

  and have the agents wait on it with
  `condition: service_completed_successfully`. `1777` because the proxy and the
  agents may run as different users, sticky so one agent cannot remove
  another's socket.

- **Start agents before the proxy.** The proxy registers each agent once, at
  startup, and a registration that fails is not retried — the agent is then
  absent for the life of the process, and every call to it answers
  `Agent <id> not found` while the agent sits there listening. With
  `failure-mode "open"` that is silent: traffic flows unprocessed.

  The shipped Compose file now orders them. If you run your own, do the same.
  The underlying behaviour is tracked in
  [#465](https://github.com/zentinelproxy/zentinel/issues/465) — it also means
  an agent that *restarts* is lost until the proxy restarts.

- **The echo agent's integration tests can now fail, and can now pass.** One
  asserted a request-only header against the response and could never pass,
  skipping every run behind a message that blamed the environment; the other
  matched a header the proxy adds regardless and passed with the agent stopped.
  Between them they verified nothing, which is why the bug above survived: the
  suite covering it could not report it. The suite now also captures the agent's
  own container logs when the assertion fails.

---

## [26.09_2] - 2026-09-02

**Crate version:** 0.6.39

> **If you configure `health-check` on any upstream, upgrade.** On 0.6.38 and
> earlier it never sent a single probe.

### Fixed
- **Health checks never probed anything.** `ActiveHealthChecker` built its
  backend set from the configured targets and never called `update()`.
  `Backends::run_health_check` iterates only the set `update()` populates, so
  every cycle checked zero backends — for every check type: `http`, `tcp`,
  `grpc` and `inference` alike.

  It failed silently in both directions, which is what let it go unnoticed. No
  probe was sent, so a backend that was down was never detected; and no backend
  was ever marked unhealthy, so nothing was taken out of rotation. There was no
  error anywhere. The runner spawned, logged `Starting health check runner`,
  and ticked on schedule, while the configuration and `zentinel lint` both
  reported health checking as configured.

  Measured against a real backend at `interval-secs 2`: **0 probes in twelve
  seconds before, 29 after**.

  Anyone relying on health-checked failover has not had it. There is no
  configuration change needed — existing `health-check` blocks begin working on
  upgrade, which means backends that have been quietly failing may now be
  marked unhealthy and removed from rotation for the first time.

- **The Docker image builds again**, against Rust 1.95; the version had drifted
  behind what the workspace requires.
- **The integration suite runs**, having never been executed by CI since it was
  written. Fixing that surfaced four further faults in it: it terminated itself
  on its first passing assertion, probed `/health` on the metrics port instead
  of the proxy port, lacked routes for the paths it asserted on, and could not
  reach the echo agent.
- **The post-release version bump lands** instead of leaving an orphan branch
  and a `Cargo.lock` a release behind.

### Added
- **MCP calls are counted per tool.** `zentinel_mcp_calls_total`, labelled by
  route, JSON-RPC method, target and decision. The method and target are
  resolved from the request **body**, never from the mirrored `Mcp-Method` and
  `Mcp-Name` headers — a client can set those to name a cheap tool while the
  body calls an expensive one. Labels are bounded by what the route's own
  configuration names, so a client cannot mint series by calling random tools.

- **Rate limiting per MCP tool**, via the `mcp-tool` and
  `client-ip-and-mcp-tool` rate-limit keys. An MCP endpoint otherwise shares
  one limit across every tool it exposes, so a client hammering an expensive
  tool exhausts the quota for the cheap ones. These are the first keys resolved
  from the request body rather than from headers, and so apply once the body
  has arrived.

- **Tools a route forbids are hidden from `tools/list`.** Refusing a call to a
  forbidden tool left the upstream still advertising it, so a client discovered
  tools it would only ever be refused. `tools/list`, `resources/list` and
  `prompts/list` responses are now filtered to exactly what the route permits,
  using the same identity rule and predicate as the enforcer.

  This matters beyond tidiness: tool descriptions are spent from the model's
  context window, and a tool list is an inventory that routinely discloses
  which internal systems exist and what they can be made to do. Set
  `filter-tool-list #false` on a route to keep the previous behaviour.

- **An MCP-native health check**, `health-check { type "mcp" }`. A TCP check
  proves a socket is open and an HTTP check proves something answered 200;
  neither says the server still speaks MCP, and many MCP servers expose no
  `/health` at all. The probe sends `initialize`, and given `expected-tools`
  also asks `tools/list` and requires those tools to be present — so a server
  that is up but has lost the backend behind its tools is taken out of rotation
  rather than left to fail real calls.

---

## [26.09_1] - 2026-09-01

**Crate version:** 0.6.38

Dependency updates only. Nothing in this release changes how Zentinel routes,
inspects or blocks traffic; there is no reason to hurry the upgrade, and no
configuration change is needed.

### Changed
- **`quick-xml` 0.41 → 0.42**, which decodes as it reads. The XML parser in the
  data-masking agent was ported to match: element names and attribute keys now
  arrive as `&str` rather than `&[u8]`, attribute values as `Cow<'_, str>`, and
  `BytesText` derefs to `str` instead of offering a fallible `decode()`.
  Attribute values remain unnormalised, as before, so masking sees exactly the
  text it saw on 0.41.
- **`jsonschema` 0.50 → 0.52** in the config and proxy crates.
- **`uuid` 1.24.1 → 1.26.0** and **`maxminddb` 0.30.0 → 0.30.3**.

---

## [26.08_14] - 2026-08-29

**Crate version:** 0.6.37

> **If you run Zentinel with no configuration file, upgrade.** On 0.6.36 and
> earlier it never finished starting.

### Fixed
- **The default configuration no longer fights itself for port 9090.** Running
  `zentinel` with no arguments started the standalone metrics server on
  `0.0.0.0:9090` and then tried to bind an admin listener to the same address.
  The metrics server won, and Pingora retried the listener once a second
  forever:

  ```
  WARN pingora_core::listeners::l4: 0.0.0.0:9090 is in use, will try again
  ```

  The standalone server was redundant there: the default configuration already
  serves `/metrics` from the admin listener through the builtin `metrics` route,
  at the same address. It is now explicitly disabled in the shipped
  configurations, so the endpoint is unchanged and the conflict is gone. The
  starter configuration written to disk had the same collision. (#432, #435)

- **A listener that collides with the metrics server is now a configuration
  error.** The metrics server binds its own socket outside Pingora's listeners,
  so the duplicate-listener-address check could not see it and nothing failed at
  bind time — the loser simply retried. Loading now fails with a message naming
  both sides. Addresses are compared as parsed sockets, since `0.0.0.0:9090` and
  `127.0.0.1:9090` cannot both be bound. (#435)

- **`logging { timestamps }` is read.** Two things were wrong: the KDL parser
  never read the key, so `timestamps #false` reached the configuration as
  `true`, and nothing consumed the value afterwards. Turning timestamps off is
  for environments whose log transport stamps arrival time itself — systemd
  journal, Docker, most shippers — where a second timestamp per line is noise.
  (#415, #433)

  The log subscriber now starts after the configuration is read, since the
  setting has to be known to build it. The diagnostics emitted while finding
  that configuration are buffered and replayed once logging is up, so nothing is
  lost by the reordering.

### Changed
- Every KDL example in the crates' own `docs/` now parses. 175 lines across nine
  files used bare `true`/`false`, bracketed arrays and KDL v1 raw strings, none
  of which are valid KDL, so those examples could not be copied. Two documented
  settings that never existed were corrected against the parser. (#434)

---

## [26.08_13] - 2026-08-29

**Crate version:** 0.6.36

> **If any upstream of yours uses `discovery "dns-srv"`, the backends it selects
> will change after this upgrade.** It was resolving the wrong host on the wrong
> port; it now resolves what the SRV record actually names. Check that the
> targets it picks are the ones you expect before rolling this out widely.

### Fixed
- **`dns-srv` discovery reads SRV records.** It never did. The service name had
  its underscore labels stripped — `_http._tcp.api.example.com` became
  `api.example.com` — and that was resolved as A/AAAA on port 80, discarding the
  port and weight the record exists to carry. A warning was logged and the
  limitation was documented, but any upstream configured this way was pointed at
  the wrong host and port. (#429)

  Resolution now follows [RFC 2782](https://www.rfc-editor.org/rfc/rfc2782):

  - only the lowest-numbered priority receives traffic, since higher numbers are
    standby targets and mixing them in would put live traffic on backups;
  - the record's weight becomes the backend weight, with `0` treated as `1`
    because it means "no preference" rather than "never select";
  - a `.` target means the service is explicitly unavailable and yields no
    backends rather than being resolved as a hostname.

  Each SRV target is then resolved to its A/AAAA addresses, both families
  included. A target that fails to resolve is skipped with a warning rather than
  discarding the rest of the set.

---

## [26.08_12] - 2026-08-29

**Crate version:** 0.6.35

### Fixed
- **`Cache-Status` preserves an upstream cache's member.** The header was written
  with `insert_header`, which replaces every existing value under that name.
  RFC 9211 makes `Cache-Status` a List carrying one member per cache on the path,
  ordered origin-closest first, and says a cache "SHOULD preserve the existing
  field value, to allow debugging of the entire chain of caches handling the
  request".

  So a Zentinel placed in front of another cache erased whatever that cache
  reported, leaving no way to tell which tier served a response. A response that
  should read

  ```
  Cache-Status: origin-shield; hit, edge; fwd=miss
  ```

  arrived as `edge; fwd=miss` alone. This affected any deployment with a cache
  upstream of Zentinel, not only Zentinel-to-Zentinel. (#397, #426)

  Give each tier its own `status-header-name`: two nodes both defaulting to
  `zentinel` produce members that are preserved but indistinguishable.

---

## [26.08_11] - 2026-08-29

**Crate version:** 0.6.34

> **If you have an upstream with a `discovery` block, it has been routing to
> nothing and will start routing to real backends after this upgrade.** That is
> the block finally doing what it says, but it is a change in behaviour: an
> upstream that reliably returned errors begins forwarding traffic. Configurations
> that added a static `target` alongside `discovery` to work around this will now
> serve *both* the pinned target and the discovered set.

### Added
- **Upstream service discovery is wired to the request path.** `discovery`
  blocks are documented across ten pages and backed by working DNS, DNS SRV,
  Consul, Kubernetes, file and static implementations, but nothing connected the
  two: the configuration type had no `discovery` field, so the block parsed into
  nothing and the upstream was left with no targets. Targets are now resolved
  before the pool serves traffic and re-resolved on the interval the source
  declares. (#419, #423)

  Discovered targets are *added* to statically configured ones, so a fixed
  backend can be pinned alongside a discovered set; an address that appears in
  both is listed once. Circuit breaker state and pool statistics survive a
  refresh, so a failing backend stays ejected rather than looking healthy again
  every interval, and breakers for backends that disappear are dropped.

  A source that cannot be reached leaves the upstream serving the targets it
  already has and retries on the next interval; one that fails during startup
  leaves it with only its static targets. Neither stops the proxy from starting,
  so an unreachable registry cannot take unrelated upstreams down with it. A
  source that answers with *no* backends is honoured and logged at `WARN`.

  Two metrics are exported: `zentinel_upstream_discovery_refreshes_total` and
  `zentinel_upstream_discovery_targets`.

- **`static` and `dns-srv` discovery are documented.** Both were implemented and
  undocumented. `dns-srv` still reduces the service name to a hostname and
  resolves it as A/AAAA on port 80 rather than reading SRV records, ignoring the
  port and weight the record carries; it is documented with that limitation
  rather than presented as working.

### Fixed
- **Sticky-session affinity survives a pool rebuild.** The key signing affinity
  cookies is generated randomly per load balancer, so rebuilding one rotated it
  and invalidated every cookie already issued. Configuration reload did this
  once; with discovery refresh it would have happened every time a backend
  appeared or disappeared, resetting all sessions on a churning backend set.
  (#423)

- **Discovery settings are checked against the backend they name.** A `hostname`
  inside a `discovery "consul"` block, an unknown discovery type, a missing
  required setting, or a zero refresh interval are now errors rather than keys
  that parse and are ignored. (#423)

---

## [26.08_10] - 2026-08-28

**Crate version:** 0.6.33

> **If any configuration of yours sets `tracing { enabled #false }`, tracing has
> been running regardless, and stops after this upgrade.** That is the setting
> doing what it says, but it is a change in behaviour: spans stop reaching the
> collector, and anything downstream that expected them — dashboards, sampling
> alerts, a trace-based SLO — goes quiet. Check before upgrading if you are not
> sure which of your configurations set it.

### Fixed
- **`tracing { enabled }` is read.** Tracing was switched on by the *presence*
  of the `tracing` block, and `enabled` was read by nothing, so a configuration
  asking for it to be off got it anyway with no indication. An operator
  disabling tracing to cut overhead, or to stop shipping spans to a collector
  they no longer trust, did not get what they asked for. The setting defaults to
  true, so a `tracing` block without it behaves exactly as before, and the skip
  is now logged rather than silent. (#415, #420)
- **`access-log { include-trace-id }` is read.** The access log writer already
  consults a trace-id field flag, and the field list has no configuration syntax
  of its own, so this setting was the only way to reach it — and nothing read
  it, leaving the choice permanently at its default. (#415, #420)

  `logging { timestamps }` remains unread and is still reported by
  `zentinel lint`. Honouring it means starting the log subscriber after the
  configuration is read, and it currently starts first so that configuration
  discovery is logged at all; that trade is #415's remaining question.

---

## [26.08_9] - 2026-08-28

**Crate version:** 0.6.32

> Configuration checking only — nothing about how the proxy handles traffic
> changes. As before: a setting that starts being reported was already being
> ignored, and no config that loaded before will fail to load.

### Added
- **Observability blocks are checked**, completing the block list from #365:
  `observability`, `logging`, `access-log`, `error-log`, `audit-log`, `metrics`,
  `tracing`, and a tracing `backend`. The access log takes `format` where the
  error log takes `level` — two blocks that look alike and accept different
  settings — so each is checked against its own list. Forty-three blocks are now
  covered in total. (#365, #416)

### Fixed
- **Three settings that no parser reads are removed from the shipped configs.**
  `timestamps` in `logging`, `include-trace-id` in `access-log`, and `enabled` in
  `tracing` appeared across seven configurations, `config/zentinel.kdl` included.
  Every occurrence was `#true`, so nothing changes behaviourally — they were
  already doing nothing. All three are also described in the documentation, and
  whether they should be implemented or de-documented is tracked in #415. (#416)

  Worth calling out if you use it: **tracing is switched on by the presence of
  the `tracing` block**, not by `enabled`. A configuration reading
  `tracing { enabled #false }` gets tracing regardless. `zentinel lint` now
  reports that setting rather than passing over it.

---

## [26.08_8] - 2026-08-28

**Crate version:** 0.6.31

> Configuration checking only — nothing about how the proxy handles traffic
> changes. As in 26.08_7: if `zentinel lint` starts warning about a config you
> have been running, the setting was already being ignored. The warning is new,
> the behaviour is not, and no config that loaded before will fail to load.

### Added
- **Checking extended to the remaining configuration blocks**, and now covering
  thirty-five in total: `health-check` and its per-type settings, the inference
  `readiness` block and its four sub-blocks, `agent` and its transport blocks,
  an agent transport's `tls`, the global `rate-limits` block, and rate-limit
  filters. (#365, #409, #410, #411)
- **Settings are checked against the block they are actually in.** Several block
  names mean more than one thing — `cache` at the top level configures storage
  and inside a route configures policy; `tls` means one thing on a listener,
  another on an upstream and a third on an agent transport; `type "http"` and
  `type "grpc"` accept different health-check settings. Each is now checked
  against its own list rather than a merged one, and a setting placed in the
  wrong one is told where it belongs rather than offered a spelling suggestion.
  (#365, #405, #409, #411)
- **The configuration playground runs the same checks as the CLI.** It reported
  only topology warnings, so a configuration could look clean in the browser
  while `zentinel lint` reported settings the proxy ignores. The checks needed
  nothing but the configuration text, but sat behind a feature flag that pulls
  in the async runtime and X.509 parsing and cannot build for WebAssembly; the
  flag now gates only the checks that genuinely need it. (#365, #411)

### Fixed
- **An agent's `type` written as a child node was ignored.** The documented form
  is a property (`agent "waf" type="waf"`), and four shipped configurations —
  including the default `zentinel.kdl` — used a `type "waf"` child node instead,
  which silently produced an agent type of `Custom(<id>)` rather than the type
  named. Both forms are now read, the same way `unix-socket`, `grpc` and `http`
  already accept either a child node or a bare argument. The agent type is
  reported in logs and by the config endpoint and affects no routing or security
  decision, so nothing changes beyond those two reporting it correctly. (#411)

---

## [26.08_7] - 2026-08-27

**Crate version:** 0.6.30

> Configuration checking only — no change to how the proxy handles traffic.
> `zentinel lint` reports more of the configuration that parses cleanly and then
> does nothing. If it now warns about a config you have been running, the setting
> in question was already being ignored; the warning is new, the behaviour is not.

### Added
- **Settings swallowed by a run-together line are reported.** KDL separates nodes
  by newline or `;`. Written on one line with neither,
  `listener "public" { address "0.0.0.0:8080" namespace "iso" }` is a single
  `address` node with three arguments — `namespace` never reaches a parser, and
  the config loads, validates and starts without it. That is how a listener's
  namespace isolation came to be silently absent in #396, and both `zentinel test`
  and `zentinel lint` reported success. The check reports an argument after the
  first whose value names a key of the same block, so a node legitimately taking a
  list (`hostnames "a.com" "b.com"`) is not affected. (#365, #404)
- **Keys in the wrong one of two same-named blocks are reported, with where they
  belong.** Block names are not unique: the top-level `cache` block configures the
  storage backend (`backend`, `disk-path`), while a route's `cache` block
  configures that route's policy (`default-ttl-secs`), and they share one key
  between them. Checking them against a merged list accepted either half
  anywhere, which is why #90 — storage settings in a route's cache block, cache
  directory silently empty — produced no warning. The same applies to `tls`,
  which means one thing on a listener and another on an upstream. Misplaced keys
  are now named as misplaced rather than offered a spelling suggestion:
  `'disk-path' is a setting of the top-level 'cache' block, not of a 'route'
  block's 'cache' block`. (#90, #365, #405)
- **Unknown-key checking extended to eleven more blocks:** `listener`, `cache`
  (both), `sni`, `sni-certs`, `acme`, `eab`, `upstream`, an upstream's `tls`, and
  `target`. (#365, #404, #405, #406)

### Fixed
- **`verify` in the inference-routing example did nothing.** Two upstream `tls`
  blocks in `config/examples/inference-routing.kdl` set `verify #true`. No parser
  reads it — certificate verification is controlled by `insecure-skip-verify` and
  is on by default — so the example got the behaviour it intended by accident
  while stating it in a key that has never existed. Found by the new checks on
  their first run against the shipped configs. (#406)

### Changed
- The release process documentation in `.claude/rules/workflow.md` stated the
  CHANGELOG's crate version rule backwards, describing it as the tagged
  `Cargo.toml` version rather than the version actually published. Corrected, and
  the two versions are now named rather than both written `X.Y.Z`. (#403)

---

## [26.08_6] - 2026-08-27

**Crate version:** 0.6.29

> **If you set `namespace` on a listener bound to `0.0.0.0` or `[::]`, it was
> doing nothing.** The listener served the *global* route set instead of its
> namespace's, with no warning, log line, or validation error. `namespace` is an
> isolation control, so this failed in the permissive direction: routes an
> operator believed were scoped away were reachable. Concrete binds such as
> `127.0.0.1:9000` were unaffected, which is why this survived — the documented
> admin-listener example is loopback-bound.
>
> **Check any wildcard-bound listener that carries a `namespace` before
> upgrading:** it begins enforcing isolation for the first time, so routes that
> have been served from the global set will stop being reachable there. The same
> listeners' `request-timeout-secs` and `keepalive-timeout-secs` also begin
> taking effect, having run on defaults until now.

### Fixed
- **Listener `namespace` is enforced on wildcard binds.** Namespace route
  matchers were keyed by the *configured* bind address and looked up by the
  accepted connection's local address, which Pingora takes from `getsockname()`.
  A connection accepted on `0.0.0.0:443` reports the concrete interface it
  landed on — `203.0.113.5:443` — and never `0.0.0.0:443`, so the lookup could
  not hit and the request fell through to the global matcher. Both call sites
  now resolve on parsed socket addresses: exact binds by equality, wildcard
  binds by port with the address families that bind can actually accept, and
  IPv4-mapped addresses canonicalised so a dual-stack listener resolves both
  families alike. Concrete binds take precedence over wildcard binds on the same
  port. (#396, #398)
- **Per-listener `request-timeout-secs` and `keepalive-timeout-secs` apply on
  wildcard binds.** The same comparison, in `request_filter`, meant a config
  setting either on a `0.0.0.0` listener validated cleanly and ran on the
  defaults. (#396, #398)

### Added
- **Certificate reloads report what changed.** A reload logged counts and a bare
  success line, which cannot answer whether anything actually changed: a renewal
  covers the same hostnames as the certificate it replaces, so every count stays
  identical. Reloads now log `added`, `removed` and `replaced` hostnames at
  `info`, where `replaced` names a hostname whose certificate changed and
  carries the SHA-256 fingerprints on both sides — the same digest
  `openssl x509 -fingerprint -sha256` prints, so it can be matched against a
  file on disk. A rescan that changed nothing says so explicitly. The default
  certificate participates as `<default>`, since a silent rotation of it was
  equally invisible. Completes the diff from the #117 checklist, which shipped
  without it. (#399, #400)

---

## [26.08_5] - 2026-08-24

**Crate version:** 0.6.28

> **If you configured `mcp` or `a2a` in 26.08_4, it did nothing.** The blocks
> parsed, validated, and rejected unknown keys — and no request was ever checked
> against them. A route declaring `tools { allow "get_weather" }` permitted every
> tool there is. That is fixed here, which means these routes begin enforcing
> policy for the first time: **check your allow and deny lists say what you
> intend before upgrading.**
>
> Also breaking: `buffer-requests` and `buffer-responses` are removed. Neither
> ever had any effect, so no behaviour changes, but a config setting them will
> now be reported by `zentinel lint` as a key nothing reads.

### Fixed
- **MCP and A2A route policy is enforced.** `RouteConfig::mcp` and
  `RouteConfig::a2a` were read by nothing: the module had no call site anywhere
  in the request path. Policy now runs in `request_body_filter`, resolved from
  the JSON-RPC envelope, with the body accumulated across chunks and judged once
  at end of stream — never on a partial envelope, and before anything reaches an
  upstream. Denials return 403 with an operator-readable reason; allowed
  requests record the method and tool resolved *from the body*, so metrics
  describe what the upstream will execute rather than what a header claimed.
  Accumulation stops at 1 MiB, past which `on-uninspectable-body` decides rather
  than a truncated prefix being judged as the whole request. (#392)
- **`cargo install zentinel-proxy` works again.** `cargo publish` strips git
  sources, so the published crate resolved `pingora-core` from crates.io —
  upstream, without `TlsSettings::with_server_config` — and failed to compile
  after roughly ten minutes. Broken in 0.6.26 and 0.6.27. The fork's five
  affected crates are now published as `zentinel-pingora`,
  `zentinel-pingora-core`, `-proxy`, `-cache` and `-load-balancing`, and are
  depended on by version. No git or path dependencies remain. (#357, #391)
- **`workers` in two shipped configs was read by nothing** — the parser reads
  `worker-threads`, so both ran on the default worker count while the file said
  4 and 1. (#386)
- **`circuit-breaker` inside `route` blocks did nothing.** Circuit breakers are
  configured per upstream and per agent; `RouteConfig` has no such field. Eight
  occurrences across five shipped configs, including `config/zentinel.kdl`, are
  removed. The simulator and `zentinel-inspect` made the same assumption and are
  corrected to report breakers against upstreams. (#386, #387, #390)
- **`crates/sim` compiles again**, and `zentinel-inspect` and
  `playground-wasm` resolve their dependencies. All three were broken and
  invisible, because crates in the workspace `exclude` list are built by no CI
  job. (#387, #389, #390)

### Added
- **Unknown-key checking covers `route`, `system` and `server`.** A misspelled
  key inside those blocks was accepted and discarded; `zentinel lint` now names
  it and suggests the intended spelling. (#365, #386)
- **CI builds the excluded crates.** A new `Excluded Crates` job covers all four
  crates outside the workspace, including formatting, which the workspace-wide
  `cargo fmt --all` cannot reach. (#387, #389, #390)

### Changed
- **BREAKING — `buffer-requests` and `buffer-responses` removed** from
  `RoutePolicies`. No KDL key set them and nothing in the proxy read them, so
  they could never be anything but `false`. Thirteen sites across five shipped
  configs and a test fixture set them anyway; `ai-guardrails.kdl` annotated them
  "Required for request inspection", which was not true. No behaviour changes.
  (#366, #388)
- Dependency maintenance: wasmtime group 47 → 48, `jsonschema` 0.50, rust-minor
  batch. (#381, #382, #383)

---

## [26.08_4] - 2026-08-23

**Crate version:** 0.6.27

> **Read this before deploying.** A number of settings in this release were
> previously parsed and then discarded, and now take effect. Nothing about your
> configuration files changes — but configurations you have been running will
> start behaving the way they read, which for some deployments is a change in
> behaviour even though nothing was edited.
>
> Affected: every `upstream.timeouts` setting, `connection-pool.idle-timeout-secs`
> and `max-lifetime-secs`, route `policies` (including `failure-mode`,
> `timeout-secs` and `rate-limit`), the distributed rate-limit fallback and TTL
> settings, and WAF rule exclusions. Separately, `retry-policy.max-attempts`
> changes meaning, host matching becomes case-insensitive, and two
> configurations that previously started with a warning now refuse to start:
> `client-auth` without a `ca-file`, and a listener with `protocol "h3"`.
>
> Each is detailed below with what it did before.

### Added
- **Native MCP and A2A awareness.** Routes can carry an `mcp` or `a2a` block
  and the proxy inspects the JSON-RPC envelope: per-method and per-tool
  allow/deny lists, resolved against the request body.

  The reason this is in the proxy rather than an agent is MCP's Streamable HTTP
  transport, which mirrors `method` and the tool name into `Mcp-Method` and
  `Mcp-Name` headers so intermediaries can route without parsing bodies. Taken
  at face value that is a bypass: send `Mcp-Name: read_file` with a body calling
  `delete_everything` and any allowlist keyed on the header waves it through.
  Zentinel resolves policy from the body and treats a header that disagrees as
  hostile. `Mcp-Param-*` headers, which mirror individual tool arguments, are
  checked the same way.

  Requests claiming a protocol revision older than `2026-07-28` are refused by
  default, because those revisions never required headers to match the body — so
  without that check an attacker opts out of validation by claiming an old
  version. Configurable via `require-validated-version`.

  A2A carries no mirrored headers, so its policy resolves from the body
  directly. Unknown methods are forwarded by default so the proxy does not block
  agent upgrades.

  Verified against the MCP draft revision `2026-07-28` and A2A v1.0. (#377)
- **`zentinel lint` reports config keys that no parser reads.** A misspelled key
  in a nested KDL block was accepted and discarded — no error, no warning, no
  effect — so `failure_mode` with an underscore, or `ratelimit` without a
  hyphen, silently disabled a policy while the config file said otherwise. The
  lint now names the key, says it is being ignored, and suggests the intended
  spelling. It checks blocks whose key set is fixed (`connection-pool`,
  `timeouts`, `policies`); blocks that legitimately hold arbitrary keys, like a
  JSON schema's properties, are left alone. A test asserts every shipped config
  passes, so an under-listed key set fails the build rather than warning
  operators about valid configuration. (#365)
- **Certificate folders.** An `sni-certs` block points at a directory, and every
  certificate/key pair found there is registered with the hostnames from its own
  CN and SANs — no config edit to add or remove one. `reload-mode` selects `off`
  (SIGHUP only), `interval`, or `watch`; a watcher that cannot be established
  falls back to the interval and logs why rather than leaving the folder
  silently unwatched. Overlapping hostnames are an error by default, since which
  certificate wins would otherwise depend on directory order;
  `allow-sni-overlaps` accepts them and resolves by sorted path. New metrics:
  `zentinel_tls_certificates_loaded`, `zentinel_tls_reload_total{result}`,
  `zentinel_tls_folder_entries_skipped_total{reason}`. (#117)
- **`retry-policy` gains `retryable-status-codes`, `backoff`, `max-backoff`,
  `per-attempt-timeout` and `retry-non-idempotent`.** Nothing is retried on a
  status code unless configured, and `POST` is not replayed without opting in —
  the proxy cannot tell whether an origin already performed a side effect. When
  the budget runs out the client receives the upstream's own response, not a
  gateway error. (#279)
- **`zentinel lint` checks resource bounds.** Warns about a `max-connections` of
  0, an unreachable `max-idle`, an agent with `max-concurrent-calls` 0, a route
  that buffers bodies with no `max-body-size`, and limits generous enough to be
  indistinguishable from unbounded. (#128)

### Changed
- **BREAKING (behaviour) — `retry-policy.max-attempts` now bounds request
  retries.** It previously bounded upstream *peer-selection* attempts: retrying
  the choice of backend from the pool, which fails only when no pool member is
  healthy. A route configured for request resilience was getting extra tries at
  an operation that rarely fails. Peer selection now has its own small fixed
  count. Re-check any route relying on the old meaning. (#279)
- **CI runs tests with `--all-features`.** Optional features were compiled by
  the clippy job and executed by no job at all, which is how two `binary-uds`
  faults (#359, #360) reached main. The documentation job passes it too, so docs
  on feature-gated items are rendered rather than skipped. (#360)
- **Host matching is case-insensitive**, per RFC 3986 §3.2.2. This previously
  failed in both directions: a request for `EXAMPLE.COM` missed a route for
  `example.com`, and a route written `host "Example.com"` matched nothing at
  all — silently, permanently. Routes with mixed-case hosts that appeared to do
  nothing will now start matching. (#113)

### Fixed
- **`client-auth` without `ca-file` is now rejected instead of silently serving
  ordinary TLS.** Client certificates cannot be verified without a CA to verify
  them against, and the proxy logged a warning and carried on with client
  authentication disabled. An operator could configure mutual TLS, pass
  `zentinel test` and `zentinel validate`, start the proxy, and be accepting
  unauthenticated clients — with one startup warning as the only signal. For
  internal traffic where mTLS is often the only authentication, that is the
  whole control. **A config with `client-auth` and no `ca-file` will now fail
  to start**; it was never getting mutual TLS, so the failure reveals a
  misconfiguration rather than creating one.
- **`ReverseConnectionConfig::require_auth` now authenticates.** It checked that
  a registering agent sent *a* token, never that the token was correct, so any
  non-empty string authenticated. Tokens are now compared in constant time
  against a configured `auth_tokens` set, and a listener configured to require
  authentication with no tokens to check against refuses to bind rather than
  accepting everyone. The reverse-connection socket is also created `0600`;
  previously it took whatever the umask gave, commonly leaving it
  world-connectable. Not reachable from any Zentinel configuration — nothing
  instantiates this listener — but `zentinel-agent-protocol` is published, so
  anyone building on it inherited the flaw. (#374)
- **The WebSocket example enables WebSocket.** It wrote `websocket { enabled
  #true … }` as a block, while a route reads `websocket` as a scalar boolean —
  so every route in the example demonstrating WebSocket proxying parsed to
  `websocket = false` and proxied none. The example now uses `websocket #true`
  and `websocket-inspection #true`, and the keepalive, message-size and
  per-IP-connection settings it carried are kept as comments, since none of
  them exist in the schema. Its header no longer advertises them. (#369)
- **`zentinel lint` no longer claims a check it cannot perform.** The
  "buffers bodies but sets no max-body-size" rule could never fire —
  `buffer-requests` and `buffer-responses` have no KDL key and are read by
  nothing, so they are always false for any config a person can write. The
  rule is removed rather than left reporting coverage that does not exist; a
  test now guards that those fields are still unreachable, so it fails if
  #366 wires them up. (#366)
- **Distributed rate-limit fallback and TTL are read.** The backend parser
  looked for `redis-fallback`, `memcached-fallback` and `memcached-ttl` while
  every config writes `redis-fallback-local`, `memcached-fallback-local` and
  `memcached-ttl-secs`. The defaults matched what the examples asked for, so
  the mismatch was invisible until a value differed — and the value that
  mattered was `#false`. An operator disabling local fallback (so a Redis
  outage does not silently degrade one global limit into one limit per proxy
  instance) was ignored, and got local fallback anyway. (#365)
- **WAF rule exclusions are read.** Exclusions were looked for as direct
  children of `ruleset`, but configs group them in an `exclusions { }` block,
  so every exclusion was discarded — including all of `config/zentinel.kdl`'s.
  Rules an operator had excluded because they false-positive on their
  application kept firing, with the exclusion plainly visible in the file. The
  two-argument scope form (`scope "path" "/api/v1/upload"`), which the shipped
  config uses, is now accepted alongside `scope "path=/api/v1/upload"`. (#365)
- **Route `policies` are read.** Six of the nine fields on `RoutePolicies` were
  never populated: the parser set header rewriting and caching and left the rest
  behind a `..Default::default()`. `timeout-secs`, `max-body-size`,
  `failure-mode` and `rate-limit` are now parsed.

  **`failure-mode` is the one to check before upgrading.** The proxy reads it to
  decide whether to block a request when an agent fails, and it was pinned to
  `closed` regardless of configuration. A route written `failure-mode "open"`
  ran fail-closed, so an agent crash blocked that route's traffic rather than
  letting it through. Those routes will now fail open, as their config asked.
  Routes that say nothing are unaffected — the default is still `closed`, and a
  route only becomes fail-open by naming it. An unrecognised value is now an
  error rather than a silent fall back to `closed`.

  Per-route `timeout-secs` and `rate-limit` also take effect for the first time,
  so routes carrying them will start enforcing limits they previously declared
  but did not apply. `buffer-requests` and `buffer-responses` are deliberately
  still not parsed — nothing reads them (#366). (#368)
- **Upstream timeouts are read.** `timeouts` accepted `connect`, `request`,
  `read` and `write`, while every shipped config and the documentation write
  `connect-secs`, `request-secs`, `read-secs` and `write-secs`. Every timeout in
  every shipped config was therefore discarded in favour of its default. The
  worst case was an upstream asking for `request-secs 300` — the inference
  examples do — and being cut off at the 60s default, a fifth of what it asked
  for; `connect-secs 2` likewise waited 10s. **Timeouts will now take the values
  your config specifies**, which for existing deployments means both shorter
  connect timeouts and longer request timeouts than they have been running with.
  The unsuffixed names remain accepted as aliases. (#365)
- **`connection-pool.idle-timeout-secs` and `max-lifetime-secs` are read.** The
  parser looked for `idle-timeout` and `max-lifetime` — names that appear in no
  config anywhere, including this repo's own. The documented `-secs` spellings,
  used by `config/zentinel.kdl` and four shipped examples, were discarded. The
  visible effect was that `max-lifetime-secs 300` produced *no* lifetime cap, so
  pooled connections were never retired by age; `idle-timeout-secs` appeared to
  work only because 60 is also the default. **Deployments using the shipped
  config or those examples will now cap connection lifetime at 300s where they
  previously had none.** The bare names remain accepted as aliases. Found via
  #365. (#365)
- **Route cache poisoning across query parameters.** The cache key was built
  from method, host, path and headers, and `path` carries no query string — so
  `/api?version=v2` and `/api?version=v1` shared an entry and the second request
  was routed to the first's upstream. A route selected by query parameter could
  be reached by any request to the same path once an entry was primed. (#355)
- **A trailing dot no longer bypasses a host route.** `admin.example.com.` names
  the same host as `admin.example.com` but did not match it, so a restrictive
  host route could be stepped around by appending a dot and falling through to a
  permissive catch-all. (#113)
- **IPv6 hosts are no longer mangled when stripping a port.** The port was
  removed with `split(':').next()`, which reduces `[::1]:8080` to `[`. (#113)
- **`binary-uds` no longer hangs every agent call.** The UDS server reads only
  the correlation id out of an event payload; `rmp_serde::to_vec` encodes structs
  positionally, so that partial read failed and the server answered with an empty
  correlation id. The proxy, which matches responses by correlation id, waited
  out its timeout on every request. Structs are now encoded as maps. (#359)
- **`binary-uds` no longer hangs six of the seven agent event types.** The
  client added `correlation_id` beside each event with `#[serde(flatten)]`, but
  every event except `RequestHeadersEvent` already carries one — so the key went
  out twice. JSON hid it, because that path mutates a `serde_json::Value` and the
  second insert overwrites the first; a MessagePack map keeps both entries and
  the server rejected the payload as a duplicate field. The server's fallback for
  recovering a correlation id from an undecodable payload was derived too, and
  failed on the same duplicate, so the reply carried an empty id and the caller
  waited out its timeout. Request bodies, response headers, response bodies,
  request completion, WebSocket frames and guardrail inspection were all affected;
  `RequestHeadersEvent` escaped only because it nests its id under `metadata`.
  (#360)

## [26.08_3] - 2026-08-22

**Crate version:** 0.6.26

> Closes the gap 26.08_2 warned about. If you configured SNI certificates,
> `client-auth`, `min-version`/`max-version`, `cipher-suite` or
> `session-resumption` and saw the startup warnings, those settings now take
> effect. **Re-check that your configuration says what you intend before
> upgrading** — a listener that previously ignored `client-auth true` will now
> require and verify client certificates.

### Fixed
- **Per-SNI certificates are served.** A client is now sent the certificate
  matching the SNI hostname it requested, with wildcard matching and fallback to
  the default certificate. Previously every client received the primary
  certificate regardless of the name requested. (#303)
- **`client-auth` (mTLS) is enforced.** The listener requests and verifies client
  certificates against `ca-file`. Previously it did neither, so a listener
  configured for mTLS accepted unauthenticated connections. (#303)
- **`min-version`, `max-version`, `cipher-suite` and `session-resumption` are
  applied.** The listener previously used Pingora's built-in intermediate profile
  (TLS 1.2+, default cipher suites) and ignored all four. (#303)
- **Certificates reload on SIGHUP.** The resolver installed in the TLS
  configuration is now the same object the certificate reloader refreshes, so a
  renewed certificate is picked up without a restart. ACME renewals previously
  reached disk but not the listener. (#303)

### Changed
- The startup warnings added in 26.08_2 for unapplied TLS settings are removed:
  there is nothing left for them to warn about. (#303)

### Internal
- The pinned Pingora fork gains `TlsSettings::with_server_config`, which accepts a
  caller-built `rustls::ServerConfig`. `TlsSettings::build()` previously
  constructed its own and finished with `with_single_cert`, so no per-SNI
  resolver, client-certificate verifier, or version/cipher selection could reach
  the listener. (zentinelproxy/pingora#6)
- `crates/proxy/tests/tls_handshake_test.rs` runs real TLS handshakes over
  loopback and asserts on what the client observed. The existing SNI tests all
  call the resolver directly, so none of them could have caught #303 — the defect
  was that the resolver was never reached. (#350)

## [26.08_2] - 2026-08-22

**Crate version:** 0.6.25

> **Contains a breaking configuration change** (listener TLS schema, below).
> Released as a SemVer patch rather than a minor bump, so pinning `0.6` will
> pick it up: check your listener `tls` blocks before upgrading. Configs using
> `additional-certs` or `cipher-suites` will fail to load.

### Changed
- **BREAKING — listener TLS config schema.** SNI certificates now use repeated
  `sni { ... }` blocks instead of `additional-certs { cert ... }`, and cipher suites
  use repeated `cipher-suite "NAME"` nodes instead of a `cipher-suites { ... }` list.
  Unknown nodes inside `tls` and `sni` blocks are now **rejected at parse time**
  (previously silently ignored) with descriptive errors and legacy-syntax hints, so
  a config can no longer imply TLS behavior the proxy never applies. (#311)
- Route match conditions with a missing or non-string value are now a hard error
  rather than being silently skipped. A route that drops a match condition matches
  more traffic than its author intended. (#344)
- `shadow` percentages are validated instead of silently coerced. (#344)

### Added
- Loud startup warnings when TLS hardening settings — per-SNI certificate serving,
  client-auth/mTLS, min/max TLS version, cipher suites, and session resumption — are
  configured but not yet applied by the listener (issue #303); the listener uses
  Pingora's built-in intermediate profile and serves the primary certificate to all
  clients until #303 lands. Unenforced mTLS emits a `SECURITY:` warning. (#311)
- Actionable errors for route match conditions: the route, the condition and a
  concrete example are named, and unknown condition names get a "did you mean"
  suggestion from an edit-distance match. (#344)
- `crates/config/tests/shipped_examples.rs` loads and validates every shipped
  example plus the multi-file tree, so the examples cannot drift again. (#345)

### Fixed
- **ACME DNS-01 is now idempotent.** `create_txt_record` behaves as an *ensure*
  operation across Cloudflare, Hetzner and webhook providers, so a stale
  `_acme-challenge` TXT from a failed run no longer breaks issuance on restart.
  Duplicate detection requires both the status code and the provider's message,
  and only exact value matches are reused — the previous heuristic could select an
  unrelated record and delete it during cleanup. (#343)
- **DNS-01 propagation is visible.** Empty `propagation.nameservers` now falls back
  to public resolvers instead of failing every lookup silently at `TRACE`. (#343)
- **Transient ACME failures no longer abort startup.** Account, order and
  finalization errors retry with bounded backoff, and retryability is decided by
  matching error variants rather than message substrings, so a propagation timeout
  is no longer misclassified as transient. (#346)
- **Keep-ready deferral is scoped to renewals.** A transient failure during *first*
  issuance now fails fast rather than leaving the HTTPS listener silently absent —
  a skipped listener could never be re-added, since hot-reload only swaps
  certificates on live listeners. (#346)
- All 22 shipped example configs load and validate again; nine did not. Fixes
  property-style `address=`, `server` in place of `target`, bare booleans, and
  `retry-policy` keys that were never implemented. `config/example-multi-file/`
  is rebuilt as a working demonstration of the `include` mechanism. (#345)

### Security
- Bump `wasmtime-wasi` 47.0.2 → 47.0.3, carrying upstream fixes including
  GHSA-hgjw-h833-99q9 (stores mixing type indices between engines). (#338)

### Migration

Update listener `tls` blocks to the new schema:

```kdl
// before                                  // after
additional-certs {                         sni {
    cert hostnames=["a.com"] {                 hostnames "a.com"
        cert-file "a.crt"                      cert-file "a.crt"
        key-file  "a.key"                      key-file  "a.key"
    }                                      }
}

cipher-suites {                            cipher-suite "TLS_AES_128_GCM_SHA256"
    - "TLS_AES_128_GCM_SHA256"             cipher-suite "TLS_AES_256_GCM_SHA384"
    - "TLS_AES_256_GCM_SHA384"
}
```

`retry-policy` accepts only `max-attempts`; `timeout-ms`, `backoff-base-ms`,
`backoff-max-ms` and `retryable-status-codes` are rejected at parse time and
must be removed. The behaviour they describe is tracked in #279.

---

## [26.08_1] - 2026-08-08

**Crate version:** 0.6.24

Dependency-only release. No proxy behavior, configuration schema, or agent
protocol changes.

### Security
- Bump `rustls` 0.23.42 → 0.23.43, part of the rust-minor group. Upstream
  hardens session-ticket age arithmetic and the PSK binder suffix calculation
  (`checked_sub` in `Rfc5077Ticketer::decrypt`), and tightens QUIC cipher-suite
  and TLS-version checks. No CVE assigned and no Zentinel-specific exposure
  identified; taken as defense in depth for the TLS listener path. (#326)

### Changed
- Bump the rust-minor group (4 updates): `rustls` 0.23.42 → 0.23.43,
  `http` 1.4.2 → 1.5.0, `redis` 1.4.1 → 1.5.0, and
  `toml` 1.1.3+spec-1.1.0 → 1.1.4+spec-1.1.0. (#326)
- Bump `pem` 3.0.6 → 4.0.0. (#327)
- Bump `jsonschema` 0.48.1 → 0.49.5. (#328)
- Bump `base64` 0.22.1 → 0.23.1. (#329)
- Bump `validator` 0.20.0 → 0.21.0. (#330)
- Bump `async-memcached` 0.6.0 → 0.7.0. (#332)

### Documentation
- Correct the documented release process to match the Release workflow's
  actual tag+1 versioning behavior. (#325)

---

## [26.07_4] - 2026-07-30

**Crate version:** 0.6.23

### Changed
- Bump the `wasmtime` group (`wasmtime`, `wasmtime-wasi`) 46.0 → 47.0. (#319)
- Bump `quinn-proto` 0.11.14 → 0.11.16. (#321)
- Bump `maxminddb` 0.29 → 0.30. (#317)
- Bump the rust-minor group (17 updates), including `tokio` 1.53.1, `hyper` 1.11.0,
  `serde` 1.0.229, `libc` 0.2.189, and `clap` 4.6.4. (#322)
- CI: bump `actions/setup-go` 6 → 7. (#315)
- CI: bump `google.golang.org/grpc` in `/conformance`. (#318)

---

## [26.07_3] - 2026-07-18

**Crate version:** 0.6.22

### Security
- Bump `serde_with` 3.18.0 → 3.21.0 — fixes GHSA-7gcf-g7xr-8hxj, a serialization
  panic (DoS) in `KeyValueMap`. Zentinel's exposure was low (transitive via
  `ip2location`, no `KeyValueMap` usage), resolved regardless. (#307)

### Changed
- Bump `tokio-tungstenite` 0.29.0 → 0.30.0. (#306)
- Bump `jsonschema` 0.46.10 → 0.48.1. (#305)
- Bump the rust-minor group (`bytes` 1.12.1, `uuid`, `regex`, `sysinfo` 0.39.6). (#309)
- Bump the rust-minor group (`tokio` 1.53, `rustls` 0.23.42, `uuid` 1.24,
  `regex` 1.13.1, `http-body-util`, `toml`, `clap`, `redis` 1.4.1,
  `xxhash-rust`). (#310)

---

## [26.07_2] - 2026-07-06

**Crate version:** 0.6.21

### Changed
- Bump `quick-xml` 0.40 → 0.41. (#300)
- Bump the rust-minor group (`html-escape`, `jsonschema`, `rand`, `xxhash-rust`). (#299)
- Bump `cmov` 0.5.3 → 0.5.4. (#298)
- CI: bump `golang.org/x/net` 0.52 → 0.55 in `/conformance`. (#297)

---

## [26.07_1] - 2026-07-01

**Crate version:** 0.6.20

### Changed
- Bump `maxminddb` 0.28 → 0.29. (#293)
- Bump the `wasmtime` group (`wasmtime`, `wasmtime-wasi`) 45.0 → 46.0. (#292)
- Bump the rust-minor group (12 updates). (#291)
- CI: bump `actions/cache` 5 → 6. (#290)

---

## [26.06_3] - 2026-06-23

**Crate version:** 0.6.18

### Added
- **Merge duplicate top-level blocks across included KDL files.** `listeners`,
  `routes`, `upstreams`, `filters`, and `agents` blocks now merge across
  `include`d files instead of the last file silently winning; duplicate IDs are
  rejected at parse time. Singleton blocks (`system`/`server`/`waf`) keep
  last-wins semantics but now warn on duplicates. (#277)

### Fixed
- **Upstream circuit breaker now recovers from the open state.** A breaker that
  tripped open could remain open instead of transitioning to half-open and
  recovering once the backend healed. (#282)
- Guard active request/connection counters against underflow. (#278)

### Changed
- Bump `tiktoken-rs` 0.11 → 0.12. (#269)
- Bump the rust-minor group (4 updates). (#284)
- CI: bump `actions/checkout` 6 → 7. (#283)

---

## [26.06_2] - 2026-06-16

**Crate version:** 0.6.17

### Added
- **Enforce agent request/response body limits and bound per-key limiter state.** Agent body inspection now enforces the configured `max-request-body-bytes` / `max-response-body-bytes`, and per-key rate-limiter state is bounded so it can no longer grow without limit — closing latent unbounded-growth paths and bringing runtime behavior in line with the Manifesto's "bounded by design" principle. (#273)
- **Route-level `retry-policy` parsing.** The `retry-policy` block inside a `route` is now parsed instead of being silently dropped by the KDL parser. `max-attempts` is honored (it bounds upstream peer-selection attempts); `timeout-ms`, `backoff-base-ms`, `backoff-max-ms`, and `retryable-status-codes` are parsed but not yet applied at runtime (each logs "parsed, but not implemented"). Resolves the docs↔parser mismatch in #262; the remaining retry behavior is tracked in #279. (#267)

### Fixed
- **Bound hidden unbounded state and run pool maintenance.** Fixes several latent bugs surfaced during the hardening audit: the agent-pool maintenance loop was never spawned, per-request correlation affinity could leak, and `max_series` was not enforced. Runtime behavior now matches the documented bounds. (#274)

### Security
- **Bump Pingora 0.8.0 → 0.8.1** ([cloudflare/pingora release](https://github.com/cloudflare/pingora/releases/tag/0.8.1)). Brings in two security-relevant changes: bounded default HTTP/2 server limits to mitigate memory exhaustion, and the upstream dev-dep bumps that resolve `RUSTSEC-2026-0098` / `RUSTSEC-2026-0099` (`rustls-webpki`). Fork rev bumped to `b8d0c00` via [zentinelproxy/pingora#4](https://github.com/zentinelproxy/pingora/pull/4). (#270)

### Changed
- **Bump rust-minor group (9 updates).** (#276)
- **Bump `alpine` Docker base 3.23 → 3.24.** (#275)

---

## [26.06_1] - 2026-06-07

**Crate version:** 0.6.16

### Added
- **Standalone Prometheus metrics server.** When `observability.metrics.enabled` is set, the proxy binds a dedicated HTTP listener on `observability.metrics.address` (default `0.0.0.0:9090`) and serves the Prometheus exposition format at `observability.metrics.path` (default `/metrics`), logging a `Metrics server listening` line at startup. Previously `address` was parsed but never consumed, so nothing bound the port — a silent failure that violated the "fail loudly" principle. (#256)
- **Per-listener route sets.** A listener may now serve a distinct set of routes via a `namespace "<id>"` field. Requests arriving on that listener are matched **only** against the named namespace's routes — no fallback to the global set — so you can expose, e.g., an internal admin/metrics surface on a separate port. Listeners without a `namespace` field serve the global `routes` exactly as before. Modeled on Envoy's listener→route-configuration binding; the referenced namespace must exist or validation fails. (#258)

### Fixed
- **Default Docker image starts cleanly as a non-root user.** The distroless `proxy` and `proxy-prebuilt` images now ship `/var/log/zentinel` and `/var/lib/zentinel` owned by uid/gid 65532, and the bundled container config logs to stdout/stderr rather than a file. Previously the default config failed to initialize file logging under `/var/log/zentinel` (not writable by the non-root user), and a `tmpfs` mount did not resolve it. (#255)
- **Upstream `target` syntax is now identical across single-file and multi-file configs.** The two KDL parsers previously accepted *disjoint* target syntaxes — the single-file parser only took the `target "host:port"` shorthand while the multi-file parser only took the `targets { target { address … } }` block form — so a config copied between layouts (or from the docs) could fail with "requires at least one target". A single shared parser now accepts the shorthand, block form, property form, the `targets { … }` wrapper, and the top-level `address` shorthand in both. This was the root cause behind #254. (#254)

### Changed
- **Bump `tikv-jemallocator` 0.6.1 → 0.7.0.** (#265)
- **Bump rust-minor group (10 updates).** (#264)
- **Bump `busybox` Docker base 1.37 → 1.38.** (#263)
- **Bump `openssl` 0.10.79 → 0.10.80.** (#252)
- **Bump rust-minor group (5 updates).** (#251)
- **Bump `wasmtime` group.** (#250)
- **Bump `quick-xml` 0.39.4 → 0.40.1.** (#249)

### Chores
- Delete defunct `docs.yml` mdbook workflow. (#253)

---

## [26.05_5] - 2026-05-25

**Crate version:** — no crate was published for this release.

Tagged and released on GitHub (binaries and signatures were produced), but the
crates.io publish produced nothing: the tag sat at workspace version `0.6.14`,
the same version 26.05_4 was tagged at, so the Release workflow's `tag + 1`
computation resolved to `0.6.15` — already published by 26.05_4.

The five dependency/CI changes it carried (#249, #250, #251, #252, #253) are
documented under [26.06_1](#26061---2026-06-07), the next release that actually
published a crate.

---

## [26.05_4] - 2026-05-12

**Crate version:** 0.6.15

### Changed
- **Bump `opentelemetry`, `opentelemetry_sdk`, `opentelemetry-otlp` 0.31 → 0.32** as a coordinated stack. Bumping individually leaves the workspace with two versions of `opentelemetry` in the dependency graph, breaking trait resolution at the proxy boundary. (#244, supersedes #238 #239 #241)
- **Bump `opentelemetry-semantic-conventions` 0.31 → 0.32.** (#240)
- **Bump `sysinfo` 0.38.4 → 0.39.1.** Requires `rustc >= 1.95`, paired with the toolchain bump below. (#246, supersedes #242)
- **Bump Rust toolchain 1.94.1 → 1.95.0** in `rust-toolchain.toml` and the workspace `rust-version`. Fixes three new `collapsible_match` lints surfaced by Clippy 1.95 in `crates/config/src/filters.rs` and `crates/proxy/src/proxy/filters.rs`. (#246)
- **Bump `openssl` 0.10.78 → 0.10.79.** (#236)
- **Bump rust-minor group.** Two batches of patch/minor bumps from the `rust-minor` Dependabot group. (#237, #245)

---

## [26.05_3] - 2026-05-05

**Crate version:** — this release was never tagged; its changes first shipped in 26.05_4 (`0.6.15`).

### Fixed
- **Embedded `DEFAULT_CONFIG_KDL` no longer emits a deprecation warning on first run.** The fallback configuration baked into the binary still declared a `server { ... }` block, which the parser accepts but warns against. Switched to `system { ... }` so fresh Docker containers and binaries with no external config file start cleanly. Resolves #231. (#232)
- **ACME DNS propagation checker** adapted to the `hickory-resolver` 0.26 API, restoring DNS-01 challenge verification after the upstream major bump. (#229)

### Changed
- **Bump `hickory-resolver` 0.25.2 → 0.26.1.** (#228)
- **Bundled KDL configurations use `system` block.** Sweeps the deprecated `server { ... }` keyword in `deploy/zentinel.starter.kdl` (the installer drop-in at `/etc/zentinel/zentinel.kdl`), the eight `config/examples/*.kdl` files, and `config/example-multi-file/README.md` so users copying or following these examples no longer hit the deprecation warning. Pure keyword rename — fields inside the block are unchanged and the parser still accepts both. Resolves #233. (#234)

### Docs
- **README request-flow diagram** added between the Status and Quick Start sections to illustrate how a request traverses the proxy. (#230)

---

## [26.05_2] - 2026-05-03

**Crate version:** 0.6.13

### Added
- **Systemd service bootstrap in the install script.** `curl -fsSL https://get.zentinelproxy.io | sh` now installs `/etc/systemd/system/zentinel.service`, a sysusers snippet at `/usr/lib/sysusers.d/zentinel.conf`, and a starter config at `/etc/zentinel/zentinel.kdl` on Linux hosts running systemd. Service enable and start are opt-in via `--enable-service` (or `ZENTINEL_ENABLE_SERVICE=1`). Resolves discussion #218. (#224)
- **`deploy/zentinel.starter.kdl`** — annotated starter configuration dropped at `/etc/zentinel/zentinel.kdl`. An existing file is preserved on re-install. (#224)
- **`deploy/sysusers.d/zentinel.conf`** — declarative system user, applied via `systemd-sysusers` with a `useradd` fallback. (#224)
- **`crates/proxy/docs/deployment.md`** — systemd deployment reference (file layout, lifecycle, capabilities, sandboxing). (#224)

### Changed
- **`deploy/zentinel.service`** now passes `--config /etc/zentinel/zentinel.kdl` explicitly and grants `AmbientCapabilities=CAP_NET_BIND_SERVICE` so listeners can bind ports below 1024 without root. (#224)
- **Canonical config path renamed `config.kdl` → `zentinel.kdl`.** Aligns the unit file, Dockerfile, `docker-compose.yml`, and `deploy/deploy.sh` with the path already documented in the README. Helm chart still uses `config.kdl` internally; tracked as a follow-up. (#224)

---

## [26.05_1] - 2026-05-01

**Crate version:** 0.6.12

### Added
- **Per-SNI ACME certificates for multi-tenant TLS.** SNI blocks can now carry their own `acme` configuration, enabling independent certificate lifecycles per tenant on the same listener. Each ACME block gets its own `RenewalScheduler` and `AcmeClient` ("Option B" architecture), so a stuck issuance on one domain (e.g. waiting on DNS propagation) does not block renewals for others. Includes global domain-uniqueness validation across all ACME blocks (case-insensitive, preventing physical storage path collisions) and implicit hostname derivation from `acme.domains` when explicit `hostnames` are omitted. (#213)
- **Cold-start observability for ACME-managed SNI.** When an ACME-managed SNI certificate is missing at startup (the cold-start case), Zentinel logs a structured warning carrying `listener_id`, `sni_index`, and `primary_domain`, and increments a new `tls_metrics::record_sni_cert_skip` counter so operators can detect tenants stuck in shadowed state. The certificate is loaded later via hot-reload once issued. (#213)

### Changed
- **Bump `maxminddb` 0.27.3 → 0.28.1.** (#209)
- **Bump `jsonschema` 0.46.2 → 0.46.3.** Fixes memory not reclaimed when a `Validator` for a schema with recursive `$ref` is dropped. (#219)
- **Bump `reqwest` 0.13.2 → 0.13.3.** Fixes rustls CRL PEM parsing, hickory-dns fallback when `/etc/resolv.conf` is unreadable, HTTP/3 `STOP_SENDING` handling, IPv6 connection establishment. (#219)
- **Bump `rustls` 0.23.39 → 0.23.40.** (#219)

---

## [26.04_7] - 2026-04-28

**Crate version:** 0.6.11

### Security
- **Bump `rand` 0.9.2 → 0.9.4 in `zentinel-sim`** — closes Dependabot alert for [GHSA-cq8v-f236-94qc](https://github.com/advisories/GHSA-cq8v-f236-94qc) (rand unsoundness with custom logger using `rand::rng()`). Also re-syncs `zentinel-sim`'s stale path-dep version pins to the workspace so its lockfile is regenerable. (#214)

---

## [26.04_6] - 2026-04-25

**Crate version:** 0.6.10

### Security
- **Bump `openssl` 0.10.77 → 0.10.78** — fixes 4 high-severity vulnerabilities: buffer overflows in `Deriver::derive`, `MdCtxRef::digest_final`, AES key wrap bounds, and unchecked PSK/cookie callback lengths leaking memory to peers. (#205)
- **Bump `rand` 0.8.5 → 0.8.6** — fixes unsoundness with custom logger using `rand::rng()`. (#205)

### Changed
- **CI: bump `actions/upload-pages-artifact` from 4 to 5.** (#201)

### Docs
- **ACME configuration schema** — document `server-url`, `eab`, `key-type`, and `cloudflare` options in config schema reference. (#202)

---

## [26.04_5] - 2026-04-20

**Crate version:** 0.6.9

### Added
- **Configurable ACME certificate key type** via `key-type` config option. Supports `ecdsa-p256` (default) and `ecdsa-p384` for higher security strength. Invalid values produce a clear config parse error. (#199)

---

## [26.04_4] - 2026-04-19

**Crate version:** 0.6.8

### Added
- **Cloudflare DNS-01 provider** for ACME challenges, enabling wildcard certificate issuance via Cloudflare DNS API v4. Includes zone ID caching and full test coverage. (#197)
- **Custom ACME directory URLs** via `server-url` config option, supporting non-Let's Encrypt CAs like ZeroSSL and Step-ca. (#197)
- **External Account Binding (EAB)** support for ACME account creation, required by providers like ZeroSSL. Configured via `eab { kid "..." hmac-key "..." }` block. (#197)

### Fixed
- **SAN certificate renewal loop** where the renewal scheduler iterated all domains in a multi-domain certificate, triggering redundant renewals. Now only checks the primary domain. (#197)

### Security
- **Bump `github.com/moby/spdystream`** 0.5.0 to 0.5.1 in conformance tests, fixing a high-severity DOS on CRI vulnerability. (#196)

---

## [26.04_3] - 2026-04-16

**Crate version:** 0.6.7

### Security
- **Bump rand to fix unsoundness advisory** — Updates pingora fork to bump `rand` 0.8→0.9 across all pingora crates, and bumps direct `rand` 0.10.0→0.10.1 and transitive `rand` 0.9.2→0.9.4. Resolves Dependabot alerts #43, #44, #45 (RUSTSEC unsoundness with custom loggers). (#192)
- **Bump aes 0.8→0.9** — Migrates to cipher 0.5 (`BlockEncrypt`→`BlockCipherEncrypt`). (#193)

### Dependencies
- Bump `jsonschema` 0.45→0.46 (#193)
- Bump `tiktoken-rs` 0.9→0.11 (#193)
- Bump `actions/github-script` 8→9 (#186)
- Bump `softprops/action-gh-release` 2→3 (#185)
- Bump Rust toolchain to 1.94.1, MSRV to 1.94.1

---

## [26.04_2] - 2026-04-10

**Crate version:** 0.6.6

### Security
- **Bump wasmtime 43.0.0 → 43.0.1** — Resolves 10 Dependabot advisories including CVE-2026-34971 (critical: sandbox escape on aarch64 via miscompiled guest heap access in Cranelift), 6 medium-severity issues (OOB memory access, host panics/crashes), and 3 low-severity issues (data leakage, use-after-free). (#183)

---

## [26.04_1] - 2026-04-09

**Crate version:** 0.6.4

### Added
- **Numeric route priorities** — The `priority` directive now accepts integer weights (`priority 100`) in addition to the existing named string aliases (`priority "high"`). This matches the syntax documented across zentinelproxy.io since 25.12. Named constants: `LOW=10`, `NORMAL=50`, `HIGH=100`, `CRITICAL=1000`. Any `i32` is valid, enabling fine-grained gap-based ordering like `priority 75` (between `NORMAL` and `HIGH`). The `"critical"` string alias now works (was previously silently dropped to `Normal`). (#180)

### Fixed
- **Route matcher host extraction** — Route matching now uses `uri.host()` before falling back to the `Host` header, fixing `404 No matching route found` errors for HTTP/2 traffic and HTTP/1.1 requests with relative URIs (e.g., Matrix federation). Port stripping is handled by `HostMatcher::matches` per Gateway API semantics. (#178, fixes #173)
- **Docker image GLIBC crash** — The published `ghcr.io/zentinelproxy/zentinel:latest` image crashed on startup with `GLIBC_2.39 not found` because CI built on `ubuntu-latest` (24.04, glibc 2.39) but packaged into `distroless/cc-debian12` (bookworm, glibc 2.36). Pinned Linux build runners to `ubuntu-22.04` (glibc 2.35). Added a Docker smoke test (`docker run --rm <image> --version`) in the validation pipeline to catch future regressions before publishing. (#179, fixes #172)
- **Gateway controller startup crash** — The controller's initial `rebuild_reference_grants` call raced the Kubernetes API server's initialization, consistently receiving HTTP 429 "storage is (re)initializing" and crashing the pod. Made the initial rebuild non-fatal (log and continue); the watcher repopulates the index once the API is ready. (#182)

### Changed
- **Gateway API conformance CI restored** — The conformance workflow had been red on every PR since 2026-03-15 (when it was introduced). Six fixes across #181 and #182 restored it to a reliable 23-minute end-to-end run: kind cluster config file path, helm image name/tag split, Go 1.25, CRDs v1.4.1 with server-side apply, non-fatal controller startup, `-controller-name` flag removal, and timeout adjustments. Baseline established: 42/235 tests passing (all controller/status tests; data-plane routing is incomplete). (#181, #182)
- **Priority type refactored** — `Priority` changed from a 4-variant enum (`Low/Normal/High/Critical`) to a transparent `i32` newtype with named constants. Serialization is now integer (`"priority": 50`) instead of string (`"priority": "normal"`). The gateway KDL writer emits integer weights (was incorrectly collapsing `Critical` onto `"high"`). (#180)

### Dependencies
- Bump sha2 0.10→0.11, hmac 0.12→0.13 (digest 0.11 migration) (#175)
- Bump tokio 1.50→1.51, hyper 1.8→1.9, arc-swap 1.9.0→1.9.1, toml 1.1.0→1.1.2, insta 1.47.1→1.47.2, libc, and others (#177)
- Bump rcgen to 0.14.7 (#174)
- Bump wasmtime and wasmtime-wasi to 43.0.0 (#176)
- Bump tokio-tungstenite 0.28→0.29 (#169)
- Bump rust-minor group with 3 updates (#165)

### Chores
- Update Pingora fork URL from raskell-io to zentinelproxy (#163)
- Bump actions/deploy-pages from 4 to 5 (#164)

---

## [26.03_4] - 2026-03-18

**Crate version:** 0.6.2

### Added
- **Configurable `Cache-Status` header name** — New `status-header-name` option in the global cache config block allows operators to customize the RFC 9211 cache identifier. Defaults to `"zentinel"` for backwards compatibility.

---

## [26.02_18] - 2026-02-26

**Crate version:** 0.5.10

### Removed
- **V1 agent protocol** — All 25 external agents have migrated to v2. Removed the v1 `Agent` implementation, `AgentConnectionPool`, `UnifiedAgent` dispatch enum, and `AgentProtocolVersion` config enum (~1,600 lines deleted). All agents now use the v2 binary protocol with bidirectional streaming, connection pooling, and health reporting.

### Changed
- **`protocol-version` KDL field** — Now a deprecated no-op that emits a warning. Existing configs continue to work without modification.

---

## [26.02_16] - 2026-02-24

**Crate version:** 0.5.7

### Fixed
- **KDL config parser: missing agent event aliases** — `request_complete` and `request-complete` are now accepted as aliases for the `log` event, matching the documentation. Previously, using `request_complete` in an agent's `events` block caused a "Unknown agent event" error at startup.
- **KDL config parser: missing event types** — Added parsing support for `websocket_frame` / `websocket-frame` and `guardrail` agent events, which were defined in the `AgentEvent` enum but not wired into the KDL parser.

---

## [26.02_14] - 2026-02-24

**Crate version:** 0.5.5

### Added
- **`zentinel bundle` command** — Install, manage, and update curated agent bundles without a package manager or registry service. Subcommands: `install`, `status`, `list`, `uninstall`, `update`.
- **Static JSON API** (`api.zentinelproxy.io`) — Zola-generated metadata API serving agent versions, download URLs, and bundle manifests at `/v1/agents/` and `/v1/bundle/`.
- **API-first bundle fetch** — `bundle update` and `bundle install` now query the static API as the primary source, with TOML lock file fallback for air-gapped environments.
- **`bundle-versions.lock`** — TOML lock file embedded in the binary at compile time, pinning 22 agent versions with repository mappings and optional SHA256 checksums.
- **Bundle install features** — Platform auto-detection (linux/darwin × amd64/arm64), `--dry-run`, `--force`, `--prefix`, `--skip-verify`, `--systemd` (generates per-agent service units).
- **Three-tier fetch fallback** — `ZENTINEL_API_URL` env var → `api.zentinelproxy.io` → raw GitHub lock file, supporting self-hosted and air-gapped deployments.
- **65 bundle unit tests** — Lock file parsing, install paths, binary extraction, status checking, config generation, systemd service templates, API response conversion.

### Changed
- **Moved API to Zola site on Cloudflare Pages** — Agent registry metadata is now statically generated and served via CDN.
- **Dependency updates:**
  - Minor dependency updates across the workspace

---

## [26.02_7] - 2026-02-16

**Crate version:** 0.5.0

### Added
- **Runtime wiring for 18 config features** — Closed an entire class of silent-failure bugs where config options were parsed but not applied at runtime:
  - **5 filter types:** Headers (set/add/remove per phase), CORS (preflight 204 + response headers + origin validation), Compress (via Pingora's built-in module), Timeout (per-filter connect/upstream overrides), Log (request/response with configurable level)
  - **Route policies:** `response_headers` set/add/remove, per-route `timeout_secs` on upstream peers, per-route `cache` config (default TTL, enabled flag)
  - **Server/listener config:** `graceful_shutdown_timeout_secs`, `pid_file`, `user`, `group`, `working_directory`, per-listener `request_timeout` and `keepalive_timeout`
  - **Agent protocol:** guardrail agent calls (V1 + V2), V2 config delivery, V2 health reporting, gRPC `insecure_skip_verify` with custom rustls verifier
  - **OpenTelemetry:** span status, error recording, upstream attributes, span lifecycle
  - **TLS hardening:** `resolve_protocol_versions()`, `resolve_cipher_suites()`, full `ServerConfig` build (staged as warnings pending Pingora fork support)
  - **Observability:** `MetricsConfig.enabled`/`path`, `AccessLogFields` filtering, `LoggingConfig` level/format/file with `RUST_LOG` precedence
- **Config validation safety net** (`validate_implementation_status()`) — Hard errors for security-critical stubs (WAF mode enabled without engine), warnings for convenience features not yet fully wired.
- **20 filter wiring unit tests** — Verify each filter type actually modifies requests/responses: headers set/add/remove, CORS origin validation and response headers, compress content-type/size/encoding checks, timeout overrides, log emission smoke tests.
- **Config field coverage test** (`config_field_coverage_exhaustive_construction`) — Constructs all config structs with explicit field initialization; fails to compile when new fields are added without wiring.
- **Validation warnings snapshot test** — Locks down the exact set of unwired feature warnings; fails when warnings are added or removed without updating the expected list.

### Changed
- **Dependency updates:**
  - jsonschema 0.41.0 → 0.42.0
  - toml 0.9.11 → 1.0.1
  - 18 minor dependency updates across the workspace

### Fixed
- **CI release publish** — Made publish job idempotent to handle partial failures.
- **Config validation** — Added `weighted-round-robin` alias, fixed invalid variable substitution in docs.

---

## [26.02_4] - 2026-02-04

**Crate version:** 0.4.10

### Fixed
- **16 rustdoc warnings** — Fixed bare URLs, unclosed HTML tags, unresolved type references, and private module links across 10 files.
- **Clippy warnings** — Resolved warnings and migrated to updated dependency APIs.
- **`_build.yml` header comment** — Fixed misleading "Called by" reference.

### Changed
- **Pingora switched to fork** — All Pingora dependencies now point to `raskell-io/pingora` fork (rev `5847d5e`) which disables the prometheus protobuf default feature, removing the RUSTSEC-2024-0437 vulnerability.
- **Dependency updates:**
  - `cargo update` — 61 packages updated to latest compatible versions
  - reqwest 0.12 → 0.13 (feature renames: `rustls-tls` → `rustls`, `query` now opt-in)
  - jsonschema 0.40 → 0.41 (performance improvements)
  - bytes 1.9 → 1.11.1 (integer overflow fix)

### Added
- **CI workflow** (`.github/workflows/ci.yml`) — Formatting, clippy, tests, and docs checks on PRs and pushes to main.
- **Weekly audit workflow** (`.github/workflows/audit.yml`) — Runs `cargo audit` weekly, creates/updates GitHub issues on vulnerabilities.
- **Cargo audit ignore list** (`.cargo/audit.toml`) — Documented ignores for upstream-only advisories (daemonize, derivative, fxhash, rustls-pemfile).
- **Branch protection** — Required status checks (Formatting, Clippy, Tests, Documentation) on main.

---

## [26.02_3] - 2026-02-03

**Crate version:** 0.4.9

### Added
- **First-time user smoke tests** — Self-contained integration tests (`test_first_time_waf.sh`, `test_first_time_lua.sh`) that validate building Zentinel + an agent from source, wiring them together, and verifying end-to-end behavior. WAF test covers 8 scenarios (SQLi, XSS, path traversal, fail-open, recovery); Lua test covers 4 (header injection, blocking, fail-open).
- **`protocol-version` KDL config** — Agent blocks now accept `protocol-version "v2"` to explicitly select Protocol v2 for gRPC agents, instead of always defaulting to v1.
- **Makefile targets** — `test-first-time`, `test-first-time-waf`, `test-first-time-lua` for running smoke tests.

### Fixed
- **Example configs** — All configs in `config/examples/` now pass `zentinel test` validation.
- **Install script** — Removed stale linux-arm64 block, fixed sudo fallback.

### Changed
- **README** — Replaced Inference Gateway section with Use Cases overview; updated feature table with caching, WebSocket, hot reload details; linked to full features page.

---

## [26.02_1] - 2026-02-02

**Crate version:** 0.4.7

### Changed
- **Pingora 0.6 → 0.7** — Upgraded to upstream Pingora 0.7.0, removing the `raskell-io/pingora` security fork and all 16 `[patch.crates-io]` overrides. Zentinel now builds against upstream Pingora with zero patches.
  - `ForcedInvalidationKind` renamed to `ForcedFreshness` in cache layer
  - `range_header_filter` now accepts `max_multipart_ranges` parameter (defaults to 200)
- **Major dependency updates:**
  - thiserror 1.x → 2.0
  - redis 0.27 → 1.0 (distributed rate limiting)
  - criterion 0.6 → 0.8 (benchmarking)
  - instant-acme 0.7 → 0.8 (ACME client rewritten for new builder/stream API)
  - jsonschema 0.18 → 0.40 (validation module rewritten for new API: `JSONSchema` → `Validator`, `compile` → `draft7::new`)
  - quick-xml 0.37 → 0.39 (data masking agent: `unescape()` → `decode()`)
  - async-memcached 0.5 → 0.6
  - tiktoken-rs 0.6 → 0.9
  - sysinfo 0.37 → 0.38

### Security
- **Resolved all three security issues** previously requiring a Pingora fork:
  - [RUSTSEC-2026-0002](https://rustsec.org/advisories/RUSTSEC-2026-0002.html): `lru` crate vulnerability (fixed in upstream Pingora 0.7)
  - `atty` unmaintained dependency removed (fixed in upstream Pingora 0.7)
  - `protobuf` uncontrolled recursion bounded (fixed in upstream Pingora 0.7)

### Removed
- `[patch.crates-io]` section with 16 git overrides pointing to `raskell-io/pingora` fork

---

## [26.02_0] - 2026-01-29

**Crate version:** 0.4.5

### Added
- **Supply chain security for release pipeline**
  - SBOM generation in CycloneDX 1.5 and SPDX 2.3 formats via `cargo-sbom`
  - Binary signing with Sigstore cosign (keyless, GitHub Actions OIDC)
  - Container image signing with cosign and SBOM attestation via syft
  - SLSA v1.0 provenance via `slsa-github-generator` (Build Level 3)
  - Sigstore bundles (`.bundle`), SBOMs (`.cdx.json`, `.spdx.json`), and SLSA provenance (`.intoto.jsonl`) attached to every GitHub release
  - Supply chain verification commands in release notes

---

## [26.01_11] - 2026-01-29

**Crate version:** 0.4.5

### Changed
- **Performance:** Reduce per-request allocations in hot path
- **Performance:** Avoid cloning header modification maps per request
- **Performance:** Optimize agent header map construction

---

## [26.01_10] - 2026-01-27

**Crate version:** 0.4.3

### Fixed
- Prevent single connection failure from permanently marking upstream target unhealthy
- Update code for rand 0.9 and hickory-resolver 0.25 API changes
- Use pingora fork to resolve remaining security vulnerabilities

### Security
- Resolve dependabot security alerts

### Changed
- **Dependency updates:**
  - opentelemetry_sdk 0.27 → 0.31
  - opentelemetry-otlp 0.27 → 0.31
  - hickory-resolver 0.24 → 0.25
  - rand 0.8 → 0.9
  - wasmtime 40.0 → 41.0
  - notify 6.1 → 8.2
  - validator 0.18 → 0.20
  - nix 0.29 → 0.31
  - webpki-roots 0.26 → 1.0

---

## [26.01_9] - 2026-01-21

**Crate version:** 0.4.2

### Added
- Sticky load balancing algorithm support in simulation framework

### Changed
- Improved install script user experience

---

## [26.01_8] - 2026-01-21

**Crate version:** 0.4.1

### Changed
- **Dependency updates** with breaking change fixes:
  - prost 0.13 → 0.14 (with tonic ecosystem upgrade to 0.14)
  - tonic 0.12 → 0.14 (TLS features renamed: `tls` → `tls-ring`, `tls-roots` → `tls-native-roots`)
  - tungstenite 0.24 → 0.28 (`Message::Text` now uses `Utf8Bytes`)
  - sysinfo 0.31 → 0.37 (`RefreshKind::new()` → `RefreshKind::nothing()`)
  - toml 0.8 → 0.9
  - brotli 7.0 → 8.0
  - directories 5.0 → 6.0
  - signal-hook 0.3 → 0.4
  - jsonschema 0.17 → 0.18
  - ip2location 0.5 → 0.6
  - tokio-tungstenite 0.24 → 0.28
- GitHub Actions updates: checkout v6, github-script v8, docker/build-push-action v6

### Fixed
- WebSocket test compatibility with tungstenite 0.28 API changes
- System metrics collection with sysinfo 0.37 API changes

---

## [26.01_7] - 2026-01-21

**Crate version:** 0.4.0

### Added
- **DNS-01 ACME challenge support** for wildcard certificate issuance
  - Modular DNS provider system with `DnsProvider` trait
  - Hetzner DNS provider implementation
  - Generic webhook provider for custom DNS integrations
  - DNS propagation checking with configurable nameservers
  - Secure credential loading from files or environment variables
- New configuration options for DNS-01 challenges:
  - `challenge-type` option in ACME config (`http-01` or `dns-01`)
  - `dns-provider` block with provider-specific settings
  - `propagation` block for DNS propagation check tuning
- Integration tests for DNS providers using wiremock

### Changed
- ACME scheduler now supports both HTTP-01 and DNS-01 renewal flows
- ACME client extended with `create_order_dns01()` method

---

## [26.01_6] - 2026-01-14

**Crate version:** 0.3.1

### Added
- Agent Protocol v2 with connection pooling and load balancing
- Reverse connection support for NAT traversal
- gRPC transport with bidirectional streaming
- Request cancellation support
- Prometheus metrics export for agent pools

### Changed
- Improved agent health tracking with circuit breakers
- Better error messages for configuration validation

### Fixed
- Connection leak in agent pool under high load
- Race condition in route matching cache

---

## [26.01_5] - 2026-01-13

**Crate version:** 0.3.1

Same as 26.01_6.

---

## [26.01_4] - 2026-01-11

**Crate version:** 0.3.0

### Added
- Initial Agent Protocol v2 implementation
- Binary UDS transport for lower latency
- Connection pooling with multiple strategies (RoundRobin, LeastConnections, HealthBased)
- WASM agent runtime using Wasmtime

### Changed
- Agent protocol documentation reorganized into v1/ and v2/

---

## [26.01_3] - 2026-01-05

**Crate version:** 0.2.3

See [GitHub Release](https://github.com/zentinelproxy/zentinel/releases/tag/26.01_3).

---

## [26.01_0] - 2026-01-01

**Crate version:** 0.2.0

First release using CalVer tagging.

See [GitHub Release](https://github.com/zentinelproxy/zentinel/releases/tag/26.01_0).

---

## 25.12

**Crate versions:** 0.1.0 – 0.1.8
**Releases:** 25.12_0 through 25.12_19

Initial public release series. Core proxy, routing, upstreams, agent system, observability, and KDL configuration.

See [GitHub Releases](https://github.com/zentinelproxy/zentinel/releases?q=25.12) for individual release notes.

---

## 24.12

**Crate version:** 0.1.0
**Releases:** 24.12_0 through 24.12_2

Initial development releases.

See [GitHub Releases](https://github.com/zentinelproxy/zentinel/releases?q=24.12) for individual release notes.

---

[26.02_14]: https://github.com/zentinelproxy/zentinel/compare/26.02_13...26.02_14
[26.02_1]: https://github.com/zentinelproxy/zentinel/compare/26.02_0...26.02_1
[26.02_0]: https://github.com/zentinelproxy/zentinel/compare/26.01_11...26.02_0
[26.01_11]: https://github.com/zentinelproxy/zentinel/compare/26.01_10...26.01_11
[26.01_10]: https://github.com/zentinelproxy/zentinel/compare/26.01_9...26.01_10
[26.01_9]: https://github.com/zentinelproxy/zentinel/compare/26.01_8...26.01_9
[26.01_8]: https://github.com/zentinelproxy/zentinel/compare/26.01_7...26.01_8
[26.01_7]: https://github.com/zentinelproxy/zentinel/compare/26.01_6...26.01_7
[26.01_6]: https://github.com/zentinelproxy/zentinel/compare/26.01_5...26.01_6
[26.01_5]: https://github.com/zentinelproxy/zentinel/compare/26.01_4...26.01_5
[26.01_4]: https://github.com/zentinelproxy/zentinel/compare/26.01_3...26.01_4
[26.01_3]: https://github.com/zentinelproxy/zentinel/compare/26.01_0...26.01_3
[26.01_0]: https://github.com/zentinelproxy/zentinel/releases/tag/26.01_0
