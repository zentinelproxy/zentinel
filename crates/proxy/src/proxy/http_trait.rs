//! ProxyHttp trait implementation for ZentinelProxy.
//!
//! This module contains the Pingora ProxyHttp trait implementation which defines
//! the core request/response lifecycle handling.

use async_trait::async_trait;
use bytes::Bytes;
use pingora::http::ResponseHeader;
use pingora::prelude::*;
use pingora::protocols::Digest;
use pingora::proxy::{ProxyHttp, Session};
use pingora::upstreams::peer::Peer;
use pingora_cache::key::{CacheHashKey, HashBinary};
use pingora_cache::{
    CacheKey, CacheMeta, ForcedFreshness, HitHandler, NoCacheReason, RespCacheable,
};
use pingora_timeout::sleep;
use std::os::unix::io::RawFd;
use std::sync::Arc;
use std::time::Duration;
use tracing::{debug, error, info, trace, warn};

use crate::agents::AgentManager;
use crate::cache::{get_cache_eviction, get_cache_lock, get_cache_storage};
use crate::disk_cache::DiskHitHandler;
use crate::hybrid_cache::HybridHitHandler;
use crate::inference::{
    extract_inference_content, is_sse_response, BlockCause, PiiCheckResult, PromptInjectionResult,
    StreamingTokenCounter,
};
use crate::logging::{AccessLogEntry, AuditEventType, AuditLogEntry};
use crate::rate_limit::HeaderAccessor;
use crate::routing::RequestInfo;
use zentinel_agent_protocol::RequestCompleteEvent;

use super::context::{AgentBlock, RequestContext};
use super::fallback::{FallbackDecision, FallbackEvaluator, FallbackOutcome, PendingFallback};
use super::fallback_metrics::get_fallback_metrics;
use super::handlers;
use super::listener_addr::listener_for_addr;
use super::model_routing;
use super::model_routing_metrics::get_model_routing_metrics;
use super::request_metrics::{self, ActiveRequest};
use super::ZentinelProxy;
use zentinel_common::observability::RequestMetrics;
use zentinel_common::types::is_idempotent_method;
use zentinel_common::ScopedMetrics;

/// How much of an inference response that is not streamed is kept to read
/// the provider's `usage` from. A larger body is not read for it.
const INFERENCE_USAGE_BODY_LIMIT: usize = 1024 * 1024;

/// The IP socket address behind a Pingora endpoint, if it has one.
///
/// Unix-domain listeners carry no `SocketAddr` to resolve against a configured
/// bind address, so they simply do not match any listener.
fn to_socket_addr(
    addr: &pingora::protocols::l4::socket::SocketAddr,
) -> Option<std::net::SocketAddr> {
    addr.as_inet().copied()
}

/// The load-balancer view of a request: the client IP (as set in
/// `early_request_filter`, so behind `trusted-proxies` it is the real client)
/// and the request headers keyed by lowercase name, repeated fields joined
/// (`cookie` with "; ", others with ", ").
fn selection_context(
    req: &pingora::http::RequestHeader,
    ctx: &RequestContext,
) -> crate::upstream::RequestContext {
    let mut headers: std::collections::HashMap<String, String> =
        std::collections::HashMap::with_capacity(req.headers.keys_len());
    for (name, value) in req.headers.iter() {
        let Ok(value) = value.to_str() else { continue };
        let separator = if name == http::header::COOKIE {
            "; "
        } else {
            ", "
        };
        headers
            .entry(name.as_str().to_string())
            .and_modify(|existing| {
                existing.push_str(separator);
                existing.push_str(value);
            })
            .or_insert_with(|| value.to_string());
    }
    crate::upstream::RequestContext {
        client_ip: ctx.client_socket_addr(),
        headers,
        path: ctx.path.clone(),
        method: ctx.method.clone(),
    }
}

/// Request headers for rate-limit keys such as `header:X-API-Key`.
struct RequestHeaderAccessor<'a>(&'a pingora_http::RequestHeader);
impl HeaderAccessor for RequestHeaderAccessor<'_> {
    fn get_header(&self, name: &str) -> Option<String> {
        self.0
            .headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    }
}

impl ZentinelProxy {
    /// Count this request against `limits { max-in-flight-requests }`, or
    /// answer it with 503 when the limit is full. Returns `true` when the
    /// request was answered here.
    ///
    /// 503 rather than 429: the limit protects the proxy and its upstreams
    /// from load as a whole, not from one client sending too much, and a
    /// client that has sent one request may still be refused. `Retry-After`
    /// is one second, since in-flight requests usually finish quicker than
    /// that.
    ///
    /// Called from `request_filter` for every route except a builtin one, so
    /// builtin handlers (health, status, metrics) are never refused, with
    /// `filters` or without: a health check failing because the proxy is busy
    /// would take a working proxy out of its load balancer.
    async fn refuse_over_in_flight_limit(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
    ) -> Result<bool, Box<Error>> {
        let config = std::sync::Arc::clone(
            ctx.config
                .get_or_insert_with(|| self.config_manager.current()),
        );
        let limit = config.limits.max_in_flight_requests;
        let Some(global) = self.in_flight.try_acquire_global(limit) else {
            return self.refuse_in_flight(session, ctx, "global", limit).await;
        };
        // The request's namespace, and its service, each have a counter of
        // their own: the scope may have that many requests in flight, within
        // the enclosing limits (#542, #548). A service's counter is keyed by
        // `ns:svc`, which no namespace id can be (ids cannot contain ':').
        let scope = ctx.scope();
        let mut permits = vec![global];
        for counted in scope.chain().into_iter().rev().filter(|s| !s.is_global()) {
            let limit = ctx
                .scope_limits()
                .into_iter()
                .find(|(s, _)| s == &counted)
                .and_then(|(_, l)| l.max_in_flight_requests);
            let key = match &counted {
                zentinel_common::ids::Scope::Service { namespace, service } => {
                    format!("{namespace}:{service}")
                }
                other => other.namespace().unwrap_or_default().to_string(),
            };
            match self.in_flight.try_acquire_namespace(&key, limit) {
                Some(permit) => permits.push(permit),
                None => {
                    // The slots already taken are given back on drop.
                    drop(permits);
                    return self.refuse_in_flight(session, ctx, &key, limit).await;
                }
            }
        }
        ctx.in_flight.extend(permits);
        Ok(false)
    }

    async fn refuse_in_flight(
        &self,
        session: &mut Session,
        ctx: &RequestContext,
        scope: &str,
        limit: Option<usize>,
    ) -> Result<bool, Box<Error>> {
        warn!(
            correlation_id = %ctx.trace_id,
            route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
            scope = scope,
            limit = limit.unwrap_or_default(),
            "Request refused: max-in-flight-requests reached"
        );
        self.metrics
            .record_blocked_request("in_flight_limit_exceeded");
        // The same JSON body `fail_to_proxy` sends, so clients see one error
        // format, unless the route has a page for 503 (#557); `Retry-After`
        // either way, which that path cannot add. Written here rather than
        // returned as an error so the refusal never reaches the upstream
        // error accounting: no upstream was involved.
        let refusal = handlers::ProxyError {
            status: 503,
            message: None,
            default_body: Bytes::from(proxy_error_body(503, &ctx.trace_id)),
            default_content_type: "application/json",
            headers: Vec::new(),
        }
        .with_header("Retry-After", 1);
        // Shed the connection along with the request: the proxy is at
        // capacity (`write_proxy_error` does not keep it alive).
        self.write_proxy_error(session, ctx, refusal).await?;
        Ok(true)
    }

    /// Record the route a request matched, and the configuration it is served
    /// under: the current one, taken now that the matcher has been read, and
    /// checked against the route's filters (see
    /// [`super::filters::decide_route`]). Both places that match a route call
    /// this, so a request never has a route without that snapshot.
    fn decide_route(
        &self,
        ctx: &mut RequestContext,
        route_match: &crate::routing::RouteMatch,
    ) -> Result<(), Box<Error>> {
        super::filters::decide_route(ctx, route_match, self.config_manager.current())
    }

    /// Record the namespace and service of the route a request matched: their
    /// `limits` apply to the request, the access log reports them, and a cache
    /// purge covers them. A global route leaves both unset.
    ///
    /// `scope` is [`RouteMatch::scope`](crate::routing::RouteMatch::scope),
    /// not a lookup in the current configuration. During a reload that takes
    /// a namespace out, its routes are still matched when the configuration
    /// without them is current, and a lookup there would find them global: a
    /// purge made in the namespace would cover every entry.
    ///
    /// Taken from the route rather than from the listener: since #548 the
    /// routes of a namespace without a listener of its own are served on the
    /// global listeners, and a namespace listener serves its services' routes.
    fn set_route_scope(&self, ctx: &mut RequestContext, scope: &zentinel_common::ids::Scope) {
        if ctx.route_id.is_some() && ctx.config.is_none() {
            ctx.config = Some(self.config_manager.current());
        }
        apply_route_scope(ctx, scope);
        if let Some(active) = ctx.active_request.as_mut() {
            active.set_scope(scope.clone());
        }
    }

    /// Route matcher for the listener a request arrived on.
    ///
    /// Returns `Some` only when the arrival listener is bound to a namespace
    /// or a service; that matcher serves the scope's routes in isolation.
    /// Returns `None` for global listeners, which use the global matcher.
    fn listener_matcher_for(
        &self,
        session: &Session,
    ) -> Option<std::sync::Arc<crate::routing::RouteMatcher>> {
        let matchers = self.listener_matchers.read();
        if matchers.is_empty() {
            return None;
        }
        // `server_addr()` is `getsockname()` on the accepted connection, so a
        // wildcard-bound listener reports the concrete interface here and never
        // the configured `0.0.0.0`. The lookup resolves that.
        let addr = to_socket_addr(session.downstream_session.server_addr()?)?;
        matchers.get(addr).cloned()
    }

    /// Set the `X-Forwarded-*` headers on the downstream request and record
    /// the client IP in `ctx`. The trust rule lives in [`super::forwarded`].
    ///
    /// The client IP must be set here, before `request_filter`: rate limiting,
    /// geo filters and agents read it there, and it used to be set only later
    /// in `upstream_peer`, which left every client sharing one rate-limit key.
    fn apply_forwarded(&self, session: &mut Session, ctx: &mut RequestContext) {
        // Listener addresses are validated as IP:PORT, so the peer is always an
        // inet address; anything else is left as it was.
        let Some(peer) = session.client_addr().and_then(to_socket_addr) else {
            return;
        };
        let tls = session.digest().is_some_and(|d| d.ssl_digest.is_some());
        let config = std::sync::Arc::clone(
            ctx.config
                .get_or_insert_with(|| self.config_manager.current()),
        );
        let trusted = session
            .downstream_session
            .server_addr()
            .and_then(to_socket_addr)
            .and_then(|local| listener_for_addr(&config.listeners, local))
            .map(|listener| listener.trusted_proxies.as_slice())
            .unwrap_or(&[]);
        let client = super::forwarded::apply_forwarded_headers(
            session.req_header_mut(),
            peer.ip(),
            tls,
            trusted,
        );
        ctx.client_ip = client.to_string();
        // The scheme as the header now stands: the connection's, or what a
        // trusted peer sent. Kept here because a policy or an agent can still
        // change the header before a filter reads it.
        ctx.scheme = super::forwarded::client_scheme(session.req_header());
        ctx.trusted_peer = super::forwarded::peer_is_trusted(peer.ip(), trusted);
    }

    /// The client as agents see it: the same address rate limiting and the
    /// upstream's X-Forwarded-For use. This was the raw peer formatted as
    /// "ip:port", and the port was always sent as 0. The port is now the
    /// peer's when the peer is the client, and 0 when the client address
    /// came from a trusted proxy's X-Forwarded-For (its port is unknown).
    fn agent_client(session: &Session, ctx: &RequestContext) -> (String, u16) {
        let peer = session.client_addr().and_then(to_socket_addr);
        let client_addr = if ctx.client_ip.is_empty() {
            "unknown".to_string()
        } else {
            ctx.client_ip.clone()
        };
        let client_port = peer
            .filter(|p| super::listener_addr::canonical_ip(p.ip()).to_string() == client_addr)
            .map(|p| p.port())
            .unwrap_or(0);
        (client_addr, client_port)
    }

    /// Refuse a request with more headers than `max-header-count`, or with
    /// more header bytes than `max-header-size` (the namespace's or service's
    /// limit, where smaller), by returning the error to answer it with (431).
    ///
    /// A proxied route runs this after the proxy has added its own
    /// `X-Correlation-Id` and `X-Forwarded-By` to the request, so they are
    /// counted; a static or builtin route runs it on the client's headers.
    fn enforce_header_limits(
        &self,
        session: &Session,
        ctx: &mut RequestContext,
    ) -> Result<(), Box<Error>> {
        let req_header = session.req_header();

        // Use cached config (set in upstream_peer, or fetch now if needed)
        let config = ctx
            .config
            .get_or_insert_with(|| self.config_manager.current());
        let (global_header_count, global_header_size) = (
            config.limits.max_header_count,
            config.limits.max_header_size_bytes,
        );
        // The namespace's limits, where smaller, apply instead (#542).
        let max_header_count = ctx.max_header_count(global_header_count);
        let max_header_size = ctx.max_header_size(global_header_size);

        // Enforce header limits (fast path: skip if limits are very high)
        const HEADER_LIMIT_THRESHOLD: usize = 1024 * 1024; // 1MB = effectively unlimited

        // Header count check - O(1)
        let header_count = req_header.headers.len();
        if max_header_count < HEADER_LIMIT_THRESHOLD && header_count > max_header_count {
            warn!(
                correlation_id = %ctx.trace_id,
                header_count = header_count,
                limit = max_header_count,
                "Request blocked: exceeds header count limit"
            );

            self.metrics.record_blocked_request("header_count_exceeded");
            ctx.request_refused_by_proxy = true;
            return Err(header_fields_too_large("Too many headers"));
        }

        // Header size check - O(n), skip if limit is very high
        if max_header_size < HEADER_LIMIT_THRESHOLD {
            let total_header_size: usize = req_header
                .headers
                .iter()
                .map(|(k, v)| k.as_str().len() + v.len())
                .sum();

            if total_header_size > max_header_size {
                warn!(
                    correlation_id = %ctx.trace_id,
                    header_size = total_header_size,
                    limit = max_header_size,
                    "Request blocked: exceeds header size limit"
                );

                self.metrics.record_blocked_request("header_size_exceeded");
                ctx.request_refused_by_proxy = true;
                return Err(header_fields_too_large("Headers too large"));
            }
        }

        Ok(())
    }

    /// Answer a request an agent filter stopped, with an error from
    /// [`Self::process_agents`] (or the body decision that follows it).
    ///
    /// An `HTTPStatus` error -- an agent's block, redirect or challenge, or a
    /// fail-closed filter -- is written to the client as a response, and
    /// `Ok(true)` tells `request_filter` the request is complete. Any other
    /// error is returned as it is.
    async fn answer_agent_refusal(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
        e: Box<Error>,
    ) -> Result<bool, Box<Error>> {
        // Check if this is an HTTPStatus error (e.g., agent block or fail-closed)
        // In that case, we need to send a proper HTTP response instead of just closing the connection
        if let ErrorType::HTTPStatus(status) = e.etype() {
            // Extract the message from the error (the context part after "HTTPStatus context:")
            let error_msg = e.to_string();
            let body = error_msg
                .split("context:")
                .nth(1)
                .map(|s| s.trim())
                .unwrap_or("Request blocked");
            // An agent's own body is sent as it is: the agent chose what
            // to tell the client. A block without one gets the route's
            // error page for the status, when it has one (#557).
            let default = handlers::ProxyError::text(*status, body);
            match ctx.agent_block.take().filter(|b| b.status == *status) {
                Some(block) => {
                    debug!(
                        correlation_id = %ctx.trace_id,
                        status = status,
                        "Sending the agent's block response"
                    );
                    let (header, body) = self.agent_block_response(ctx, &block, default).await?;
                    session.set_keepalive(None);
                    session
                        .write_response_header(Box::new(header), false)
                        .await?;
                    session.write_response_body(Some(body), true).await?;
                }
                None => {
                    debug!(
                        correlation_id = %ctx.trace_id,
                        status = status,
                        body = %body,
                        "Sending HTTP error response for agent block"
                    );
                    self.write_proxy_error(session, ctx, default).await?;
                }
            }
            return Ok(true); // Request complete, don't continue to upstream
        }
        // For other errors, propagate them
        Err(e)
    }
}

/// How a cache hit that a purge covers is taken out of service.
///
/// A client request treats the entry as absent (`ForceMiss`): the response is
/// fetched in full, without the validators of the stored one. A background
/// subrequest, which Pingora starts to refresh a stale entry that may still be
/// served (stale-while-revalidate), keeps `ForceExpired`: the request that
/// started it passed its cache write lock on to the subrequest, and only the
/// stale-entry path hands that lock back to it. With `ForceMiss` the
/// subrequest would wait for a lock it holds itself, and so would the client
/// requests for the entry, until the lock times out.
fn purged_entry_freshness(is_background_subrequest: bool) -> ForcedFreshness {
    if is_background_subrequest {
        ForcedFreshness::ForceExpired
    } else {
        ForcedFreshness::ForceMiss
    }
}

/// One RFC 9211 `Cache-Status` List member describing what this cache did.
///
/// Callers append this rather than replacing the field: the header carries one
/// member per cache on the path, ordered origin-closest first, and RFC 9211
/// says a cache "SHOULD preserve the existing field value, to allow debugging
/// of the entire chain of caches handling the request".
fn cache_status_member(cache_name: &str, status: &super::context::CacheStatus) -> String {
    use super::context::CacheStatus;
    match status {
        CacheStatus::HitMemory => format!("{cache_name}; hit; detail=memory"),
        CacheStatus::HitDisk => format!("{cache_name}; hit; detail=disk"),
        CacheStatus::HitStale => format!("{cache_name}; fwd=stale"),
        CacheStatus::Miss => format!("{cache_name}; fwd=miss"),
        CacheStatus::Bypass(reason) => match *reason {
            "method" => format!("{cache_name}; fwd=bypass; detail=method"),
            "disabled" => format!("{cache_name}; fwd=bypass; detail=disabled"),
            "no-route" => format!("{cache_name}; fwd=bypass; detail=no-route"),
            "too-large" => format!("{cache_name}; fwd=bypass; detail=too-large"),
            _ => format!("{cache_name}; fwd=bypass"),
        },
    }
}

/// Record this cache's outcome on `response`, preserving any member an upstream
/// cache already recorded.
///
/// This owns the write rather than leaving it at the call site so the
/// append-don't-replace behaviour is covered by a test; `insert_header` here
/// would erase the rest of the chain.
fn apply_cache_status(
    response: &mut pingora::http::ResponseHeader,
    cache_name: &str,
    status: &super::context::CacheStatus,
) {
    let member = cache_status_member(cache_name, status);
    response.append_header("Cache-Status", &member).ok();
}

#[async_trait]
impl ProxyHttp for ZentinelProxy {
    type CTX = RequestContext;

    fn new_ctx(&self) -> Self::CTX {
        RequestContext::new()
    }

    /// Whether to discard this upstream response and retry the request.
    ///
    /// Pingora calls this before any of the response reaches downstream, which
    /// is the only point where discarding is still possible. Without it a
    /// `retry-policy` could only ever cover transport errors, because a status
    /// code is not an error for the retry loop to react to.
    ///
    /// Deliberately returns `false` on the final attempt: three failed tries
    /// should end with the upstream's 503, not a generic gateway error.
    ///
    /// A status the route's `fallback` lists in `on-error-codes` sends the
    /// request to the next fallback upstream instead, ahead of the
    /// `retry-policy`.
    fn should_retry_response(
        &self,
        session: &Session,
        resp: &ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> bool {
        // `on-error-codes`. The operator names the statuses that mean the
        // upstream did not serve the request (a 503, a 429), so the method is
        // not looked at; the body must be replayable and `max-attempts` not
        // used up. Nothing of this response has reached the client.
        let status = resp.status.as_u16();
        if self.arm_fallback(session, ctx, |evaluator, upstream, model| {
            evaluator.should_fallback_after_response(upstream, status, model)
        }) {
            // Counted once, as `logging` would have counted this answer had
            // it been the last: the request ends on another upstream.
            self.report_attempt_result(
                ctx,
                (1..500).contains(&status),
                request_metrics::upstream_failure_reason(None, status),
            );
            info!(
                correlation_id = %ctx.trace_id,
                upstream = ctx.upstream.as_deref().unwrap_or("unknown"),
                status = status,
                attempt = ctx.request_attempts,
                "Upstream answered with a status the route's fallback catches; retrying on the fallback"
            );
            return true;
        }

        let Some(route) = ctx.route_config() else {
            return false;
        };
        let Some(policy) = route.retry_policy.as_ref() else {
            return false;
        };

        if !policy.is_retryable_status(resp.status.as_u16()) {
            return false;
        }

        // Replaying a POST can duplicate a side effect the origin already
        // performed, and nothing here can tell whether it did.
        let method = session.req_header().method.as_str();
        if !policy.may_retry_method(method) {
            debug!(
                correlation_id = %ctx.trace_id,
                method = method,
                status = resp.status.as_u16(),
                "Not retrying a non-idempotent request; set retry-non-idempotent to allow it"
            );
            return false;
        }

        // `max_attempts` counts the first try, so the last attempt must let
        // the response through rather than turning it into a proxy error.
        if ctx.request_attempts >= policy.max_attempts {
            debug!(
                correlation_id = %ctx.trace_id,
                status = resp.status.as_u16(),
                attempts = ctx.request_attempts,
                "Retry budget exhausted; forwarding the upstream response"
            );
            return false;
        }

        info!(
            correlation_id = %ctx.trace_id,
            status = resp.status.as_u16(),
            attempt = ctx.request_attempts,
            max_attempts = policy.max_attempts,
            "Retrying request after a retryable upstream status"
        );
        true
    }

    fn fail_to_connect(
        &self,
        session: &mut Session,
        peer: &HttpPeer,
        ctx: &mut Self::CTX,
        mut e: Box<Error>,
    ) -> Box<Error> {
        // A hostname target can resolve to several addresses (`localhost` to
        // `::1` and `127.0.0.1`). The pool passes over an address that failed
        // to connect for a while; when the name has another address, retry
        // the request. The retry selects a target again (the balancer may
        // pick another one), and this name now connects to its next address.
        // Nothing has been sent yet, so this is
        // safe for any method, and it is bounded by the name's addresses:
        // once all of them have failed there is nothing new to retry on.
        // Targets given as socket addresses are never retried here.
        //
        // The retry is another attempt at the request: the route's
        // `max-attempts` counts it, as it counts a retry after an error.
        let mut retry_elsewhere = match (peer.address(), ctx.selected_pool.as_ref()) {
            (pingora::protocols::l4::socket::SocketAddr::Inet(addr), Some(pool)) => {
                pool.connect_failed(*addr)
            }
            _ => false,
        };
        if retry_elsewhere {
            let max_attempts = ctx
                .route_config()
                .and_then(|route| route.retry_policy.as_ref())
                .map(|policy| policy.max_attempts);
            if attempts_used_up(ctx.request_attempts, max_attempts) {
                retry_elsewhere = false;
                e.set_retry(false);
                self.metrics
                    .record_retry_refused(ReplayRefusal::MaxAttempts.as_str());
                info!(
                    correlation_id = %ctx.trace_id,
                    route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                    upstream = ctx.upstream.as_deref().unwrap_or("unknown"),
                    peer_address = %peer.address(),
                    attempts = ctx.request_attempts,
                    reason = ReplayRefusal::MaxAttempts.as_str(),
                    "Not retrying on another address of the target: the route's max-attempts is used up"
                );
            }
        }
        if retry_elsewhere {
            e.set_retry(true);
            warn!(
                correlation_id = %ctx.trace_id,
                route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                upstream = ctx.upstream.as_deref().unwrap_or("unknown"),
                peer_address = %peer.address(),
                error = %e,
                "Failed to connect to upstream address; retrying on another address of the target"
            );
            return e;
        }

        // The route's fallback (`on-connection-error`, on by default): the
        // request goes to its next fallback upstream. Nothing was sent on
        // this attempt, so any method may be, as long as the body can be
        // replayed.
        let kind = e.etype().as_str();
        if self.arm_fallback(session, ctx, |evaluator, upstream, model| {
            evaluator.should_fallback_on_connection_error(upstream, kind, model)
        }) {
            // The target's failure is counted here, once: the request ends on
            // another upstream, whose result `logging` reports.
            self.report_attempt_result(
                ctx,
                false,
                request_metrics::upstream_failure_reason(Some(&*e), 0),
            );
            e.set_retry(true);
            warn!(
                correlation_id = %ctx.trace_id,
                route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                upstream = ctx.upstream.as_deref().unwrap_or("unknown"),
                peer_address = %peer.address(),
                error = %e,
                "Failed to connect to upstream peer; retrying on the route's fallback"
            );
            return e;
        }

        error!(
            correlation_id = %ctx.trace_id,
            route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
            upstream = ctx.upstream.as_deref().unwrap_or("unknown"),
            peer_address = %peer.address(),
            error = %e,
            "Failed to connect to upstream peer"
        );
        self.log_manager.log_request_error(
            "error",
            "Failed to connect to upstream peer",
            &ctx.trace_id,
            ctx.route_id.as_deref(),
            ctx.upstream.as_deref(),
            Some(format!("peer={} error={}", peer.address(), e)),
        );
        // Custom error pages are handled in response_filter
        e
    }

    /// Early request filter - runs before upstream selection
    /// Used to handle builtin routes that don't need an upstream connection
    async fn early_request_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<(), Box<Error>> {
        // Track active request - single increment point for all request types
        // (proxied, builtin, static, rejected). Paired with dec_requests() in logging().
        self.reload_coordinator.inc_requests();
        // The same request in the active-requests gauges, taken off when the
        // context is dropped or `logging()` ends it.
        ctx.active_request = Some(ActiveRequest::start(
            Arc::clone(&self.metrics),
            Arc::clone(&self.scoped_metrics),
        ));

        // X-Forwarded-* and the client IP, before anything reads either: route
        // matching on headers, rate limiting, geo filters and agents (#515).
        self.apply_forwarded(session, ctx);
        // The client certificate this connection's handshake verified, if
        // its listener has `client-auth`: what agents are told, never a
        // request header.
        ctx.client_cert_chain = crate::tls::verified_client_cert_chain(session.digest());

        // Extract request info for routing
        let req_header = session.req_header();
        let method = req_header.method.as_str();
        let path = req_header.uri.path();
        let host = crate::http_helpers::extract_request_host(req_header);

        // Handle ACME HTTP-01 challenges before any other processing
        if let Some(ref challenge_manager) = self.acme_challenges {
            if let Some(token) = crate::acme::ChallengeManager::extract_token(path) {
                if let Some(key_authorization) = challenge_manager.get_response(token) {
                    debug!(
                        token = %token,
                        "Serving ACME HTTP-01 challenge response"
                    );

                    // Build response
                    let mut resp = ResponseHeader::build(200, None)?;
                    resp.insert_header("Content-Type", "text/plain")?;
                    resp.insert_header("Content-Length", key_authorization.len().to_string())?;

                    // Send response
                    session.write_response_header(Box::new(resp), false).await?;
                    session
                        .write_response_body(Some(Bytes::from(key_authorization)), true)
                        .await?;

                    // Return error to signal request is complete
                    return Err(Error::explain(
                        ErrorType::InternalError,
                        "ACME challenge served",
                    ));
                } else {
                    // Token not found - could be a stale request or attack
                    warn!(
                        token = %token,
                        "ACME challenge token not found"
                    );
                }
            }
        }

        ctx.method = method.to_string();
        ctx.path = path.to_string();
        ctx.query = req_header.uri.query().map(str::to_string);
        ctx.host = Some(host.to_string());

        // Assign the trace id before route matching, not after it succeeds: a
        // request that matches no route is still answered (404), and that
        // answer's `trace_id` and `X-Correlation-Id` were empty, so it could
        // not be tied to its log lines the way every other error can (#525).
        ctx.trace_id = self.get_trace_id(session);

        // The inference response cache generation, taken before any matcher
        // is read: a reload between the two retires it, so this request is
        // served and stores nothing of a configuration other than its route's.
        ctx.inference_cache_generation = self.inference_cache.generation();

        // Select the matcher for the listener this request arrived on. A
        // namespace- or service-bound listener matches only its own route set
        // (isolated); every other listener uses the global matcher.
        let listener_matcher = self.listener_matcher_for(session);

        // Match route to determine service type. The route chosen here is the
        // one `upstream_peer` uses, so this match sees the same headers and
        // query parameters that one would: a route with a query-parameter
        // condition is otherwise passed over in favour of a later one.
        let route_match = {
            let query = req_header.uri.query().unwrap_or("");
            let mut request_info = RequestInfo::new(method, path, host);
            let matched = if let Some(ref matcher) = listener_matcher {
                // Include headers for header-based route matching (Gateway API)
                if matcher.needs_headers() {
                    request_info = request_info
                        .with_headers(RequestInfo::build_headers(req_header.headers.iter()));
                }
                if matcher.needs_query_params() {
                    request_info =
                        request_info.with_query_params(RequestInfo::parse_query_string(query));
                }
                matcher.match_request(&request_info)
            } else {
                let route_matcher = self.route_matcher.read();
                if route_matcher.needs_headers() {
                    request_info = request_info
                        .with_headers(RequestInfo::build_headers(req_header.headers.iter()));
                }
                if route_matcher.needs_query_params() {
                    request_info =
                        request_info.with_query_params(RequestInfo::parse_query_string(query));
                }
                route_matcher.match_request(&request_info)
            };

            match matched {
                Some(m) => m,
                None => {
                    // No matching route: `upstream_peer` answers 404. It does
                    // not match again, which after a reload could find a
                    // route whose request-phase filters never ran.
                    ctx.route_unmatched = true;
                    return Ok(());
                }
            }
        };

        self.decide_route(ctx, &route_match)?;
        // The route's namespace and service: their `limits` apply to the
        // request (#542, #548), and the access log reports them.
        self.set_route_scope(ctx, &route_match.scope);

        // Parse incoming W3C trace context if present
        if let Some(traceparent) = req_header.headers.get(crate::otel::TRACEPARENT_HEADER) {
            if let Ok(s) = traceparent.to_str() {
                ctx.trace_context = crate::otel::TraceContext::parse_traceparent(s);
            }
        }

        // Start OpenTelemetry request span if tracing is enabled
        if let Some(tracer) = crate::otel::get_tracer() {
            ctx.otel_span = Some(tracer.start_span(method, path, ctx.trace_context.as_ref()));
        }

        // A builtin handler route without `filters` is answered here, ahead
        // of `request_filter`. One with `filters` is answered in
        // `request_filter`, after the route's filters have run.
        if route_match.config.service_type == zentinel_config::ServiceType::Builtin
            && route_match.config.filters.is_empty()
        {
            trace!(
                correlation_id = %ctx.trace_id,
                route_id = %route_match.route_id,
                builtin_handler = ?route_match.config.builtin_handler,
                "Handling builtin route in early_request_filter"
            );

            // Handle the builtin route directly
            let handled = self
                .handle_builtin_route(session, ctx, &route_match)
                .await?;

            if handled {
                // Return error to signal that request is complete (Pingora will not continue)
                ctx.builtin_answered = true;
                return Err(Error::explain(
                    ErrorType::InternalError,
                    "Builtin handler complete",
                ));
            }
        }

        Ok(())
    }

    async fn upstream_peer(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>, Box<Error>> {
        // A multiplexed tool call names its own upstream, decided from the
        // request body in `request_filter`. It overrides the route's, because
        // the route has one `upstream` and the whole point here is that several
        // sit behind it.
        if let Some(call) = ctx.mcp_proxied_call.clone() {
            if let Some(pool) = self.upstream_pools.get(&call.upstream).await {
                // A call that finds an earlier attempt's target is a retry.
                ctx.end_earlier_attempt().await;
                // Each selection is an attempt at the request, which the
                // route's `max-attempts` counts. (No backoff is applied.)
                ctx.request_attempts += 1;
                request_metrics::record_upstream_attempt(
                    &self.metrics,
                    &self.scoped_metrics,
                    &call.upstream,
                    ctx.route_id.as_deref().unwrap_or("unknown"),
                    &ctx.scope(),
                );
                let selection_ctx = crate::upstream::RequestContext {
                    client_ip: ctx.client_socket_addr(),
                    headers: std::collections::HashMap::new(),
                    path: call.path.clone(),
                    method: "POST".to_string(),
                };
                match pool.select_peer_with_metadata(Some(&selection_ctx)).await {
                    Ok((peer, _metadata, trial, target)) => {
                        ctx.upstream = Some(call.upstream.clone());
                        // The result of the call is reported under the target,
                        // as it is for any proxied request, and the audit
                        // record names the same target.
                        if let Some(audit) = ctx.mcp_audit.as_mut() {
                            audit.target = Some(target.clone());
                        }
                        ctx.record_selection(
                            &pool,
                            peer.address().to_string(),
                            target.clone(),
                            trial,
                        );
                        request_metrics::refresh_breaker_state(
                            &self.metrics,
                            &self.scoped_metrics,
                            &pool,
                            &target,
                            &ctx.scope(),
                        )
                        .await;
                        debug!(
                            correlation_id = %ctx.trace_id,
                            upstream = %call.upstream,
                            "Proxying MCP tool call to the upstream its prefix names"
                        );
                        return Ok(Box::new(peer));
                    }
                    Err(e) => {
                        warn!(
                            correlation_id = %ctx.trace_id,
                            upstream = %call.upstream,
                            error = %e,
                            "No healthy target for a multiplexed MCP upstream"
                        );
                        return Err(Error::explain(
                            selection_error_type(Some(&e), ErrorType::HTTPStatus(502)),
                            "MCP upstream has no healthy target",
                        ));
                    }
                }
            }
            return Err(Error::explain(
                ErrorType::HTTPStatus(502),
                format!("MCP upstream '{}' is not configured", call.upstream),
            ));
        }

        // Cache global config once per request (avoids repeated Arc clones)
        if ctx.config.is_none() {
            ctx.config = Some(self.config_manager.current());
        }

        // Cache client address for logging if not already set
        if ctx.client_ip.is_empty() {
            ctx.client_ip = session
                .client_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|| "unknown".to_string());
        }

        let req_header = session.req_header();

        ctx.user_agent = req_header
            .headers
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        ctx.referer = req_header
            .headers
            .get("referer")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());

        trace!(
            correlation_id = %ctx.trace_id,
            client_ip = %ctx.client_ip,
            "Request received, initializing context"
        );

        // Use cached route info if already set by early_request_filter
        let route_match = if let Some(ref route_config) = ctx.route_config {
            let route_id = ctx.route_id.as_deref().unwrap_or("");
            crate::routing::RouteMatch {
                route_id: zentinel_common::RouteId::new(route_id),
                config: route_config.clone(),
                scope: ctx.scope(),
            }
        } else {
            // The inference response cache generation, taken before any matcher
            // is read: a reload between the two retires it, so this request is
            // served and stores nothing of a configuration other than its route's.
            ctx.inference_cache_generation = self.inference_cache.generation();

            // Match route using sync RwLock (scoped to ensure lock is released before async ops).
            // Namespace- and service-bound listeners match only their own route
            // set (isolated); all others use the global matcher.
            let listener_matcher = self.listener_matcher_for(session);
            let (match_result, route_duration) = {
                let host = ctx.host.as_deref().unwrap_or("");

                // `ctx.path` carries no query string; it is the request's
                // query that holds the parameters.
                let query = req_header.uri.query().unwrap_or("");

                // Build request info (zero-copy for common case)
                let mut request_info = RequestInfo::new(&ctx.method, &ctx.path, host);

                let route_start = std::time::Instant::now();
                let matched = if ctx.route_unmatched {
                    // Matched in `early_request_filter`, and found nothing.
                    // The request phase has run without a route, so a route
                    // a reload has added since is not used.
                    None
                } else if let Some(ref matcher) = listener_matcher {
                    if matcher.needs_headers() {
                        request_info = request_info
                            .with_headers(RequestInfo::build_headers(req_header.headers.iter()));
                    }
                    if matcher.needs_query_params() {
                        request_info =
                            request_info.with_query_params(RequestInfo::parse_query_string(query));
                    }
                    matcher.match_request(&request_info)
                } else {
                    let route_matcher = self.route_matcher.read();
                    // Only build headers HashMap if any route needs header matching
                    if route_matcher.needs_headers() {
                        request_info = request_info
                            .with_headers(RequestInfo::build_headers(req_header.headers.iter()));
                    }
                    // Only parse query params if any route needs query param matching
                    if route_matcher.needs_query_params() {
                        request_info =
                            request_info.with_query_params(RequestInfo::parse_query_string(query));
                    }
                    route_matcher.match_request(&request_info)
                };

                // Refused here, and logged below: no route, no failure.
                ctx.request_refused_by_proxy |= matched.is_none();
                let route_match = matched.ok_or_else(|| {
                    warn!(
                        correlation_id = %ctx.trace_id,
                        method = %request_info.method,
                        path = %request_info.path,
                        host = %request_info.host,
                        "No matching route found for request"
                    );
                    self.log_manager.log_request_error(
                        "warn",
                        "No matching route found for request",
                        &ctx.trace_id,
                        None,
                        None,
                        Some(format!(
                            "method={} path={} host={}",
                            request_info.method, request_info.path, request_info.host
                        )),
                    );
                    Error::explain(ErrorType::HTTPStatus(404), "No matching route found")
                })?;
                let route_duration = route_start.elapsed();
                // Lock is dropped here when block ends
                (route_match, route_duration)
            };

            self.decide_route(ctx, &match_result)?;
            self.set_route_scope(ctx, &match_result.scope);

            // Set trace_id if not already set by early_request_filter
            if ctx.trace_id.is_empty() {
                ctx.trace_id = self.get_trace_id(session);
            }

            // early_request_filter parses the trace context and starts the
            // span only for requests it matched; this one it did not (the
            // route set may have been reloaded since), so neither has
            // happened yet.
            if ctx.otel_span.is_none() && ctx.trace_context.is_none() {
                // Parse incoming W3C trace context if present
                if let Some(traceparent) = req_header.headers.get(crate::otel::TRACEPARENT_HEADER) {
                    if let Ok(s) = traceparent.to_str() {
                        ctx.trace_context = crate::otel::TraceContext::parse_traceparent(s);
                    }
                }

                // Start OpenTelemetry request span if tracing is enabled
                if let Some(tracer) = crate::otel::get_tracer() {
                    ctx.otel_span =
                        Some(tracer.start_span(&ctx.method, &ctx.path, ctx.trace_context.as_ref()));
                }
            }

            trace!(
                correlation_id = %ctx.trace_id,
                route_id = %match_result.route_id,
                route_duration_us = route_duration.as_micros(),
                service_type = ?match_result.config.service_type,
                "Route matched"
            );
            match_result
        };

        // Check if this is a builtin handler route (no upstream needed)
        if route_match.config.service_type == zentinel_config::ServiceType::Builtin {
            trace!(
                correlation_id = %ctx.trace_id,
                route_id = %route_match.route_id,
                builtin_handler = ?route_match.config.builtin_handler,
                "Route type is builtin, skipping upstream"
            );
            // Mark as builtin route for later processing in request_filter
            ctx.upstream = Some(format!("_builtin_{}", route_match.route_id));
            // Return error to skip upstream connection for builtin routes
            return Err(Error::explain(
                ErrorType::InternalError,
                "Builtin handler handled in request_filter",
            ));
        }

        // Check if this is a static file route
        if route_match.config.service_type == zentinel_config::ServiceType::Static {
            trace!(
                correlation_id = %ctx.trace_id,
                route_id = %route_match.route_id,
                "Route type is static, checking for static server"
            );
            // Static routes don't need an upstream
            if self
                .static_servers
                .get(route_match.route_id.as_str())
                .await
                .is_some()
            {
                // Mark this as a static route for later processing
                ctx.upstream = Some(format!("_static_{}", route_match.route_id));
                info!(
                    correlation_id = %ctx.trace_id,
                    route_id = %route_match.route_id,
                    path = %ctx.path,
                    "Serving static file"
                );
                // Return error to avoid upstream connection for static routes
                return Err(Error::explain(
                    ErrorType::InternalError,
                    "Static file serving handled in request_filter",
                ));
            }
        }

        // The fallback upstream a retry is on, if the request has fallen back:
        // what follows sets the route's own upstream again.
        let fallen_back_to = if ctx.used_fallback() {
            ctx.upstream.clone()
        } else {
            None
        };

        // === Model-based routing (for inference routes) ===
        // Check if model routing is configured and select upstream based on model
        let mut model_routing_applied = false;
        if let Some(ref inference) = route_match.config.inference {
            if let Some(ref model_routing) = inference.model_routing {
                // The `x-model` / `x-model-id` header, else the `model` field
                // of the body, read in `request_filter` when no header names one.
                let model = model_routing::extract_model_from_headers(&req_header.headers)
                    .or_else(|| ctx.inference_body_model.clone());

                if let Some(ref model_name) = model {
                    // Find upstream for this model
                    if let Some(routing_result) =
                        model_routing::find_upstream_for_model(model_routing, model_name)
                    {
                        debug!(
                            correlation_id = %ctx.trace_id,
                            route_id = %route_match.route_id,
                            model = %model_name,
                            upstream = %routing_result.upstream,
                            is_default = routing_result.is_default,
                            provider_override = ?routing_result.provider,
                            "Model-based routing selected upstream"
                        );

                        ctx.record_model_routing(
                            &routing_result.upstream,
                            Some(model_name.clone()),
                            routing_result.provider,
                        );
                        model_routing_applied = true;

                        // Record metrics
                        if let Some(metrics) = get_model_routing_metrics() {
                            metrics.record_model_routed(
                                route_match.route_id.as_str(),
                                model_name,
                                &routing_result.upstream,
                            );
                            if routing_result.is_default {
                                metrics.record_default_upstream(route_match.route_id.as_str());
                            }
                            if let Some(provider) = routing_result.provider {
                                metrics.record_provider_override(
                                    route_match.route_id.as_str(),
                                    &routing_result.upstream,
                                    provider.as_str(),
                                );
                            }
                        }
                    }
                } else if let Some(ref default_upstream) = model_routing.default_upstream {
                    // No model in the headers or the body, use default upstream
                    debug!(
                        correlation_id = %ctx.trace_id,
                        route_id = %route_match.route_id,
                        upstream = %default_upstream,
                        "Model-based routing using default upstream (no model named)"
                    );
                    ctx.record_model_routing(default_upstream, None, None);
                    model_routing_applied = true;

                    // Record metrics for no model header case
                    if let Some(metrics) = get_model_routing_metrics() {
                        metrics.record_no_model_header(route_match.route_id.as_str());
                    }
                }
            }
        }

        // Regular route with upstream (if model routing didn't set it)
        if !model_routing_applied {
            if let Some(ref upstream) = route_match.config.upstream {
                ctx.upstream = Some(upstream.clone());
                trace!(
                    correlation_id = %ctx.trace_id,
                    route_id = %route_match.route_id,
                    upstream = %upstream,
                    "Upstream configured for route"
                );
            } else {
                // Route matched but has no valid upstream (e.g. invalid backend
                // kind, denied cross-namespace ref). Return HTTP 500 per Gateway
                // API spec — the route exists but cannot be fulfilled.
                warn!(
                    correlation_id = %ctx.trace_id,
                    route_id = %route_match.route_id,
                    "Route has no upstream configured, returning 500"
                );
                self.write_proxy_error(
                    session,
                    ctx,
                    handlers::ProxyError::text(500, "Internal Server Error"),
                )
                .await?;
                return Err(Error::explain(
                    ErrorType::HTTPStatus(500),
                    "Route has no valid upstream",
                ));
            }
        }

        // === Fallback routing ===
        // The fallback upstreams `skip-if-unhealthy` passes over, looked up
        // for the decisions this attempt, and a failure of it, take.
        ctx.unhealthy_fallbacks = match route_match.config.fallback.as_ref() {
            Some(config) => self.unhealthy_fallbacks(config).await,
            None => Vec::new(),
        };
        if let Some(mut pending) = ctx.pending_fallback.take() {
            // The attempt before this one failed in a way the route's
            // fallback catches (`fail_to_connect`, `error_while_proxy`,
            // `should_retry_response` decided it): this attempt goes to the
            // next fallback upstream.
            ctx.upstream = Some(pending.from_upstream.clone());
            // The fallback decided on lost its last healthy target since and
            // is marked `skip-if-unhealthy`: the next one instead, if any is
            // left (else it stays, and finds no target to select).
            if ctx
                .unhealthy_fallbacks
                .contains(&pending.decision.next_upstream)
            {
                if let Some(config) = route_match.config.fallback.as_ref() {
                    let model = fallback_model(ctx, &req_header.headers);
                    let mut tried = ctx.tried_upstreams().to_vec();
                    if !tried.contains(&pending.from_upstream) {
                        tried.push(pending.from_upstream.clone());
                    }
                    if let Some(decision) =
                        FallbackEvaluator::new(config, &tried, ctx.fallback_attempt)
                            .skipping_unhealthy(&ctx.unhealthy_fallbacks)
                            .decide(pending.decision.reason.clone(), model.as_deref())
                            .into_decision()
                    {
                        pending.decision = decision;
                    }
                }
            }
            // A body rewritten for an earlier fallback is not this one's.
            ctx.fallback_request_body = None;
            // The body as the client sent it: still held when no attempt
            // forwarded it, else in the retry buffer that replays it.
            let body = ctx
                .request_body_replacement
                .clone()
                .or_else(|| ctx.validated_request_body.clone())
                .or_else(|| session.as_ref().get_retry_buffer());
            apply_fallback(
                ctx,
                route_match.route_id.as_str(),
                &pending.from_upstream,
                pending.decision,
                &req_header.headers,
                body,
            );
        } else if let Some(current) = fallen_back_to {
            // A retry after the request fell back stays on that fallback
            // (another address of its target, a `retry-policy` retry): the
            // upstream it fell back from has already failed it.
            ctx.upstream = Some(current);
        } else if let Some(ref fallback_config) = route_match.config.fallback {
            // Pre-request triggers: the primary's health, the token budget.
            let upstream_name = ctx.upstream.clone().unwrap_or_default();

            // Check if primary upstream is healthy
            let is_healthy = if let Some(pool) = self.upstream_pools.get(&upstream_name).await {
                pool.has_healthy_targets().await
            } else {
                false // Pool not found, treat as unhealthy
            };

            // Check if budget is exhausted (for inference routes)
            let is_budget_exhausted = ctx.inference_budget_exhausted;

            let current_model = fallback_model(ctx, &req_header.headers);
            // A body rewritten for an earlier attempt's fallback is not this
            // attempt's.
            ctx.fallback_request_body = None;

            // Evaluate pre-request fallback conditions
            let outcome = FallbackEvaluator::new(
                fallback_config,
                ctx.tried_upstreams(),
                ctx.fallback_attempt,
            )
            .skipping_unhealthy(&ctx.unhealthy_fallbacks)
            .should_fallback_before_request(
                &upstream_name,
                is_healthy,
                is_budget_exhausted,
                current_model.as_deref(),
            );
            match outcome {
                FallbackOutcome::Fallback(decision) => {
                    let body = ctx
                        .request_body_replacement
                        .clone()
                        .or_else(|| ctx.validated_request_body.clone());
                    apply_fallback(
                        ctx,
                        route_match.route_id.as_str(),
                        &upstream_name,
                        decision,
                        &req_header.headers,
                        body,
                    );
                }
                FallbackOutcome::Exhausted => record_fallback_exhausted(ctx),
                FallbackOutcome::NotTriggered => {}
            }
        }

        debug!(
            correlation_id = %ctx.trace_id,
            route_id = %route_match.route_id,
            upstream = ?ctx.upstream,
            method = %req_header.method,
            path = %req_header.uri.path(),
            host = ctx.host.as_deref().unwrap_or("-"),
            client_ip = %ctx.client_ip,
            "Processing request"
        );

        // Get upstream pool (skip for static routes)
        if ctx
            .upstream
            .as_ref()
            .is_some_and(|u| u.starts_with("_static_"))
        {
            // Static routes are handled in request_filter, should not reach here
            return Err(Error::explain(
                ErrorType::InternalError,
                "Static route should be handled in request_filter",
            ));
        }

        // Each pass is one attempt: at the upstream chosen above, then at the
        // fallback an upstream with no target to select sends the request to.
        loop {
            // A copy, not a borrow of `ctx`: the attempt's bookkeeping below takes
            // `ctx` mutably.
            let upstream_id = ctx.upstream.clone().ok_or_else(|| {
                Error::explain(ErrorType::InternalError, "No upstream configured")
            })?;
            let upstream_name = &upstream_id;

            trace!(
                correlation_id = %ctx.trace_id,
                upstream = %upstream_name,
                "Looking up upstream pool"
            );

            let pool = self
                .upstream_pools
                .get(upstream_name)
                .await
                .ok_or_else(|| {
                    error!(
                        correlation_id = %ctx.trace_id,
                        upstream = %upstream_name,
                        "Upstream pool not found"
                    );
                    self.log_manager.log_request_error(
                        "error",
                        "Upstream pool not found",
                        &ctx.trace_id,
                        ctx.route_id.as_deref(),
                        Some(upstream_name),
                        None,
                    );
                    Error::explain(
                        ErrorType::InternalError,
                        format!("Upstream pool '{}' not found", upstream_name),
                    )
                })?;

            // Retry *peer selection*, which fails only when the pool has no
            // healthy member. This is deliberately not `retry-policy.max-attempts`:
            // that governs retrying the request, and conflating the two meant a
            // route configured for request resilience got extra tries at picking a
            // backend instead -- an operation that rarely fails, and where retrying
            // only delays the error.
            const PEER_SELECTION_ATTEMPTS: u32 = 2;
            let max_retries = PEER_SELECTION_ATTEMPTS;

            // A call that finds an earlier attempt's target is a retry: that
            // attempt is over, and the selection below replaces its target.
            ctx.end_earlier_attempt().await;

            // Delay before this attempt at the *request*, from the route's policy.
            // upstream_peer is re-entered by Pingora's retry loop, so this is where
            // the backoff belongs.
            // Count first, then decide: this call *is* attempt N, so gating on
            // the pre-increment value skipped the backoff before the first retry.
            ctx.request_attempts += 1;
            request_metrics::record_upstream_attempt(
                &self.metrics,
                &self.scoped_metrics,
                upstream_name,
                ctx.route_id.as_deref().unwrap_or("unknown"),
                &ctx.scope(),
            );
            if ctx.request_attempts > 1 {
                if let Some(policy) = route_match.config.retry_policy.as_ref() {
                    let backoff = policy.backoff_for(ctx.request_attempts);
                    if !backoff.is_zero() {
                        trace!(
                            correlation_id = %ctx.trace_id,
                            attempt = ctx.request_attempts,
                            backoff_ms = backoff.as_millis(),
                            "Backing off before retrying the request"
                        );
                        tokio::time::sleep(backoff).await;
                    }
                }
            }

            trace!(
                correlation_id = %ctx.trace_id,
                upstream = %upstream_name,
                max_retries = max_retries,
                "Starting upstream peer selection"
            );

            // What client-aware balancers key on. This used to be `None`, so on
            // the main proxy path `ip-hash` hashed nothing and sent every client
            // to the same target, consistent/maglev hashing by client IP did the
            // same, and a sticky-session cookie was never read back.
            let selection_ctx = selection_context(session.req_header(), ctx);

            let mut last_error = None;
            let selection_start = std::time::Instant::now();

            // The tokens an earlier attempt queued are off its target's queue
            // once this attempt starts: they move to the target chosen below.
            ctx.token_queue = None;
            let estimated_tokens = if ctx.inference_estimated_tokens > 0 {
                ctx.inference_estimated_tokens
            } else {
                ctx.inference_queue_estimate
            };

            for attempt in 1..=max_retries {
                ctx.upstream_attempts = attempt;

                trace!(
                    correlation_id = %ctx.trace_id,
                    upstream = %upstream_name,
                    attempt = attempt,
                    max_retries = max_retries,
                    "Attempting to select upstream peer"
                );

                match pool
                    .select_peer_queuing_tokens(Some(&selection_ctx), estimated_tokens)
                    .await
                {
                    Ok((mut peer, metadata, trial, target, queued)) => {
                        // `least_tokens_queued`: the request's tokens are queued
                        // on the target until the request ends (see `logging`).
                        ctx.token_queue = queued;
                        let selection_duration = selection_start.elapsed();
                        let peer_addr = peer.address().to_string();

                        // Copy sticky session metadata to context for response_filter
                        if metadata.contains_key("sticky_session_new") {
                            ctx.sticky_session_new_assignment = true;
                            ctx.sticky_session_set_cookie =
                                metadata.get("sticky_set_cookie_header").cloned();
                            ctx.sticky_target_index = metadata
                                .get("sticky_target_index")
                                .and_then(|s| s.parse().ok());

                            trace!(
                                correlation_id = %ctx.trace_id,
                                sticky_target_index = ?ctx.sticky_target_index,
                                "New sticky session assignment, will set cookie"
                            );
                        }

                        debug!(
                            correlation_id = %ctx.trace_id,
                            upstream = %upstream_name,
                            peer_address = %peer_addr,
                            attempt = attempt,
                            selection_duration_us = selection_duration.as_micros(),
                            sticky_session_hit = metadata.contains_key("sticky_session_hit"),
                            sticky_session_new = ctx.sticky_session_new_assignment,
                            "Selected upstream peer"
                        );
                        // Track the active request for the drain lifecycle, and
                        // record the target: this attempt's result is reported
                        // under it, not under the address a hostname resolved to.
                        ctx.record_selection(&pool, peer_addr, target.clone(), trial);
                        // Selecting the target is where an open breaker whose
                        // timeout has passed turns half-open.
                        request_metrics::refresh_breaker_state(
                            &self.metrics,
                            &self.scoped_metrics,
                            &pool,
                            &target,
                            &ctx.scope(),
                        )
                        .await;
                        // Apply per-route policy timeout (lowest priority)
                        if let Some(ref rc) = ctx.route_config {
                            if let Some(timeout_secs) = rc.policies.timeout_secs {
                                peer.options.read_timeout = Some(Duration::from_secs(timeout_secs));
                            }
                        }

                        // Apply filter timeout overrides (higher priority, overwrites policy)
                        if let Some(connect_secs) = ctx.filter_connect_timeout_secs {
                            peer.options.connection_timeout =
                                Some(Duration::from_secs(connect_secs));
                        }
                        if let Some(upstream_secs) = ctx.filter_upstream_timeout_secs {
                            peer.options.read_timeout = Some(Duration::from_secs(upstream_secs));
                        }

                        // A retry policy's per-attempt timeout caps each try.
                        // Without it, three attempts against a black-holed
                        // upstream each wait the full connect timeout, so a policy
                        // meant to improve availability triples the worst-case
                        // latency instead.
                        if let Some(per_attempt) = route_match
                            .config
                            .retry_policy
                            .as_ref()
                            .and_then(|p| p.per_attempt_timeout)
                        {
                            peer.options.connection_timeout = Some(per_attempt);
                        }

                        return Ok(Box::new(peer));
                    }
                    Err(e) => {
                        warn!(
                            correlation_id = %ctx.trace_id,
                            upstream = %upstream_name,
                            attempt = attempt,
                            max_retries = max_retries,
                            error = %e,
                            "Failed to select upstream peer"
                        );
                        last_error = Some(e);

                        if attempt < max_retries {
                            // Exponential backoff (using pingora-timeout for efficiency)
                            let backoff = Duration::from_millis(100 * 2_u64.pow(attempt - 1));
                            trace!(
                                correlation_id = %ctx.trace_id,
                                backoff_ms = backoff.as_millis(),
                                "Backing off before retry"
                            );
                            sleep(backoff).await;
                        }
                    }
                }
            }

            let selection_duration = selection_start.elapsed();
            error!(
                correlation_id = %ctx.trace_id,
                upstream = %upstream_name,
                attempts = max_retries,
                selection_duration_ms = selection_duration.as_millis(),
                last_error = ?last_error,
                "All upstream selection attempts failed"
            );
            self.log_manager.log_request_error(
                "error",
                "All upstream selection attempts failed",
                &ctx.trace_id,
                ctx.route_id.as_deref(),
                Some(upstream_name),
                Some(format!("attempts={} error={:?}", max_retries, last_error)),
            );

            // The upstream has no target to select (each failing its health
            // check, or held open by its circuit breaker): the route's fallback
            // (`on-health-failure`) sends the request to its next upstream.
            // Nothing was sent to this one, so no breaker hears of it.
            if self.fallback_on_no_target(session, ctx, upstream_name) {
                continue;
            }

            // The request fell back and the upstream it is on cannot take it
            // either: no fallback is left.
            if ctx.used_fallback() {
                record_fallback_exhausted(ctx);
            }

            return Err(Error::explain(
                selection_error_type(last_error.as_ref(), ErrorType::InternalError),
                format!("All upstream attempts failed: {:?}", last_error),
            ));
        }
    }

    async fn request_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<bool, Box<Error>> {
        trace!(
            correlation_id = %ctx.trace_id,
            route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
            "Starting request filter phase"
        );

        // Note whether the client sent `Authorization` before anything can
        // change the request's headers: the response cache decides on what
        // the client sent, not on what an agent left of it.
        ctx.client_authorization =
            crate::cache_policy::RequestAuthorization::of(&session.req_header().headers);

        // The Protected Resource Metadata (RFC 9728) of MCP routes with
        // `authorization`. Answered ahead of anything route-specific: the
        // document sits outside every route's path, and a client reads it
        // before it has a token. Costs one empty-map check otherwise.
        if self.serve_mcp_resource_metadata(session, ctx).await? {
            return Ok(true);
        }

        // Apply per-listener timeouts from config. Resolved against the local
        // address the same way namespace matchers are, so these reach
        // wildcard-bound listeners too.
        if let Some(local_addr) = session
            .downstream_session
            .server_addr()
            .and_then(to_socket_addr)
        {
            let config = ctx
                .config
                .get_or_insert_with(|| self.config_manager.current());
            if let Some(listener) = listener_for_addr(&config.listeners, local_addr) {
                let request_timeout_secs = listener.request_timeout_secs;
                let keepalive_timeout_secs = listener.keepalive_timeout_secs;
                // Apply downstream read timeout
                session
                    .downstream_session
                    .set_read_timeout(Some(std::time::Duration::from_secs(request_timeout_secs)));
                // Store keepalive for response phase
                ctx.listener_keepalive_timeout_secs = Some(keepalive_timeout_secs);
            }
        }

        // Builtin routes are not counted: see `refuse_over_in_flight_limit`.
        let is_builtin = ctx
            .route_config
            .as_ref()
            .is_some_and(|r| r.service_type == zentinel_config::ServiceType::Builtin);
        if !is_builtin && self.refuse_over_in_flight_limit(session, ctx).await? {
            return Ok(true);
        }

        // Refuse a body declared larger than the limit before reading any of
        // it or connecting upstream. Chunked bodies, which declare no length,
        // are counted as they stream in `request_body_filter`.
        let declared_length = session
            .req_header()
            .headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());
        ctx.request_declared_length = declared_length;
        if let Some(declared) = declared_length {
            let global_limit = ctx
                .config
                .get_or_insert_with(|| self.config_manager.current())
                .limits
                .max_body_size_bytes;
            let limit = ctx.max_body_size(global_limit);
            if declared > limit as u64 {
                warn!(
                    correlation_id = %ctx.trace_id,
                    route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                    content_length = declared,
                    limit = limit,
                    "Request body size limit exceeded"
                );
                self.metrics.record_blocked_request("body_size_exceeded");
                ctx.request_refused_by_proxy = true;
                return Err(body_too_large());
            }
        }

        // Check rate limiting early (before other processing)
        // Fast path: skip if no rate limiting is configured for this route
        if let Some(route_id) = ctx.route_id.as_deref() {
            if self.rate_limit_manager.has_route_limiter(route_id) {
                // Headers are passed so a `header:<name>` key sees the
                // request's value. Passing none put every request into one
                // shared "unknown" bucket, whatever the header said.
                let headers = RequestHeaderAccessor(session.req_header());
                let rate_result = self
                    .rate_limit_manager
                    .check(route_id, &ctx.client_ip, &ctx.path, Some(&headers))
                    .await;

                // Store rate limit info for response headers (even if allowed)
                if rate_result.limit > 0 {
                    ctx.rate_limit_info = Some(super::context::RateLimitHeaderInfo {
                        limit: rate_result.limit,
                        remaining: rate_result.remaining,
                        reset_at: rate_result.reset_at,
                    });
                }

                if !rate_result.allowed {
                    use zentinel_config::RateLimitAction;

                    match rate_result.action {
                        RateLimitAction::Reject => {
                            warn!(
                                correlation_id = %ctx.trace_id,
                                route_id = route_id,
                                client_ip = %ctx.client_ip,
                                limiter = %rate_result.limiter,
                                limit = rate_result.limit,
                                remaining = rate_result.remaining,
                                "Request rate limited"
                            );
                            self.metrics.record_blocked_request("rate_limited");
                            request_metrics::record_rate_limit_hit(
                                &self.scoped_metrics,
                                route_id,
                                request_metrics::rate_limit_policy(&rate_result.limiter),
                                &ctx.scope(),
                            );

                            // Audit log the rate limit
                            let audit_entry = AuditLogEntry::rate_limited(
                                &ctx.trace_id,
                                &ctx.method,
                                &ctx.path,
                                &ctx.client_ip,
                                &rate_result.limiter,
                            )
                            .with_route_id(route_id)
                            .with_status_code(rate_result.status_code);
                            self.log_manager.log_audit(&audit_entry);

                            // Send rate limit response with headers
                            let body = rate_result
                                .message
                                .unwrap_or_else(|| "Rate limit exceeded".to_string());

                            // Build response with rate limit headers
                            // The local token bucket knows exactly when the next
                            // token arrives; round that up to whole seconds.
                            let retry_after = match rate_result.suggested_delay_ms {
                                Some(ms) => ms.div_ceil(1000).max(1),
                                None => rate_result.reset_at.saturating_sub(
                                    std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .unwrap_or_default()
                                        .as_secs(),
                                ),
                            };
                            // The route's page for the status, if it has
                            // one, with the rate-limit headers kept (#557).
                            let refusal = rate_limit_refusal(
                                rate_result.status_code,
                                &body,
                                handlers::rate_limit_headers(
                                    rate_result.limit,
                                    rate_result.remaining,
                                    rate_result.reset_at,
                                    retry_after,
                                ),
                            );
                            self.write_proxy_error(session, ctx, refusal).await?;
                            return Ok(true); // Request complete, don't continue
                        }
                        RateLimitAction::LogOnly => {
                            debug!(
                                correlation_id = %ctx.trace_id,
                                route_id = route_id,
                                "Rate limit exceeded (log only mode)"
                            );
                            // Continue processing
                        }
                        RateLimitAction::Delay => {
                            // Apply delay if suggested by rate limiter
                            if let Some(delay_ms) = rate_result.suggested_delay_ms {
                                // Cap delay at the configured maximum
                                let actual_delay = delay_ms.min(rate_result.max_delay_ms);

                                if actual_delay > 0 {
                                    debug!(
                                        correlation_id = %ctx.trace_id,
                                        route_id = route_id,
                                        suggested_delay_ms = delay_ms,
                                        max_delay_ms = rate_result.max_delay_ms,
                                        actual_delay_ms = actual_delay,
                                        "Applying rate limit delay"
                                    );

                                    tokio::time::sleep(std::time::Duration::from_millis(
                                        actual_delay,
                                    ))
                                    .await;
                                }
                            }
                            // Continue processing after delay
                        }
                    }
                }
            }
        }

        // Geo filtering
        if let Some(route_id) = ctx.route_id.as_deref() {
            if let Some(ref route_config) = ctx.route_config {
                for filter_id in &route_config.filters {
                    if let Some(result) = self.geo_filter_manager.check(filter_id, &ctx.client_ip) {
                        // Store country code for response header
                        ctx.geo_country_code = result.country_code.clone();
                        ctx.geo_lookup_performed = true;

                        if !result.allowed {
                            warn!(
                                correlation_id = %ctx.trace_id,
                                route_id = route_id,
                                client_ip = %ctx.client_ip,
                                country = ?result.country_code,
                                filter_id = %filter_id,
                                "Request blocked by geo filter"
                            );
                            self.metrics.record_blocked_request("geo_blocked");

                            // Audit log the geo block
                            let audit_entry = AuditLogEntry::new(
                                &ctx.trace_id,
                                AuditEventType::Blocked,
                                &ctx.method,
                                &ctx.path,
                                &ctx.client_ip,
                            )
                            .with_route_id(route_id)
                            .with_status_code(result.status_code)
                            .with_reason(format!(
                                "Geo blocked: country={}, filter={}",
                                result.country_code.as_deref().unwrap_or("unknown"),
                                filter_id
                            ));
                            self.log_manager.log_audit(&audit_entry);

                            // Send geo block response
                            let body = result
                                .block_message
                                .unwrap_or_else(|| "Access denied".to_string());

                            self.write_proxy_error(
                                session,
                                ctx,
                                handlers::ProxyError::text(result.status_code, &body),
                            )
                            .await?;
                            return Ok(true); // Request complete, don't continue
                        }

                        // Only check first geo filter that matches
                        break;
                    }
                }
            }
        }

        // Route-level filters (CORS preflight, Timeout, Log)
        // Clone the Arc to avoid borrow conflict between &Config and &mut ctx
        let config_for_filters = std::sync::Arc::clone(
            ctx.config
                .get_or_insert_with(|| self.config_manager.current()),
        );
        if super::filters::apply_request_filters(session, ctx, &config_for_filters).await? {
            return Ok(true); // Filter handled request (e.g. CORS preflight)
        }

        // An MCP route that is an OAuth protected resource takes no request
        // without a valid access token. Decided from the headers alone, before
        // the multiplexer, the agents or the route's policy see the request; a
        // CORS preflight was answered above and needs none.
        if self.authenticate_mcp_caller(session, ctx).await? {
            return Ok(true);
        }

        // A route fronting several MCP upstreams is answered here rather than
        // forwarded: the upstream a call belongs to is named in the body, and a
        // listing has to be merged from several answers. Costs nothing on any
        // other route.
        if self.serve_mcp_multiplex(session, ctx).await? {
            return Ok(true);
        }

        // Check for WebSocket upgrade requests
        let is_websocket_upgrade = session
            .req_header()
            .headers
            .get(http::header::UPGRADE)
            .map(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"))
            .unwrap_or(false);

        if is_websocket_upgrade {
            ctx.is_websocket_upgrade = true;

            // Check if route allows WebSocket upgrades
            if let Some(ref route_config) = ctx.route_config {
                if !route_config.websocket {
                    warn!(
                        correlation_id = %ctx.trace_id,
                        route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                        client_ip = %ctx.client_ip,
                        "WebSocket upgrade rejected: not enabled for route"
                    );

                    self.metrics.record_blocked_request("websocket_not_enabled");

                    // Audit log the rejection
                    let audit_entry = AuditLogEntry::new(
                        &ctx.trace_id,
                        AuditEventType::Blocked,
                        &ctx.method,
                        &ctx.path,
                        &ctx.client_ip,
                    )
                    .with_route_id(ctx.route_id.as_deref().unwrap_or("unknown"))
                    .with_action("websocket_rejected")
                    .with_reason("WebSocket not enabled for route");
                    self.log_manager.log_audit(&audit_entry);

                    // Send 403 Forbidden response
                    self.write_proxy_error(
                        session,
                        ctx,
                        handlers::ProxyError::text(403, "WebSocket not enabled for this route"),
                    )
                    .await?;
                    return Ok(true); // Request complete, don't continue
                }

                debug!(
                    correlation_id = %ctx.trace_id,
                    route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                    "WebSocket upgrade request allowed"
                );

                // Check for WebSocket frame inspection
                if route_config.websocket_inspection {
                    // The proxy decodes the frames it inspects and implements
                    // no WebSocket extension. An extension that was
                    // negotiated would change what the frames look like (a
                    // compressed frame sets RSV1 and carries compressed
                    // payload), so none is offered to the upstream: the
                    // whole header goes, whatever the extension, in however
                    // many lines.
                    if session
                        .req_header_mut()
                        .remove_header("Sec-WebSocket-Extensions")
                        .is_some()
                    {
                        debug!(
                            correlation_id = %ctx.trace_id,
                            route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                            "WebSocket extensions not offered to the upstream: \
                             the route inspects frames"
                        );
                    }

                    // Which agents see the frames is decided at the
                    // upgrade, from the route's filter chain (#586).
                    ctx.websocket_inspection_enabled = true;
                    ctx.websocket_max_frame_size = route_config.websocket_max_frame_size;

                    debug!(
                        correlation_id = %ctx.trace_id,
                        route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                        max_frame_size = ctx.websocket_max_frame_size,
                        "WebSocket frame inspection enabled"
                    );
                }
            }
        }

        // Use cached route config from upstream_peer (avoids duplicate route matching)
        // Handle static file and builtin routes
        if let Some(route_config) = ctx.route_config.clone() {
            // The header limits apply to a request these routes answer as they
            // do to one that is proxied, before any agent is called.
            if matches!(
                route_config.service_type,
                zentinel_config::ServiceType::Static | zentinel_config::ServiceType::Builtin
            ) {
                self.enforce_header_limits(session, ctx)?;
            }
            if route_config.service_type == zentinel_config::ServiceType::Static {
                trace!(
                    correlation_id = %ctx.trace_id,
                    route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                    "Handling static file route"
                );
                // The route's agent filters decide before the file is served,
                // as they do before a request is proxied. Only request headers
                // are sent: the route serves GET and HEAD, and its body is
                // never read. A route without filters pays nothing.
                if !route_config.filters.is_empty() {
                    // Agents see the trace ID in `X-Correlation-Id`, as on a
                    // proxied route.
                    set_correlation_header(session.req_header_mut(), &ctx.trace_id);
                    let (client_addr, client_port) = Self::agent_client(session, ctx);
                    if let Err(e) = self
                        .process_agents(session, ctx, &client_addr, client_port)
                        .await
                    {
                        return self.answer_agent_refusal(session, ctx, e).await;
                    }
                }
                // Create a minimal RouteMatch for the handler
                let route_match = crate::routing::RouteMatch {
                    route_id: zentinel_common::RouteId::new(ctx.route_id.as_deref().unwrap_or("")),
                    config: route_config.clone(),
                    scope: ctx.scope(),
                };
                return self.handle_static_route(session, ctx, &route_match).await;
            } else if route_config.service_type == zentinel_config::ServiceType::Builtin {
                trace!(
                    correlation_id = %ctx.trace_id,
                    route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                    builtin_handler = ?route_config.builtin_handler,
                    "Handling builtin route"
                );
                // The route's agent filters decide before the handler
                // answers, as they do before a request is proxied: only
                // request headers are sent, as on a static route.
                if !route_config.filters.is_empty() {
                    let (client_addr, client_port) = Self::agent_client(session, ctx);
                    if let Err(e) = self
                        .process_agents(session, ctx, &client_addr, client_port)
                        .await
                    {
                        return self.answer_agent_refusal(session, ctx, e).await;
                    }
                }
                // Create a minimal RouteMatch for the handler
                let route_match = crate::routing::RouteMatch {
                    route_id: zentinel_common::RouteId::new(ctx.route_id.as_deref().unwrap_or("")),
                    config: route_config.clone(),
                    scope: ctx.scope(),
                };
                return self.handle_builtin_route(session, ctx, &route_match).await;
            }
        }

        // The virtual key of an inference route with `keys`: a request
        // without one of them is refused here, before its body is read or
        // any upstream is contacted, and the client's credential of one
        // with a known key is removed.
        if self.check_inference_key(session, ctx).await? {
            return Ok(true);
        }

        // The body of an inference route whose token limits, budget, cost
        // attribution, model routing or key model allowlist need it is read
        // here, once the checks that can refuse a request without reading
        // one are done, and before an upstream is chosen.
        self.read_inference_request_body(session, ctx).await?;

        // The models a virtual key may request, on the model the request
        // names.
        if self.check_inference_key_model(session, ctx).await? {
            return Ok(true);
        }

        if super::inference_cache::route_response_cache(ctx).is_none() {
            // Token rate limit and budget of an inference route, on the
            // estimate of that body.
            if self.check_inference_limits(session, ctx).await? {
                return Ok(true);
            }

            // Prompt check of an inference route. It needs the request body,
            // so it runs once the checks that can refuse a request without
            // reading one are done.
            if self.check_prompt_guardrail(session, ctx).await? {
                return Ok(true);
            }

            // PII check of an inference route whose `pii-detection` action
            // is `block`, on the same body, also before an upstream is
            // chosen.
            if self.check_pii_guardrail(session, ctx).await? {
                return Ok(true);
            }
        } else {
            // A route with a `response-cache` (#941): the guardrails first,
            // so a hit never skips one that would refuse the same body, then
            // the cache, then -- only for a request the cache does not
            // answer -- the token limits and budget, so a hit is counted
            // against neither.
            if self.check_prompt_guardrail(session, ctx).await? {
                return Ok(true);
            }
            if self.check_pii_guardrail(session, ctx).await? {
                return Ok(true);
            }
            let hit = self.look_up_inference_cache(session, ctx);
            if !hit && self.check_inference_limits(session, ctx).await? {
                return Ok(true);
            }
        }

        // API validation for API routes
        if let Some(route_id) = ctx.route_id.clone() {
            if let Some(validator) = self.validators.get(&route_id).await {
                trace!(
                    correlation_id = %ctx.trace_id,
                    route_id = %route_id,
                    "Running API schema validation"
                );
                if let Some(result) = self
                    .validate_api_request(session, ctx, &route_id, &validator)
                    .await?
                {
                    debug!(
                        correlation_id = %ctx.trace_id,
                        route_id = %route_id,
                        validation_passed = result,
                        "API validation complete"
                    );
                    return Ok(result);
                }
            }
        }

        let (client_addr, client_port) = Self::agent_client(session, ctx);

        let req_header = session.req_header_mut();

        // Add correlation ID header
        set_correlation_header(req_header, &ctx.trace_id);
        req_header.insert_header("X-Forwarded-By", "Zentinel").ok();

        self.enforce_header_limits(session, ctx)?;

        // Process through external agents
        trace!(
            correlation_id = %ctx.trace_id,
            "Processing request through agents"
        );
        // A tool call proxied by a multiplexing MCP route has been through
        // the agents already, in `serve_mcp_multiplex`.
        let header_agents = if ctx.request_agents_processed {
            Ok(())
        } else {
            self.process_agents(session, ctx, &client_addr, client_port)
                .await
        };
        let agents = match header_agents {
            // `request-body-mode "inspect-first"`: the whole body is
            // decided on here, before any upstream is chosen (#608).
            Ok(()) => self.inspect_request_body_first(session, ctx).await,
            Err(e) => Err(e),
        };
        if let Err(e) = agents {
            return self.answer_agent_refusal(session, ctx, e).await;
        }

        // A hit of the inference response cache is answered only now, once
        // API schema validation and the route's agents (with `inspect-first`
        // for request bodies, which a route with a `response-cache` must
        // use) have allowed the request.
        if self.serve_inference_cache_hit(session, ctx).await? {
            return Ok(true);
        }

        trace!(
            correlation_id = %ctx.trace_id,
            "Request filter phase complete, forwarding to upstream"
        );

        Ok(false) // Continue processing
    }

    /// Process incoming request body chunks.
    /// Used for body size enforcement and WAF/agent inspection.
    ///
    /// Supports two modes:
    /// - **Buffer mode** (default): Buffer chunks until end of stream, then send to agents.
    ///   A body longer than `max-inspection-bytes` is not sent; each agent's
    ///   `failure-mode` decides (see `request_body_over_inspection_limit`)
    /// - **Stream mode**: Send each chunk immediately to agents as it arrives
    async fn request_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<(), Box<Error>> {
        use zentinel_config::BodyStreamingMode;

        // A proxied MCP tool call supplies its own body. The downstream body was
        // read in `request_filter` to find out which upstream the call belongs
        // to, so Pingora has nothing left to forward and arrives here once with
        // `None` and end-of-stream set. Handing it the rewritten body then is
        // what actually sends it: `upstream_end_of_body` is already true, and
        // the guard that drops empty writes only applies before end of stream.
        //
        // Policy has already run on this request in `request_filter`, on the
        // body as the client sent it, so it is deliberately not re-run here
        // against the rewritten one.
        if let Some(call) = ctx.mcp_proxied_call.as_ref() {
            trace!(
                correlation_id = %ctx.trace_id,
                end_of_stream = end_of_stream,
                "Substituting the body of a proxied MCP tool call"
            );
            // Replace whatever the retry buffer holds -- that is the body as
            // the client sent it, still carrying the prefix the upstream does
            // not know.
            if end_of_stream {
                *body = Some(Bytes::from(call.body.clone()));
            } else {
                *body = None;
            }
            return Ok(());
        }

        // A retry is given the body from its start again.
        ctx.restart_request_body();

        // A body consumed for API schema validation is forwarded from here, in
        // one piece at end of stream; everything below then sees it as usual.
        //
        // A fallback with a model mapping is sent the body with the mapped
        // model instead. The body as read is kept then, so that a retry
        // through `upstream_peer` can rewrite it again for its upstream.
        //
        // A body a body agent replaced or dropped, once decided on as a
        // whole, is sent in place of the client's on every attempt: a retry
        // replays the body as the client sent it, and the agents have
        // decided on that already, so it is not sent to them again.
        let mut replayed_replacement = false;
        if ctx.websocket_upgraded {
            // After the 101, what the client sends is the connection's data,
            // which none of the bodies below stands in for.
        } else if let Some(mapped) = ctx.fallback_request_body.as_ref() {
            *body = if end_of_stream {
                Some(mapped.clone())
            } else {
                None
            };
        } else if let Some(replacement) = ctx.request_body_replacement.as_ref() {
            *body = if end_of_stream {
                Some(replacement.clone())
            } else {
                None
            };
            ctx.validated_request_body = None;
            replayed_replacement = true;
        } else if ctx.validated_request_body.is_some() {
            *body = if end_of_stream {
                ctx.validated_request_body.take()
            } else {
                None
            };
        }

        // MCP / A2A policy. Runs before agent inspection because it decides
        // whether the request may be made at all, from data already in hand;
        // agents decide whether its contents are safe.
        // A retry's body has been judged already.
        if !ctx.agentic_body_passed || ctx.websocket_upgraded {
            self.evaluate_agentic_policy(session, body.as_ref(), end_of_stream, ctx)
                .await?;
            ctx.agentic_body_passed |= end_of_stream;
        }

        // Handle WebSocket frame inspection (client -> server). A body sent
        // with the upgrade request is not the connection's data, and is
        // checked below.
        if ctx.websocket_upgraded || is_websocket_handshake_without_body(session, ctx) {
            if !ctx.request_body_held.is_empty() {
                // The upstream answered with a 101 before the body the
                // agents wait for was complete. Pingora reads what follows
                // as the connection's data, and the part held for the
                // agents, which they have not decided on, is not sent.
                warn!(
                    correlation_id = %ctx.trace_id,
                    held_bytes = ctx.request_body_held.len(),
                    "WebSocket upgrade before the request body was complete; \
                     the part held for the body agents is not forwarded"
                );
                ctx.request_body_held.clear();
            }
            if let Some(ref handler) = ctx.websocket_handler {
                let result = handler.process_client_data(body.take()).await;
                match result {
                    crate::websocket::ProcessResult::Forward(data) => {
                        *body = data;
                    }
                    crate::websocket::ProcessResult::Close { reason, forward } => {
                        // An agent closed the connection. The client is sent
                        // its close frame, written to it directly as for a
                        // frame that cannot be decoded below. Unless frames
                        // before it go on to the upstream (below), the
                        // connection then ends; `fail_to_proxy` writes
                        // nothing after the close frame. A close decided on
                        // a frame from the upstream has had its close frame
                        // sent by `response_body_filter` already.
                        if !ctx.websocket_closed_by_proxy {
                            ctx.websocket_closed_by_proxy = true;
                            warn!(
                                correlation_id = %ctx.trace_id,
                                agent_correlation_id = %ctx.agent_correlation_id(),
                                code = reason.code,
                                reason = %reason.reason,
                                "WebSocket connection closed by agent (client->server)"
                            );
                            send_close_frame_to_client(session, handler, &reason, &ctx.trace_id)
                                .await;
                        }
                        if forward.is_empty() {
                            return Err(Error::explain(
                                ErrorType::InternalError,
                                format!("WebSocket closed: {} {}", reason.code, reason.reason),
                            ));
                        }
                        // The frames that came before it in the same data
                        // were allowed, and go to the upstream first, as
                        // before a frame that cannot be decoded below. The
                        // connection then ends with the client's answer to
                        // the close frame, or its next data, or the next
                        // data from the upstream: if one of them is read
                        // before those frames have been written to the
                        // upstream, it ends the connection first and they
                        // are not delivered.
                        *body = Some(forward);
                    }
                    crate::websocket::ProcessResult::Undecodable { reason, forward } => {
                        // A frame the proxy cannot decode is not forwarded.
                        // The client is told why with a close frame, which
                        // is written to it directly: what this filter
                        // returns goes to the upstream. Then the connection
                        // ends.
                        if !ctx.websocket_closed_by_proxy {
                            ctx.websocket_closed_by_proxy = true;
                            self.metrics
                                .record_blocked_request("websocket_frame_undecodable");
                            send_close_frame_to_client(session, handler, &reason, &ctx.trace_id)
                                .await;
                        }
                        if forward.is_empty() {
                            return Err(Error::explain(
                                ErrorType::InternalError,
                                format!("WebSocket closed: {} {}", reason.code, reason.reason),
                            ));
                        }
                        // The frames that came before it in the same data
                        // were allowed, and go to the upstream first. The
                        // connection ends with the client's answer to the
                        // close frame, or its next data, or the next data
                        // from the upstream: if one of them is read before
                        // those frames have been written to the upstream,
                        // it ends the connection first and they are not
                        // delivered.
                        *body = Some(forward);
                    }
                }
            }
            // Skip normal body processing for WebSocket
            return Ok(());
        }

        // Track request body size
        let chunk_len = body.as_ref().map(|b| b.len()).unwrap_or(0);
        if chunk_len > 0 {
            ctx.request_body_bytes += chunk_len as u64;

            trace!(
                correlation_id = %ctx.trace_id,
                chunk_size = chunk_len,
                total_body_bytes = ctx.request_body_bytes,
                end_of_stream = end_of_stream,
                streaming_mode = ?ctx.request_body_streaming_mode,
                "Processing request body chunk"
            );

            // Check body size limit (use cached config). This catches bodies
            // whose length was not declared up front; a Content-Length over
            // the limit is refused in `request_filter` before any upstream is
            // contacted.
            let global_limit = ctx
                .config
                .get_or_insert_with(|| self.config_manager.current())
                .limits
                .max_body_size_bytes;
            let limit = ctx.max_body_size(global_limit);
            if ctx.request_body_bytes > limit as u64 {
                warn!(
                    correlation_id = %ctx.trace_id,
                    body_bytes = ctx.request_body_bytes,
                    limit = limit,
                    "Request body size limit exceeded"
                );
                self.metrics.record_blocked_request("body_size_exceeded");
                ctx.request_refused_by_proxy = true;
                return Err(body_too_large());
            }
        }

        // Body inspection for agents (WAF, etc.)
        if ctx.body_inspection_enabled
            && !ctx.body_inspection_agents.is_empty()
            && !replayed_replacement
        {
            let config = ctx
                .config
                .get_or_insert_with(|| self.config_manager.current());
            let max_inspection_bytes = config
                .waf
                .as_ref()
                .map(|w| w.body_inspection.max_inspection_bytes as u64)
                .unwrap_or(zentinel_config::waf::DEFAULT_MAX_INSPECTION_BYTES as u64);

            match ctx.request_body_streaming_mode {
                BodyStreamingMode::Stream => {
                    // Stream mode: send each chunk immediately
                    if body.is_some() {
                        self.process_body_chunk_streaming(body, end_of_stream, ctx)
                            .await?;
                    } else if end_of_stream
                        && !ctx.request_body_end_sent
                        && ctx.request_body_chunk_index > 0
                    {
                        // A chunked body ends with a call that carries no
                        // data. The agents were sent chunks of this body
                        // and have not been told it is over, so they get
                        // an empty last chunk: an agent that decides on
                        // the last chunk gets its turn. A body they were
                        // sent none of (no body, or one that is not
                        // inspected) is not sent a call of its own.
                        self.process_body_chunk_streaming(body, end_of_stream, ctx)
                            .await?;
                    }
                }
                BodyStreamingMode::Hybrid { buffer_threshold } => {
                    // Hybrid mode: buffer up to threshold, then stream
                    if ctx.body_bytes_inspected < buffer_threshold as u64 {
                        // Still in buffering phase. What is buffered is
                        // held back from the upstream until the agents
                        // have decided on it.
                        // Held as an empty chunk, not `None`: Pingora
                        // takes `None` for the end of the upstream body.
                        if let Some(chunk) = body.replace(Bytes::new()) {
                            let bytes_to_buffer = std::cmp::min(
                                chunk.len(),
                                (buffer_threshold as u64 - ctx.body_bytes_inspected) as usize,
                            );
                            ctx.body_buffer.extend_from_slice(&chunk[..bytes_to_buffer]);
                            ctx.body_bytes_inspected += bytes_to_buffer as u64;

                            // If we've reached threshold or end of stream, switch to streaming
                            if ctx.body_bytes_inspected >= buffer_threshold as u64 || end_of_stream
                            {
                                // Send buffered content first. An agent's
                                // replacement takes its place; the upstream
                                // has been sent the request's headers.
                                let replaced = self
                                    .send_buffered_body_to_agents(
                                        end_of_stream && chunk.len() == bytes_to_buffer,
                                        false,
                                        ctx,
                                    )
                                    .await?;
                                let mut forward = std::mem::take(&mut ctx.body_buffer);
                                if let Some(replaced) = replaced {
                                    forward = replaced.to_vec();
                                }

                                // If there's remaining data in this chunk, stream it
                                if bytes_to_buffer < chunk.len() {
                                    let remaining = chunk.slice(bytes_to_buffer..);
                                    let mut remaining_body = Some(remaining);
                                    self.process_body_chunk_streaming(
                                        &mut remaining_body,
                                        end_of_stream,
                                        ctx,
                                    )
                                    .await?;
                                    if let Some(rest) = remaining_body {
                                        forward.extend_from_slice(&rest);
                                    }
                                }
                                if !forward.is_empty() {
                                    *body = Some(Bytes::from(forward));
                                }
                            }
                        } else if end_of_stream && !ctx.body_buffer.is_empty() {
                            // The end arrived on its own, under the threshold.
                            let replaced =
                                self.send_buffered_body_to_agents(true, false, ctx).await?;
                            let held = Bytes::from(std::mem::take(&mut ctx.body_buffer));
                            *body = Some(replaced.unwrap_or(held));
                        }
                    } else {
                        // Past threshold, stream directly
                        self.process_body_chunk_streaming(body, end_of_stream, ctx)
                            .await?;
                    }
                }
                // The agents have decided on the whole body, or it is over
                // the limit and their failure modes let it through: what
                // follows of it goes on as it comes, and so does all of it on
                // a retry. (The other modes send agents the body in pieces,
                // which they may have changed, so they see a retry's again.)
                BodyStreamingMode::Buffer | BodyStreamingMode::InspectFirst
                    if ctx.request_body_decided => {}
                // `InspectFirst` was decided in `request_filter`, which
                // turns body inspection off here; should it not have run,
                // it is buffer mode.
                BodyStreamingMode::Buffer | BodyStreamingMode::InspectFirst => {
                    // Buffer mode: collect chunks until ready to send
                    if let Some(ref chunk) = body {
                        if ctx.body_bytes_inspected < max_inspection_bytes {
                            let bytes_to_inspect = std::cmp::min(
                                chunk.len() as u64,
                                max_inspection_bytes - ctx.body_bytes_inspected,
                            ) as usize;

                            ctx.body_buffer
                                .extend_from_slice(&chunk[..bytes_to_inspect]);
                            ctx.body_bytes_inspected += bytes_to_inspect as u64;

                            trace!(
                                correlation_id = %ctx.trace_id,
                                bytes_inspected = ctx.body_bytes_inspected,
                                max_inspection_bytes = max_inspection_bytes,
                                buffer_size = ctx.body_buffer.len(),
                                "Buffering body for agent inspection"
                            );
                        }
                    }

                    // Until the agents have decided, nothing is passed on:
                    // a refused body must not have reached the upstream.
                    // Held as an empty chunk, not `None`: Pingora takes
                    // `None` for the end of the upstream body.
                    if let Some(chunk) = body.replace(Bytes::new()) {
                        ctx.request_body_held.extend_from_slice(&chunk);
                    }

                    // Send when complete, or once the body is known to be
                    // longer than the limit. A body of exactly the limit is
                    // not over it until more follows, so it is held until
                    // the next call brings that or the end.
                    let over_limit = ctx.request_body_bytes > max_inspection_bytes;
                    let should_send = end_of_stream || over_limit;
                    if over_limit {
                        // Only the start of the body is buffered, and an
                        // agent must not decide on it as if it were the
                        // body: the agents' failure modes apply instead.
                        ctx.body_buffer.clear();
                        self.request_body_over_inspection_limit(ctx, max_inspection_bytes)
                            .await?;
                    } else if should_send && !ctx.body_buffer.is_empty() {
                        // The agents were sent the whole body (it is not
                        // over the limit), which is what is held. The
                        // upstream has been sent the request's headers.
                        let replaced = self
                            .send_buffered_body_to_agents(end_of_stream, false, ctx)
                            .await?;
                        ctx.body_buffer.clear();
                        if let Some(replaced) = replaced {
                            ctx.request_body_held = replaced.to_vec();
                            // Every later attempt sends it too.
                            ctx.request_body_replacement = Some(replaced);
                        }
                    }
                    if should_send {
                        // Allowed (a refusal returned above): pass on what
                        // was held, and from now on the rest as it comes.
                        ctx.request_body_decided = true;
                        let held = std::mem::take(&mut ctx.request_body_held);
                        if !held.is_empty() {
                            *body = Some(Bytes::from(held));
                        }
                    }
                }
            }
        }

        if end_of_stream {
            // The empty chunk that stands for one held back or dropped is not
            // needed at the end, where `None` is what ends the body. Pingora
            // would write it: on a chunked HTTP/1.1 body that is a terminating
            // chunk, and it writes its own after it.
            if body.as_ref().is_some_and(|b| b.is_empty()) {
                *body = None;
            }
            trace!(
                correlation_id = %ctx.trace_id,
                total_body_bytes = ctx.request_body_bytes,
                bytes_inspected = ctx.body_bytes_inspected,
                "Request body complete"
            );
        }

        Ok(())
    }

    async fn response_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<(), Box<Error>> {
        let status = upstream_response.status.as_u16();
        let duration = ctx.elapsed();

        trace!(
            correlation_id = %ctx.trace_id,
            status = status,
            "Starting response filter phase"
        );

        // Handle WebSocket 101 Switching Protocols
        if status == 101 && ctx.is_websocket_upgrade {
            // Set here rather than read from the session: Pingora runs the
            // filters over the 101 and the data the upstream sent after it in
            // the same batch, before it writes the 101 and marks the session
            // upgraded.
            ctx.websocket_upgraded = true;
            // The route's agents that subscribe to frames: only they see
            // them, each under its filter's failure mode and timeout (#586).
            if ctx.websocket_inspection_enabled {
                ctx.websocket_inspection_agents = self
                    .agent_manager
                    .route_agents_for_event(
                        &ctx.route_agents,
                        zentinel_agent_protocol::EventType::WebSocketFrame,
                    )
                    .await;
            }
            if ctx.websocket_inspection_enabled && !ctx.websocket_inspection_agents.is_empty() {
                // Create WebSocket inspector and handler with metrics
                let inspector = crate::websocket::WebSocketInspector::with_metrics(
                    self.agent_manager.clone(),
                    ctx.route_id
                        .clone()
                        .unwrap_or_else(|| "unknown".to_string()),
                    ctx.agent_correlation_id().to_string(),
                    ctx.client_ip.clone(),
                    ctx.route_agents.clone(),
                    Some(self.metrics.clone()),
                );

                let handler = crate::websocket::WebSocketHandler::new(
                    std::sync::Arc::new(inspector),
                    ctx.websocket_max_frame_size,
                );

                ctx.websocket_handler = Some(std::sync::Arc::new(handler));

                info!(
                    correlation_id = %ctx.trace_id,
                    agent_correlation_id = %ctx.agent_correlation_id(),
                    route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                    agent_count = ctx.websocket_inspection_agents.len(),
                    max_frame_size = ctx.websocket_max_frame_size,
                    "WebSocket upgrade successful, frame inspection enabled"
                );
            } else {
                debug!(
                    correlation_id = %ctx.trace_id,
                    route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                    "WebSocket upgrade successful"
                );
            }
        }

        // Add correlation ID to response
        upstream_response.insert_header("X-Correlation-Id", &ctx.trace_id)?;

        // Add rate limit headers if rate limiting was applied
        if let Some(ref rate_info) = ctx.rate_limit_info {
            upstream_response.insert_header("X-RateLimit-Limit", rate_info.limit.to_string())?;
            upstream_response
                .insert_header("X-RateLimit-Remaining", rate_info.remaining.to_string())?;
            upstream_response.insert_header("X-RateLimit-Reset", rate_info.reset_at.to_string())?;
        }

        // Add token budget headers if budget tracking was enabled
        if ctx.inference_budget_enabled {
            if let Some(remaining) = ctx.inference_budget_remaining {
                upstream_response.insert_header("X-Budget-Remaining", remaining.to_string())?;
            }
            if let Some(period_reset) = ctx.inference_budget_period_reset {
                // Format as ISO 8601 timestamp
                let reset_datetime = chrono::DateTime::from_timestamp(period_reset as i64, 0)
                    .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
                    .unwrap_or_else(|| period_reset.to_string());
                upstream_response.insert_header("X-Budget-Period-Reset", reset_datetime)?;
            }
        }

        // A proxied MCP tool call answers with the upstream's own session, which
        // is both meaningless to the client and not the client's to hold: it
        // names one server behind an endpoint that fronts several. Swap it for
        // the gateway's token, updated with any session the upstream just
        // issued, so the next call can reuse it rather than initialising again.
        if let Some(call) = ctx.mcp_proxied_call.clone() {
            let issued = upstream_response
                .headers
                .get("mcp-session-id")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);

            // Kept only for an upstream on a revision with sessions: a
            // 2026-07-28 server should "not mint or echo session IDs", and one
            // that did would be sent it on every call.
            let mut sessions = call.sessions.clone();
            if let Some(s) = issued {
                if let Some(state) = sessions.get_mut(&call.prefix) {
                    if !state.is_modern() {
                        state.session = Some(s);
                    }
                }
            }

            upstream_response.remove_header("mcp-session-id");

            if let Some(mcp) = ctx.route_config.as_ref().and_then(|r| r.mcp.as_ref()) {
                if let Ok(Some(mux)) = crate::agentic::multiplex::Multiplexer::from_config(mcp) {
                    let caller = ctx
                        .mcp_identity
                        .as_deref()
                        .map(crate::agentic::multiplex::caller_binding);
                    if let Ok(token) = mux.token(&sessions, caller.as_deref()) {
                        upstream_response
                            .insert_header(crate::agentic::gateway::SESSION_HEADER, token)
                            .ok();
                    }
                }
            }
        }

        // Decide, before any of the body arrives, whether this response is an
        // MCP listing that has to be cut down to what the route permits.
        self.prepare_mcp_listing_rewrite(upstream_response, ctx)?;
        // Likewise for an agent card that advertises what the route refuses.
        self.prepare_a2a_card_rewrite(upstream_response, ctx)?;

        // Add GeoIP country header if geo lookup was performed
        if let Some(ref country_code) = ctx.geo_country_code {
            upstream_response.insert_header("X-GeoIP-Country", country_code)?;
        }

        // Apply route-specific response header modifications (policies)
        if let Some(ref route_config) = ctx.route_config {
            super::filters::apply_response_header_policy(
                upstream_response,
                &route_config.policies.response_headers,
            );
        }

        // Inject Cache-Status header (RFC 9211) if enabled
        if let Some(ref cache_status) = ctx.cache_status {
            let status_header_enabled = ctx
                .config
                .as_ref()
                .and_then(|c| c.cache.as_ref())
                .map(|c| c.status_header)
                .unwrap_or(false);

            if status_header_enabled {
                let cache_name = ctx
                    .config
                    .as_ref()
                    .and_then(|c| c.cache.as_ref())
                    .map(|c| c.status_header_name.as_str())
                    .unwrap_or("zentinel");

                apply_cache_status(upstream_response, cache_name, cache_status);
            }
        }

        // Apply response-phase route filters (Headers, CORS, Compress, Log)
        if let Some(config) = ctx.config.as_ref().map(std::sync::Arc::clone) {
            super::filters::apply_response_filters(upstream_response, ctx, &config);
        }

        // Apply per-listener keepalive timeout
        if let Some(keepalive_secs) = ctx.listener_keepalive_timeout_secs {
            session
                .downstream_session
                .set_keepalive(Some(keepalive_secs));
        }

        // Add sticky session cookie if a new assignment was made
        if ctx.sticky_session_new_assignment {
            if let Some(ref set_cookie_header) = ctx.sticky_session_set_cookie {
                upstream_response.insert_header("Set-Cookie", set_cookie_header)?;
                trace!(
                    correlation_id = %ctx.trace_id,
                    sticky_target_index = ?ctx.sticky_target_index,
                    "Added sticky session Set-Cookie header"
                );
            }
        }

        // Add guardrail warning header if prompt injection was detected (warn mode)
        if ctx.guardrail_warning {
            upstream_response.insert_header("X-Guardrail-Warning", "prompt-injection-detected")?;
        }

        // Add fallback routing headers if fallback was used
        if ctx.used_fallback() {
            upstream_response.insert_header("X-Fallback-Used", "true")?;

            if let Some(ref upstream) = ctx.upstream {
                upstream_response.insert_header("X-Fallback-Upstream", upstream)?;
            }

            if let Some(ref reason) = ctx.fallback_reason {
                upstream_response.insert_header("X-Fallback-Reason", reason.to_string())?;
            }

            if let Some(ref original) = ctx.original_upstream {
                upstream_response.insert_header("X-Original-Upstream", original)?;
            }

            if let Some(ref mapping) = ctx.model_mapping_applied {
                upstream_response
                    .insert_header("X-Model-Mapping", format!("{} -> {}", mapping.0, mapping.1))?;
            }

            trace!(
                correlation_id = %ctx.trace_id,
                fallback_attempt = ctx.fallback_attempt,
                fallback_upstream = ctx.upstream.as_deref().unwrap_or("unknown"),
                original_upstream = ctx.original_upstream.as_deref().unwrap_or("unknown"),
                "Added fallback response headers"
            );

            // Record fallback success metrics for successful responses (2xx/3xx)
            if status < 400 {
                if let Some(metrics) = get_fallback_metrics() {
                    metrics.record_fallback_success(
                        ctx.route_id.as_deref().unwrap_or("unknown"),
                        ctx.upstream.as_deref().unwrap_or("unknown"),
                    );
                }
            }
        }

        // Initialize streaming token counter for SSE responses on inference
        // routes that count tokens or check responses for PII
        let checks_response_pii = ctx
            .route_config
            .as_ref()
            .and_then(|r| r.inference.as_ref())
            .and_then(|i| i.guardrails.as_ref())
            .and_then(|g| g.pii_detection.as_ref())
            .is_some_and(|pii| pii.enabled);
        if ctx.inference_rate_limit_enabled || checks_response_pii {
            // Check if this is an SSE response
            let content_type = upstream_response
                .headers
                .get("content-type")
                .and_then(|ct| ct.to_str().ok());

            if is_sse_response(content_type) {
                // The provider of the upstream that answered: the one model
                // routing or a fallback chose, else the route's.
                let provider = ctx.inference_provider_override.unwrap_or_else(|| {
                    ctx.route_config
                        .as_ref()
                        .and_then(|r| r.inference.as_ref())
                        .map(|i| i.provider)
                        .unwrap_or_default()
                });

                ctx.inference_streaming_response = true;
                ctx.inference_streaming_counter = Some(StreamingTokenCounter::new(
                    provider,
                    ctx.inference_model.clone(),
                ));

                trace!(
                    correlation_id = %ctx.trace_id,
                    content_type = ?content_type,
                    model = ?ctx.inference_model,
                    "Initialized streaming token counter for SSE response"
                );
            }
        }

        // Response-header changes agents asked for in the request phases,
        // on a request they allowed (#596). Applied before the response
        // phase's own below, so an agent consulted on the response has the
        // last word on a header.
        if !ctx.agent_response_headers.is_empty() {
            let ops = std::mem::take(&mut ctx.agent_response_headers);
            handlers::apply_agent_response_header_ops(upstream_response, &ops);
        }

        // Process response headers through agents (for agents that subscribe to ResponseHeaders events)
        if !ctx.route_agents.is_empty() {
            let agent_ids = ctx.route_agents.clone();
            let mut resp_headers_map: std::collections::HashMap<String, Vec<String>> =
                std::collections::HashMap::with_capacity(upstream_response.headers.len());
            for (name, value) in upstream_response.headers.iter() {
                resp_headers_map
                    .entry(name.as_str().to_string())
                    .or_default()
                    .push(crate::http_helpers::header_value_to_string(value).into_owned());
            }

            let agent_ctx = crate::agents::AgentCallContext {
                correlation_id: zentinel_common::CorrelationId::from_string(
                    ctx.agent_correlation_id(),
                ),
                metadata: zentinel_agent_protocol::RequestMetadata {
                    correlation_id: ctx.agent_correlation_id().to_string(),
                    request_id: uuid::Uuid::new_v4().to_string(),
                    client_ip: ctx.client_ip.clone(),
                    client_port: 0,
                    server_name: ctx.host.clone(),
                    protocol: "HTTP/1.1".to_string(),
                    tls_version: None,
                    tls_cipher: None,
                    route_id: ctx.route_id.clone(),
                    upstream_id: ctx.upstream.clone(),
                    timestamp: chrono::Utc::now().to_rfc3339(),
                    traceparent: ctx.traceparent(),
                    client_cert_chain: ctx.client_cert_chain.as_deref().cloned(),
                },
                route_id: ctx.route_id.clone(),
                upstream_id: ctx.upstream.clone(),
                request_body: None,
                response_body: None,
            };

            match self
                .agent_manager
                .process_response_headers(&agent_ctx, status, &resp_headers_map, &agent_ids)
                .await
            {
                Ok(decision) => {
                    // A block replaces the upstream's response (#584), and so
                    // do a redirect and a challenge (#588). Nothing
                    // has been sent to the client yet: Pingora writes the
                    // upstream's header only after this filter returns, and
                    // its body after that. The block response is written
                    // here and the filter fails, so Pingora drops the
                    // upstream's response -- its header and every body byte
                    // -- and `fail_to_proxy` writes nothing more. Written
                    // here rather than by `fail_to_proxy` because this filter
                    // also runs for cache hits, where Pingora answers a
                    // failed filter with a bare 500 instead.
                    if let Some(block) = AgentBlock::for_response(&decision.action) {
                        self.record_response_block(ctx, &decision, block.status, None);
                        ctx.response_blocked = true;
                        let (header, body) = self
                            .agent_block_response(
                                ctx,
                                &block,
                                handlers::ProxyError::text(block.status, "Blocked by agent"),
                            )
                            .await?;
                        session.set_keepalive(None);
                        session
                            .write_response_header(Box::new(header), false)
                            .await?;
                        session.write_response_body(Some(body), true).await?;
                        return Err(Error::explain(
                            ErrorType::HTTPStatus(block.status),
                            "Response blocked by agent",
                        ));
                    }

                    // Apply response header modifications from agent
                    handlers::apply_agent_response_header_ops(
                        upstream_response,
                        &decision.response_headers,
                    );

                    // Check if any agent subscribes to response body events.
                    // A 101 has no body: what follows it is the upgraded
                    // connection's stream, which Pingora passes on as it
                    // comes, and a WebSocket connection's frames go only to
                    // agents that subscribe to frames, on a route that
                    // inspects them. Nor does a 101 get the framing set up
                    // below: `Connection: close` would replace the
                    // `Connection: upgrade` a client needs to accept the
                    // upgrade, and a 1xx response must not carry
                    // `Transfer-Encoding` (RFC 9112, section 6.1).
                    let has_body_agents = status != 101
                        && self
                            .agent_manager
                            .any_agent_handles_event(
                                &agent_ids,
                                zentinel_agent_protocol::EventType::ResponseBodyChunk,
                            )
                            .await;
                    if has_body_agents {
                        ctx.response_agent_processing_enabled = true;
                        ctx.response_agent_body_limit =
                            self.agent_manager.response_body_limit(&agent_ids).await;
                        ctx.response_body_streaming_mode =
                            self.agent_manager.response_body_mode(&agent_ids).await;
                        // The agent may replace the body, so the upstream's
                        // Content-Length may not hold. The body is chunked
                        // instead (HTTP/2 frames it itself), which also lets
                        // the client tell a response aborted by a block on
                        // its body (#584) from a complete one; only an
                        // HTTP/1.0 client gets a close-delimited body, where
                        // it cannot. The connection is not kept alive.
                        let bodiless = matches!(status, 204 | 304)
                            || session.req_header().method == http::Method::HEAD;
                        if !bodiless {
                            upstream_response.remove_header("Content-Length");
                        }
                        if !bodiless
                            && !session.is_http2()
                            && session.req_header().version >= http::Version::HTTP_11
                        {
                            upstream_response
                                .insert_header("Transfer-Encoding", "chunked")
                                .ok();
                        }
                        upstream_response.insert_header("Connection", "close").ok();
                        session.downstream_session.set_keepalive(None);
                        debug!(
                            correlation_id = %ctx.trace_id,
                            agent_correlation_id = %ctx.agent_correlation_id(),
                            "Enabling response body agent processing (agent subscribes to ResponseBody)"
                        );
                    }

                    debug!(
                        correlation_id = %ctx.trace_id,
                        agent_correlation_id = %ctx.agent_correlation_id(),
                        response_headers_modified = !decision.response_headers.is_empty(),
                        needs_body = ctx.response_agent_processing_enabled,
                        "Response headers processed through agents"
                    );
                }
                Err(e) => {
                    warn!(
                        correlation_id = %ctx.trace_id,
                        agent_correlation_id = %ctx.agent_correlation_id(),
                        error = %e,
                        "Agent response header processing failed, continuing without agent"
                    );
                }
            }
        }

        // Replace upstream error responses with the route's custom error
        // page, where one is configured for the status
        if status >= 400 {
            trace!(
                correlation_id = %ctx.trace_id,
                status = status,
                "Handling error response"
            );
            self.handle_error_response(upstream_response, ctx).await?;
        }

        // `x-zentinel-cache` on a route with a `response-cache`, and whether
        // a miss's response, as the client receives it, can be stored.
        self.prepare_inference_cache_store(upstream_response, ctx);

        // Record metrics
        self.metrics.record_request(
            ctx.route_id.as_deref().unwrap_or("unknown"),
            &ctx.method,
            status,
            duration,
        );
        record_scoped_request(&self.scoped_metrics, ctx, status, duration);

        // Record OpenTelemetry span status
        if let Some(ref mut span) = ctx.otel_span {
            span.set_status(status);
            if let Some(ref upstream) = ctx.upstream {
                span.set_upstream(upstream, "");
            }
            if status >= 500 {
                span.record_error(&format!("HTTP {}", status));
            }
        }

        // Record passive health check
        if let Some(ref upstream) = ctx.upstream {
            let success = status < 500;

            trace!(
                correlation_id = %ctx.trace_id,
                upstream = %upstream,
                success = success,
                status = status,
                "Recording passive health check result"
            );

            let error_msg = if !success {
                Some(format!("HTTP {}", status))
            } else {
                None
            };
            self.passive_health
                .record_outcome(upstream, success, error_msg.as_deref())
                .await;

            if !success {
                warn!(
                    correlation_id = %ctx.trace_id,
                    upstream = %upstream,
                    status = status,
                    "Upstream returned error status"
                );
            }
        }

        // Final request completion log
        if status >= 500 {
            error!(
                correlation_id = %ctx.trace_id,
                route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                upstream = ctx.upstream.as_deref().unwrap_or("none"),
                method = %ctx.method,
                path = %ctx.path,
                status = status,
                duration_ms = duration.as_millis(),
                attempts = ctx.upstream_attempts,
                "Request completed with server error"
            );
            self.log_manager.log_request_error(
                "error",
                "Request completed with server error",
                &ctx.trace_id,
                ctx.route_id.as_deref(),
                ctx.upstream.as_deref(),
                Some(format!(
                    "status={} method={} path={} duration_ms={}",
                    status,
                    ctx.method,
                    ctx.path,
                    duration.as_millis()
                )),
            );
        } else if status >= 400 {
            warn!(
                correlation_id = %ctx.trace_id,
                route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                upstream = ctx.upstream.as_deref().unwrap_or("none"),
                method = %ctx.method,
                path = %ctx.path,
                status = status,
                duration_ms = duration.as_millis(),
                "Request completed with client error"
            );
            self.log_manager.log_request_error(
                "warn",
                "Request completed with client error",
                &ctx.trace_id,
                ctx.route_id.as_deref(),
                ctx.upstream.as_deref(),
                Some(format!(
                    "status={} method={} path={}",
                    status, ctx.method, ctx.path
                )),
            );
        } else {
            debug!(
                correlation_id = %ctx.trace_id,
                route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                upstream = ctx.upstream.as_deref().unwrap_or("none"),
                method = %ctx.method,
                path = %ctx.path,
                status = status,
                duration_ms = duration.as_millis(),
                attempts = ctx.upstream_attempts,
                "Request completed"
            );
        }

        Ok(())
    }

    /// Modify the request before sending to upstream.
    /// Used for header modifications, adding authentication, etc.
    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut pingora::http::RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()>
    where
        Self::CTX: Send + Sync,
    {
        trace!(
            correlation_id = %ctx.trace_id,
            route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
            "Applying upstream request modifications"
        );

        // The client's access token was issued for this proxy, not for the
        // upstream (MCP "Access Token Privilege Restriction"), so it is never
        // passed on. Removed before the route's header policy runs, so an
        // operator's own `set "Authorization"` still applies -- unless the
        // route has upstream `credentials`, which are applied last and win
        // (`apply_mcp_upstream_credential`).
        if ctx
            .route_config
            .as_deref()
            .and_then(|r| r.mcp.as_ref())
            .is_some_and(|m| m.authorization.is_some())
        {
            upstream_request.remove_header("authorization");
        }

        // A proxied MCP tool call goes to its upstream's own path, carries that
        // upstream's session rather than the client's, and announces the length
        // of the rewritten body -- which is shorter, the prefix having been
        // stripped from the tool name.
        if let Some(call) = ctx.mcp_proxied_call.as_ref() {
            upstream_request.set_uri(
                call.path
                    .parse()
                    .unwrap_or_else(|_| "/".parse().expect("valid uri")),
            );
            upstream_request
                .insert_header("Content-Length", call.body.len().to_string())
                .ok();
            upstream_request.remove_header("transfer-encoding");
            // The client's MCP headers describe its own request to the
            // gateway: its revision, the prefixed tool name, the gateway's
            // token. They are replaced by the ones for the upstream's
            // revision and the rewritten body (`gateway::request_headers`).
            // A 2025 server refuses "an invalid or unsupported
            // `MCP-Protocol-Version`" with `400`, and a 2026-07-28 one
            // refuses an `Mcp-Name` that disagrees with the body with
            // `-32020` HeaderMismatch. `Mcp-Param-*` headers mirror the
            // arguments, which are not rewritten, and pass through.
            for name in [
                crate::agentic::mcp::HEADER_PROTOCOL_VERSION,
                crate::agentic::mcp::HEADER_METHOD,
                crate::agentic::mcp::HEADER_NAME,
                "mcp-session-id",
            ] {
                upstream_request.remove_header(name);
            }
            for (name, value) in &call.headers {
                upstream_request.insert_header(*name, value.as_str()).ok();
            }
        }

        // A body rewritten for a fallback's model mapping announces its own
        // length.
        if let Some(mapped) = ctx.fallback_request_body.as_ref() {
            upstream_request
                .insert_header("Content-Length", mapped.len().to_string())
                .ok();
            upstream_request.remove_header("transfer-encoding");
        }

        // Add trace ID header for upstream correlation
        upstream_request
            .insert_header("X-Trace-Id", &ctx.trace_id)
            .ok();

        // Add W3C traceparent header for distributed tracing
        if let Some(ref span) = ctx.otel_span {
            let sampled = ctx
                .trace_context
                .as_ref()
                .map(|c| c.sampled)
                .unwrap_or(true);
            let traceparent =
                crate::otel::create_traceparent(&span.trace_id, &span.span_id, sampled);
            upstream_request
                .insert_header(crate::otel::TRACEPARENT_HEADER, &traceparent)
                .ok();
        }

        // Add request metadata headers
        upstream_request
            .insert_header("X-Forwarded-By", "Zentinel")
            .ok();

        // Apply route-specific request header modifications
        // Note: Pingora's IntoCaseHeaderName requires owned String for header names,
        // so we clone names but pass values by reference to avoid cloning both.
        if let Some(ref route_config) = ctx.route_config {
            let mods = &route_config.policies.request_headers;

            // Rename runs before set/add/remove
            for (old_name, new_name) in &mods.rename {
                if let Some(value) = upstream_request
                    .headers
                    .get(old_name)
                    .and_then(|v| v.to_str().ok())
                {
                    let owned = value.to_string();
                    upstream_request
                        .insert_header(new_name.clone(), &owned)
                        .ok();
                    upstream_request.remove_header(old_name);
                }
            }

            // Set headers (overwrite existing)
            for (name, value) in &mods.set {
                upstream_request
                    .insert_header(name.clone(), value.as_str())
                    .ok();
            }

            // Add headers (append)
            for (name, value) in &mods.add {
                upstream_request
                    .append_header(name.clone(), value.as_str())
                    .ok();
            }

            // Remove headers
            for name in &mods.remove {
                upstream_request.remove_header(name);
            }

            trace!(
                correlation_id = %ctx.trace_id,
                "Applied request header modifications"
            );
        }

        // Apply request-phase Headers filters
        if let Some(ref config) = ctx.config {
            super::filters::apply_request_headers_filters(upstream_request, ctx, config);
        }

        // Set up the Compress filter. Pingora feeds this upstream request into
        // its compression module right after this filter returns.
        if let Some(config) = ctx.config.as_ref().map(std::sync::Arc::clone) {
            super::filters::prepare_compression(session, ctx, &config);
        }

        // Remove sensitive headers that shouldn't go to upstream
        upstream_request.remove_header("X-Internal-Token");
        upstream_request.remove_header("Authorization-Internal");

        // An HTTP/2 client may send each cookie as its own `cookie` field. An
        // HTTP/1.1 upstream must receive them as one (RFC 9113 §8.2.3), which
        // Pingora does not do (#1016). Runs after the header policies and
        // filters above, so a cookie they added is joined as well.
        let joined = super::cookie_header::join_cookie_headers(upstream_request);
        if joined > 0 {
            trace!(
                correlation_id = %ctx.trace_id,
                fields = joined,
                "Joined Cookie header fields for an HTTP/1.x upstream"
            );
        }

        // The credential configured for this MCP upstream, last, so that it
        // replaces whatever `Authorization` the client sent or the route's
        // header policy and filters set.
        let credential_sent = self
            .apply_mcp_upstream_credential(upstream_request, ctx)
            .await?;

        // The provider credential of the request's virtual key, in place of
        // the client's.
        let key_credential_header = self.apply_inference_key_credential(upstream_request, ctx)?;

        // === Traffic Mirroring / Shadowing ===
        // Check if this route has shadow configuration
        if let Some(ref route_config) = ctx.route_config {
            if let Some(ref shadow_config) = route_config.shadow {
                // Get snapshot of upstream pools for shadow manager
                let pools_snapshot = self.upstream_pools.snapshot().await;
                let upstream_pools = std::sync::Arc::new(pools_snapshot);

                // Get route ID for metrics labeling
                let route_id = ctx
                    .route_id
                    .clone()
                    .unwrap_or_else(|| "unknown".to_string());

                // Create shadow manager
                let shadow_manager = crate::shadow::ShadowManager::new(
                    upstream_pools,
                    shadow_config.clone(),
                    Some(std::sync::Arc::clone(&self.metrics)),
                    route_id,
                );

                // Check if we should shadow this request (sampling + header check)
                if shadow_manager.should_shadow(upstream_request) {
                    trace!(
                        correlation_id = %ctx.trace_id,
                        shadow_upstream = %shadow_config.upstream,
                        percentage = shadow_config.percentage,
                        "Shadowing request"
                    );

                    // Clone headers for shadow request. The MCP upstream
                    // credential is for the upstream it was configured for,
                    // not for the shadow target.
                    let mut shadow_headers = upstream_request.clone();
                    if credential_sent {
                        shadow_headers.remove_header(crate::agentic::credentials::HEADER);
                    }
                    // Nor is a virtual key's provider credential.
                    if let Some(header) = &key_credential_header {
                        shadow_headers.remove_header(header);
                    }

                    // Create request context for shadow (simplified from proxy context)
                    let shadow_ctx = crate::upstream::RequestContext {
                        client_ip: ctx.client_socket_addr(),
                        headers: std::collections::HashMap::new(), // Empty for now
                        path: ctx.path.clone(),
                        method: ctx.method.clone(),
                    };

                    // Determine if we should buffer the body
                    let buffer_body = shadow_config.buffer_body
                        && crate::shadow::should_buffer_method(&ctx.method);

                    if buffer_body {
                        // Body buffering requested - defer shadow request until body is available
                        // Store shadow info in context; will be fired in logging phase
                        // or when request body filter completes
                        trace!(
                            correlation_id = %ctx.trace_id,
                            "Deferring shadow request until body is buffered"
                        );
                        ctx.shadow_pending = Some(crate::proxy::context::ShadowPendingRequest {
                            headers: shadow_headers,
                            manager: std::sync::Arc::new(shadow_manager),
                            request_ctx: shadow_ctx,
                            include_body: true,
                        });
                        // Enable body inspection to capture the body for shadow
                        // (only if not already enabled for other reasons)
                        if !ctx.body_inspection_enabled {
                            ctx.body_inspection_enabled = true;
                            // Set a reasonable buffer limit from shadow config
                            // (body_buffer will accumulate chunks)
                        }
                    } else {
                        // No body buffering needed - fire shadow request immediately
                        shadow_manager.shadow_request(shadow_headers, None, shadow_ctx);
                        ctx.shadow_sent = true;
                    }
                }
            }
        }

        Ok(())
    }

    /// Modify the upstream response header before Pingora's own response
    /// modules (compression) and the cache see it.
    async fn upstream_response_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()>
    where
        Self::CTX: Send + Sync,
    {
        if let Some(call) = ctx.mcp_audit.as_mut() {
            call.upstream_status = Some(upstream_response.status.as_u16());
        }
        ctx.upstream_not_modified = upstream_response.status == http::StatusCode::NOT_MODIFIED;
        if upstream_response.status.as_u16() == 401 {
            self.handle_mcp_upstream_401(upstream_response, ctx)?;
            self.handle_inference_key_upstream_401(upstream_response, ctx)?;
        }
        if let Some(config) = ctx.config.as_ref().map(std::sync::Arc::clone) {
            super::filters::finalize_compression(session, upstream_response, ctx, &config);
        }
        Ok(())
    }

    /// Process response body chunks from upstream.
    /// Used for response size tracking and WAF inspection.
    ///
    /// The route's agents get the body in their `response-body-mode`:
    /// buffered (the default), or chunk by chunk in `stream` and `hybrid`
    /// mode (#835). Either way the filter is synchronous; see `sync_filter`
    /// for how it waits for the agent calls.
    fn response_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<Duration>, Box<Error>> {
        // Handle WebSocket frame inspection (server -> client)
        // Note: This filter is synchronous; see `sync_filter` for how the
        // async agent call is waited for. The response to a request the
        // upstream did not upgrade is an ordinary response.
        if ctx.websocket_upgraded {
            if let Some(ref handler) = ctx.websocket_handler {
                let handler = handler.clone();
                let data = body.take();

                let result =
                    match super::sync_filter::wait_for(handler.process_server_data(data.clone())) {
                        Ok(result) => result,
                        Err(skipped) => {
                            // Pass the frames through, as the inspector does
                            // when an agent errors or times out.
                            warn!(
                                correlation_id = %ctx.trace_id,
                                error = %skipped,
                                "WebSocket frame inspection skipped (server->client)"
                            );
                            crate::websocket::ProcessResult::Forward(data)
                        }
                    };

                match result {
                    crate::websocket::ProcessResult::Forward(data) => {
                        *body = data;
                    }
                    crate::websocket::ProcessResult::Close { reason, forward } => {
                        // An agent closed the connection. The client gets the
                        // frames that came before the one the decision was
                        // made on in the same data, which were allowed, then
                        // its close frame, once, and nothing more from the
                        // upstream: as after a frame that cannot be decoded,
                        // the client's answer or the next data from the
                        // upstream ends the connection, once the close frame
                        // has been written.
                        if ctx.websocket_closed_by_proxy {
                            if !websocket_close_frame_written(session, ctx) {
                                trace!(
                                    correlation_id = %ctx.trace_id,
                                    "Dropping upstream data that came with the WebSocket close frame"
                                );
                                return Ok(None);
                            }
                            return Err(Error::explain(
                                ErrorType::InternalError,
                                format!("WebSocket closed: {} {}", reason.code, reason.reason),
                            ));
                        }
                        ctx.websocket_closed_by_proxy = true;
                        warn!(
                            correlation_id = %ctx.trace_id,
                            agent_correlation_id = %ctx.agent_correlation_id(),
                            code = reason.code,
                            reason = %reason.reason,
                            "WebSocket connection closed by agent (server->client)"
                        );
                        let mut data = forward.to_vec();
                        match handler.close_frame(&reason, false) {
                            Ok(frame) => data.extend_from_slice(&frame),
                            Err(e) => debug!(
                                correlation_id = %ctx.trace_id,
                                error = %e,
                                "Could not encode the WebSocket close frame"
                            ),
                        }
                        if !data.is_empty() {
                            ctx.websocket_close_queued_at = Some(session.body_bytes_sent());
                            *body = Some(Bytes::from(data));
                        }
                    }
                    crate::websocket::ProcessResult::Undecodable { reason, forward } => {
                        // A frame the proxy cannot decode is not forwarded,
                        // and nor is anything the upstream sends after it.
                        // The client gets the frames that came before it in
                        // the same data, which were allowed, and then a
                        // close frame, once; its answer, or the next data
                        // from the upstream, ends the connection.
                        if ctx.websocket_closed_by_proxy {
                            if !websocket_close_frame_written(session, ctx) {
                                trace!(
                                    correlation_id = %ctx.trace_id,
                                    "Dropping upstream data that came with the WebSocket close frame"
                                );
                                return Ok(None);
                            }
                            return Err(Error::explain(
                                ErrorType::InternalError,
                                format!("WebSocket closed: {} {}", reason.code, reason.reason),
                            ));
                        }
                        ctx.websocket_closed_by_proxy = true;
                        self.metrics
                            .record_blocked_request("websocket_frame_undecodable");
                        let mut data = forward.to_vec();
                        if let Ok(close) = handler.close_frame(&reason, false) {
                            data.extend_from_slice(&close);
                        }
                        if !data.is_empty() {
                            ctx.websocket_close_queued_at = Some(session.body_bytes_sent());
                            *body = Some(Bytes::from(data));
                        }
                    }
                }
            }
            // Skip normal body processing for WebSocket
            return Ok(None);
        }

        // A custom error page replaced the upstream's error response in
        // `response_filter`; its body replaces the upstream's here, in one
        // piece at end of stream, so it matches the headers already sent.
        if ctx.error_page_body.is_some() {
            *body = if end_of_stream {
                ctx.error_page_body.take()
            } else {
                None
            };
        }

        // Cut an MCP listing down to what the route permits before anything
        // else sees it, so an agent inspects the same bytes the client will
        // receive rather than a surface the client is not allowed to know.
        if ctx.mcp_listing.is_some() {
            self.rewrite_mcp_listing(body, end_of_stream, ctx)?;
        }
        if ctx.a2a_card.is_some() {
            self.rewrite_a2a_card(body, end_of_stream, ctx)?;
        }

        // Process response body through agents (for agents that subscribe to ResponseBody events)
        let agents_see_body = ctx.response_agent_processing_enabled && !ctx.route_agents.is_empty();
        let streamed = agents_see_body
            && matches!(
                ctx.response_body_streaming_mode,
                zentinel_config::BodyStreamingMode::Stream
                    | zentinel_config::BodyStreamingMode::Hybrid { .. }
            );
        if streamed {
            // `stream` and `hybrid` (#835): each chunk goes to the agents
            // and on to the client once they have decided on it. In
            // `hybrid`, the body is first held back up to the threshold (or
            // the agents' largest limit, if smaller) and sent to them as the
            // first chunk.
            if let zentinel_config::BodyStreamingMode::Hybrid { buffer_threshold } =
                ctx.response_body_streaming_mode
            {
                if ctx.response_agent_chunk_index == 0 {
                    if let Some(chunk) = body.take() {
                        ctx.response_agent_body_buffer.extend_from_slice(&chunk);
                    }
                    let held = ctx.response_agent_body_buffer.len();
                    if !end_of_stream
                        && held < buffer_threshold
                        && held <= ctx.response_agent_body_limit
                    {
                        return Ok(None);
                    }
                    *body = Some(Bytes::from(std::mem::take(
                        &mut ctx.response_agent_body_buffer,
                    )));
                }
            }
            self.stream_response_body_chunk(body, end_of_stream, ctx)?;
        } else if agents_see_body {
            if let Some(ref chunk) = body {
                ctx.response_agent_body_buffer.extend_from_slice(chunk);
            }

            // Decided at the end of the body, or as soon as it is over every
            // agent's limit: the buffer is bounded by the largest of them.
            let over_limit = ctx.response_agent_body_buffer.len() > ctx.response_agent_body_limit;
            if end_of_stream || over_limit {
                let agent_ids = ctx.route_agents.clone();
                let buffer = std::mem::take(&mut ctx.response_agent_body_buffer);
                let chunk_index = 0u32;
                let total_size = end_of_stream.then_some(buffer.len());
                let agent_correlation_id = ctx.agent_correlation_id().to_string();
                let client_ip = ctx.client_ip.clone();
                let host = ctx.host.clone();
                let route_id = ctx.route_id.clone();
                let upstream_id = ctx.upstream.clone();
                let traceparent = ctx.traceparent();
                let client_cert_chain = ctx.client_cert_chain.as_deref().cloned();
                let agent_mgr = self.agent_manager.clone();

                // This filter is synchronous; see `sync_filter` for how the
                // async agent call is waited for.
                let result = super::sync_filter::wait_for(async {
                    let agent_ctx = crate::agents::AgentCallContext {
                        correlation_id: zentinel_common::CorrelationId::from_string(
                            &agent_correlation_id,
                        ),
                        metadata: zentinel_agent_protocol::RequestMetadata {
                            correlation_id: agent_correlation_id.clone(),
                            request_id: uuid::Uuid::new_v4().to_string(),
                            client_ip,
                            client_port: 0,
                            server_name: host,
                            protocol: "HTTP/1.1".to_string(),
                            tls_version: None,
                            tls_cipher: None,
                            route_id: route_id.clone(),
                            upstream_id: upstream_id.clone(),
                            timestamp: chrono::Utc::now().to_rfc3339(),
                            traceparent,
                            client_cert_chain,
                        },
                        route_id,
                        upstream_id,
                        request_body: None,
                        response_body: None,
                    };

                    agent_mgr
                        .process_response_body_streaming(
                            &agent_ctx,
                            &buffer,
                            end_of_stream, // is_last
                            chunk_index,
                            buffer.len(),
                            total_size,
                            &agent_ids,
                        )
                        .await
                });

                // Until the agent decides, nothing of the body has gone to
                // the client: every chunk was withheld above. What it gets
                // now is the buffered body, the agent's replacement for it,
                // or -- on a block -- none of it.
                let total = buffer.len();
                let mut buffer = Some(Bytes::from(buffer));
                let failed = match result {
                    Ok(Ok(decision)) => {
                        // A block here usually comes after the response's
                        // status and headers went out, so it cannot replace
                        // the response as a block on the headers does
                        // (#584). The response is aborted instead: the body
                        // is dropped, the filter fails, Pingora closes the
                        // connection without ending the body, and
                        // `fail_to_proxy` writes nothing more. The chunked
                        // framing `response_filter` set lets the client
                        // see the body is incomplete. (If the header has
                        // not gone out, `fail_to_proxy` sends the block
                        // response instead.) A redirect or a challenge is
                        // answered the same way (#588): replaced while the
                        // header is unsent, aborted after.
                        if let Some(block) = AgentBlock::for_response(&decision.action) {
                            *body = None;
                            ctx.response_blocked = true;
                            self.record_response_block(
                                ctx,
                                &decision,
                                block.status,
                                Some((ctx.response_bytes, total)),
                            );
                            // For `fail_to_proxy`, should the header not have
                            // gone out yet.
                            ctx.agent_block = Some(block.clone());
                            return Err(Error::explain(
                                ErrorType::HTTPStatus(block.status),
                                "Response body blocked by agent; response aborted",
                            ));
                        }

                        // The agent's mutation of the body, by the rules of
                        // the streaming path: empty data drops it (the client
                        // gets none of it), other data replaces it, and a
                        // replacement that is not valid base64 cannot be
                        // applied. An agent that replaces a body may be
                        // redacting it, so that is answered as a failed call:
                        // the filters' failure mode decides below, and the
                        // body is not passed on as it was unless they fail
                        // open.
                        //
                        // Note: response headers cannot be changed here (sync
                        // context, headers already sent); header changes are
                        // made in `response_filter` via the ResponseHeaders
                        // event.
                        match decision.response_body_mutation {
                            Some(mutation) if mutation.is_drop() => {
                                debug!(
                                    correlation_id = %ctx.trace_id,
                                    agent_correlation_id = %agent_correlation_id,
                                    original_size = total,
                                    "Agent dropped response body"
                                );
                                buffer = Some(Bytes::new());
                                ctx.response_agent_body_complete = true;
                                None
                            }
                            Some(zentinel_agent_protocol::BodyMutation {
                                data: Some(data),
                                ..
                            }) => match base64::Engine::decode(
                                &base64::engine::general_purpose::STANDARD,
                                &data,
                            ) {
                                Ok(decoded) => {
                                    debug!(
                                        correlation_id = %ctx.trace_id,
                                        agent_correlation_id = %agent_correlation_id,
                                        original_size = total,
                                        new_size = decoded.len(),
                                        "Agent replaced response body"
                                    );
                                    buffer = Some(Bytes::from(decoded));
                                    ctx.response_agent_body_complete = true;
                                    None
                                }
                                Err(e) => Some(format!("replacement is not valid base64: {e}")),
                            },
                            // No mutation, or pass through.
                            _ => None,
                        }
                    }
                    Ok(Err(e)) => Some(e.to_string()),
                    Err(skipped) => Some(skipped.to_string()),
                };

                if let Some(error) = failed {
                    // The call could not be made, or the agent's replacement
                    // cannot be applied. Its filters' failure mode decides,
                    // as for any failed agent call (#584).
                    let fail_closed = ctx
                        .route_agents
                        .iter()
                        .any(|agent| agent.failure_mode == zentinel_config::FailureMode::Closed);
                    if fail_closed {
                        *body = None;
                        ctx.response_blocked = true;
                        warn!(
                            correlation_id = %ctx.trace_id,
                            agent_correlation_id = %agent_correlation_id,
                            error = %error,
                            body_bytes_sent = ctx.response_bytes,
                            body_bytes_withheld = total,
                            "Agent response body processing failed, aborting the response (fail-closed)"
                        );
                        self.metrics
                            .record_blocked_request("agent_response_body_failed");
                        return Err(Error::explain(
                            ErrorType::HTTPStatus(503),
                            "Agent response body processing failed",
                        ));
                    }
                    warn!(
                        correlation_id = %ctx.trace_id,
                        agent_correlation_id = %agent_correlation_id,
                        error = %error,
                        "Agent response body processing failed, passing through original (fail-open)"
                    );
                }

                // The buffered body (or the agent's), sent in one piece. It
                // used to be dropped when the agent left it unchanged: the
                // client got only the final chunk.
                *body = buffer;
                if !end_of_stream {
                    // Over every agent's limit and let through (fail-open,
                    // logged by the limit check): the rest is not inspected.
                    ctx.response_agent_processing_enabled = false;
                }
            } else {
                // Buffer chunks — suppress output until we have the full body
                *body = None;
                return Ok(None);
            }
        }

        // Track response body size
        if let Some(ref chunk) = body {
            ctx.response_bytes += chunk.len() as u64;

            trace!(
                correlation_id = %ctx.trace_id,
                chunk_size = chunk.len(),
                total_response_bytes = ctx.response_bytes,
                end_of_stream = end_of_stream,
                "Processing response body chunk"
            );

            // Keep the body of a response that is not streamed, to read the
            // provider's `usage` from in `logging`.
            if ctx.inference_rate_limit_enabled && ctx.inference_streaming_counter.is_none() {
                if let Some(kept) = ctx.inference_response_body.as_mut() {
                    if kept.len() + chunk.len() <= INFERENCE_USAGE_BODY_LIMIT {
                        kept.extend_from_slice(chunk);
                    } else {
                        ctx.inference_response_body = None;
                    }
                }
            }

            // Process SSE chunks for streaming token counting
            if let Some(ref mut counter) = ctx.inference_streaming_counter {
                let result = counter.process_chunk(chunk);

                if result.content.is_some() || result.is_done {
                    trace!(
                        correlation_id = %ctx.trace_id,
                        has_content = result.content.is_some(),
                        is_done = result.is_done,
                        chunks_processed = counter.chunks_processed(),
                        accumulated_content_len = counter.content().len(),
                        "Processed SSE chunk for token counting"
                    );
                }
            }

            // Response body inspection (buffered mode only)
            // Note: Streaming mode for response bodies is not currently supported
            // due to Pingora's synchronous response_body_filter design
            if ctx.response_body_inspection_enabled
                && !ctx.response_body_inspection_agents.is_empty()
            {
                let config = ctx
                    .config
                    .get_or_insert_with(|| self.config_manager.current());
                let max_inspection_bytes = config
                    .waf
                    .as_ref()
                    .map(|w| w.body_inspection.max_inspection_bytes as u64)
                    .unwrap_or(zentinel_config::waf::DEFAULT_MAX_INSPECTION_BYTES as u64);

                if ctx.response_body_bytes_inspected < max_inspection_bytes {
                    let bytes_to_inspect = std::cmp::min(
                        chunk.len() as u64,
                        max_inspection_bytes - ctx.response_body_bytes_inspected,
                    ) as usize;

                    // Buffer for later processing (during logging phase)
                    // Response body inspection happens asynchronously and results
                    // are logged rather than blocking the response
                    ctx.response_body_bytes_inspected += bytes_to_inspect as u64;
                    ctx.response_body_chunk_index += 1;

                    trace!(
                        correlation_id = %ctx.trace_id,
                        bytes_inspected = ctx.response_body_bytes_inspected,
                        max_inspection_bytes = max_inspection_bytes,
                        chunk_index = ctx.response_body_chunk_index,
                        "Tracking response body for inspection"
                    );
                }
            }
        }

        // The body of a cache miss's response, as the client receives it,
        // stored once it is complete.
        self.collect_inference_cache_body(body.as_ref(), end_of_stream, ctx);

        if end_of_stream {
            trace!(
                correlation_id = %ctx.trace_id,
                total_response_bytes = ctx.response_bytes,
                response_bytes_inspected = ctx.response_body_bytes_inspected,
                "Response body complete"
            );
        }

        // Return None to indicate no delay needed
        Ok(None)
    }

    /// Called when a connection to upstream is established or reused.
    /// Logs connection reuse statistics for observability.
    async fn connected_to_upstream(
        &self,
        _session: &mut Session,
        reused: bool,
        peer: &HttpPeer,
        #[cfg(unix)] _fd: RawFd,
        #[cfg(windows)] _sock: std::os::windows::io::RawSocket,
        digest: Option<&Digest>,
        ctx: &mut Self::CTX,
    ) -> Result<(), Box<Error>> {
        // Track connection reuse for metrics
        ctx.connection_reused = reused;

        // Log connection establishment/reuse
        if reused {
            trace!(
                correlation_id = %ctx.trace_id,
                upstream = ctx.upstream.as_deref().unwrap_or("unknown"),
                peer_address = %peer.address(),
                "Reusing existing upstream connection"
            );
        } else {
            debug!(
                correlation_id = %ctx.trace_id,
                upstream = ctx.upstream.as_deref().unwrap_or("unknown"),
                peer_address = %peer.address(),
                ssl = digest.as_ref().map(|d| d.ssl_digest.is_some()).unwrap_or(false),
                "Established new upstream connection"
            );
        }

        Ok(())
    }

    // =========================================================================
    // HTTP Caching - Pingora Cache Integration
    // =========================================================================

    /// Decide if the request should use caching.
    ///
    /// This method is called early in the request lifecycle to determine if
    /// the response should be served from cache or if the response should
    /// be cached.
    fn request_cache_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<()> {
        // Check if route has caching enabled
        let route_id = match ctx.route_id.as_deref() {
            Some(id) => id,
            None => {
                trace!(
                    correlation_id = %ctx.trace_id,
                    "Cache filter: no route ID, skipping cache"
                );
                return Ok(());
            }
        };

        // Check if caching is enabled for this route
        if !self.cache_manager.is_enabled(route_id) {
            ctx.cache_status = Some(super::context::CacheStatus::Bypass("disabled"));
            trace!(
                correlation_id = %ctx.trace_id,
                route_id = %route_id,
                "Cache disabled for route"
            );
            return Ok(());
        }

        // Check if method is cacheable (typically GET/HEAD)
        if !self
            .cache_manager
            .is_method_cacheable(route_id, &ctx.method)
        {
            ctx.cache_status = Some(super::context::CacheStatus::Bypass("method"));
            trace!(
                correlation_id = %ctx.trace_id,
                route_id = %route_id,
                method = %ctx.method,
                "Method not cacheable"
            );
            return Ok(());
        }

        // Check if path is excluded from caching (by extension or pattern)
        if !self.cache_manager.is_path_cacheable(route_id, &ctx.path) {
            ctx.cache_status = Some(super::context::CacheStatus::Bypass("excluded"));
            trace!(
                correlation_id = %ctx.trace_id,
                route_id = %route_id,
                path = %ctx.path,
                "Path excluded from caching"
            );
            return Ok(());
        }

        // Enable caching for this request using Pingora's cache infrastructure
        debug!(
            correlation_id = %ctx.trace_id,
            route_id = %route_id,
            method = %ctx.method,
            path = %ctx.path,
            "Enabling HTTP caching for request"
        );

        // Get static references to cache infrastructure
        let storage = get_cache_storage();
        let eviction = get_cache_eviction();
        let cache_lock = get_cache_lock();

        // Enable the cache with storage, eviction, lock and the predictor
        // that remembers the keys refused for their size
        session.cache.enable(
            storage,
            Some(eviction),
            Some(crate::cache_predictor::predictor()),
            Some(cache_lock),
            None, // option overrides
        );

        // Mark request as cache-eligible in context
        ctx.cache_eligible = true;

        trace!(
            correlation_id = %ctx.trace_id,
            route_id = %route_id,
            cache_enabled = session.cache.enabled(),
            "Cache enabled for request"
        );

        Ok(())
    }

    /// Generate the cache key for this request.
    ///
    /// The cache key uniquely identifies the cached response. It is made of
    /// the route, the method, the normalized host, the path and the query
    /// (see `response_cache_key` in the `cache` module).
    ///
    /// # Errors
    ///
    /// Returns an error if no route has been matched for the request. Pingora
    /// then disables caching for that request and logs a warning.
    fn cache_key_callback(&self, session: &Session, ctx: &mut Self::CTX) -> Result<CacheKey> {
        // The cache is only enabled once a route has matched
        // (`request_cache_filter`), so this is not expected to fail.
        let Some(route_id) = ctx.route_id.as_deref() else {
            return Err(Error::explain(
                ErrorType::InternalError,
                "response cache key requested before a route was matched",
            ));
        };

        let req_header = session.req_header();
        let method = req_header.method.as_str();
        let path = req_header.uri.path();
        let host = ctx.host.as_deref().unwrap_or("");
        let query = req_header.uri.query();

        let mut cache_key = crate::cache::response_cache_key(route_id, method, host, path, query);
        // The route's limit now, for the predictor of the keys refused for
        // their size: it remembers the limit a response was refused under.
        if let Some(max_size_bytes) = self.cache_manager.max_size_bytes(route_id) {
            crate::cache_predictor::tag_key(&mut cache_key, max_size_bytes);
        }

        trace!(
            correlation_id = %ctx.trace_id,
            cache_key = %cache_key.primary(),
            route_id = %route_id,
            method = %method,
            host = %crate::routing::normalize_host(host),
            path = %path,
            query = query.unwrap_or(""),
            "Generated cache key"
        );

        Ok(cache_key)
    }

    /// Note a request that skips the response cache.
    ///
    /// Pingora calls this once for a request that was not answered from the
    /// cache, before it goes upstream. The one reason this proxy's cache
    /// skips the lookup of an enabled request is that its key was remembered
    /// as refused for its size (see `cache_predictor`). The request goes to
    /// the upstream as the client sent it, and is counted in
    /// `zentinel_cache_too_large_predicted_total` here, once, whatever its
    /// response turns out to be.
    async fn proxy_upstream_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<bool>
    where
        Self::CTX: Send + Sync,
    {
        if session.cache.bypassing() {
            ctx.cache_status = Some(super::context::CacheStatus::Bypass("too-large"));
            let route_id = ctx.route_id.as_deref().unwrap_or("unknown");
            crate::cache_predictor::record_skipped(route_id);
            debug!(
                correlation_id = %ctx.trace_id,
                route_id = %route_id,
                method = %ctx.method,
                path = %ctx.path,
                "Skipping the cache: this key was refused for its size under a max-size-bytes the route still has"
            );
        }
        Ok(true)
    }

    /// Called when a cache miss occurs.
    ///
    /// This is called when the cache lookup found no matching entry.
    /// We can use this to log and track cache misses.
    fn cache_miss(&self, session: &mut Session, ctx: &mut Self::CTX) {
        // Let Pingora handle the cache miss
        session.cache.cache_miss();

        ctx.cache_status = Some(super::context::CacheStatus::Miss);

        // Track statistics
        if let Some(route_id) = ctx.route_id.as_deref() {
            self.cache_manager.stats().record_miss();

            trace!(
                correlation_id = %ctx.trace_id,
                route_id = %route_id,
                path = %ctx.path,
                "Cache miss"
            );
        }
    }

    /// Called after a successful cache lookup.
    ///
    /// This filter allows inspecting the cached response before serving it.
    /// Returns `None` to serve the cached response, or a `ForcedFreshness`
    /// to override the freshness decision.
    async fn cache_hit_filter(
        &self,
        session: &mut Session,
        meta: &CacheMeta,
        hit_handler: &mut HitHandler,
        is_fresh: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<ForcedFreshness>>
    where
        Self::CTX: Send + Sync,
    {
        // A purge applies to an entry that was created before it. The entry
        // is for the route, the host and the URL of this request, as its key
        // is. A revalidation (304) does not change `created`, so an entry
        // that was revalidated after a purge is still purged.
        let url = crate::cache::request_url(&session.req_header().uri);
        let stored = crate::cache::StoredResponse {
            namespace: ctx.namespace.as_deref(),
            service: ctx.service.as_deref(),
            host: ctx.host.as_deref().unwrap_or(""),
            url,
            created_at: meta.created(),
        };

        if let Some(reason) = self.cache_manager.invalidation_reason(&stored) {
            // Counted, and logged at `debug`: after the limit on purges
            // kept in a scope is passed, every entry it covers is
            // invalidated once.
            self.cache_manager.record_invalidated_hit(reason);
            debug!(
                correlation_id = %ctx.trace_id,
                route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                url = %url,
                reason = reason.as_str(),
                "Cache entry invalidated by purge"
            );
            // A client request fetches the response in full, and requests
            // for the same entry wait on the cache lock for that fetch, as
            // they do for any miss. A stale-while-revalidate refresh, which
            // is a background subrequest, revalidates instead: it may get a
            // 304, which leaves `created` as it was, so the next client
            // request still finds the entry purged and fetches it in full.
            return Ok(Some(purged_entry_freshness(
                session.subrequest_ctx.is_some(),
            )));
        }

        // Track cache hit statistics
        if is_fresh {
            // Detect which tier served the hit via downcast
            let is_disk_hit = hit_handler
                .as_any()
                .downcast_ref::<HybridHitHandler>()
                .is_some()
                || hit_handler
                    .as_any()
                    .downcast_ref::<DiskHitHandler>()
                    .is_some();

            let stats = self.cache_manager.stats();
            if is_disk_hit {
                ctx.cache_status = Some(super::context::CacheStatus::HitDisk);
                stats.record_disk_hit();
            } else {
                ctx.cache_status = Some(super::context::CacheStatus::HitMemory);
                stats.record_memory_hit();
            }
            stats.record_hit();

            debug!(
                correlation_id = %ctx.trace_id,
                route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                is_fresh = is_fresh,
                tier = if is_disk_hit { "disk" } else { "memory" },
                "Cache hit (fresh)"
            );
        } else {
            ctx.cache_status = Some(super::context::CacheStatus::HitStale);

            trace!(
                correlation_id = %ctx.trace_id,
                route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                is_fresh = is_fresh,
                "Cache hit (stale)"
            );
        }

        // Serve the cached response without invalidation
        Ok(None)
    }

    /// Decide if the response should be cached.
    ///
    /// Called after receiving the response from upstream to determine
    /// if it should be stored in the cache.
    fn response_cache_filter(
        &self,
        session: &Session,
        resp: &ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<RespCacheable> {
        let route_id = match ctx.route_id.as_deref() {
            Some(id) => id,
            None => {
                return Ok(RespCacheable::Uncacheable(NoCacheReason::Custom(
                    "no_route",
                )));
            }
        };

        // Check if caching is enabled for this route
        if !self.cache_manager.is_enabled(route_id) {
            return Ok(RespCacheable::Uncacheable(NoCacheReason::Custom(
                "disabled",
            )));
        }

        let status = resp.status.as_u16();

        // Whether the request skipped the cache for a key remembered as too
        // large (see `cache_predictor`), and went upstream as the client sent
        // it.
        let skipped_cache = session.cache.bypassing();

        // Check if status code is cacheable. A `206` to a request that skipped
        // the cache is part of a `200`, which is what the next request gets if
        // this one drops the key: the route need not cache `206`.
        let stored_status = if skipped_cache && resp.status == http::StatusCode::PARTIAL_CONTENT {
            http::StatusCode::OK.as_u16()
        } else {
            status
        };
        if !self
            .cache_manager
            .is_status_cacheable(route_id, stored_status)
        {
            trace!(
                correlation_id = %ctx.trace_id,
                route_id = %route_id,
                status = status,
                "Status code not cacheable"
            );
            return Ok(RespCacheable::Uncacheable(NoCacheReason::OriginNotCache));
        }

        // Every `Cache-Control` line, read as one list.
        let cache_control = crate::cache_policy::cache_control_value(&resp.headers);

        // Check Cache-Control header for no-store, no-cache, private
        if let Some(cc_str) = cache_control.as_deref() {
            if crate::cache::CacheManager::is_no_cache(cc_str) {
                trace!(
                    correlation_id = %ctx.trace_id,
                    route_id = %route_id,
                    cache_control = %cc_str,
                    "Response has no-cache directive"
                );
                return Ok(RespCacheable::Uncacheable(NoCacheReason::OriginNotCache));
            }
        }

        // The check above looks for those words anywhere in the value.
        // This one reads directive names.
        if crate::cache_policy::cache_control_forbids_storing(&resp.headers) {
            trace!(
                correlation_id = %ctx.trace_id,
                route_id = %route_id,
                "Response has a no-store, no-cache or private directive"
            );
            return Ok(RespCacheable::Uncacheable(NoCacheReason::OriginNotCache));
        }

        // Shared-cache rules: `Authorization` on the request (as the client
        // sent it, or as it stands now), `Set-Cookie` and `Vary: *` on the
        // response (see `cache_policy`).
        let authorization =
            ctx.client_authorization
                .or(crate::cache_policy::RequestAuthorization::of(
                    &session.req_header().headers,
                ));
        if let Err(reason) = crate::cache_policy::check_storable(authorization, &resp.headers) {
            crate::cache_policy::record_not_stored(route_id, reason);
            debug!(
                correlation_id = %ctx.trace_id,
                route_id = %route_id,
                reason = reason.as_str(),
                "Response not stored by the shared cache"
            );
            return Ok(RespCacheable::Uncacheable(NoCacheReason::Custom(
                reason.as_str(),
            )));
        }

        // Calculate TTL from Cache-Control or use default
        let ttl = self
            .cache_manager
            .calculate_ttl(route_id, cache_control.as_deref());

        if ttl.is_zero() {
            trace!(
                correlation_id = %ctx.trace_id,
                route_id = %route_id,
                "TTL is zero, not caching"
            );
            return Ok(RespCacheable::Uncacheable(NoCacheReason::OriginNotCache));
        }

        // Get route cache config for the size limit and the stale settings
        let config = self
            .cache_manager
            .get_route_config(route_id)
            .unwrap_or_default();

        // The route's `max-size-bytes`, against the `Content-Length` of the
        // response. The response is still sent to the client; it is only not
        // stored, and counted in `zentinel_cache_not_stored_total` as
        // `too_large`. A response with no usable `Content-Length` is not
        // counted: see `CacheConfig::max_size_bytes`.
        //
        // A request that skipped the cache was counted in
        // `zentinel_cache_too_large_predicted_total` already, and its
        // response is not always a whole one. It stores its response only when
        // it is a `200` to a `GET`, which is judged as above. Any other
        // response is judged by the length of the whole response it is part
        // of, when it says one (`whole_length`); the key stays remembered
        // unless that length is within the limit.
        let stores_response = !skipped_cache
            || (session.req_header().method == http::Method::GET
                && resp.status == http::StatusCode::OK);
        let too_long = if stores_response {
            config.content_length_over_max_size(&resp.headers)
        } else {
            match crate::cache_predictor::whole_length(resp.status, &resp.headers) {
                Some(length) => Some(length).filter(|length| *length > config.max_size_bytes),
                None => {
                    debug!(
                        correlation_id = %ctx.trace_id,
                        route_id = %route_id,
                        status = status,
                        "The response does not say how long it is, keeping the key as too large"
                    );
                    return Ok(RespCacheable::Uncacheable(NoCacheReason::Deferred));
                }
            }
        };
        if let Some(content_length) = too_long {
            if !skipped_cache {
                crate::cache_policy::record_too_large(route_id);
            }
            // The upstream confirmed the stored response, which a reload that
            // lowered the limit put over it: `resp` is its header.
            let revalidated = !skipped_cache && ctx.upstream_not_modified;
            debug!(
                correlation_id = %ctx.trace_id,
                route_id = %route_id,
                content_length = content_length,
                max_size_bytes = config.max_size_bytes,
                skipped_cache = skipped_cache,
                revalidated = revalidated,
                has_vary = resp.headers.contains_key(http::header::VARY),
                "Response is longer than the route's max-size-bytes, not caching"
            );
            return Ok(RespCacheable::Uncacheable(crate::cache_predictor::refusal(
                &resp.headers,
                revalidated,
            )));
        }

        // Create timestamps for cache metadata
        let now = std::time::SystemTime::now();
        // `calculate_ttl` caps the lifetime, so the sum fits on any real clock.
        let Some(fresh_until) = now.checked_add(ttl) else {
            warn!(
                correlation_id = %ctx.trace_id,
                route_id = %route_id,
                ttl_secs = ttl.as_secs(),
                "Freshness lifetime does not fit after the current time, not caching"
            );
            return Ok(RespCacheable::Uncacheable(NoCacheReason::OriginNotCache));
        };

        // Clone the response header for storage
        let header = resp.clone();

        // Create CacheMeta with proper timestamps and TTLs
        let cache_meta = CacheMeta::new(
            fresh_until,
            now,
            crate::cache::grace_period_secs(config.stale_while_revalidate_secs),
            crate::cache::grace_period_secs(config.stale_if_error_secs),
            header,
        );

        // Track the cache store: a request that skipped the cache stores only
        // the response it judged as a whole one above
        if stores_response {
            self.cache_manager.stats().record_store();
        }

        // The response is within the limit, so its key is not too large any
        // more. Pingora drops the key only for a request that skipped the
        // cache; after a raised limit, requests do not.
        if !skipped_cache {
            crate::cache_predictor::forget(session.cache.cache_key());
        }

        debug!(
            correlation_id = %ctx.trace_id,
            route_id = %route_id,
            status = status,
            ttl_secs = ttl.as_secs(),
            stale_while_revalidate_secs = config.stale_while_revalidate_secs,
            stale_if_error_secs = config.stale_if_error_secs,
            "Caching response"
        );

        Ok(RespCacheable::Cacheable(cache_meta))
    }

    /// Choose which stored variant of a response answers this request.
    ///
    /// A response with a `Vary` field is kept once per value of the request
    /// headers it names, and answers only requests with the same values.
    /// `None` means the response has no `Vary` field and a single variant.
    fn cache_vary_filter(
        &self,
        meta: &CacheMeta,
        _ctx: &mut Self::CTX,
        req: &RequestHeader,
    ) -> Option<HashBinary> {
        crate::cache_policy::variance(meta.headers(), &req.headers)
    }

    /// Decide whether to serve stale content on error or during revalidation.
    ///
    /// This implements stale-while-revalidate and stale-if-error semantics.
    fn should_serve_stale(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
        error: Option<&Error>,
    ) -> bool {
        let route_id = match ctx.route_id.as_deref() {
            Some(id) => id,
            None => return false,
        };

        // Get route cache config for stale settings
        let config = match self.cache_manager.get_route_config(route_id) {
            Some(c) => c,
            None => return false,
        };

        // If there's an upstream error, use stale-if-error
        if let Some(e) = error {
            // Only serve stale for upstream errors
            if e.esource() == &pingora::ErrorSource::Upstream {
                debug!(
                    correlation_id = %ctx.trace_id,
                    route_id = %route_id,
                    error = %e,
                    stale_if_error_secs = config.stale_if_error_secs,
                    "Considering stale-if-error"
                );
                return config.stale_if_error_secs > 0;
            }
        }

        // During stale-while-revalidate (error is None)
        if error.is_none() && config.stale_while_revalidate_secs > 0 {
            trace!(
                correlation_id = %ctx.trace_id,
                route_id = %route_id,
                stale_while_revalidate_secs = config.stale_while_revalidate_secs,
                "Allowing stale-while-revalidate"
            );
            return true;
        }

        false
    }

    /// Handle Range header for byte-range requests (streaming support).
    ///
    /// This method is called when a Range header is present in the request.
    /// It allows proper handling of:
    /// - Video streaming (HTML5 video seeking)
    /// - Large file downloads with resume support
    /// - Partial content delivery
    ///
    /// Uses Pingora's built-in range handling with route-specific logging.
    fn range_header_filter(
        &self,
        session: &mut Session,
        response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> pingora_proxy::RangeType
    where
        Self::CTX: Send + Sync,
    {
        // Check if route supports range requests
        let supports_range = ctx.route_config.as_ref().is_none_or(|config| {
            // Static file routes and media routes should support range requests
            matches!(
                config.service_type,
                zentinel_config::ServiceType::Static | zentinel_config::ServiceType::Web
            )
        });

        if !supports_range {
            trace!(
                correlation_id = %ctx.trace_id,
                route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                "Range request not supported for this route type"
            );
            return pingora_proxy::RangeType::None;
        }

        // Use Pingora's built-in range header parsing and handling
        let range_type = pingora_proxy::range_header_filter(session.req_header(), response, None);

        match &range_type {
            pingora_proxy::RangeType::None => {
                trace!(
                    correlation_id = %ctx.trace_id,
                    route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                    "No range request or not applicable"
                );
            }
            pingora_proxy::RangeType::Single(range) => {
                trace!(
                    correlation_id = %ctx.trace_id,
                    route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                    range_start = range.start,
                    range_end = range.end,
                    "Processing single-range request"
                );
            }
            pingora_proxy::RangeType::Multi(multi) => {
                trace!(
                    correlation_id = %ctx.trace_id,
                    route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                    range_count = multi.ranges.len(),
                    "Processing multi-range request"
                );
            }
            pingora_proxy::RangeType::Invalid => {
                debug!(
                    correlation_id = %ctx.trace_id,
                    route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                    "Invalid range header"
                );
            }
        }

        range_type
    }

    fn suppress_error_log(&self, _session: &Session, ctx: &Self::CTX, _error: &Error) -> bool {
        // A WebSocket the proxy closed itself, for a frame it could not
        // decode or because an agent closed it, was logged where it happened.
        // A request a builtin handler answered has not failed, and neither
        // has one an agent or the proxy refused, which was logged where the
        // refusal was decided.
        ctx.websocket_closed_by_proxy || ctx.builtin_answered || ctx.refusal_logged()
    }

    /// Handle fatal proxy errors by generating custom error pages.
    /// Called when the proxy itself fails to process the request.
    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        e: &Error,
        ctx: &mut Self::CTX,
    ) -> pingora_proxy::FailToProxy
    where
        Self::CTX: Send + Sync,
    {
        // A WebSocket the proxy closed, because a frame could not be decoded
        // or because an agent closed it, has its close frame sent and
        // nothing more to say: an HTTP error written now would land in the
        // WebSocket stream, after the close frame. The connection just ends.
        if ctx.websocket_closed_by_proxy {
            return pingora_proxy::FailToProxy {
                error_code: 101,
                can_reuse_downstream: false,
            };
        }

        // A builtin handler has written the whole response: the error only
        // ended the request, so report the status the client got.
        if let Some(written) = session.response_written().filter(|_| ctx.builtin_answered) {
            return pingora_proxy::FailToProxy {
                error_code: written.status.as_u16(),
                can_reuse_downstream: false,
            };
        }

        let error_code = match e.etype() {
            // Connection errors
            ErrorType::ConnectRefused => 503,
            ErrorType::ConnectTimedout => 504,
            ErrorType::ConnectNoRoute => 502,

            // Timeout errors
            ErrorType::ReadTimedout => 504,
            ErrorType::WriteTimedout => 504,

            // TLS errors
            ErrorType::TLSHandshakeFailure => 502,
            ErrorType::InvalidCert => 502,

            // Protocol errors
            ErrorType::InvalidHTTPHeader => 400,
            ErrorType::H2Error => 502,

            // Resource errors
            ErrorType::ConnectProxyFailure => 502,
            ErrorType::ConnectionClosed => 502,

            // Explicit HTTP status (e.g., from agent fail-closed blocking)
            ErrorType::HTTPStatus(status) => *status,

            // Internal errors indicate server-side configuration issues (e.g.,
            // invalid/missing backends). Gateway API spec requires 500 for these.
            ErrorType::InternalError => 500,

            // Default to 502 for unknown errors
            _ => 502,
        };

        // An agent blocked the response (#584), logged and counted where it
        // happened. On its headers the block response has been written
        // already. On its body the response is aborted -- unless nothing of
        // it had been sent: Pingora writes a header together with the body
        // that arrived with it, so a body read in one go is decided on
        // before its header went out, and the block response is sent below
        // in place of the whole response, as on response headers.
        if ctx.response_blocked {
            let written = session.response_written().is_some();
            if written || ctx.agent_block.is_none() {
                return pingora_proxy::FailToProxy {
                    error_code,
                    can_reuse_downstream: false,
                };
            }
            debug!(
                correlation_id = %ctx.trace_id,
                status = error_code,
                "Nothing of the blocked response was sent, answering with the block response"
            );
        } else {
            if ctx.refusal_logged() {
                // An agent refused the request, or the proxy did itself,
                // logged where that was decided. The refusal is the
                // answer, written below; nothing failed.
                debug!(
                    correlation_id = %ctx.trace_id,
                    status = error_code,
                    "Answering a refused request"
                );
            } else {
                error!(
                    correlation_id = %ctx.trace_id,
                    route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                    upstream = ctx.upstream.as_deref().unwrap_or("unknown"),
                    error_type = ?e.etype(),
                    error = %e,
                    error_code = error_code,
                    "Proxy error occurred"
                );
            }

            // Record the error in metrics
            self.metrics
                .record_blocked_request(&format!("proxy_error_{}", error_code));
        }

        // A response under way cannot be answered with another: its header
        // went out, and an error body written now would reach the client
        // as part of the response's own body. The connection is closed
        // instead, which the client sees as an incomplete response.
        if session
            .response_written()
            .is_some_and(|written| !written.status.is_informational())
        {
            return pingora_proxy::FailToProxy {
                error_code,
                can_reuse_downstream: false,
            };
        }

        // Write error response to ensure client receives a proper HTTP response
        // This is necessary because some errors occur before the upstream connection
        // is established, and Pingora may not send a response automatically.
        //
        // A route with a custom page for this status gets that page; the
        // JSON body is the default for errors the operator has not chosen
        // a page for. An agent's block with a body of its own (raised while
        // the request body is inspected) sends that body instead (#557).
        let agent_block = ctx
            .agent_block
            .take()
            .filter(|block| block.status == error_code);
        // A refused A2A call is answered as a JSON-RPC error, which is where
        // its client looks for one.
        let default_body = match ctx.jsonrpc_refusal.take() {
            Some((status, body)) if status == error_code => body,
            _ => Bytes::from(proxy_error_body(error_code, &ctx.trace_id)),
        };
        let mut refusal = handlers::ProxyError {
            status: error_code,
            message: None,
            default_body,
            default_content_type: "application/json",
            headers: Vec::new(),
        }
        .with_header("Connection", "close");
        // A request the caller's MCP grants do not cover says which scopes
        // would cover it.
        if let Some((_, challenge)) = ctx
            .mcp_scope_challenge
            .take()
            .filter(|(status, _)| *status == error_code)
        {
            refusal = refusal.with_header("WWW-Authenticate", challenge);
        }
        let built = match &agent_block {
            Some(block) => self.agent_block_response(ctx, block, refusal).await,
            None => self.proxy_error_response(ctx, refusal).await,
        };
        let (header, body) = match built {
            Ok(response) => response,
            Err(build_err) => {
                warn!(
                    correlation_id = %ctx.trace_id,
                    error = %build_err,
                    "Failed to build error response"
                );
                return pingora_proxy::FailToProxy {
                    error_code,
                    can_reuse_downstream: false,
                };
            }
        };

        // Write headers and body
        if let Err(write_err) = session.write_response_header(Box::new(header), false).await {
            warn!(
                correlation_id = %ctx.trace_id,
                error = %write_err,
                "Failed to write error response header"
            );
        } else {
            // Write the body
            if let Err(write_err) = session.write_response_body(Some(body), true).await {
                warn!(
                    correlation_id = %ctx.trace_id,
                    error = %write_err,
                    "Failed to write error response body"
                );
            }
        }

        // Return the error response info
        // can_reuse_downstream: false since we already wrote and closed the response
        pingora_proxy::FailToProxy {
            error_code,
            can_reuse_downstream: false,
        }
    }

    /// Handle errors that occur during proxying after upstream connection is established.
    ///
    /// This method enables retry logic and circuit breaker integration.
    /// It's called when an error occurs during the request/response exchange
    /// with the upstream server.
    fn error_while_proxy(
        &self,
        peer: &HttpPeer,
        session: &mut Session,
        e: Box<Error>,
        ctx: &mut Self::CTX,
        client_reused: bool,
    ) -> Box<Error> {
        let error_type = e.etype().clone();
        // Owned: a fallback decided below takes `ctx` mutably.
        let upstream_id = ctx
            .upstream
            .clone()
            .unwrap_or_else(|| "unknown".to_string());

        // Classify error for retry decisions
        let is_retryable = matches!(
            error_type,
            ErrorType::ConnectTimedout
                | ErrorType::ReadTimedout
                | ErrorType::WriteTimedout
                | ErrorType::ConnectionClosed
                | ErrorType::ConnectRefused
        );

        if ctx.refusal_logged() {
            // The upstream request was abandoned because the request was
            // refused on its body, by an agent or for a limit, which was
            // logged where that was decided. Nothing failed.
            debug!(
                correlation_id = %ctx.trace_id,
                upstream = %upstream_id,
                error_type = ?error_type,
                "Upstream request abandoned for a refusal"
            );
        } else {
            // Log the error with context
            warn!(
                correlation_id = %ctx.trace_id,
                route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                upstream = %upstream_id,
                peer_address = %peer.address(),
                error_type = ?error_type,
                error = %e,
                client_reused = client_reused,
                is_retryable = is_retryable,
                "Error during proxy operation"
            );
        }

        // Metrics tracking
        self.metrics
            .record_blocked_request(&format!("proxy_error_{:?}", error_type));

        // Create enhanced error with retry information
        let mut enhanced_error = e.more_context(format!(
            "Upstream: {}, Peer: {}, Attempts: {}",
            upstream_id,
            peer.address(),
            ctx.upstream_attempts
        ));

        // An error reaches this hook in one of three states:
        //
        // - `Decided(true)`: something before this hook already decided to
        //   retry. Pingora's HTTP/2 client does so for a stream the upstream
        //   reset with REFUSED_STREAM, for a remote GOAWAY with NO_ERROR, for
        //   HTTP_1_1_REQUIRED (`H2Downgrade`: the upstream asked for
        //   HTTP/1.1), and for the GOAWAY the `h2` library sends itself after
        //   an invalid frame (`InvalidH2`). So does a response status that
        //   `should_retry_response` approved, after it checked the method
        //   itself.
        // - `ReusedOnly`: the error type alone does not say. The error type
        //   decides here (`is_retryable`), whether or not the connection was
        //   reused.
        // - `Decided(false)`: left as it is.
        let origin = RetryOrigin::of(enhanced_error.retry, &error_type);
        enhanced_error.retry.decide_reuse(is_retryable);

        // This hook replaces Pingora's default `error_while_proxy`. Since
        // Pingora 0.9 (`zentinel-pingora-proxy` 0.9.1) the default sets
        // `retry` to false, whatever state it arrives in, when the method is
        // not idempotent or the retry buffer was truncated. Here those two
        // checks, and the route's `max-attempts`, apply as follows:
        //
        // - A retry decided here (`ReusedOnly` made `Decided(true)`) is
        //   refused when the method is not idempotent, unless the route sets
        //   `retry-non-idempotent`: the connection failed after the request
        //   may have been sent, so the upstream may have acted on it. It is
        //   also refused when the body no longer fits the retry buffer.
        // - A retry marked on arrival is refused only when the body no longer
        //   fits the retry buffer, because the body cannot be sent again. The
        //   method is not looked at. RFC 9113 section 8.7 says a stream reset
        //   with REFUSED_STREAM, and a stream above the last stream id of a
        //   GOAWAY, were not processed, so the upstream has not acted on them
        //   and any method may be sent again. (`h2` hands the error of a
        //   received GOAWAY only to the streams it opened above the last
        //   stream id, and to requests it has not sent yet.) The default
        //   refuses these for a POST; here a gRPC call survives the graceful
        //   shutdown of an HTTP/2 upstream. HTTP_1_1_REQUIRED is not covered
        //   by section 8.7: the upstream asked for HTTP/1.1, and the request
        //   is treated as Pingora marks it.
        // - `InvalidH2` is the exception among Pingora's marks, and is treated
        //   as decided here. It is the GOAWAY(PROTOCOL_ERROR) the `h2` library
        //   sends itself, which reaches every stream of the connection,
        //   including one the upstream may have processed; the reason of
        //   section 8.7 does not hold for it.
        // - The route's `max-attempts` bounds every one of these retries,
        //   whoever decided it: `InvalidH2` and the errors marked on arrival
        //   included, and whatever the method. It counts the attempt that
        //   just failed, as it does for a retryable status code; a request
        //   that has made `max-attempts` attempts is not sent again.
        let mut replay_refused = false;
        if enhanced_error.retry == RetryType::Decided(true) {
            let retry_policy = ctx
                .route_config()
                .and_then(|route| route.retry_policy.as_ref());
            let method = session.req_header().method.as_str();
            let refusal = ReplayCheck {
                origin,
                method,
                route_allows_non_idempotent: retry_policy
                    .is_some_and(|policy| policy.retry_non_idempotent),
                retry_buffer_truncated: session.as_ref().retry_buffer_truncated(),
                attempts: ctx.request_attempts,
                max_attempts: retry_policy.map(|policy| policy.max_attempts),
            }
            .refusal();
            replay_refused = refusal.is_some();
            match refusal {
                Some(refusal) => {
                    enhanced_error.set_retry(false);
                    self.metrics.record_retry_refused(refusal.as_str());
                    info!(
                        correlation_id = %ctx.trace_id,
                        route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                        upstream = %upstream_id,
                        peer_address = %peer.address(),
                        method = method,
                        error_type = ?error_type,
                        client_reused = client_reused,
                        attempts = ctx.request_attempts,
                        reason = refusal.as_str(),
                        "Not retrying a request that may have been sent to the upstream"
                    );
                }
                None => debug!(
                    correlation_id = %ctx.trace_id,
                    upstream = %upstream_id,
                    error_type = ?error_type,
                    "Error is retryable, will attempt retry"
                ),
            }
        }

        // Record failure with circuit breaker via upstream pool
        // This is done asynchronously since we can't await in a sync fn.
        //
        // Only for an error of the upstream itself (its connection, a
        // timeout, a read or write error), not one raised by a filter or the
        // proxy.
        //
        // Not for an error the client caused -- an oversized body refused
        // mid-stream, a client that went away. The peer did nothing wrong,
        // and counting these let a client trip the circuit breaker on a
        // healthy upstream. The same goes for a request an agent refused on
        // its body: the upstream request is abandoned because of the
        // refusal, not because the peer failed (#610).
        //
        // Not for the first attempt at a request when the upstream did not
        // process it (a stream it reset with REFUSED_STREAM, a stream above
        // the last stream id of its GOAWAY) and the request is sent again:
        // one such refusal is an upstream shutting down or at its stream
        // limit, not a failure, and the next attempt answers the request, as
        // it does after a connection that failed. The attempts after the
        // first are counted, so an upstream that refuses every stream still
        // opens its breaker, within the request, from the second attempt on.
        // When the request is not sent again (the route's `max-attempts`, a
        // body the retry buffer cannot replay) this error is what it ends
        // with, and it is counted here like any other. So is the attempt at
        // which the server's limit of 16 stops the request: it is never the
        // first.
        let replaced_unprocessed_first_attempt = ctx.request_attempts <= 1
            && enhanced_error.retry == RetryType::Decided(true)
            && upstream_did_not_process(origin, &error_type);

        // The route's fallback (`on-connection-error`, on by default) takes
        // the request when its connection to the upstream failed before any
        // of the response reached the client. The upstream may have acted on
        // the request, so it is sent again on the rules of a retry decided
        // here: a method that is not idempotent only where the route's
        // `retry-policy` sets `retry-non-idempotent`, a body only when it fit
        // the retry buffer, and within `max-attempts`. The retry goes to the
        // fallback instead of this upstream.
        if is_upstream_error(&enhanced_error)
            && is_connection_error(&error_type)
            && !replay_refused
            && !replaced_unprocessed_first_attempt
            && !ctx.response_blocked
            && !ctx.request_refused_by_agent
            && session.response_written().is_none()
        {
            let method = session.req_header().method.as_str();
            let method_replayable = is_idempotent_method(method)
                || ctx
                    .route_config()
                    .and_then(|route| route.retry_policy.as_ref())
                    .is_some_and(|policy| policy.retry_non_idempotent);
            let kind = error_type.as_str();
            if !method_replayable {
                debug!(
                    correlation_id = %ctx.trace_id,
                    upstream = %upstream_id,
                    method = method,
                    "Not falling back: a non-idempotent request may have reached the upstream"
                );
            } else if self.arm_fallback(session, ctx, |evaluator, upstream, model| {
                evaluator.should_fallback_on_connection_error(upstream, kind, model)
            }) {
                enhanced_error.set_retry(true);
                info!(
                    correlation_id = %ctx.trace_id,
                    upstream = %upstream_id,
                    peer_address = %peer.address(),
                    error_type = ?error_type,
                    "Upstream connection failed before it answered; retrying on the route's fallback"
                );
            }
        }

        if is_upstream_error(&enhanced_error)
            && !ctx.response_blocked
            && !ctx.request_refused_by_agent
            && !replaced_unprocessed_first_attempt
            && !ctx.attempt_failure_reported
            // An upgraded WebSocket (101) reached the upstream: the handshake
            // succeeded. A later read/write error is the connection closing or
            // idling out, not a health failure — counting it would let a
            // healthy service's ordinary WebSocket churn trip the circuit
            // breaker (observed: hundreds of read_timeout failures from idle
            // WebSockets while the upstream was healthy).
            && !ctx.websocket_upgraded
        {
            // Counted here, once for this attempt; `logging` leaves it out.
            ctx.attempt_failure_reported = true;
            let route_id = ctx.route_id.as_deref().unwrap_or("unknown");
            let scope = ctx.scope();
            request_metrics::record_upstream_failure(
                &self.metrics,
                &self.scoped_metrics,
                &upstream_id,
                route_id,
                request_metrics::upstream_failure_reason(Some(&*enhanced_error), 0),
                &scope,
            );
            // The target this attempt selected, as configured, which the
            // pool's breakers are keyed by. It is recorded when the peer is
            // selected; the peer's address is the target only when that was
            // configured as an address.
            let target = ctx
                .selected_upstream_target
                .clone()
                .unwrap_or_else(|| peer.address().to_string());
            let upstream_pools = self.upstream_pools.clone();
            let upstream_id_owned = upstream_id.to_string();
            let metrics = Arc::clone(&self.metrics);
            let scoped_metrics = Arc::clone(&self.scoped_metrics);
            tokio::spawn(async move {
                if let Some(pool) = upstream_pools.get(&upstream_id_owned).await {
                    pool.report_result(&target, false).await;
                    request_metrics::refresh_breaker_state(
                        &metrics,
                        &scoped_metrics,
                        &pool,
                        &target,
                        &scope,
                    )
                    .await;
                }
            });
        }

        enhanced_error
    }

    async fn logging(&self, session: &mut Session, error: Option<&Error>, ctx: &mut Self::CTX) {
        // Decrement active requests
        self.reload_coordinator.dec_requests();
        ctx.active_request = None;

        let status = session
            .response_written()
            .map(|r| r.status.as_u16())
            .unwrap_or(0);
        let duration = ctx.elapsed();

        // Body bytes read from and written to the client, whoever wrote the
        // response (the upstream, the cache or the proxy itself).
        let route = ctx.route_id.as_deref().unwrap_or("unknown");
        self.metrics
            .record_request_body_size(route, session.body_bytes_read());
        self.metrics
            .record_response_body_size(route, session.body_bytes_sent());

        // One record per MCP call, written here, once, so that it carries
        // the status and the duration; retries happen within the request.
        self.write_mcp_call_audit(ctx, status, duration);

        // A cache miss whose response was not stored by the end of it.
        self.finish_inference_cache(status, ctx);

        if !ctx.route_agents.is_empty()
            || !ctx.body_inspection_agents.is_empty()
            || !ctx.websocket_inspection_agents.is_empty()
        {
            let agent_ids = AgentManager::deduplicate_request_complete_agent_ids(
                &ctx.route_agents,
                &ctx.body_inspection_agents,
                &ctx.websocket_inspection_agents,
            );
            let event = RequestCompleteEvent {
                correlation_id: ctx.agent_correlation_id().to_string(),
                status,
                duration_ms: duration.as_millis() as u64,
                request_body_size: ctx.request_body_bytes.min(usize::MAX as u64) as usize,
                response_body_size: ctx.response_bytes.min(usize::MAX as u64) as usize,
                upstream_attempts: ctx.upstream_attempts,
                upstream: ctx.upstream.clone(),
                from_cache: ctx.cache_status.is_some()
                    || ctx
                        .inference_cache
                        .as_ref()
                        .is_some_and(|c| c.served_from_cache()),
                error: error.map(|e| e.to_string()),
            };
            self.agent_manager
                .process_request_complete(&agent_ids, &event)
                .await;

            // Release per-request agent state (correlation affinity) after
            // agents have been notified; the pool TTL sweep is only the backstop.
            self.agent_manager
                .end_request(ctx.agent_correlation_id())
                .await;
        }

        // === Fire pending shadow request (if body buffering was enabled) ===
        if !ctx.shadow_sent {
            if let Some(shadow_pending) = ctx.shadow_pending.take() {
                let body = if shadow_pending.include_body && !ctx.body_buffer.is_empty() {
                    // Clone the buffered body for the shadow request
                    Some(ctx.body_buffer.clone())
                } else {
                    None
                };

                trace!(
                    correlation_id = %ctx.trace_id,
                    body_size = body.as_ref().map(|b| b.len()).unwrap_or(0),
                    "Firing deferred shadow request with buffered body"
                );

                shadow_pending.manager.shadow_request(
                    shadow_pending.headers,
                    body,
                    shadow_pending.request_ctx,
                );
                ctx.shadow_sent = true;
            }
        }

        // Take the request's tokens off the queue of its target
        // (`least_tokens_queued`); an answered request also feeds the
        // target's throughput estimate. Every other way a request ends drops
        // the guard with the context, which takes them off as well.
        if let Some(queued) = ctx.token_queue.take() {
            let answered = target_outcome(error, status, false) == TargetOutcome::Success;
            trace!(
                correlation_id = %ctx.trace_id,
                target = %queued.target(),
                tokens = queued.tokens(),
                answered = answered,
                "Dequeued the request's tokens"
            );
            queued.finish(answered);
        }

        // Report result to load balancer for adaptive LB feedback
        // This enables latency-aware weight adjustment
        if let (Some(ref peer_addr), Some(ref upstream_id)) =
            (&ctx.selected_upstream_address, &ctx.upstream)
        {
            let outcome = target_outcome(
                error,
                status,
                ctx.request_refused_by_agent || ctx.response_blocked,
            );
            let success = outcome == TargetOutcome::Success;
            // The pool finds the target's breaker and balancer entry by the
            // target as configured, not by the address the peer connected to.
            let report_target = ctx
                .selected_upstream_target
                .as_deref()
                .unwrap_or(peer_addr.as_str());

            if let Some(pool) = self.upstream_pools.get(upstream_id).await {
                // `error_while_proxy` reports an upstream error when it
                // happens. That attempt is already counted: reporting it
                // here too would count one failure twice.
                if !ctx.attempt_failure_reported {
                    match outcome {
                        TargetOutcome::Success | TargetOutcome::Failure => {
                            let scope = ctx.scope();
                            if outcome == TargetOutcome::Failure {
                                request_metrics::record_upstream_failure(
                                    &self.metrics,
                                    &self.scoped_metrics,
                                    upstream_id,
                                    ctx.route_id.as_deref().unwrap_or("unknown"),
                                    request_metrics::upstream_failure_reason(error, status),
                                    &scope,
                                );
                            }
                            pool.report_result_with_latency(report_target, success, Some(duration))
                                .await;
                            request_metrics::refresh_breaker_state(
                                &self.metrics,
                                &self.scoped_metrics,
                                &pool,
                                report_target,
                                &scope,
                            )
                            .await;
                            // A completed trial is no longer in flight:
                            // `report_result_with_latency` already recorded the
                            // success (which may have closed the breaker) or the
                            // failure (which re-opens it). Give the slot back so
                            // a success that leaves the breaker half-open below
                            // its threshold does not have to wait out the stall
                            // timeout before another trial can be admitted.
                            if let Some(ticket) = ctx.half_open_trial.take() {
                                pool.release_half_open_slot(ticket).await;
                            }
                        }
                        // Neither a success, which would also reset the
                        // breaker's run of real failures, nor a failure. If
                        // the request was a half-open trial, it gives its
                        // slot back: nothing else will.
                        TargetOutcome::NoResult => {
                            if let Some(ticket) = ctx.half_open_trial.take() {
                                pool.release_half_open_slot(ticket).await;
                            }
                        }
                    }
                    trace!(
                        correlation_id = %ctx.trace_id,
                        upstream = %upstream_id,
                        peer_address = %peer_addr,
                        target = %report_target,
                        outcome = ?outcome,
                        duration_ms = duration.as_millis(),
                        status = status,
                        "Reported result to adaptive load balancer"
                    );
                }
                pool.decrement_active();
            }

            // Track warmth for inference routes (cold model detection)
            if ctx.inference_rate_limit_enabled && success {
                let cold_detected = self.warmth_tracker.record_request(peer_addr, duration);
                if cold_detected {
                    debug!(
                        correlation_id = %ctx.trace_id,
                        upstream = %upstream_id,
                        peer_address = %peer_addr,
                        duration_ms = duration.as_millis(),
                        "Cold model detected on inference upstream"
                    );
                }
            }
        }

        // PII detection guardrail (for streaming inference responses), with
        // or without a token limit, budget or cost attribution on the route
        if ctx.inference_streaming_response {
            if let Some(ref route_config) = ctx.route_config {
                if let Some(ref inference) = route_config.inference {
                    if let Some(ref guardrails) = inference.guardrails {
                        if let Some(ref pii_config) = guardrails.pii_detection {
                            if pii_config.enabled {
                                // Get accumulated content from streaming counter
                                if let Some(ref counter) = ctx.inference_streaming_counter {
                                    let response_content = counter.content();
                                    if !response_content.is_empty() {
                                        let pii_result = self
                                            .guardrail_processor
                                            .check_pii(
                                                pii_config,
                                                response_content,
                                                ctx.route_id.as_deref(),
                                                ctx.agent_correlation_id(),
                                            )
                                            .await;

                                        match pii_result {
                                            crate::inference::PiiCheckResult::Detected {
                                                detections,
                                                redacted_content: _,
                                            } => {
                                                warn!(
                                                    correlation_id = %ctx.trace_id,
                                                    agent_correlation_id = %ctx.agent_correlation_id(),
                                                    route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                                                    detection_count = detections.len(),
                                                    "PII detected in inference response"
                                                );

                                                // Store detection categories for logging
                                                ctx.pii_detection_categories = detections
                                                    .iter()
                                                    .map(|d| d.category.clone())
                                                    .collect();

                                                // Record metrics for each category
                                                for detection in &detections {
                                                    self.metrics.record_pii_detected(
                                                        ctx.route_id
                                                            .as_deref()
                                                            .unwrap_or("unknown"),
                                                        &detection.category,
                                                    );
                                                }
                                            }
                                            crate::inference::PiiCheckResult::Clean => {
                                                trace!(
                                                    correlation_id = %ctx.trace_id,
                                                    "No PII detected in response"
                                                );
                                            }
                                            crate::inference::PiiCheckResult::Error {
                                                message,
                                                ..
                                            } => {
                                                debug!(
                                                    correlation_id = %ctx.trace_id,
                                                    agent_correlation_id = %ctx.agent_correlation_id(),
                                                    error = %message,
                                                    "PII detection check failed"
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Record actual token usage for inference rate limiting
        // This adjusts the token bucket based on actual vs estimated tokens
        if ctx.inference_rate_limit_enabled {
            if let (Some(route_id), Some(ref rate_limit_key)) =
                (ctx.route_id.as_deref(), &ctx.inference_rate_limit_key)
            {
                // Try to extract actual tokens from response headers
                let response_headers = session
                    .response_written()
                    .map(|r| &r.headers)
                    .cloned()
                    .unwrap_or_default();

                // For streaming responses, finalize the streaming token counter
                let streaming_result = if ctx.inference_streaming_response {
                    ctx.inference_streaming_counter
                        .as_ref()
                        .map(|counter| counter.finalize())
                } else {
                    None
                };

                // Log streaming token count info
                if let Some(ref result) = streaming_result {
                    debug!(
                        correlation_id = %ctx.trace_id,
                        output_tokens = result.output_tokens,
                        input_tokens = ?result.input_tokens,
                        source = ?result.source,
                        content_length = result.content_length,
                        "Finalized streaming token count"
                    );
                }

                // A response that is not streamed: its body as kept by
                // `response_body_filter` (empty when streamed or too large),
                // for the provider's `usage`.
                let response_body = if ctx.inference_streaming_response {
                    Vec::new()
                } else {
                    ctx.inference_response_body.take().unwrap_or_default()
                };
                let body_usage = crate::inference::usage_from_body(&response_body);

                if let Some(actual_estimate) = self.inference_rate_limit_manager.record_actual(
                    route_id,
                    rate_limit_key,
                    &response_headers,
                    &response_body,
                    ctx.inference_estimated_tokens,
                    ctx.inference_provider_override,
                ) {
                    // Use streaming result if available and header extraction failed
                    let (actual_tokens, source_info) = if let Some(ref streaming) = streaming_result
                    {
                        // Prefer API-provided counts from streaming, otherwise use tiktoken count
                        if let Some(total_tokens) = streaming.total_tokens {
                            (total_tokens, "streaming_api")
                        } else if actual_estimate.source == crate::inference::TokenSource::Estimated
                        {
                            // Header extraction failed, use streaming tiktoken count
                            // Estimate total by adding input estimate + output from streaming
                            let total = ctx.inference_input_tokens + streaming.output_tokens;
                            (total, "streaming_tiktoken")
                        } else {
                            (actual_estimate.tokens, "headers")
                        }
                    } else {
                        (actual_estimate.tokens, "headers")
                    };

                    ctx.inference_actual_tokens = Some(actual_tokens);

                    debug!(
                        correlation_id = %ctx.trace_id,
                        route_id = route_id,
                        estimated_tokens = ctx.inference_estimated_tokens,
                        actual_tokens = actual_tokens,
                        source = source_info,
                        streaming_response = ctx.inference_streaming_response,
                        model = ?ctx.inference_model,
                        "Recorded actual inference tokens"
                    );

                    // Record budget usage with actual tokens (if budget tracking enabled)
                    // Recorded against the budget key the request was
                    // checked against (set whenever the budget is enabled).
                    let budget_key = ctx
                        .inference_budget_key
                        .as_deref()
                        .filter(|_| ctx.inference_budget_enabled);
                    if let Some(budget_key) = budget_key {
                        let alerts = self.inference_rate_limit_manager.record_budget(
                            route_id,
                            budget_key,
                            actual_tokens,
                        );

                        // Log any budget alerts that fired
                        for alert in alerts.iter() {
                            warn!(
                                correlation_id = %ctx.trace_id,
                                route_id = route_id,
                                tenant = %alert.tenant,
                                threshold_pct = alert.threshold * 100.0,
                                tokens_used = alert.tokens_used,
                                tokens_limit = alert.tokens_limit,
                                "Token budget alert threshold crossed"
                            );
                        }

                        // Update context with remaining budget
                        if let Some(status) = self
                            .inference_rate_limit_manager
                            .budget_status(route_id, budget_key)
                        {
                            ctx.inference_budget_remaining = Some(status.tokens_remaining as i64);
                        }
                    }

                    // Calculate cost if cost attribution is enabled
                    if ctx.inference_cost_enabled {
                        if let Some(model) = ctx.inference_model.as_deref() {
                            // Use streaming result for more accurate input/output split if available
                            let (input_tokens, output_tokens) = if let Some(ref streaming) =
                                streaming_result
                            {
                                // Streaming gives us accurate output tokens
                                let input =
                                    streaming.input_tokens.unwrap_or(ctx.inference_input_tokens);
                                let output = streaming.output_tokens;
                                (input, output)
                            } else if let Some((input, output)) = body_usage {
                                // The provider's own count in the response body
                                (input, output)
                            } else {
                                // Fallback: estimate output from total - input
                                let input = ctx.inference_input_tokens;
                                let output = actual_tokens.saturating_sub(input);
                                (input, output)
                            };
                            ctx.inference_output_tokens = output_tokens;

                            if let Some(cost_result) = self
                                .inference_rate_limit_manager
                                .calculate_cost(route_id, model, input_tokens, output_tokens)
                            {
                                ctx.inference_request_cost = Some(cost_result.total_cost);
                                if let Some(metrics) = crate::inference::get_inference_metrics() {
                                    metrics.record_cost(route_id, &cost_result, &ctx.scope());
                                    // The cost of a virtual key's request, by
                                    // the key's name.
                                    if let Some(key) = ctx.inference_virtual_key.as_ref() {
                                        metrics.record_key_cost(
                                            route_id,
                                            key.name(),
                                            &cost_result,
                                            &ctx.scope(),
                                        );
                                    }
                                }

                                trace!(
                                    correlation_id = %ctx.trace_id,
                                    route_id = route_id,
                                    model = model,
                                    input_tokens = input_tokens,
                                    output_tokens = output_tokens,
                                    total_cost = cost_result.total_cost,
                                    currency = %cost_result.currency,
                                    "Calculated inference request cost"
                                );
                            }
                        }
                    }
                }
            }
        }

        // Write to access log file if configured (check sampling before allocating entry)
        if self.log_manager.should_log_access(status) {
            let access_entry = AccessLogEntry {
                timestamp: chrono::Utc::now().to_rfc3339(),
                trace_id: ctx.trace_id.clone(),
                method: ctx.method.clone(),
                path: ctx.path.clone(),
                query: ctx.query.clone(),
                protocol: crate::http_helpers::protocol_label(session.req_header().version)
                    .to_string(),
                status,
                body_bytes: ctx.response_bytes,
                duration_ms: duration.as_millis() as u64,
                client_ip: ctx.client_ip.clone(),
                user_agent: ctx.user_agent.clone(),
                referer: ctx.referer.clone(),
                host: ctx.host.clone(),
                route_id: ctx.route_id.clone(),
                upstream: ctx.upstream.clone(),
                upstream_attempts: ctx.upstream_attempts,
                instance_id: self.app_state.instance_id.clone(),
                namespace: ctx.namespace.clone(),
                service: ctx.service.clone(),
                // New fields
                body_bytes_sent: ctx.response_bytes,
                upstream_addr: ctx.selected_upstream_address.clone(),
                connection_reused: ctx.connection_reused,
                rate_limit_hit: status == 429,
                geo_country: ctx.geo_country_code.clone(),
                cache: ctx
                    .inference_cache
                    .as_ref()
                    .and_then(|c| c.logged_outcome()),
            };
            self.log_manager.log_access(&access_entry);
        }

        // Log to tracing at debug level (avoid allocations if debug disabled)
        if tracing::enabled!(tracing::Level::DEBUG) {
            // Pingora 0.8.0: upstream_write_pending_time for upload diagnostics
            let write_pending_ms = session.upstream_write_pending_time().as_millis() as u64;
            debug!(
                trace_id = %ctx.trace_id,
                method = %ctx.method,
                path = %ctx.path,
                route_id = ?ctx.route_id,
                upstream = ?ctx.upstream,
                status = status,
                duration_ms = duration.as_millis() as u64,
                upstream_write_pending_ms = write_pending_ms,
                upstream_attempts = ctx.upstream_attempts,
                error = ?error.map(|e| e.to_string()),
                "Request completed"
            );
        }

        // Log WebSocket upgrades at info level
        if ctx.is_websocket_upgrade && status == 101 {
            info!(
                trace_id = %ctx.trace_id,
                route_id = ?ctx.route_id,
                upstream = ?ctx.upstream,
                client_ip = %ctx.client_ip,
                "WebSocket connection established"
            );
        }

        // End OpenTelemetry span
        if let Some(span) = ctx.otel_span.take() {
            span.end();
        }
    }
}

// =============================================================================
// Helper methods for body streaming (not part of ProxyHttp trait)
// =============================================================================

/// Send the client a WebSocket close frame carrying `reason`, written to it
/// directly: what `request_body_filter` returns goes to the upstream. The
/// connection is ending, so a failure is only logged.
async fn send_close_frame_to_client(
    session: &mut Session,
    handler: &crate::websocket::WebSocketHandler,
    reason: &crate::websocket::CloseReason,
    trace_id: &str,
) {
    match handler.close_frame(reason, false) {
        Ok(frame) => {
            if let Err(e) = session
                .write_response_body(Some(Bytes::from(frame)), false)
                .await
            {
                debug!(
                    correlation_id = %trace_id,
                    error = %e,
                    "Could not send the WebSocket close frame to the client"
                );
            }
        }
        Err(e) => debug!(
            correlation_id = %trace_id,
            error = %e,
            "Could not encode the WebSocket close frame"
        ),
    }
}

/// Whether the WebSocket close frame that `response_body_filter` queued has
/// been written to the client. Pingora runs the filter over every chunk from
/// the upstream that is already waiting, and writes the batch only after
/// that, so a chunk that follows the close frame in the same batch must not
/// end the connection: the close frame would be dropped with the batch. A
/// close frame written from `request_body_filter` is written at once.
fn websocket_close_frame_written(session: &Session, ctx: &RequestContext) -> bool {
    ctx.websocket_close_queued_at
        .is_none_or(|queued_at| session.body_bytes_sent() > queued_at)
}

/// Whether the request is a WebSocket handshake without a body: it asks for
/// an upgrade and sends nothing before the 101, so it has no body to check.
///
/// A request that asks for an upgrade is an ordinary request until the
/// upstream answers it with a 101 (`websocket_upgraded`): a body sent with
/// it goes to the body agents, to the inference checks and against the
/// body-size limit like any other, whether or not the upstream then
/// upgrades the connection.
fn is_websocket_handshake_without_body(session: &mut Session, ctx: &RequestContext) -> bool {
    ctx.is_websocket_upgrade && session.is_body_empty()
}

/// A rate-limit refusal: the route's page for `status` if it has one,
/// `body` as plain text otherwise, with the rate-limit `headers` either way.
fn rate_limit_refusal<'a>(
    status: u16,
    body: &'a str,
    headers: Vec<(&'static str, String)>,
) -> handlers::ProxyError<'a> {
    handlers::ProxyError {
        default_content_type: "text/plain; charset=utf-8",
        headers,
        ..handlers::ProxyError::text(status, body)
    }
}

/// A refusal of an inference request with a short JSON body, in the shape
/// OpenAI-style clients read: `{"error":{"type":..,"message":..}}`.
fn json_refusal(
    status: u16,
    kind: &'static str,
    message: &'static str,
    headers: Vec<(&'static str, String)>,
) -> handlers::ProxyError<'static> {
    let body = serde_json::json!({ "error": { "type": kind, "message": message } }).to_string();
    handlers::ProxyError {
        status,
        message: Some(message),
        default_body: Bytes::from(body),
        default_content_type: "application/json",
        headers,
    }
}

/// At most the first 128 bytes of `value` (on a character boundary), for
/// logging a value the client chose and nothing has verified.
fn log_prefix(value: &str) -> &str {
    const MAX: usize = 128;
    if value.len() <= MAX {
        return value;
    }
    let mut end = MAX;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

/// What a finished request says about the upstream target it was sent to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetOutcome {
    /// The target answered: a status below 500.
    Success,
    /// The target failed: its connection, a timeout, a read or write error,
    /// or a status of 500 or more.
    Failure,
    /// The request ended for a reason of its own, which says nothing about
    /// the target: the client went away or sent a body over its limit, a
    /// filter or an agent refused the request or its response.
    NoResult,
}

/// Why a request that failed is not sent to the upstream again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplayRefusal {
    /// The method is not idempotent, and the route's `retry-policy` does not
    /// set `retry-non-idempotent`.
    NonIdempotentMethod,
    /// The request body was larger than the retry buffer, so it cannot be
    /// sent a second time.
    RetryBufferTruncated,
    /// The request has made as many attempts as the `max-attempts` of its
    /// route's `retry-policy`.
    MaxAttempts,
}

impl ReplayRefusal {
    /// The fixed value logged, and used as the `reason` label of
    /// `zentinel_upstream_retries_refused_total`.
    fn as_str(self) -> &'static str {
        match self {
            Self::NonIdempotentMethod => "non_idempotent_method",
            Self::RetryBufferTruncated => "retry_buffer_truncated",
            Self::MaxAttempts => "max_attempts",
        }
    }
}

/// Who decided that a request may be sent again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetryOrigin {
    /// `error_while_proxy` did: the error arrived as `ReusedOnly` and
    /// `decide_reuse` made it `Decided(true)`. The connection failed after the
    /// request may have been sent, so the upstream may have acted on it. An
    /// `InvalidH2` error is treated the same although it arrives marked: the
    /// GOAWAY the `h2` library sends after an invalid frame reaches every
    /// stream of the connection, so the request may have been processed.
    DecidedHere,
    /// The error arrived already `Decided(true)`: Pingora's HTTP/2 client
    /// marked it (REFUSED_STREAM, a remote GOAWAY with NO_ERROR,
    /// HTTP_1_1_REQUIRED), or it carries a status that `should_retry_response`
    /// approved after it checked the method. The method is not checked again.
    MarkedOnArrival,
}

impl RetryOrigin {
    /// Who decided a retry, from the state `error_while_proxy` received the
    /// error in and its type.
    fn of(arrived: RetryType, error_type: &ErrorType) -> Self {
        if arrived == RetryType::Decided(true) && !matches!(error_type, ErrorType::InvalidH2) {
            Self::MarkedOnArrival
        } else {
            Self::DecidedHere
        }
    }
}

/// Whether the upstream is known not to have processed the request an attempt
/// sent, from who decided to send it again and the type of the error.
///
/// Pingora's HTTP/2 client returns an `H2Error` already marked retryable for a
/// stream the upstream reset with REFUSED_STREAM, and for a GOAWAY with
/// NO_ERROR that reached the stream before its response header: when the
/// request header is sent on a connection that has already received the
/// GOAWAY, and when the response header is read. RFC 9113 section 8.7 says the
/// upstream processed neither. A write of the request body to a stream that
/// has closed is not marked: `send_data` fails with a `WriteError`, and a wait
/// for capacity with an `H2Error` that has no `h2` error behind it. They are
/// decided here, and are not retried.
///
/// The other errors Pingora marks do not say so: `H2Downgrade`
/// (HTTP_1_1_REQUIRED) is the upstream asking for HTTP/1.1, which section 8.7
/// does not cover, and `InvalidH2` is [decided here](RetryOrigin::DecidedHere).
/// A response status that `should_retry_response` approved is an answer from
/// the upstream.
fn upstream_did_not_process(origin: RetryOrigin, error_type: &ErrorType) -> bool {
    origin == RetryOrigin::MarkedOnArrival && matches!(error_type, ErrorType::H2Error)
}

/// What decides whether a request that failed after it may have been sent to
/// the upstream can be sent again.
struct ReplayCheck<'a> {
    /// Who decided to send the request again.
    origin: RetryOrigin,
    /// The request method, as received.
    method: &'a str,
    /// The route's `retry-policy` sets `retry-non-idempotent`.
    route_allows_non_idempotent: bool,
    /// The request body was larger than the retry buffer.
    retry_buffer_truncated: bool,
    /// Attempts the request has made, the one that just failed included.
    attempts: u32,
    /// The `max-attempts` of the route's `retry-policy`, if it has one.
    max_attempts: Option<u32>,
}

impl ReplayCheck<'_> {
    /// Why the request may not be sent again, if it may not.
    ///
    /// When the retry was [decided here](RetryOrigin::DecidedHere), a method
    /// that is not idempotent ([`zentinel_common::types::is_idempotent_method`])
    /// is replayed only where the route's `retry-policy` says
    /// `retry-non-idempotent`. When it was
    /// [marked on arrival](RetryOrigin::MarkedOnArrival), the method is not
    /// looked at. A request whose body was larger than the retry buffer is
    /// never replayed, whatever its method or who decided. Nor is a request
    /// that has made the `max-attempts` of its route's `retry-policy`, whoever
    /// decided; a route without one sets no limit here.
    fn refusal(&self) -> Option<ReplayRefusal> {
        if self.origin == RetryOrigin::DecidedHere
            && !is_idempotent_method(self.method)
            && !self.route_allows_non_idempotent
        {
            Some(ReplayRefusal::NonIdempotentMethod)
        } else if self.retry_buffer_truncated {
            Some(ReplayRefusal::RetryBufferTruncated)
        } else if attempts_used_up(self.attempts, self.max_attempts) {
            Some(ReplayRefusal::MaxAttempts)
        } else {
            None
        }
    }
}

/// Whether this request fetches the A2A agent card: a `GET` or `HEAD` of the
/// well-known path.
fn is_agent_card_fetch(session: &Session) -> bool {
    let req = session.req_header();
    (req.method == http::Method::GET || req.method == http::Method::HEAD)
        && crate::agentic::a2a::is_agent_card_path(req.uri.path())
}

/// Answer this request's refusal with a JSON-RPC error rather than an error
/// page, echoing the request's `id` as JSON-RPC requires (type included).
/// A request the caller's MCP grants do not cover: the `WWW-Authenticate`
/// challenge to answer it with, and why, for the client.
struct McpGrantRefusal {
    challenge: String,
    reason: String,
}

fn set_jsonrpc_refusal(ctx: &mut RequestContext, status: u16, code: i64, message: &str) {
    let id = serde_json::from_slice::<serde_json::Value>(&ctx.agentic_body)
        .ok()
        .and_then(|v| v.get("id").cloned())
        .unwrap_or(serde_json::Value::Null);
    let doc = crate::agentic::gateway::error_response(&id, code, message);
    let body = serde_json::to_vec(&doc).unwrap_or_default();
    ctx.jsonrpc_refusal = Some((status, Bytes::from(body)));
}

/// Whether a request that has made `attempts` attempts, the first one
/// included, has used up the route's `max-attempts`. A route without a
/// `retry-policy` has no such limit.
fn attempts_used_up(attempts: u32, max_attempts: Option<u32>) -> bool {
    max_attempts.is_some_and(|max| attempts >= max)
}

/// The model a request names, for a fallback's model mapping: as the token
/// limits read it, else the `x-model` / `x-model-id` header, else the body's
/// `model` (read in `request_filter` wherever a fallback maps models).
fn fallback_model(ctx: &RequestContext, headers: &http::HeaderMap) -> Option<String> {
    ctx.inference_model
        .clone()
        .or_else(|| model_routing::extract_model_from_headers(headers))
        .or_else(|| ctx.inference_body_model.clone())
}

/// Send this attempt to the fallback `decision` names, from `from_upstream`:
/// count and log it, and rewrite the model in `body` (the request body as the
/// client sent it, when it is held) where the fallback maps models.
fn apply_fallback(
    ctx: &mut RequestContext,
    route_id: &str,
    from_upstream: &str,
    decision: FallbackDecision,
    headers: &http::HeaderMap,
    body: Option<Bytes>,
) {
    info!(
        correlation_id = %ctx.trace_id,
        route_id = %route_id,
        from_upstream = %from_upstream,
        to_upstream = %decision.next_upstream,
        reason = %decision.reason,
        fallback_attempt = ctx.fallback_attempt + 1,
        "Triggering fallback routing"
    );

    if let Some(metrics) = get_fallback_metrics() {
        metrics.record_fallback_attempt(
            route_id,
            from_upstream,
            &decision.next_upstream,
            &decision.reason,
        );
    }

    ctx.record_fallback(decision.reason, &decision.next_upstream);
    // The tokens of the fallback's responses are read as its `provider`
    // speaks them, else as the route's: an override model routing chose for
    // the upstream the request leaves does not follow it.
    ctx.inference_provider_override = decision.provider;

    if let Some((original, mapped)) = decision.model_mapping {
        if let Some(metrics) = get_fallback_metrics() {
            metrics.record_model_mapping(route_id, &original, &mapped);
        }

        // Send the fallback the mapped model: rewrite the `model` of the
        // body. A body with a Content-Encoding is not decoded, so not
        // rewritten.
        if !has_content_encoding(headers) {
            if let Some(body) = body.as_deref() {
                ctx.fallback_request_body =
                    super::fallback::rewrite_body_model(body, &original, &mapped).map(Bytes::from);
            }
        }
        if ctx.fallback_request_body.is_none() {
            debug!(
                correlation_id = %ctx.trace_id,
                original_model = %original,
                mapped_model = %mapped,
                "Model mapping not applied to the request body \
                 (not read, encoded, or no top-level model naming it)"
            );
        }

        ctx.record_model_mapping(original, mapped);
        trace!(
            correlation_id = %ctx.trace_id,
            original_model = ?ctx.model_mapping_applied().map(|m| &m.0),
            mapped_model = ?ctx.model_mapping_applied().map(|m| &m.1),
            "Applied model mapping for fallback"
        );
    }
}

/// Count `zentinel_fallback_exhausted_total` for the request: a trigger of
/// its route's fallback caught a failure and no fallback is left, or may not
/// be tried. Once per request, wherever it is found.
fn record_fallback_exhausted(ctx: &mut RequestContext) {
    if ctx.fallback_exhausted_recorded {
        return;
    }
    ctx.fallback_exhausted_recorded = true;
    if let Some(metrics) = get_fallback_metrics() {
        metrics.record_fallback_exhausted(ctx.route_id.as_deref().unwrap_or("unknown"));
    }
}

/// Whether an error of an attempt's connection to the upstream is one a
/// fallback's `on-connection-error` catches: the connection could not be
/// made, or it failed (closed, a read or write error or timeout) before the
/// upstream answered.
fn is_connection_error(error_type: &ErrorType) -> bool {
    matches!(
        error_type,
        ErrorType::ConnectTimedout
            | ErrorType::ConnectRefused
            | ErrorType::ConnectNoRoute
            | ErrorType::ConnectError
            | ErrorType::TLSHandshakeFailure
            | ErrorType::TLSHandshakeTimedout
            | ErrorType::ConnectionClosed
            | ErrorType::ReadError
            | ErrorType::WriteError
            | ErrorType::ReadTimedout
            | ErrorType::WriteTimedout
    )
}

impl ZentinelProxy {
    /// Report the result of the current attempt to the circuit breaker and
    /// balancer of the target it selected, now, for an attempt the request
    /// moves on from to a fallback: `logging` reports the attempt the request
    /// ends with, on the fallback's upstream. Marks the attempt reported so
    /// that nothing reports it again. A failure is also counted in the
    /// upstream failure metrics (`reason`), and the breaker state gauge is
    /// refreshed, as at the other places a result is reported.
    fn report_attempt_result(&self, ctx: &mut RequestContext, success: bool, reason: &'static str) {
        if ctx.attempt_failure_reported {
            return;
        }
        let (Some(pool), Some(target)) = (
            ctx.selected_pool.clone(),
            ctx.selected_upstream_target.clone(),
        ) else {
            return;
        };
        ctx.attempt_failure_reported = true;
        let scope = ctx.scope();
        if !success {
            request_metrics::record_upstream_failure(
                &self.metrics,
                &self.scoped_metrics,
                pool.id().as_str(),
                ctx.route_id.as_deref().unwrap_or("unknown"),
                reason,
                &scope,
            );
        }
        let metrics = Arc::clone(&self.metrics);
        let scoped_metrics = Arc::clone(&self.scoped_metrics);
        tokio::spawn(async move {
            pool.report_result(&target, success).await;
            request_metrics::refresh_breaker_state(
                &metrics,
                &scoped_metrics,
                &pool,
                &target,
                &scope,
            )
            .await;
        });
    }
}

/// Whether an error is the upstream's own: its connection, a timeout, a read
/// or write error. One from the client, or raised by the proxy or a filter,
/// is not.
fn is_upstream_error(error: &Error) -> bool {
    *error.esource() == pingora::ErrorSource::Upstream
}

/// Classify a finished request for the circuit breaker of its target.
///
/// `refused` is set when an agent refused the request or blocked the
/// response. `error` is the error the request ended with, if any: only one
/// from the upstream side of the exchange counts against the target. Without
/// an error, the status the client got decides.
fn target_outcome(error: Option<&Error>, status: u16, refused: bool) -> TargetOutcome {
    if refused {
        return TargetOutcome::NoResult;
    }
    // A 101 Switching Protocols means the upstream granted the WebSocket
    // upgrade: it was reachable and answered. The later close of that
    // connection arrives here as an upstream-sourced error, but it is not a
    // health signal — counting it would let a healthy service's ordinary
    // WebSocket reconnects trip the circuit breaker (observed: the breaker
    // flapping open with only 101s and no real failures in the logs).
    if status == 101 {
        return TargetOutcome::Success;
    }
    match error {
        Some(e) if is_upstream_error(e) => TargetOutcome::Failure,
        Some(_) => TargetOutcome::NoResult,
        None if (1..500).contains(&status) => TargetOutcome::Success,
        None => TargetOutcome::Failure,
    }
}

/// The error for a request body over its limit: 413, attributed to the client.
///
/// It used to be an `InternalError`, so the client got a 500 for its own
/// oversized request (#517). Marking it downstream matters as much as the
/// status: raised while the body streams, it reaches `error_while_proxy`,
/// which would otherwise count it against the upstream peer.
fn body_too_large() -> Box<Error> {
    Error::explain(
        ErrorType::HTTPStatus(413),
        "Request body exceeds the configured limit",
    )
    .into_down()
}

/// The error type for a request whose upstream target could not be selected.
///
/// No target to select (each out of rotation, e.g. failing its health check,
/// or held open by its circuit breaker) is "no healthy upstream": 503 Service
/// Unavailable, as documented, so the client knows to try again later. It
/// used to reach the client as a 500 when the last target tried had its
/// breaker open. Any other selection failure is `otherwise`.
fn selection_error_type(
    error: Option<&zentinel_common::errors::ZentinelError>,
    otherwise: ErrorType,
) -> ErrorType {
    match error {
        Some(zentinel_common::errors::ZentinelError::NoHealthyUpstream) => {
            ErrorType::HTTPStatus(503)
        }
        _ => otherwise,
    }
}

/// The error for a request over `max-header-count` or `max-header-size`: 431
/// (Request Header Fields Too Large, RFC 6585), attributed to the client.
///
/// It used to be an `InternalError`, so the client got a 500 for its own
/// request's headers.
fn header_fields_too_large(reason: &'static str) -> Box<Error> {
    Error::explain(ErrorType::HTTPStatus(431), reason).into_down()
}

/// Whether a request declares a `Content-Encoding` other than `identity`.
/// Whether an upstream the route can send a request to (its own, a model
/// routing target or a fallback) balances by queued tokens.
fn route_balances_by_tokens(
    config: &zentinel_config::Config,
    route: &zentinel_config::RouteConfig,
) -> bool {
    let model_routes = route
        .inference
        .as_ref()
        .and_then(|i| i.model_routing.as_ref())
        .into_iter()
        .flat_map(|m| {
            m.mappings
                .iter()
                .map(|mapping| &mapping.upstream)
                .chain(m.default_upstream.as_ref())
        });
    let fallbacks = route
        .fallback
        .as_ref()
        .into_iter()
        .flat_map(|f| f.upstreams.iter().map(|u| &u.upstream));
    route
        .upstream
        .iter()
        .chain(model_routes)
        .chain(fallbacks)
        .any(|id| {
            config.upstreams.get(id).is_some_and(|u| {
                u.load_balancing
                    == zentinel_common::types::LoadBalancingAlgorithm::LeastTokensQueued
            })
        })
}

fn has_content_encoding(headers: &http::HeaderMap) -> bool {
    headers
        .get_all(http::header::CONTENT_ENCODING)
        .iter()
        .any(|value| {
            value
                .to_str()
                .map(|v| {
                    v.split(',').map(str::trim).any(|coding| {
                        !coding.is_empty() && !coding.eq_ignore_ascii_case("identity")
                    })
                })
                .unwrap_or(true)
        })
}

/// A request body in a content coding the proxy does not decode for the
/// agents, refused because they `fail closed`. Downstream, like
/// [`body_too_large`]: it is the client's request that is refused.
fn body_coding_not_decoded() -> Box<Error> {
    Error::explain(
        ErrorType::HTTPStatus(415),
        "Request body content coding is not decoded for inspection",
    )
    .into_down()
}

/// The JSON body `fail_to_proxy` answers with: `{"error":"<code> <reason>",
/// "trace_id":"..."}`.
///
/// The reason is the status's canonical one. A hand-kept table of five
/// statuses used to supply it, and everything else fell through to "Internal
/// Server Error": a no-route 404 said "404 Internal Server Error", and so did
/// every 401, 403, 413 and 429 that reached this path (#525).
fn proxy_error_body(status: u16, trace_id: &str) -> String {
    let reason = http::StatusCode::from_u16(status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or("Error");
    serde_json::json!({
        "error": format!("{status} {reason}"),
        "trace_id": trace_id,
    })
    .to_string()
}

/// The `Mcp-Session-Id` the client presented, if any.
fn client_session(session: &Session) -> Option<String> {
    session
        .req_header()
        .headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

/// The response's media type: lowercased, without parameters.
///
/// Compared exactly rather than by prefix, because `application/jsonl` and
/// `application/json-rpc` both start with `application/json` and are not it.
///
/// Read from the header's bytes: a parameter with a byte outside visible
/// ASCII must not make the media type unreadable, or a listing would be
/// forwarded unfiltered.
fn response_mime(resp: &ResponseHeader) -> Option<String> {
    resp.headers
        .get("content-type")
        .map(|v| media_type_essence(v.as_bytes()))
}

/// The media type of a `Content-Type` value: before any `;`, trimmed and
/// lowercased.
fn media_type_essence(value: &[u8]) -> String {
    let essence = value.split(|&b| b == b';').next().unwrap_or_default();
    String::from_utf8_lossy(essence.trim_ascii()).to_ascii_lowercase()
}

impl ZentinelProxy {
    /// Answer a `GET` (or `HEAD`) of an MCP route's Protected Resource
    /// Metadata document.
    ///
    /// Returns `Ok(true)` when the response has been written. Looked up by
    /// the request's host (without its port) and path, in the table built
    /// from the routes' `resource` when the configuration was loaded.
    async fn serve_mcp_resource_metadata(
        &self,
        session: &mut Session,
        ctx: &RequestContext,
    ) -> Result<bool, Box<Error>> {
        let req = session.req_header();
        let head = req.method == http::Method::HEAD;
        if req.method != http::Method::GET && !head {
            return Ok(false);
        }
        let host = crate::http_helpers::extract_request_host(req);
        let Some(doc) = self.mcp_auth.metadata(host, req.uri.path()) else {
            return Ok(false);
        };

        let mut header = ResponseHeader::build(200, None)?;
        header.insert_header("Content-Type", "application/json")?;
        header.insert_header("Content-Length", doc.len().to_string())?;
        // Public by definition, and read by browser-based MCP clients.
        header.insert_header("Access-Control-Allow-Origin", "*")?;
        header.insert_header("X-Correlation-Id", ctx.trace_id.as_str())?;
        session
            .write_response_header(Box::new(header), head)
            .await?;
        if !head {
            session.write_response_body(Some(doc), true).await?;
        }
        Ok(true)
    }

    /// Authenticate the caller of an MCP route with `authorization`.
    ///
    /// Returns `Ok(true)` when the request has been refused and answered:
    /// `401` with a `WWW-Authenticate` challenge, `400` for a malformed
    /// `Authorization`, `503` when the issuer's keys are unavailable. A
    /// multiplexing route, which answers JSON-RPC itself, gets the same status
    /// and headers with a JSON-RPC error body. An accepted caller is put in
    /// `ctx.mcp_identity`. Any other route returns `Ok(false)` at once.
    async fn authenticate_mcp_caller(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
    ) -> Result<bool, Box<Error>> {
        let Some(mcp) = ctx.route_config.as_deref().and_then(|r| r.mcp.as_ref()) else {
            return Ok(false);
        };
        if mcp.authorization.is_none() {
            return Ok(false);
        }
        let jsonrpc = !mcp.upstreams.is_empty();
        let route_id = ctx.route_id.clone().unwrap_or_default();
        let Some(auth) = self.mcp_auth.route(&route_id) else {
            // Only between a reload storing a route and its authorization
            // being built. Refused rather than let through unauthenticated.
            warn!(
                correlation_id = %ctx.trace_id,
                route_id = %route_id,
                "MCP route has authorization configured but none loaded; refusing"
            );
            return Err(Error::explain(
                ErrorType::HTTPStatus(503),
                "MCP route authorization is not loaded",
            ));
        };

        match auth.authenticate(&session.req_header().headers).await {
            Ok(identity) => {
                debug!(
                    correlation_id = %ctx.trace_id,
                    route_id = %route_id,
                    sub = identity.subject.as_deref().unwrap_or(""),
                    client_id = identity.client_id.as_deref().unwrap_or(""),
                    iss = %identity.issuer,
                    "MCP caller authenticated"
                );
                ctx.mcp_identity = Some(std::sync::Arc::new(identity));
                Ok(false)
            }
            Err(rejection) => {
                let failure = &rejection.failure;
                if matches!(failure, crate::agentic::oauth::Failure::Missing) {
                    debug!(
                        correlation_id = %ctx.trace_id,
                        route_id = %route_id,
                        "MCP request without a bearer token; challenge sent"
                    );
                } else {
                    // Never the token itself: only what identifies its key and
                    // its claimed issuer.
                    warn!(
                        correlation_id = %ctx.trace_id,
                        route_id = %route_id,
                        outcome = failure.outcome(),
                        reason = failure.description(),
                        kid = log_prefix(rejection.kid.as_deref().unwrap_or("")),
                        iss = log_prefix(rejection.claimed_issuer.as_deref().unwrap_or("")),
                        client_ip = %ctx.client_ip,
                        "MCP request refused by route authorization"
                    );
                }
                self.metrics.record_blocked_request("mcp_auth");
                let refusal = auth.refusal(failure, jsonrpc);
                let error = handlers::ProxyError {
                    status: refusal.status,
                    message: Some(failure.description()),
                    default_body: refusal.body,
                    default_content_type: refusal.content_type,
                    headers: refusal.headers,
                };
                self.write_proxy_error(session, ctx, error).await?;
                Ok(true)
            }
        }
    }

    /// Put the credential configured for this request's MCP upstream on the
    /// upstream request: the route's own, or on a multiplexing route the one
    /// of the upstream a proxied tool call goes to. Returns whether one was
    /// set.
    ///
    /// A route configured with a credential that is not loaded (only between
    /// a reload storing a route and its credentials being loaded), or with a
    /// `client-credentials` grant that has no token and cannot get one, is
    /// refused with `503` rather than sent without it.
    ///
    /// The credential and the value sent are kept on the context, so that an
    /// upstream refusing the token as invalid makes a grant drop it
    /// (`upstream_response_filter`). The request itself is not retried: its
    /// body has been streamed to the upstream, and the client is answered
    /// `502` (`handle_mcp_upstream_401`); its next request carries a new token.
    async fn apply_mcp_upstream_credential(
        &self,
        upstream_request: &mut pingora::http::RequestHeader,
        ctx: &mut RequestContext,
    ) -> Result<bool> {
        let Some(mcp) = ctx.route_config.as_deref().and_then(|r| r.mcp.as_ref()) else {
            return Ok(false);
        };
        let route_id = ctx.route_id.as_deref().unwrap_or_default();
        let (configured, loaded) = match ctx.mcp_proxied_call.as_ref() {
            Some(call) => (
                mcp.upstreams
                    .iter()
                    .any(|u| u.prefix == call.prefix && u.credentials.is_some()),
                self.mcp_credentials.for_upstream(route_id, &call.prefix),
            ),
            None => (
                mcp.credentials.is_some(),
                self.mcp_credentials.for_route(route_id),
            ),
        };
        if !configured {
            return Ok(false);
        }
        let Some(credential) = loaded else {
            warn!(
                correlation_id = %ctx.trace_id,
                route_id = %route_id,
                "MCP route has upstream credentials configured but none loaded; refusing"
            );
            return Err(Error::explain(
                ErrorType::HTTPStatus(503),
                "MCP upstream credentials are not loaded",
            ));
        };
        let value = match credential.bearer().await {
            Ok(value) => value,
            Err(e) => {
                warn!(
                    correlation_id = %ctx.trace_id,
                    route_id = %route_id,
                    source = %credential.source(),
                    error = %e,
                    "MCP upstream credential has no usable token; refusing"
                );
                return Err(Error::explain(
                    ErrorType::HTTPStatus(503),
                    "MCP upstream access token is not available",
                ));
            }
        };
        upstream_request.insert_header(crate::agentic::credentials::HEADER, value.clone())?;
        ctx.mcp_upstream_credential = Some((credential, value));
        Ok(true)
    }

    /// An MCP upstream answered `401`.
    ///
    /// When the proxy sent it a credential of its own, a grant drops the
    /// token it sent if the upstream called it invalid, so the next request
    /// gets a new one.
    ///
    /// When the client did not present its own credential to the upstream --
    /// the route has `authorization` (the client's token is never passed on)
    /// or sent a configured credential (which replaced the client's) -- the
    /// refusal is about the proxy's credential, not the client's. It goes to
    /// the client as `502 Bad Gateway` without the upstream's
    /// `WWW-Authenticate`: a `401` would tell the client its own token is
    /// invalid, and the challenge would name the upstream's authorization
    /// server. A route with neither passes the `401` through unchanged.
    fn handle_mcp_upstream_401(
        &self,
        upstream_response: &mut ResponseHeader,
        ctx: &RequestContext,
    ) -> Result<()> {
        let Some(mcp) = ctx.route_config.as_deref().and_then(|r| r.mcp.as_ref()) else {
            return Ok(());
        };
        let invalid_token = upstream_response
            .headers
            .get_all("www-authenticate")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(crate::agentic::credentials::says_invalid_token);
        if let Some((credential, sent)) = ctx.mcp_upstream_credential.as_ref() {
            if invalid_token {
                credential.reject(sent);
            }
        }
        if mcp.authorization.is_none() && ctx.mcp_upstream_credential.is_none() {
            return Ok(());
        }
        let upstream = ctx
            .mcp_proxied_call
            .as_ref()
            .map(|c| c.upstream.as_str())
            .or_else(|| {
                ctx.route_config
                    .as_deref()
                    .and_then(|r| r.upstream.as_deref())
            })
            .unwrap_or_default();
        warn!(
            correlation_id = %ctx.trace_id,
            route_id = ctx.route_id.as_deref().unwrap_or_default(),
            upstream = %upstream,
            credential_sent = ctx.mcp_upstream_credential.is_some(),
            invalid_token,
            "MCP upstream refused the proxy's request with 401; answering 502"
        );
        self.metrics
            .record_blocked_request("mcp_upstream_unauthorized");
        upstream_response.set_status(502)?;
        upstream_response.remove_header("www-authenticate");
        Ok(())
    }

    /// A provider answered `401` to a request the proxy sent with a virtual
    /// key's credential (#943).
    ///
    /// The client's own key was checked and replaced, so the refusal is about
    /// the credential the proxy holds for the key, not the client's. It goes
    /// to the client as `502 Bad Gateway` without the provider's
    /// `WWW-Authenticate`, as for MCP upstreams that refuse the proxy's
    /// credential: a `401` would tell the client its key is wrong. A request
    /// without a virtual key (`unknown-key "pass"`) is passed through
    /// unchanged.
    fn handle_inference_key_upstream_401(
        &self,
        upstream_response: &mut ResponseHeader,
        ctx: &RequestContext,
    ) -> Result<()> {
        let Some(key) = ctx.inference_virtual_key.as_ref() else {
            return Ok(());
        };
        warn!(
            correlation_id = %ctx.trace_id,
            route_id = ctx.route_id.as_deref().unwrap_or_default(),
            upstream = ctx.upstream.as_deref().unwrap_or_default(),
            key = %key.name(),
            credential = %key.source(),
            "Provider refused a virtual key's credential with 401; answering 502"
        );
        self.metrics
            .record_blocked_request("inference_upstream_unauthorized");
        upstream_response.set_status(502)?;
        upstream_response.remove_header("www-authenticate");
        Ok(())
    }

    /// Serve a route that fronts several MCP upstreams as one endpoint.
    ///
    /// Returns `Ok(true)` when the response has been written and the request
    /// must not be forwarded. A route that does not multiplex returns
    /// `Ok(false)` immediately and pays nothing.
    ///
    /// This runs in `request_filter`, before a peer is chosen, because the
    /// upstream a call belongs to is named in the body and nowhere else. The
    /// mirrored `Mcp-Name` header could be read earlier, and is not: a client
    /// that could nominate its own upstream would be choosing which server
    /// executes its call.
    async fn serve_mcp_multiplex(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
    ) -> Result<bool, Box<Error>> {
        use crate::agentic::{gateway, jsonrpc, listing, multiplex::Multiplexer};

        // Held apart from `ctx`, which the agents below need mutably.
        let route_config = ctx.route_config.clone();
        let Some(mcp) = route_config.as_deref().and_then(|r| r.mcp.as_ref()) else {
            return Ok(false);
        };
        let mux = match Multiplexer::from_config(mcp) {
            Ok(None) => return Ok(false),
            Ok(Some(m)) => m,
            Err(e) => {
                // A route configured to multiplex but unable to is refused
                // rather than quietly forwarded to its single `upstream`,
                // which would apply none of the policy the operator wrote.
                error!(
                    correlation_id = %ctx.trace_id,
                    route_id = ?ctx.route_id,
                    error = %e,
                    "MCP multiplexing route is misconfigured"
                );
                return Err(Error::explain(ErrorType::HTTPStatus(500), e.to_string()));
            }
        };

        // The route's agent filters decide first, as they do on every other
        // request: before anything below answers the request or contacts an
        // upstream for it (a listing asks every upstream, a tool call may
        // initialise its upstream's session). They see what they see on a
        // proxied request: the request headers, with the correlation ID and
        // `X-Forwarded-By` added and the header limits enforced.
        // `request_filter` does not run them again for a call proxied below;
        // the body agents decide on such a call in
        // `inspect_request_body_first`.
        {
            let (client_addr, client_port) = Self::agent_client(session, ctx);
            let req_header = session.req_header_mut();
            set_correlation_header(req_header, &ctx.trace_id);
            req_header.insert_header("X-Forwarded-By", "Zentinel").ok();
            self.enforce_header_limits(session, ctx)?;
            ctx.request_agents_processed = true;
            if let Err(e) = self
                .process_agents(session, ctx, &client_addr, client_port)
                .await
            {
                return self.answer_agent_refusal(session, ctx, e).await;
            }
        }

        // Only POST carries a message. A GET would open a standalone SSE
        // stream or resume a broken one with `Last-Event-ID`; a DELETE would
        // end a session. The gateway offers neither: there is no single
        // upstream stream to hand a GET, and an event id an upstream issued on
        // a proxied call names nothing the gateway could replay. Both
        // revisions say what to answer then -- 2025-11-25: the server "MUST
        // either return `Content-Type: text/event-stream` in response to this
        // HTTP GET, or else return HTTP 405 Method Not Allowed" (and "MAY
        // respond" to a DELETE with 405); 2026-07-28, which has neither: "HTTP
        // GET or DELETE to the MCP endpoint: respond with `405 Method Not
        // Allowed`".
        if session.req_header().method != http::Method::POST {
            debug!(
                correlation_id = %ctx.trace_id,
                route_id = ?ctx.route_id,
                method = %session.req_header().method,
                resume = session.req_header().headers.contains_key("last-event-id"),
                "Refused a non-POST request on a multiplexing MCP route"
            );
            if let Some(route) = route_config.as_deref() {
                self.record_mcp_call(route, ctx, &None, &None, "unsupported");
            }
            return self
                .write_mcp_response(session, ctx, 405, None, None, Some("POST"))
                .await;
        }

        // Buffer the body as it is read.
        //
        // Draining it here would otherwise leave Pingora with nothing to
        // forward *and* no reason to try: its body loop only runs when the
        // retry buffer exists or the request had no body, so a proxied call
        // would send headers promising a Content-Length and never send it.
        // With buffering on, the loop runs and `request_body_filter` gets the
        // chance to substitute the rewritten body. The buffer has to hold the
        // largest envelope accepted below: with pingora's default of 64 KiB a
        // larger call was dropped from the buffer and never sent (#531).
        session.enable_retry_buffering_with_limit(jsonrpc::MAX_ENVELOPE_BYTES);

        // Read the whole envelope before deciding anything. Nothing has been
        // forwarded at this point, so a refusal here costs the client one
        // response and no upstream any work.
        let mut body = Vec::new();
        while let Some(chunk) = session.read_request_body().await? {
            if body.len() + chunk.len() > jsonrpc::MAX_ENVELOPE_BYTES {
                return Err(Error::explain(
                    ErrorType::HTTPStatus(413),
                    "MCP request body is larger than this route will parse",
                ));
            }
            body.extend_from_slice(&chunk);
        }

        let envelope = match jsonrpc::parse(&body) {
            Ok(e) => e,
            Err(e) => {
                return self
                    .write_mcp_reply(
                        session,
                        ctx,
                        &gateway::error_response(
                            &serde_json::Value::Null,
                            -32700,
                            &format!("request is not a JSON-RPC message: {e:?}"),
                        ),
                        None,
                    )
                    .await
            }
        };

        // The id is taken from the raw body, not from the envelope.
        //
        // `Envelope` normalises it to a String because policy and audit only
        // need something to name the call by. JSON-RPC requires the response id
        // to equal the request id *including its type*, so answering `42` with
        // `"42"` is a protocol violation a strict client is entitled to reject.
        let id = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v.get("id").cloned())
            .unwrap_or(serde_json::Value::Null);
        let method = envelope.method.clone().unwrap_or_default();

        // Enforce the route's MCP policy here, because this path never reaches
        // `evaluate_agentic_policy` -- that runs in `request_body_filter`, and
        // a multiplexing route answers before the body is ever forwarded.
        //
        // Without this the short-circuit would silently disable every policy an
        // operator wrote on the route, which is the failure this module's
        // neighbours exist to prevent.
        let headers: Vec<(String, String)> = session
            .req_header()
            .headers
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|v| (k.as_str().to_ascii_lowercase(), v.to_string()))
            })
            .collect();

        // The audit record of a call decided on here, attributed to the
        // upstream its prefix names, when it names one.
        let client_sid = client_session(session);
        let audit_call = |this: &Self, ctx: &RequestContext, decision, reason: Option<&str>| {
            let mut call = this.mcp_call_audit(
                ctx,
                client_sid.as_deref(),
                envelope.method.as_deref(),
                envelope.target.as_deref(),
                Some(&body),
                decision,
                reason,
            )?;
            match envelope.target.as_deref().and_then(|t| mux.route(t)) {
                Some((up, bare)) => {
                    call.upstream_name = Some(crate::agentic::audit::bounded(&bare));
                    call.upstream = Some(crate::agentic::audit::bounded(&up.upstream));
                }
                None => call.upstream_name = None,
            }
            Some(call)
        };

        if let crate::agentic::mcp::Decision::Deny { reason } =
            crate::agentic::mcp::evaluate(&crate::agentic::mcp::Policy::from(mcp), &headers, &body)
        {
            warn!(
                correlation_id = %ctx.trace_id,
                route_id = ?ctx.route_id,
                reason = %reason,
                "MCP request denied on a multiplexing route"
            );
            self.metrics.record_blocked_request("mcp_policy");
            let reason = reason.to_string();
            ctx.mcp_audit = audit_call(
                self,
                ctx,
                crate::agentic::audit::Decision::Denied,
                Some(&reason),
            );
            let id = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v.get("id").cloned())
                .unwrap_or(serde_json::Value::Null);
            let doc = crate::agentic::gateway::error_response(&id, -32600, &reason);
            return self.write_mcp_reply(session, ctx, &doc, None).await;
        }

        // Within the route's policy; now within the caller's grants. Refused
        // with the 403 and challenge a plain route sends, and a JSON-RPC
        // error body, as the authentication refusals on this route are.
        if let Some(route) = route_config.as_deref() {
            if let Some(refusal) =
                self.mcp_grant_refusal(route, ctx, &envelope.method, &envelope.target)
            {
                ctx.mcp_audit = audit_call(
                    self,
                    ctx,
                    crate::agentic::audit::Decision::InsufficientScope,
                    Some(&refusal.reason),
                );
                let doc = gateway::error_response(&id, -32001, &refusal.reason);
                let error = handlers::ProxyError {
                    status: 403,
                    message: None,
                    default_body: Bytes::from(doc.to_string()),
                    default_content_type: "application/json",
                    headers: vec![("WWW-Authenticate", refusal.challenge)],
                };
                self.write_proxy_error(session, ctx, error).await?;
                return Ok(true);
            }
        }

        // On a route with `authorization` the session token is bound to the
        // caller it was issued to: one presented by anyone else holds no
        // sessions for them, so a caller never reaches another's upstream
        // sessions by replaying its token.
        let caller = ctx
            .mcp_identity
            .as_deref()
            .map(crate::agentic::multiplex::caller_binding);
        let (mut sessions, ownership) = mux.sessions(client_sid.as_deref(), caller.as_deref());
        match ownership {
            crate::agentic::multiplex::Ownership::Foreign => warn!(
                correlation_id = %ctx.trace_id,
                route_id = ?ctx.route_id,
                client_ip = %ctx.client_ip,
                "MCP session token was issued to a different caller; its sessions are not used"
            ),
            crate::agentic::multiplex::Ownership::Unbound => debug!(
                correlation_id = %ctx.trace_id,
                route_id = ?ctx.route_id,
                "MCP session token is not bound to a caller; its sessions are not used"
            ),
            _ => {}
        }

        match crate::agentic::multiplex::ClientMessage::of(&envelope) {
            crate::agentic::multiplex::ClientMessage::Request => {}
            crate::agentic::multiplex::ClientMessage::Response => {
                // A client answering a request some upstream sent it. The
                // gateway declares no client capabilities upstream, so a
                // conforming server never sends one; one that does reached the
                // client under that upstream's id, and nothing says which
                // upstream it was. Refused out loud rather than accepted and
                // dropped, which would leave the upstream waiting.
                warn!(
                    correlation_id = %ctx.trace_id,
                    route_id = ?ctx.route_id,
                    "MCP client sent a JSON-RPC response on a multiplexing route; \
                     no upstream request can be identified to answer"
                );
                if let Some(route) = route_config.as_deref() {
                    self.record_mcp_call(route, ctx, &None, &None, "unsupported");
                }
                let doc = gateway::error_response(
                    &serde_json::Value::Null,
                    -32600,
                    "a route that fronts several MCP servers cannot route a response to a \
                     server-initiated request: it does not declare sampling, elicitation or \
                     roots to its upstreams",
                );
                return self
                    .write_mcp_response(session, ctx, 400, Some(&doc), None, None)
                    .await;
            }
            crate::agentic::multiplex::ClientMessage::Notification => {
                if crate::agentic::multiplex::forwards_notification(&method) {
                    self.mcp_forward_notification(&mux, &body, &sessions, ctx)
                        .await;
                } else {
                    debug!(
                        correlation_id = %ctx.trace_id,
                        route_id = ?ctx.route_id,
                        method = %method,
                        "MCP notification accepted on a multiplexing route, not forwarded"
                    );
                }
                // "If the server accepts the input, the server MUST return
                // HTTP status code 202 Accepted with no body."
                return self
                    .write_mcp_response(session, ctx, 202, None, None, None)
                    .await;
            }
        }

        // Resources are not served here at all. They are identified by URI,
        // which carries no upstream prefix, so a merged listing would advertise
        // duplicate indistinguishable URIs that no subsequent read could be
        // routed to -- worse than not offering them.
        let reply = if !crate::agentic::multiplex::can_merge(&method) {
            let reason = format!(
                "{method} is not available on a route that fronts several MCP servers: \
                 resources are identified by URI and cannot be attributed to an upstream"
            );
            ctx.mcp_audit = audit_call(
                self,
                ctx,
                crate::agentic::audit::Decision::Unroutable,
                Some(&reason),
            );
            crate::agentic::gateway::error_response(&id, -32601, &reason)
        } else if let Some(field) = listing::listed_field(&method) {
            let allowed: std::collections::HashSet<String> =
                mcp.allowed_tools.iter().cloned().collect();
            let denied: std::collections::HashSet<String> =
                mcp.denied_tools.iter().cloned().collect();
            // On a route with grants, cut down further to what the caller may
            // use.
            let granted = (!mcp.grants.is_empty()).then(|| {
                crate::agentic::grants::Granted::for_caller(
                    &mcp.grants,
                    ctx.mcp_identity.as_deref(),
                )
            });
            self.mcp_merged_listing(
                &mux,
                &method,
                field,
                &id,
                &mut sessions,
                &allowed,
                &denied,
                granted.as_ref(),
                ctx,
            )
            .await
        } else if method == "initialize" {
            // Answered by the gateway itself. Fanning out here would open a
            // session on every upstream for a client that may use one, which is
            // what lazy initialisation exists to avoid.
            let requested = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| {
                    v.pointer("/params/protocolVersion")
                        .and_then(|p| p.as_str())
                        .map(str::to_string)
                });
            gateway::initialize_result(&id, requested.as_deref())
        } else if method == "server/discover" {
            gateway::discover_result(&id)
        } else if method == "ping" {
            gateway::ping_result(&id)
        } else if let Some(target) = envelope.target.as_deref() {
            // A tool call goes to exactly one upstream, so it can be proxied
            // rather than originated — which is what gets it the connection
            // pool, the retry policy and the upstream's TLS settings. Only a
            // listing genuinely has to be composed here.
            match self
                .mcp_prepare_proxied_call(&mux, target, &body, &sessions, ctx)
                .await
            {
                Ok(Some(call)) => {
                    // The controls a tool call gets on a plain MCP route apply
                    // here too: the call is counted, and the rate limits keyed
                    // on the tool are checked against the tool the client
                    // named. `request_body_filter` substitutes the rewritten
                    // body without looking at it, so they are applied now.
                    let route = ctx.route_config.clone();
                    let mcp_method = Some(method.clone());
                    let mcp_target = Some(target.to_string());
                    if let Some(route) = route.as_deref() {
                        self.record_mcp_call(route, ctx, &mcp_method, &mcp_target, "allowed");
                    }
                    ctx.mcp_audit =
                        audit_call(self, ctx, crate::agentic::audit::Decision::Allowed, None);
                    if let Some(route_id) = ctx.route_id.clone() {
                        if let Some(result) = self
                            .rate_limit_manager
                            .check_body_keyed(
                                &route_id,
                                &ctx.client_ip,
                                &ctx.path,
                                crate::rate_limit::BodyKeys::mcp(Some(target)),
                            )
                            .await
                        {
                            if !result.allowed
                                && result.action == zentinel_config::RateLimitAction::Reject
                            {
                                warn!(
                                    correlation_id = %ctx.trace_id,
                                    route_id = %route_id,
                                    mcp_target = target,
                                    limit = result.limit,
                                    "MCP tool call rate limited on a multiplexing route"
                                );
                                self.metrics.record_blocked_request("rate_limited");
                                request_metrics::record_rate_limit_hit(
                                    &self.scoped_metrics,
                                    &route_id,
                                    request_metrics::rate_limit_policy(&result.limiter),
                                    &ctx.scope(),
                                );
                                if let Some(route) = route.as_deref() {
                                    self.record_mcp_call(
                                        route,
                                        ctx,
                                        &mcp_method,
                                        &mcp_target,
                                        "rate_limited",
                                    );
                                }
                                let message = result
                                    .message
                                    .unwrap_or_else(|| "Rate limit exceeded".to_string());
                                Self::mcp_call_audit_decide(
                                    ctx,
                                    crate::agentic::audit::Decision::RateLimited,
                                    Some(&message),
                                );
                                return Err(Error::explain(
                                    ErrorType::HTTPStatus(result.status_code),
                                    message,
                                ));
                            }
                        }
                    }
                    ctx.mcp_method = mcp_method;
                    ctx.mcp_target = mcp_target;
                    // The body agents are sent the call as the client wrote it
                    // (`inspect_request_body_first`), so keep it: the body
                    // has been read here and cannot be read again.
                    ctx.validated_request_body = Some(Bytes::from(body.clone()));
                    ctx.mcp_proxied_call = Some(call);
                    // Not answered here: fall through to the proxy path.
                    return Ok(false);
                }
                Ok(None) => {
                    let reason = format!("\"{target}\" does not name a tool on this endpoint");
                    ctx.mcp_audit = audit_call(
                        self,
                        ctx,
                        crate::agentic::audit::Decision::Unroutable,
                        Some(&reason),
                    );
                    gateway::error_response(&id, -32602, &reason)
                }
                Err(reason) => {
                    ctx.mcp_audit = audit_call(
                        self,
                        ctx,
                        crate::agentic::audit::Decision::UpstreamUnavailable,
                        Some(&reason),
                    );
                    gateway::error_response(&id, -32603, &reason)
                }
            }
        } else {
            let reason = format!("{method} is not supported on a multiplexing route");
            ctx.mcp_audit = audit_call(
                self,
                ctx,
                crate::agentic::audit::Decision::Unroutable,
                Some(&reason),
            );
            gateway::error_response(&id, -32601, &reason)
        };

        // A method the gateway does not implement. On 2026-07-28 the
        // transport fixes the status: "If the server does not implement the
        // requested RPC method, it MUST respond with `404 Not Found` and a
        // JSON-RPC error with code `-32601`". Earlier revisions put the error
        // in a 200, which is what their clients expect.
        let mut status = 200;
        if reply.pointer("/error/code").and_then(|c| c.as_i64()) == Some(-32601) {
            debug!(
                correlation_id = %ctx.trace_id,
                route_id = ?ctx.route_id,
                method = %method,
                "MCP method not available on a multiplexing route"
            );
            if let Some(route) = route_config.as_deref() {
                self.record_mcp_call(route, ctx, &Some(method.clone()), &None, "unsupported");
            }
            let modern = headers.iter().any(|(k, v)| {
                k == crate::agentic::mcp::HEADER_PROTOCOL_VERSION
                    && crate::agentic::mcp::version_is_validated(v)
            });
            if modern {
                status = 404;
            }
        }

        let token = mux.token(&sessions, caller.as_deref()).ok();
        self.write_mcp_response(session, ctx, status, Some(&reply), token.as_deref(), None)
            .await
    }

    /// Send a client's notification to every upstream it holds a session with.
    ///
    /// Sent in the background: the client is owed its `202` now, and an
    /// upstream that is slow to accept a cancellation must not hold it up.
    async fn mcp_forward_notification(
        &self,
        mux: &crate::agentic::multiplex::Multiplexer,
        body: &[u8],
        sessions: &std::collections::BTreeMap<String, crate::agentic::gateway::UpstreamState>,
        ctx: &RequestContext,
    ) {
        let Ok(doc) = serde_json::from_slice::<serde_json::Value>(body) else {
            return;
        };
        for up in mux.upstreams() {
            // Only an upstream holding a session: 2026-07-28 has no
            // client-to-server notification on Streamable HTTP (closing the
            // call's stream is the cancellation there).
            let Some(state) = sessions
                .get(&up.prefix)
                .filter(|s| s.session.is_some())
                .cloned()
            else {
                continue;
            };
            let Some(endpoint) = self.mcp_upstream_endpoint(up, ctx).await else {
                continue;
            };
            let doc = doc.clone();
            let correlation_id = ctx.trace_id.clone();
            let upstream = up.upstream.clone();
            tokio::spawn(async move {
                if let Err(e) = crate::agentic::gateway::notify(&endpoint, &doc, &state).await {
                    warn!(
                        correlation_id = %correlation_id,
                        upstream = %upstream,
                        error = %e,
                        "MCP upstream did not accept a forwarded notification"
                    );
                }
            });
        }
    }

    /// Ask every upstream for its listing and merge the answers.
    ///
    /// An upstream that fails is logged and skipped rather than failing the
    /// whole listing: one unreachable server should cost the client that
    /// server's tools, not all of them.
    ///
    /// An upstream the client holds nothing for is connected to first
    /// ([`crate::agentic::gateway::list`]): a 2025 server may require a
    /// session for a listing, and a 2026-07-28 one needs the request
    /// metadata. That gives up some of the laziness of initialising an
    /// upstream on its first tool call, but only for clients that list,
    /// and they need every upstream's tools to know what they can call.
    /// The upstreams are asked concurrently, and what was agreed with them
    /// goes back to the client in its token.
    async fn mcp_merged_listing(
        &self,
        mux: &crate::agentic::multiplex::Multiplexer,
        method: &str,
        field: &'static str,
        id: &serde_json::Value,
        sessions: &mut std::collections::BTreeMap<String, crate::agentic::gateway::UpstreamState>,
        allowed: &std::collections::HashSet<String>,
        denied: &std::collections::HashSet<String>,
        granted: Option<&crate::agentic::grants::Granted>,
        ctx: &RequestContext,
    ) -> serde_json::Value {
        use crate::agentic::{gateway, multiplex};

        let request = serde_json::json!({
            "jsonrpc": "2.0", "id": "zentinel-list", "method": method,
        });

        let fetches = mux.upstreams().iter().map(|up| {
            let known = sessions.get(&up.prefix).cloned();
            let request = &request;
            async move {
                let Some(endpoint) = self.mcp_upstream_endpoint(up, ctx).await else {
                    warn!(
                        correlation_id = %ctx.trace_id,
                        upstream = %up.upstream,
                        "MCP upstream has no reachable target; its tools are omitted"
                    );
                    return (up, known, None);
                };
                let (state, reply) = gateway::list(&endpoint, request, known).await;
                (up, state, Some(reply))
            }
        });
        let answers = futures::future::join_all(fetches).await;

        // Merged in declaration order, whatever order the answers came in.
        let mut merged = Vec::new();
        for (up, state, reply) in answers {
            match state {
                Some(s) => {
                    sessions.insert(up.prefix.clone(), s);
                }
                None => {
                    sessions.remove(&up.prefix);
                }
            }
            match reply {
                None => {}
                Some(Ok(doc)) => {
                    if let Some(entries) = multiplex::entries_of(&doc, field) {
                        multiplex::merge_listing(&mut merged, entries, &up.prefix);
                    }
                }
                // An upstream without prompts, say. 2026-07-28 answers it
                // with `404` and `-32601`; earlier revisions put the same
                // error in a `200`, which has no entries either.
                Some(Err(e)) if e.is_method_not_found() => debug!(
                    correlation_id = %ctx.trace_id,
                    upstream = %up.upstream,
                    method = method,
                    "MCP upstream does not implement this listing"
                ),
                Some(Err(e)) => warn!(
                    correlation_id = %ctx.trace_id,
                    upstream = %up.upstream,
                    error = %e,
                    "MCP upstream did not answer a listing; its tools are omitted"
                ),
            }
        }

        // The route's allow/deny lists apply to the merged, namespaced view --
        // the names the client actually sees. Advertising a tool this route
        // would refuse a call to is the defect #457 fixed for a single
        // upstream; it must not come back on the multiplexed path.
        let mut hidden = multiplex::filter_merged(&mut merged, allowed, denied);
        if let Some(granted) = granted {
            let call = crate::agentic::grants::call_method(method);
            hidden += multiplex::filter_merged_with(&mut merged, &|name| {
                granted.permits(call, Some(name))
            });
        }
        if hidden > 0 {
            debug!(
                correlation_id = %ctx.trace_id,
                route_id = ?ctx.route_id,
                hidden = hidden,
                "Hid merged MCP entries this route would refuse a call to"
            );
            self.metrics.record_mcp_listing_filtered(
                ctx.route_id.as_deref().unwrap_or("unknown"),
                method,
                hidden as u64,
            );
        }

        multiplex::listing_response(id, field, merged)
    }

    /// Work out which upstream a call belongs to and prepare it for proxying.
    ///
    /// Returns `Ok(None)` when the name carries no known prefix — a refusal,
    /// not a fallback, since picking an upstream would send the call somewhere
    /// nobody configured.
    ///
    /// The `initialize` handshake still happens here rather than on the proxy
    /// path, and has to: lazy initialisation needs a request *before* the
    /// client's, and the proxy forwards exactly the one request it was given.
    /// So the first call to an upstream costs one gateway-originated round trip
    /// and every call after it is proxied. An upstream on 2026-07-28 has no
    /// handshake ([`crate::agentic::gateway::connect`]); after the first
    /// probe of its era, its calls cost nothing extra.
    async fn mcp_prepare_proxied_call(
        &self,
        mux: &crate::agentic::multiplex::Multiplexer,
        target: &str,
        body: &[u8],
        sessions: &std::collections::BTreeMap<String, crate::agentic::gateway::UpstreamState>,
        ctx: &RequestContext,
    ) -> Result<Option<crate::agentic::multiplex::ProxiedCall>, String> {
        use crate::agentic::{gateway, multiplex::ProxiedCall};

        let Some((up, bare)) = mux.route(target) else {
            return Ok(None);
        };

        // Rewrite the call to the name the upstream knows it by.
        let mut outbound: serde_json::Value =
            serde_json::from_slice(body).map_err(|e| e.to_string())?;
        for field in ["name", "uri"] {
            if let Some(params) = outbound.get_mut("params").and_then(|p| p.as_object_mut()) {
                if params.get(field).and_then(|v| v.as_str()) == Some(target) {
                    params.insert(field.to_string(), serde_json::Value::from(bare.clone()));
                    break;
                }
            }
        }

        let mut sessions = sessions.clone();

        let state = match sessions.get(&up.prefix) {
            Some(s) => s.clone(),
            None => {
                let Some(endpoint) = self.mcp_upstream_endpoint(up, ctx).await else {
                    return Err("upstream is not reachable".to_string());
                };
                match gateway::connect(&endpoint).await {
                    Ok(s) => s,
                    Err(e) => {
                        warn!(
                            correlation_id = %ctx.trace_id,
                            upstream = %up.upstream,
                            error = %e,
                            "MCP upstream could not be initialised"
                        );
                        return Err("upstream is not reachable".to_string());
                    }
                }
            }
        };

        // On the revision agreed with this upstream: its `_meta` on
        // 2026-07-28, and the headers to replace the client's, which name the
        // client's revision and the prefixed tool.
        gateway::prepare_request(&mut outbound, &state);
        let headers = gateway::request_headers(&outbound, &state);
        sessions.insert(up.prefix.clone(), state.clone());

        Ok(Some(ProxiedCall {
            prefix: up.prefix.clone(),
            name: bare.clone(),
            upstream: up.upstream.clone(),
            path: up.path.clone(),
            body: serde_json::to_vec(&outbound).map_err(|e| e.to_string())?,
            state,
            headers,
            sessions,
        }))
    }

    /// Resolve an `upstreams` entry to the endpoint of a gateway-originated
    /// call: a URL, and the credential configured for the entry.
    ///
    /// Goes through the route's `UpstreamPool`, so load balancing, discovery
    /// and health checking all still apply — a fan-out reaches the same targets
    /// a proxied request would.
    async fn mcp_upstream_endpoint(
        &self,
        up: &zentinel_config::agentic::McpUpstream,
        ctx: &RequestContext,
    ) -> Option<crate::agentic::gateway::Endpoint> {
        let path = up.path.as_str();
        let pool = self.upstream_pools.get(&up.upstream).await?;

        // Selection sees the client, so algorithms that key on it — ip_hash,
        // sticky sessions — pick the same target a proxied request would rather
        // than a different one for every fan-out.
        let selection_ctx = crate::upstream::RequestContext {
            client_ip: ctx.client_socket_addr(),
            headers: std::collections::HashMap::new(),
            path: path.to_string(),
            method: "POST".to_string(),
        };
        let peer = pool.select_peer(Some(&selection_ctx)).await.ok()?;
        let scheme = if peer.is_tls() { "https" } else { "http" };
        let credential = match &up.credentials {
            None => None,
            Some(_) => {
                let loaded = ctx
                    .route_id
                    .as_deref()
                    .and_then(|route_id| self.mcp_credentials.for_upstream(route_id, &up.prefix));
                let Some(loaded) = loaded else {
                    // Only between a reload storing a route and its
                    // credentials being loaded. Not sent without them.
                    warn!(
                        correlation_id = %ctx.trace_id,
                        upstream = %up.upstream,
                        "MCP upstream has credentials configured but none loaded; not contacted"
                    );
                    return None;
                };
                // Checked before the upstream is contacted, so that one whose
                // grant cannot get a token is skipped like an unreachable one.
                match loaded.bearer().await {
                    Ok(_) => Some(loaded),
                    Err(e) => {
                        // A grant with no token that could not get one. Not
                        // contacted without it.
                        warn!(
                            correlation_id = %ctx.trace_id,
                            upstream = %up.upstream,
                            source = %loaded.source(),
                            error = %e,
                            "MCP upstream credential has no usable token; not contacted"
                        );
                        return None;
                    }
                }
            }
        };
        Some(crate::agentic::gateway::Endpoint::new(
            format!("{scheme}://{}{path}", peer._address),
            credential,
        ))
    }

    /// Write a JSON-RPC document as the response to this request.
    async fn write_mcp_reply(
        &self,
        session: &mut Session,
        ctx: &RequestContext,
        doc: &serde_json::Value,
        token: Option<&str>,
    ) -> Result<bool, Box<Error>> {
        self.write_mcp_response(session, ctx, 200, Some(doc), token, None)
            .await
    }

    /// Write a response the gateway composed: `doc` as JSON, or no body at
    /// all (a `202` for a notification, a `405`), with `Allow` when given.
    async fn write_mcp_response(
        &self,
        session: &mut Session,
        ctx: &RequestContext,
        status: u16,
        doc: Option<&serde_json::Value>,
        token: Option<&str>,
        allow: Option<&str>,
    ) -> Result<bool, Box<Error>> {
        use crate::agentic::gateway::SESSION_HEADER;

        let body = doc.map(|d| serde_json::to_vec(d).unwrap_or_else(|_| b"{}".to_vec()));

        let mut header = pingora::http::ResponseHeader::build(status, None)?;
        if body.is_some() {
            header.insert_header("Content-Type", "application/json")?;
        }
        header.insert_header(
            "Content-Length",
            body.as_ref().map_or(0, Vec::len).to_string(),
        )?;
        header.insert_header("X-Correlation-Id", ctx.trace_id.as_str())?;
        if let Some(t) = token {
            header.insert_header(SESSION_HEADER, t)?;
        }
        if let Some(a) = allow {
            header.insert_header("Allow", a)?;
        }

        session
            .write_response_header(Box::new(header), body.is_none())
            .await?;
        if let Some(body) = body {
            session
                .write_response_body(Some(Bytes::from(body)), true)
                .await?;
        }

        Ok(true)
    }

    /// Decide whether this response is an MCP listing that must be cut down to
    /// what the route permits, and prepare its headers if so.
    ///
    /// Runs on headers, before any body has arrived, because the decision needs
    /// the upstream's framing and because a rewritten body is a different
    /// length than the one `Content-Length` announces.
    ///
    /// Costs nothing on a route that names no tools, which is every route that
    /// has not asked for this.
    fn prepare_mcp_listing_rewrite(
        &self,
        upstream_response: &mut ResponseHeader,
        ctx: &mut RequestContext,
    ) -> Result<(), Box<Error>> {
        use crate::agentic::listing;

        // The method comes from the request body, never from `Mcp-Method`: a
        // client able to nominate the method here would name one that returns
        // no plan and be handed the unfiltered listing.
        let Some(method) = ctx.mcp_method.clone() else {
            return Ok(());
        };
        let Some(mcp) = ctx.route_config.as_ref().and_then(|r| r.mcp.as_ref()) else {
            return Ok(());
        };
        if !upstream_response.status.is_success() {
            return Ok(());
        }

        let framing = match response_mime(upstream_response).as_deref() {
            Some("application/json") => listing::Framing::Json,
            Some("text/event-stream") => listing::Framing::Sse,
            // Not a framing an MCP client reads a JSON-RPC response out of, so
            // there is no listing here to disclose.
            _ => return Ok(()),
        };

        let caller = ctx.mcp_identity.as_deref();
        let Some(plan) = listing::Plan::for_method(mcp, caller, &method, framing) else {
            return Ok(());
        };

        // A compressed listing cannot be rewritten, and forwarding it would
        // advertise what the route forbids -- the one thing this exists to
        // prevent. Refuse it, and say what to change.
        let encoding = upstream_response
            .headers
            .get("content-encoding")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or("");
        if !encoding.is_empty() && !encoding.eq_ignore_ascii_case("identity") {
            warn!(
                correlation_id = %ctx.trace_id,
                route_id = ?ctx.route_id,
                content_encoding = encoding,
                "MCP listing arrived compressed and cannot be filtered"
            );
            return Err(Error::explain(
                ErrorType::HTTPStatus(502),
                format!(
                    "MCP listing response is {encoding}-encoded and cannot be filtered to the \
                     route's tool policy. Serve listings uncompressed, or set \
                     `filter-tool-list #false` on this route to forward them unfiltered."
                ),
            ));
        }

        // The rewritten body is shorter than the one the upstream announced,
        // and its length is not known until the listing has been read.
        upstream_response.remove_header("content-length");
        ctx.mcp_listing = Some(plan);

        Ok(())
    }

    /// Remove from a listing response the entries a call would be refused.
    ///
    /// JSON is held whole, because a rewrite needs the whole document. An event
    /// stream is filtered a complete event at a time: a Streamable HTTP server
    /// may keep the stream open after answering, and waiting for end of stream
    /// would hold the listing for as long as the server holds the connection.
    fn rewrite_mcp_listing(
        &self,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut RequestContext,
    ) -> Result<(), Box<Error>> {
        use crate::agentic::listing::{self, Filtered};

        let framing = match ctx.mcp_listing.as_ref() {
            Some(plan) => plan.framing,
            None => return Ok(()),
        };

        // Withhold the chunk; what goes out is decided below.
        if let Some(chunk) = body.take() {
            if ctx.mcp_listing_body.len() + chunk.len() > listing::MAX_LISTING_BYTES {
                ctx.mcp_listing = None;
                ctx.mcp_listing_body = Vec::new();
                warn!(
                    correlation_id = %ctx.trace_id,
                    route_id = ?ctx.route_id,
                    limit = listing::MAX_LISTING_BYTES,
                    "MCP listing exceeded the size the proxy will rewrite"
                );
                return Err(Error::explain(
                    ErrorType::HTTPStatus(502),
                    "MCP listing response is larger than the proxy will buffer to filter it, \
                     and forwarding it would advertise tools this route forbids.",
                ));
            }
            ctx.mcp_listing_body.extend_from_slice(&chunk);
        }

        // How much of what is buffered can be rewritten and released now.
        let ready = match framing {
            listing::Framing::Json if end_of_stream => ctx.mcp_listing_body.len(),
            listing::Framing::Json => return Ok(()),
            listing::Framing::Sse if end_of_stream => ctx.mcp_listing_body.len(),
            listing::Framing::Sse => listing::complete_events_len(&ctx.mcp_listing_body),
        };
        if ready == 0 {
            return Ok(());
        }

        let ready: Vec<u8> = ctx.mcp_listing_body.drain(..ready).collect();
        // Safe: the plan is present, checked at the top.
        let plan = ctx.mcp_listing.as_ref().expect("plan present").clone();

        match plan.filter(&ready) {
            Filtered::Unchanged => *body = Some(Bytes::from(ready)),
            Filtered::Rewritten {
                body: filtered,
                hidden,
            } => {
                debug!(
                    correlation_id = %ctx.trace_id,
                    route_id = ?ctx.route_id,
                    method = ?ctx.mcp_method,
                    hidden = hidden,
                    "Hid MCP listing entries this route would refuse a call to"
                );
                self.metrics.record_mcp_listing_filtered(
                    ctx.route_id.as_deref().unwrap_or("unknown"),
                    ctx.mcp_method.as_deref().unwrap_or("unknown"),
                    hidden as u64,
                );
                *body = Some(Bytes::from(filtered));
            }
            Filtered::Unfilterable(why) => {
                ctx.mcp_listing = None;
                warn!(
                    correlation_id = %ctx.trace_id,
                    route_id = ?ctx.route_id,
                    reason = why,
                    "MCP listing could not be filtered"
                );
                return Err(Error::explain(
                    ErrorType::HTTPStatus(502),
                    format!(
                        "MCP listing response could not be filtered to the route's tool policy \
                         ({why}), and forwarding it would advertise tools this route forbids."
                    ),
                ));
            }
        }

        if end_of_stream {
            ctx.mcp_listing = None;
        }

        Ok(())
    }

    /// Decide whether this response is an agent card the route rewrites, and
    /// prepare its headers if so.
    ///
    /// The plan was made on the request (a `GET` of the card, or an allowed
    /// `GetExtendedAgentCard`); here it is dropped for a response that carries
    /// no card, and refused for one that carries a card it cannot rewrite --
    /// on the same grounds as an MCP listing: forwarding it would advertise
    /// what the route refuses.
    fn prepare_a2a_card_rewrite(
        &self,
        upstream_response: &mut ResponseHeader,
        ctx: &mut RequestContext,
    ) -> Result<(), Box<Error>> {
        if ctx.a2a_card.is_none() {
            return Ok(());
        }
        if !upstream_response.status.is_success() {
            ctx.a2a_card = None;
            return Ok(());
        }

        match response_mime(upstream_response).as_deref() {
            // No type, or a JSON one: a card a client will read.
            None | Some("application/json") | Some(crate::agentic::a2a::MEDIA_TYPE) => {}
            Some(mime) if mime.ends_with("+json") => {}
            Some("text/event-stream") => {
                ctx.a2a_card = None;
                return Err(Error::explain(
                    ErrorType::HTTPStatus(502),
                    "A2A agent card arrived as an event stream and cannot be rewritten to the \
                     route's policy. Serve it as JSON, or set `filter-agent-card #false` and \
                     unset `agent-card-url` on this route.",
                ));
            }
            // Not a document an A2A client reads a card out of.
            Some(_) => {
                ctx.a2a_card = None;
                return Ok(());
            }
        }

        let encoding = upstream_response
            .headers
            .get("content-encoding")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or("");
        if !encoding.is_empty() && !encoding.eq_ignore_ascii_case("identity") {
            warn!(
                correlation_id = %ctx.trace_id,
                route_id = ?ctx.route_id,
                content_encoding = encoding,
                "A2A agent card arrived compressed and cannot be rewritten"
            );
            ctx.a2a_card = None;
            return Err(Error::explain(
                ErrorType::HTTPStatus(502),
                format!(
                    "A2A agent card is {encoding}-encoded and cannot be rewritten to the route's \
                     policy. Serve it uncompressed, or set `filter-agent-card #false` and unset \
                     `agent-card-url` on this route."
                ),
            ));
        }

        // The rewritten card has a different length.
        upstream_response.remove_header("content-length");
        Ok(())
    }

    /// Rewrite an agent card as the route asks, once all of it has arrived.
    fn rewrite_a2a_card(
        &self,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut RequestContext,
    ) -> Result<(), Box<Error>> {
        use crate::agentic::a2a::{self, CardRewritten};
        use crate::agentic::listing::MAX_LISTING_BYTES;

        if let Some(chunk) = body.take() {
            if ctx.a2a_card_body.len() + chunk.len() > MAX_LISTING_BYTES {
                ctx.a2a_card = None;
                ctx.a2a_card_body = Vec::new();
                warn!(
                    correlation_id = %ctx.trace_id,
                    route_id = ?ctx.route_id,
                    limit = MAX_LISTING_BYTES,
                    "A2A agent card exceeded the size the proxy will rewrite"
                );
                return Err(Error::explain(
                    ErrorType::HTTPStatus(502),
                    "A2A agent card is larger than the proxy will buffer to rewrite it, and \
                     forwarding it would advertise what this route refuses.",
                ));
            }
            ctx.a2a_card_body.extend_from_slice(&chunk);
        }
        if !end_of_stream {
            return Ok(());
        }

        let card = std::mem::take(&mut ctx.a2a_card_body);
        let Some((document, rewrite)) = ctx.a2a_card.take() else {
            return Ok(());
        };
        match a2a::rewrite_card(&card, document, &rewrite) {
            CardRewritten::Unchanged => *body = Some(Bytes::from(card)),
            CardRewritten::Rewritten {
                body: rewritten,
                hidden,
            } => {
                debug!(
                    correlation_id = %ctx.trace_id,
                    route_id = ?ctx.route_id,
                    hidden = hidden,
                    "Rewrote the A2A agent card to the route's policy"
                );
                if hidden > 0 {
                    self.metrics.record_a2a_card_filtered(
                        ctx.route_id.as_deref().unwrap_or("unknown"),
                        hidden as u64,
                    );
                }
                *body = Some(Bytes::from(rewritten));
            }
            CardRewritten::Unrewritable(why) => {
                warn!(
                    correlation_id = %ctx.trace_id,
                    route_id = ?ctx.route_id,
                    reason = why,
                    "A2A agent card could not be rewritten"
                );
                return Err(Error::explain(
                    ErrorType::HTTPStatus(502),
                    format!(
                        "A2A agent card could not be rewritten to the route's policy ({why}), \
                         and forwarding it would advertise what this route refuses."
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Enforce a route's MCP or A2A policy against the request body.
    ///
    /// Policy is resolved from the JSON-RPC envelope, never from the mirrored
    /// `Mcp-*` headers — those are only consulted to confirm they agree with
    /// the body, and a request that disagrees with itself is refused. See
    /// [`crate::agentic::mcp`] for why.
    ///
    /// The body is accumulated across chunks and judged once, at end of stream,
    /// so that a decision is never made on a partial envelope. Nothing has been
    /// forwarded upstream at that point.
    async fn evaluate_agentic_policy(
        &self,
        session: &Session,
        chunk: Option<&Bytes>,
        end_of_stream: bool,
        ctx: &mut RequestContext,
    ) -> Result<(), Box<Error>> {
        use crate::agentic::{self, jsonrpc};

        let Some(route) = ctx.route_config.clone() else {
            return Ok(());
        };
        if route.mcp.is_none() && route.a2a.is_none() {
            return Ok(());
        }

        // Fetching the agent card is not a JSON-RPC call, and judging its
        // empty body as one would refuse it as uninspectable. The card is its
        // own policy surface, handled on the response.
        if route.a2a.is_some() && route.mcp.is_none() && is_agent_card_fetch(session) {
            if end_of_stream && session.req_header().method == http::Method::GET {
                ctx.a2a_card = route
                    .a2a
                    .as_ref()
                    .and_then(agentic::a2a::CardRewrite::for_route)
                    .map(|rewrite| (agentic::a2a::CardDocument::Card, rewrite));
            }
            return Ok(());
        }

        // Accumulate, but never past what the evaluator will parse. Beyond that
        // the body is uninspectable, and the policy says what to do about that
        // — judging a truncated prefix would be worse than either answer.
        if let Some(chunk) = chunk {
            let remaining = jsonrpc::MAX_ENVELOPE_BYTES.saturating_sub(ctx.agentic_body.len());
            if chunk.len() > remaining {
                ctx.agentic_body_oversize = true;
                ctx.agentic_body.extend_from_slice(&chunk[..remaining]);
            } else {
                ctx.agentic_body.extend_from_slice(chunk);
            }
        }

        if !end_of_stream {
            return Ok(());
        }

        // A bodyless GET or DELETE on an MCP route is not a JSON-RPC call:
        // on 2025-11-25 and earlier the GET opens a server stream or resumes
        // one with `Last-Event-ID`, and the DELETE ends a session. There is no
        // method or tool to hold to the route's policy, so judging the empty
        // body as uninspectable refused both under the default
        // `on-uninspectable-body deny` (#795). A GET or DELETE that does carry
        // a body is still judged.
        if route.mcp.is_some()
            && route.a2a.is_none()
            && ctx.agentic_body.is_empty()
            && !ctx.agentic_body_oversize
            && matches!(
                session.req_header().method,
                http::Method::GET | http::Method::DELETE
            )
        {
            return Ok(());
        }

        // An oversize body is deliberately handed on as-is: it is past the
        // parse bound, so the evaluator will classify it uninspectable and the
        // route's own setting decides.
        let headers: Vec<(String, String)> = session
            .req_header()
            .headers
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|v| (k.as_str().to_ascii_lowercase(), v.to_string()))
            })
            .collect();

        match agentic::decide(&route, &headers, &ctx.agentic_body) {
            None => {}
            Some(agentic::Outcome::Allow {
                mcp_method,
                mcp_target,
                a2a_method,
            }) => {
                trace!(
                    correlation_id = %ctx.trace_id,
                    route_id = ?ctx.route_id,
                    mcp_method = ?mcp_method,
                    mcp_target = ?mcp_target,
                    a2a_method = ?a2a_method,
                    "Agentic request permitted"
                );

                // Within the route's policy; now within the caller's grants.
                if let Some(refusal) = self.mcp_grant_refusal(&route, ctx, &mcp_method, &mcp_target)
                {
                    let body = (!ctx.agentic_body_oversize).then_some(&ctx.agentic_body[..]);
                    ctx.mcp_audit = self.mcp_call_audit(
                        ctx,
                        client_session(session).as_deref(),
                        mcp_method.as_deref(),
                        mcp_target.as_deref(),
                        body,
                        crate::agentic::audit::Decision::InsufficientScope,
                        Some(&refusal.reason),
                    );
                    ctx.mcp_scope_challenge = Some((403, refusal.challenge));
                    return Err(Error::explain(ErrorType::HTTPStatus(403), refusal.reason));
                }

                self.record_mcp_call(&route, ctx, &mcp_method, &mcp_target, "allowed");
                if mcp_method.is_some() {
                    let body = (!ctx.agentic_body_oversize).then_some(&ctx.agentic_body[..]);
                    ctx.mcp_audit = self.mcp_call_audit(
                        ctx,
                        client_session(session).as_deref(),
                        mcp_method.as_deref(),
                        mcp_target.as_deref(),
                        body,
                        crate::agentic::audit::Decision::Allowed,
                        None,
                    );
                }

                // Rate limits keyed on the MCP tool or the A2A method are
                // evaluated here rather than on headers, because only now is
                // the tool or method known from the body. The mirrored
                // `Mcp-Name` header cannot be used for this: a client may set it
                // to a cheap tool while the body calls an expensive one, and the
                // limit would apply to the wrong thing.
                if let Some(route_id) = ctx.route_id.as_deref() {
                    if let Some(result) = self
                        .rate_limit_manager
                        .check_body_keyed(
                            route_id,
                            &ctx.client_ip,
                            &ctx.path,
                            crate::rate_limit::BodyKeys {
                                mcp_tool: mcp_target.as_deref(),
                                a2a_method: a2a_method.as_deref(),
                            },
                        )
                        .await
                    {
                        if !result.allowed
                            && result.action == zentinel_config::RateLimitAction::Reject
                        {
                            warn!(
                                correlation_id = %ctx.trace_id,
                                route_id = route_id,
                                mcp_target = ?mcp_target,
                                a2a_method = ?a2a_method,
                                limit = result.limit,
                                "Agentic call rate limited"
                            );
                            self.metrics.record_blocked_request("rate_limited");
                            request_metrics::record_rate_limit_hit(
                                &self.scoped_metrics,
                                route_id,
                                request_metrics::rate_limit_policy(&result.limiter),
                                &ctx.scope(),
                            );
                            self.record_mcp_call(
                                &route,
                                ctx,
                                &mcp_method,
                                &mcp_target,
                                "rate_limited",
                            );
                            self.record_a2a_call(&route, ctx, &a2a_method, "rate_limited");
                            let message = result
                                .message
                                .unwrap_or_else(|| "Rate limit exceeded".to_string());
                            Self::mcp_call_audit_decide(
                                ctx,
                                crate::agentic::audit::Decision::RateLimited,
                                Some(&message),
                            );
                            if route.a2a.is_some() && route.mcp.is_none() {
                                set_jsonrpc_refusal(ctx, result.status_code, -32000, &message);
                            }
                            return Err(Error::explain(
                                ErrorType::HTTPStatus(result.status_code),
                                message,
                            ));
                        }
                    }
                }

                // Counted once the limits have passed, so each call lands in
                // exactly one decision.
                self.record_a2a_call(&route, ctx, &a2a_method, "allowed");
                if a2a_method.as_deref() == Some("GetExtendedAgentCard") {
                    ctx.a2a_card = route
                        .a2a
                        .as_ref()
                        .and_then(agentic::a2a::CardRewrite::for_route)
                        .map(|rewrite| (agentic::a2a::CardDocument::ExtendedCardResult, rewrite));
                }
                ctx.mcp_method = mcp_method;
                ctx.mcp_target = mcp_target;
                ctx.a2a_method = a2a_method;
            }
            Some(agentic::Outcome::Deny {
                reason,
                kind,
                method,
                target,
                jsonrpc_code,
            }) => {
                warn!(
                    correlation_id = %ctx.trace_id,
                    route_id = ?ctx.route_id,
                    policy = kind,
                    reason = %reason,
                    "Agentic request denied"
                );
                if kind == "a2a_policy" {
                    self.record_a2a_call(&route, ctx, &method, "denied");
                } else {
                    self.record_mcp_call(&route, ctx, &method, &target, "denied");
                    let body = (!ctx.agentic_body_oversize).then_some(&ctx.agentic_body[..]);
                    ctx.mcp_audit = self.mcp_call_audit(
                        ctx,
                        client_session(session).as_deref(),
                        method.as_deref(),
                        target.as_deref(),
                        body,
                        crate::agentic::audit::Decision::Denied,
                        Some(&reason),
                    );
                }
                self.metrics.record_blocked_request(kind);
                if let Some(code) = jsonrpc_code {
                    set_jsonrpc_refusal(ctx, 403, code, &reason);
                }
                return Err(Error::explain(ErrorType::HTTPStatus(403), reason));
            }
        }

        Ok(())
    }

    /// Check an MCP request the route's policy allowed against the caller's
    /// grants, on a route with `grant` entries.
    ///
    /// Returns `None` when the grants cover it (or the route has none). A
    /// refusal is logged and counted here: `insufficient_scope` in
    /// `zentinel_mcp_auth_decisions_total` and `zentinel_mcp_calls_total`.
    fn mcp_grant_refusal(
        &self,
        route: &zentinel_config::RouteConfig,
        ctx: &RequestContext,
        method: &Option<String>,
        target: &Option<String>,
    ) -> Option<McpGrantRefusal> {
        use crate::agentic::grants;

        let mcp = route.mcp.as_ref()?;
        if mcp.grants.is_empty() {
            return None;
        }
        let auth = mcp.authorization.as_ref()?;
        let caller = ctx.mcp_identity.as_deref();
        if grants::Granted::for_caller(&mcp.grants, caller)
            .permits(method.as_deref(), target.as_deref())
        {
            return None;
        }
        // `permits` lets every request without a method through.
        let method_name = method.as_deref().unwrap_or_default();
        let scopes = grants::challenge_scopes(&mcp.grants, caller, method_name, target.as_deref());
        let route_id = ctx.route_id.as_deref().unwrap_or("unknown");
        warn!(
            correlation_id = %ctx.trace_id,
            route_id = route_id,
            mcp_method = method_name,
            mcp_target = target.as_deref().unwrap_or(""),
            sub = caller.and_then(|c| c.subject.as_deref()).unwrap_or(""),
            client_id = caller.and_then(|c| c.client_id.as_deref()).unwrap_or(""),
            scopes_that_would_allow = %scopes.join(" "),
            "MCP request outside the caller's grants"
        );
        self.metrics
            .record_mcp_auth_decision(route_id, "insufficient_scope");
        self.metrics.record_blocked_request("mcp_scope");
        self.record_mcp_call(route, ctx, method, target, "insufficient_scope");
        let reason = match target.as_deref() {
            Some(target) => {
                format!("insufficient scope: {target:?} is not granted for {method_name}")
            }
            None => format!("insufficient scope: method {method_name:?} is not granted"),
        };
        Some(McpGrantRefusal {
            challenge: crate::agentic::oauth::insufficient_scope_challenge(auth, &scopes),
            reason,
        })
    }

    /// Count one A2A call, bounding the client-supplied method first.
    ///
    /// Only routes carrying an `a2a` block are counted, for the reason
    /// [`Self::record_mcp_call`] gives. A call whose method could not be read
    /// is counted as `<other>`.
    fn record_a2a_call(
        &self,
        route: &zentinel_config::RouteConfig,
        ctx: &RequestContext,
        method: &Option<String>,
        decision: &str,
    ) {
        use crate::agentic::a2a;

        let Some(cfg) = route.a2a.as_ref() else {
            return;
        };
        let route_id = ctx.route_id.as_deref().unwrap_or("unknown");
        let label = match method.as_deref() {
            None => a2a::METHOD_OTHER,
            Some(m) => match a2a::method_label(m, &cfg.allowed_methods) {
                a2a::METHOD_OTHER => a2a::method_label(m, &cfg.denied_methods),
                label => label,
            },
        };
        self.metrics.record_a2a_call(route_id, label, decision);
    }

    /// Count one MCP call, bounding the client-supplied labels first.
    ///
    /// Only routes carrying an `mcp` block are counted: without one the proxy
    /// never resolves a method from the body, and reporting `<other>` for every
    /// request through every other route would be noise.
    ///
    /// `method` and `target` come from the request body and are therefore
    /// attacker-controlled. Both are reduced to something the route's own
    /// configuration names, so the series a route can produce is bounded by its
    /// config rather than by what clients send.
    fn record_mcp_call(
        &self,
        route: &zentinel_config::RouteConfig,
        ctx: &RequestContext,
        method: &Option<String>,
        target: &Option<String>,
        decision: &str,
    ) {
        let Some(mcp) = route.mcp.as_ref() else {
            return;
        };
        let route_id = ctx.route_id.as_deref().unwrap_or("unknown");
        let method_label = method
            .as_deref()
            .map(|m| RequestMetrics::bounded_mcp_label(m, &mcp.allowed_methods))
            .unwrap_or(RequestMetrics::MCP_TARGET_OTHER);
        let target_label = target
            .as_deref()
            .map(|t| RequestMetrics::bounded_mcp_label(t, &mcp.allowed_tools))
            .unwrap_or(RequestMetrics::MCP_TARGET_OTHER);
        self.metrics
            .record_mcp_call(route_id, method_label, target_label, decision);
    }

    /// The audit record of an MCP call this request makes, as decided now.
    ///
    /// `None` unless `mcp_call` audit events are written, and for anything
    /// but a call to an audited method (`tools/call`, `resources/read`,
    /// `prompts/get`). `method` and `name` are what the decision resolved
    /// from the body; when it resolved no method (a refusal about the
    /// request's shape, such as a mirrored header disagreeing with the
    /// body), they are read from `body` itself, which is what the upstream
    /// would have executed. `body` is the JSON-RPC request as the client sent
    /// it, for the route's `audit { arguments }`. `session_id` is the
    /// `Mcp-Session-Id` the client presented, recorded only as a digest.
    fn mcp_call_audit(
        &self,
        ctx: &RequestContext,
        session_id: Option<&str>,
        method: Option<&str>,
        name: Option<&str>,
        body: Option<&[u8]>,
        decision: crate::agentic::audit::Decision,
        reason: Option<&str>,
    ) -> Option<crate::agentic::audit::PendingCall> {
        use crate::agentic::{audit, jsonrpc};

        if !self.log_manager.mcp_audit_enabled() {
            return None;
        }
        let mcp = ctx.route_config.as_deref()?.mcp.as_ref()?;
        let parsed;
        let (method, name) = match method {
            Some(method) => (method, name),
            None => {
                parsed = jsonrpc::parse(body?).ok()?;
                (parsed.method.as_deref()?, parsed.target.as_deref())
            }
        };
        if !audit::is_audited(method) {
            return None;
        }
        let mut call = audit::PendingCall::new(method, name, decision);
        call.reason = reason.map(audit::bounded);
        call.session = session_id.map(audit::session_ref);
        call.arguments = body.and_then(|b| audit::digest_arguments(b, mcp.audit.arguments));
        Some(call)
    }

    /// Change the decision on the call recorded for this request, if one is.
    fn mcp_call_audit_decide(
        ctx: &mut RequestContext,
        decision: crate::agentic::audit::Decision,
        reason: Option<&str>,
    ) {
        if let Some(call) = ctx.mcp_audit.as_mut() {
            call.decide(decision, reason);
        }
    }

    /// Write the `mcp_call` audit event of a request that made an MCP call,
    /// once, when the request has ended.
    fn write_mcp_call_audit(&self, ctx: &mut RequestContext, status: u16, duration: Duration) {
        use crate::agentic::audit;

        let Some(mut call) = ctx.mcp_audit.take() else {
            return;
        };
        let session = call.session.take();
        let record = call.finish(&audit::End {
            upstream: ctx.upstream.as_deref(),
            target: ctx
                .selected_upstream_target
                .as_deref()
                .or(ctx.selected_upstream_address.as_deref()),
            duration,
            identity: ctx.mcp_identity.as_deref(),
            refused_by_agent: ctx.request_refused_by_agent,
        });
        let mut entry = AuditLogEntry::new(
            &ctx.trace_id,
            AuditEventType::McpCall,
            &ctx.method,
            &ctx.path,
            &ctx.client_ip,
        )
        .with_route_id(ctx.route_id.as_deref().unwrap_or("unknown"))
        .with_action(record.decision);
        if status != 0 {
            entry = entry.with_status_code(status);
        }
        if let Some(session) = session {
            entry = entry.with_session_id(session);
        }
        if let Some(subject) = record.caller.as_ref().and_then(|c| c.subject.clone()) {
            entry = entry.with_user_id(subject);
        }
        self.log_manager.log_audit(&entry.with_mcp(record));
    }

    /// Send one response body chunk to the route's agents and apply their
    /// decision to it, in `response-body-mode "stream"` or `"hybrid"`
    /// (#835). Called from the synchronous `response_body_filter`; see
    /// `sync_filter` for how it waits for the call.
    ///
    /// The chunk reaches the client only after the agents have decided on
    /// it, so nothing of the body is held beyond the chunk at hand:
    ///
    /// - allow: the chunk goes on unchanged;
    /// - a `BodyMutation`: none of the chunk goes on (drop, empty data), or
    ///   the agent's decoded bytes (replace). The client's response is
    ///   framed without a `Content-Length` whenever agents see the body
    ///   (see `response_filter`), so a replacement may have any length. One
    ///   that is not valid base64 follows the failure mode, as a failed
    ///   call does: the agent may be redacting the chunk;
    /// - block, redirect or challenge: as on a buffered body, the response is
    ///   aborted -- this chunk and everything after it are not sent and the
    ///   connection is closed, so the client sees an incomplete chunked
    ///   body. If the response header has not been written yet (the header
    ///   and the first body bytes are often handled together), the block
    ///   response replaces the whole response (`fail_to_proxy`);
    /// - a failed call or a timeout is a block decision from the dispatch
    ///   when the filter fails `closed` (503 / 504), and is skipped when it
    ///   fails `open`; a call that could not be made at all follows the
    ///   route agents' failure mode the same way.
    ///
    /// Once the body is longer than every agent's `max-response-body-bytes`,
    /// the body-limit rule has answered (closed: 413 or abort; open: skipped,
    /// logged once) and the rest of the body goes on without the agents.
    fn stream_response_body_chunk(
        &self,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut RequestContext,
    ) -> Result<(), Box<Error>> {
        let chunk = body.take().unwrap_or_default();
        if chunk.is_empty() && !end_of_stream {
            // Nothing to decide on; the end, even an empty one, always is.
            *body = Some(chunk);
            return Ok(());
        }
        let chunk_index = ctx.response_agent_chunk_index;
        ctx.response_agent_chunk_index += 1;
        ctx.response_agent_bytes_sent += chunk.len();
        let bytes_sent = ctx.response_agent_bytes_sent;
        let over_limit = bytes_sent > ctx.response_agent_body_limit;

        let agent_ids = ctx.route_agents.clone();
        let agent_correlation_id = ctx.agent_correlation_id().to_string();
        let agent_ctx = crate::agents::AgentCallContext {
            correlation_id: zentinel_common::CorrelationId::from_string(&agent_correlation_id),
            metadata: zentinel_agent_protocol::RequestMetadata {
                correlation_id: agent_correlation_id.clone(),
                request_id: ctx.trace_id.clone(),
                client_ip: ctx.client_ip.clone(),
                client_port: 0,
                server_name: ctx.host.clone(),
                protocol: "HTTP/1.1".to_string(),
                tls_version: None,
                tls_cipher: None,
                route_id: ctx.route_id.clone(),
                upstream_id: ctx.upstream.clone(),
                timestamp: chrono::Utc::now().to_rfc3339(),
                traceparent: ctx.traceparent(),
                client_cert_chain: ctx.client_cert_chain.as_deref().cloned(),
            },
            route_id: ctx.route_id.clone(),
            upstream_id: ctx.upstream.clone(),
            request_body: None,
            response_body: None,
        };

        trace!(
            correlation_id = %ctx.trace_id,
            agent_correlation_id = %agent_correlation_id,
            chunk_index = chunk_index,
            chunk_size = chunk.len(),
            bytes_sent = bytes_sent,
            is_last = end_of_stream,
            "Streaming response body chunk to agents"
        );

        let agent_mgr = self.agent_manager.clone();
        let result = super::sync_filter::wait_for(agent_mgr.process_response_body_streaming(
            &agent_ctx,
            &chunk,
            end_of_stream,
            chunk_index,
            bytes_sent,
            end_of_stream.then_some(bytes_sent),
            &agent_ids,
        ));
        let fail_closed = ctx
            .route_agents
            .iter()
            .any(|agent| agent.failure_mode == zentinel_config::FailureMode::Closed);

        let mut forward = Some(chunk.clone());
        let failed = match result {
            Ok(Ok(decision)) => {
                if let Some(block) = AgentBlock::for_response(&decision.action) {
                    ctx.response_blocked = true;
                    self.record_response_block(
                        ctx,
                        &decision,
                        block.status,
                        Some((ctx.response_bytes, chunk.len())),
                    );
                    // For `fail_to_proxy`, should the header not have gone
                    // out yet.
                    ctx.agent_block = Some(block.clone());
                    return Err(Error::explain(
                        ErrorType::HTTPStatus(block.status),
                        "Response body chunk blocked by agent; response aborted",
                    ));
                }
                match decision.response_body_mutation {
                    Some(mutation) if mutation.is_drop() => {
                        trace!(
                            correlation_id = %ctx.trace_id,
                            chunk_index = chunk_index,
                            "Agent dropped response body chunk"
                        );
                        forward = None;
                        None
                    }
                    Some(zentinel_agent_protocol::BodyMutation {
                        data: Some(data), ..
                    }) => match base64::Engine::decode(
                        &base64::engine::general_purpose::STANDARD,
                        &data,
                    ) {
                        Ok(decoded) => {
                            trace!(
                                correlation_id = %ctx.trace_id,
                                chunk_index = chunk_index,
                                original_size = chunk.len(),
                                new_size = decoded.len(),
                                "Agent replaced response body chunk"
                            );
                            forward = Some(Bytes::from(decoded));
                            None
                        }
                        Err(e) => Some(format!("replacement is not valid base64: {e}")),
                    },
                    // No mutation, or pass through.
                    _ => None,
                }
            }
            Ok(Err(e)) => Some(e.to_string()),
            Err(skipped) => Some(skipped.to_string()),
        };

        if let Some(error) = failed {
            if fail_closed {
                ctx.response_blocked = true;
                warn!(
                    correlation_id = %ctx.trace_id,
                    agent_correlation_id = %agent_correlation_id,
                    chunk_index = chunk_index,
                    error = %error,
                    body_bytes_sent = ctx.response_bytes,
                    "Agent response body chunk processing failed, aborting the response (fail-closed)"
                );
                self.metrics
                    .record_blocked_request("agent_response_body_failed");
                return Err(Error::explain(
                    ErrorType::HTTPStatus(503),
                    "Agent response body processing failed",
                ));
            }
            warn!(
                correlation_id = %ctx.trace_id,
                agent_correlation_id = %agent_correlation_id,
                chunk_index = chunk_index,
                error = %error,
                "Agent response body chunk processing failed, forwarding the original chunk (fail-open)"
            );
            forward = Some(chunk);
        }

        if over_limit && !end_of_stream {
            // Over every agent's limit and let through (fail-open, logged by
            // the limit check): the rest is not inspected.
            ctx.response_agent_processing_enabled = false;
        }
        *body = forward;
        Ok(())
    }

    /// Process a single body chunk in streaming mode.
    async fn process_body_chunk_streaming(
        &self,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut RequestContext,
    ) -> Result<(), Box<Error>> {
        // Clone the chunk data to avoid borrowing issues when mutating body later
        let chunk_data: Vec<u8> = body.as_ref().map(|b| b.to_vec()).unwrap_or_default();
        // Chunks cannot be decoded.
        ctx.body_goes_in_pieces();
        if ctx.body_not_decoded.is_some() {
            if !chunk_data.is_empty() {
                self.apply_body_not_decoded(ctx)?;
            }
            if ctx.body_not_decoded_applied {
                // Allowed (`open`): the agents are sent none of the body,
                // and the chunk goes on as it is.
                return Ok(());
            }
        }
        // The body agents' `body-agent-time-ms`: the time they may spend on
        // this body, summed over its chunks. Spent, a `closed` filter refuses
        // the request; an `open` one lets the rest of the body go on without
        // the agents, so a slow agent cannot hold a large body open one chunk
        // at a time.
        if ctx.request_body_agent_time_spent {
            return Ok(());
        }
        let budget = self
            .agent_manager
            .body_agent_time_budget(&ctx.body_inspection_agents)
            .await;
        if let Some(budget) = budget {
            if ctx.request_body_agent_time >= budget {
                if ctx.request_body_agents_fail_closed() {
                    error!(
                        correlation_id = %ctx.trace_id,
                        agent_correlation_id = %ctx.agent_correlation_id(),
                        spent_ms = ctx.request_body_agent_time.as_millis() as u64,
                        budget_ms = budget.as_millis() as u64,
                        "Body agents spent their body-agent-time-ms, blocking (fail-closed)"
                    );
                    self.metrics
                        .record_blocked_request("agent_body_time_exceeded");
                    self.metrics.record_agent_body_time_exceeded(
                        ctx.route_id.as_deref().unwrap_or("unknown"),
                        "closed",
                    );
                    return Err(Error::explain(
                        ErrorType::HTTPStatus(504),
                        "Gateway timeout",
                    ));
                }
                warn!(
                    correlation_id = %ctx.trace_id,
                    agent_correlation_id = %ctx.agent_correlation_id(),
                    spent_ms = ctx.request_body_agent_time.as_millis() as u64,
                    budget_ms = budget.as_millis() as u64,
                    "Body agents spent their body-agent-time-ms, sending the rest of the body without them (fail-open)"
                );
                self.metrics.record_agent_body_time_exceeded(
                    ctx.route_id.as_deref().unwrap_or("unknown"),
                    "open",
                );
                ctx.request_body_agent_time_spent = true;
                return Ok(());
            }
        }
        let chunk_index = ctx.request_body_chunk_index;
        ctx.request_body_chunk_index += 1;
        ctx.body_bytes_inspected += chunk_data.len() as u64;
        ctx.request_body_end_sent |= end_of_stream;

        debug!(
            correlation_id = %ctx.trace_id,
            agent_correlation_id = %ctx.agent_correlation_id(),
            chunk_index = chunk_index,
            chunk_size = chunk_data.len(),
            end_of_stream = end_of_stream,
            "Streaming body chunk to agents"
        );

        // Create agent call context
        let agent_ctx = crate::agents::AgentCallContext {
            correlation_id: zentinel_common::CorrelationId::from_string(ctx.agent_correlation_id()),
            metadata: zentinel_agent_protocol::RequestMetadata {
                correlation_id: ctx.agent_correlation_id().to_string(),
                request_id: ctx.trace_id.clone(),
                client_ip: ctx.client_ip.clone(),
                client_port: 0,
                server_name: ctx.host.clone(),
                protocol: "HTTP/1.1".to_string(),
                tls_version: None,
                tls_cipher: None,
                route_id: ctx.route_id.clone(),
                upstream_id: ctx.upstream.clone(),
                timestamp: chrono::Utc::now().to_rfc3339(),
                traceparent: ctx.traceparent(),
                client_cert_chain: ctx.client_cert_chain.as_deref().cloned(),
            },
            route_id: ctx.route_id.clone(),
            upstream_id: ctx.upstream.clone(),
            request_body: None, // Not used in streaming mode
            response_body: None,
        };

        let agent_ids = ctx.body_inspection_agents.clone();
        let total_size = None; // Unknown in streaming mode

        let call_started = std::time::Instant::now();
        let outcome = self
            .agent_manager
            .process_request_body_streaming(
                &agent_ctx,
                &chunk_data,
                end_of_stream,
                chunk_index,
                ctx.body_bytes_inspected as usize,
                total_size,
                &agent_ids,
            )
            .await;
        let call_time = call_started.elapsed();
        ctx.request_body_agent_time += call_time;
        self.metrics.record_agent_body_chunk(
            ctx.route_id.as_deref().unwrap_or("unknown"),
            chunk_data.len(),
            call_time,
        );
        match outcome {
            Ok(mut decision) => {
                // Apply body mutation if present
                if let Some(ref mutation) = decision.request_body_mutation {
                    if !mutation.is_pass_through() {
                        if mutation.is_drop() {
                            // Drop the chunk. An empty chunk, not `None`:
                            // Pingora takes `None` for the end of the
                            // upstream body, which cut the body off here.
                            *body = Some(Bytes::new());
                            trace!(
                                correlation_id = %ctx.trace_id,
                                chunk_index = chunk_index,
                                "Agent dropped body chunk"
                            );
                        } else if let Some(ref new_data) = mutation.data {
                            // Replace the chunk with the agent's content. The
                            // protocol carries it base64 encoded (as for a
                            // response body); sending the text as it is put
                            // the base64 itself on the wire (#836).
                            let replacement = base64::Engine::decode(
                                &base64::engine::general_purpose::STANDARD,
                                new_data,
                            )
                            .map_err(|e| format!("is not valid base64: {e}"))
                            .and_then(|decoded| {
                                // The upstream was sent the request's
                                // `Content-Length` before any of the body, so
                                // a replacement of another length would cut
                                // the body off or leave the upstream waiting
                                // (#842). A body that declared no length is
                                // chunked, and any length goes.
                                match ctx.request_declared_length {
                                    Some(_) if decoded.len() != chunk_data.len() => Err(format!(
                                        "is {} bytes for a chunk of {}, and the request \
                                         declared its Content-Length",
                                        decoded.len(),
                                        chunk_data.len()
                                    )),
                                    _ => Ok(decoded),
                                }
                            });
                            match replacement {
                                Ok(decoded) => {
                                    trace!(
                                        correlation_id = %ctx.trace_id,
                                        chunk_index = chunk_index,
                                        original_size = chunk_data.len(),
                                        new_size = decoded.len(),
                                        "Agent mutated body chunk"
                                    );
                                    *body = Some(Bytes::from(decoded));
                                }
                                // An agent that replaces a chunk may be
                                // redacting it, so a replacement that cannot be
                                // applied is not answered by sending the
                                // original: it follows the body agents' failure
                                // mode, as a failed call does.
                                Err(reason) if ctx.request_body_agents_fail_closed() => {
                                    error!(
                                        correlation_id = %ctx.trace_id,
                                        agent_correlation_id = %ctx.agent_correlation_id(),
                                        chunk_index = chunk_index,
                                        "Agent body chunk replacement {reason}, blocking (fail-closed)"
                                    );
                                    return Err(Error::explain(
                                        ErrorType::HTTPStatus(503),
                                        "Service unavailable",
                                    ));
                                }
                                Err(reason) => {
                                    warn!(
                                        correlation_id = %ctx.trace_id,
                                        agent_correlation_id = %ctx.agent_correlation_id(),
                                        chunk_index = chunk_index,
                                        "Agent body chunk replacement {reason}, forwarding the original chunk (fail-open)"
                                    );
                                }
                            }
                        }
                    }
                }

                // Check decision (only final if needs_more is false).
                // Anything but Allow is answered by `fail_to_proxy` (#557,
                // #595).
                if !decision.needs_more {
                    self.refuse_on_agent_request_decision(
                        ctx,
                        &decision,
                        "request_body",
                        "agent_body_inspection",
                    )?;
                }
                // Not refused: keep its header changes (#596). Those for the
                // response apply if the upstream has not answered yet.
                Self::keep_body_phase_header_ops(ctx, &mut decision);

                trace!(
                    correlation_id = %ctx.trace_id,
                    needs_more = decision.needs_more,
                    "Agent processed body chunk"
                );
            }
            Err(e) => {
                // Every failure of an agent itself (not loaded, circuit
                // open, call error, timeout) arrives above as a decision,
                // decided by its filter's failure mode. This is only the
                // call that could not be dispatched (the agent's call
                // permit could not be had), and follows the same rule
                // (#597).
                let fail_closed = ctx.request_body_agents_fail_closed();

                if fail_closed {
                    error!(
                        correlation_id = %ctx.trace_id,
                        agent_correlation_id = %ctx.agent_correlation_id(),
                        error = %e,
                        "Agent streaming body inspection failed, blocking (fail-closed)"
                    );
                    self.log_manager.log_request_error(
                        "error",
                        "Agent streaming body inspection failed, blocking (fail-closed)",
                        &ctx.trace_id,
                        ctx.route_id.as_deref(),
                        ctx.upstream.as_deref(),
                        Some(format!("error={}", e)),
                    );
                    return Err(Error::explain(
                        ErrorType::HTTPStatus(503),
                        "Service unavailable",
                    ));
                } else {
                    warn!(
                        correlation_id = %ctx.trace_id,
                        agent_correlation_id = %ctx.agent_correlation_id(),
                        error = %e,
                        "Agent streaming body inspection failed, allowing (fail-open)"
                    );
                    self.log_manager.log_request_error(
                        "warn",
                        "Agent streaming body inspection failed, allowing (fail-open)",
                        &ctx.trace_id,
                        ctx.route_id.as_deref(),
                        ctx.upstream.as_deref(),
                        Some(format!("error={}", e)),
                    );
                }
            }
        }

        Ok(())
    }

    /// Leave a fallback for the next attempt, when the route's `fallback`
    /// catches what made this one fail and the request may be sent again.
    ///
    /// `decide` asks the evaluator about the failure (it names the trigger).
    /// The request is sent again only when its body can be replayed (it was
    /// not larger than the retry buffer) and the route's `retry-policy`
    /// `max-attempts`, which counts the attempt that failed, is not used up.
    /// The fallback's own `max-attempts` and its list of upstreams, each
    /// tried once, bound the hops. Whether the method may be sent again is
    /// the caller's to decide, as it depends on how the attempt failed.
    ///
    /// Returns whether a fallback was left: the caller then marks the error
    /// for a retry, which `upstream_peer` sends to the fallback.
    fn arm_fallback(
        &self,
        session: &Session,
        ctx: &mut RequestContext,
        decide: impl FnOnce(&FallbackEvaluator<'_>, &str, Option<&str>) -> FallbackOutcome,
    ) -> bool {
        let Some(route) = ctx.route_config.clone() else {
            return false;
        };
        let Some(config) = route.fallback.as_ref() else {
            return false;
        };
        // A multiplexed MCP tool call names its own upstream, which
        // `upstream_peer` does not replace.
        if ctx.mcp_proxied_call.is_some() {
            return false;
        }
        let Some(from_upstream) = ctx.upstream.clone() else {
            return false;
        };
        let model = fallback_model(ctx, &session.req_header().headers);
        // The upstream that just failed counts as tried: `record_fallback`
        // adds it to the list only when the request moves on from it.
        let mut tried = ctx.tried_upstreams().to_vec();
        if !tried.contains(&from_upstream) {
            tried.push(from_upstream.clone());
        }
        let outcome = decide(
            &FallbackEvaluator::new(config, &tried, ctx.fallback_attempt)
                .skipping_unhealthy(&ctx.unhealthy_fallbacks),
            &from_upstream,
            model.as_deref(),
        );
        let decision = match outcome {
            FallbackOutcome::Fallback(decision) => decision,
            FallbackOutcome::Exhausted => {
                record_fallback_exhausted(ctx);
                return false;
            }
            FallbackOutcome::NotTriggered => return false,
        };

        let refusal = if session.as_ref().retry_buffer_truncated() {
            Some(ReplayRefusal::RetryBufferTruncated)
        } else if attempts_used_up(
            ctx.request_attempts,
            route
                .retry_policy
                .as_ref()
                .map(|policy| policy.max_attempts),
        ) {
            Some(ReplayRefusal::MaxAttempts)
        } else {
            None
        };
        if let Some(refusal) = refusal {
            self.metrics.record_retry_refused(refusal.as_str());
            info!(
                correlation_id = %ctx.trace_id,
                route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                from_upstream = %from_upstream,
                to_upstream = %decision.next_upstream,
                reason = %decision.reason,
                attempts = ctx.request_attempts,
                refusal = refusal.as_str(),
                "Not falling back: the request cannot be sent again"
            );
            record_fallback_exhausted(ctx);
            return false;
        }

        ctx.pending_fallback = Some(PendingFallback {
            from_upstream,
            decision,
        });
        true
    }

    /// Send the request to the route's next fallback upstream when
    /// `upstream` has no target to select (each failing its health check, or
    /// held open by its circuit breaker), as `on-health-failure` decides.
    ///
    /// Nothing was sent to `upstream`, so nothing is reported to its breaker
    /// or balancer; it counts as tried. The hop is an attempt the route's
    /// `retry-policy` `max-attempts` counts, and the fallback's own
    /// `max-attempts` and list bound it, as for a hop after a failed attempt.
    ///
    /// Returns whether the request now goes to a fallback (`ctx.upstream`).
    fn fallback_on_no_target(
        &self,
        session: &Session,
        ctx: &mut RequestContext,
        upstream: &str,
    ) -> bool {
        let Some(route) = ctx.route_config.clone() else {
            return false;
        };
        let Some(config) = route.fallback.as_ref() else {
            return false;
        };
        // A multiplexed MCP tool call names its own upstream.
        if ctx.mcp_proxied_call.is_some() {
            return false;
        }
        let model = fallback_model(ctx, &session.req_header().headers);
        let mut tried = ctx.tried_upstreams().to_vec();
        if !tried.iter().any(|t| t == upstream) {
            tried.push(upstream.to_string());
        }
        let outcome = FallbackEvaluator::new(config, &tried, ctx.fallback_attempt)
            .skipping_unhealthy(&ctx.unhealthy_fallbacks)
            .should_fallback_on_no_target(upstream, model.as_deref());
        let decision = match outcome {
            FallbackOutcome::Fallback(decision) => decision,
            FallbackOutcome::Exhausted => {
                record_fallback_exhausted(ctx);
                return false;
            }
            FallbackOutcome::NotTriggered => return false,
        };

        if attempts_used_up(
            ctx.request_attempts,
            route
                .retry_policy
                .as_ref()
                .map(|policy| policy.max_attempts),
        ) {
            self.metrics
                .record_retry_refused(ReplayRefusal::MaxAttempts.as_str());
            info!(
                correlation_id = %ctx.trace_id,
                route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                from_upstream = %upstream,
                to_upstream = %decision.next_upstream,
                reason = %decision.reason,
                attempts = ctx.request_attempts,
                "Not falling back: the request has no attempts left"
            );
            record_fallback_exhausted(ctx);
            return false;
        }

        // A body rewritten for an earlier fallback is not this one's. The
        // body as the client sent it: still held when no attempt forwarded
        // it, else in the retry buffer that replays it.
        ctx.fallback_request_body = None;
        let body = ctx
            .request_body_replacement
            .clone()
            .or_else(|| ctx.validated_request_body.clone())
            .or_else(|| session.as_ref().get_retry_buffer());
        let route_id = ctx.route_id.clone().unwrap_or_default();
        apply_fallback(
            ctx,
            &route_id,
            upstream,
            decision,
            &session.req_header().headers,
            body,
        );
        true
    }

    /// The fallback upstreams of `config` marked `skip-if-unhealthy` whose
    /// pool has no healthy target (or is not configured).
    async fn unhealthy_fallbacks(&self, config: &zentinel_config::FallbackConfig) -> Vec<String> {
        let mut unhealthy = Vec::new();
        for fallback in config.upstreams.iter().filter(|fb| fb.skip_if_unhealthy) {
            let healthy = match self.upstream_pools.get(&fallback.upstream).await {
                Some(pool) => pool.has_healthy_targets().await,
                None => false,
            };
            if !healthy {
                unhealthy.push(fallback.upstream.clone());
            }
        }
        unhealthy
    }

    /// Read the whole request body in `request_filter`, bounded by the
    /// route's body-size limit (413 above it).
    ///
    /// Retry buffering keeps Pingora's body loop running after the body is
    /// consumed here, so `request_body_filter` can hand it back (see
    /// `validate_api_request`). `what` names the reader in the log.
    async fn read_whole_request_body(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
        what: &'static str,
    ) -> Result<Bytes, Box<Error>> {
        let global_limit = ctx
            .config
            .get_or_insert_with(|| self.config_manager.current())
            .limits
            .max_body_size_bytes;
        let limit = ctx.max_body_size(global_limit);
        session.enable_retry_buffering_with_limit(limit);
        let mut body = Vec::new();
        while let Some(chunk) = session.read_request_body().await.map_err(|e| {
            Error::explain(
                ErrorType::InternalError,
                format!("Failed to read body: {e}"),
            )
        })? {
            if body.len() + chunk.len() > limit {
                warn!(
                    correlation_id = %ctx.trace_id,
                    limit = limit,
                    "Request body size limit exceeded ({what})"
                );
                self.metrics.record_blocked_request("body_size_exceeded");
                ctx.request_refused_by_proxy = true;
                return Err(Error::explain(
                    ErrorType::HTTPStatus(413),
                    "Request body exceeds the configured limit",
                ));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Bytes::from(body))
    }

    /// Read the whole request body of an inference route that needs it,
    /// before an upstream is chosen.
    ///
    /// The token rate limit, the token budget and cost attribution estimate
    /// the request's tokens from its body, and model routing reads the model
    /// from the body's `model` field when no `x-model` / `x-model-id` header
    /// names one. A fallback with a `model-mapping` reads the model from it
    /// and rewrites it in the body sent to the fallback (also on a route
    /// that is not an inference route). The body is read once, through the same path as the prompt
    /// check (bounded by the route's body-size limit, 413 above it), and kept
    /// in `validated_request_body`, from which the prompt check, API schema
    /// validation and `inspect-first` take it and `request_body_filter`
    /// forwards it unchanged.
    ///
    /// A route that needs none of this, a WebSocket upgrade without a body
    /// and a proxied MCP tool call are left alone.
    async fn read_inference_request_body(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
    ) -> Result<(), Box<Error>> {
        let Some(route_config) = ctx.route_config.as_ref() else {
            return Ok(());
        };
        // A fallback that maps models needs the model the request names, and
        // the body to rewrite it in.
        let maps_models = route_config
            .fallback
            .as_ref()
            .is_some_and(|f| f.upstreams.iter().any(|u| !u.model_mapping.is_empty()));
        let inference = route_config.inference.as_ref();
        if inference.is_none() && !maps_models {
            return Ok(());
        }
        if is_websocket_handshake_without_body(session, ctx) || ctx.mcp_proxied_call.is_some() {
            return Ok(());
        }
        let headers = &session.req_header().headers;
        // Token rate limit, budget or cost attribution (the routes
        // `check_inference_limits` runs on).
        let counts_tokens = route_config.service_type == zentinel_config::ServiceType::Inference
            && ctx
                .route_id
                .as_deref()
                .is_some_and(|route_id| self.inference_rate_limit_manager.has_route(route_id));
        // Model routing needs the body only when no header names the model.
        let routes_by_body = inference.is_some_and(|i| i.model_routing.is_some())
            && model_routing::extract_model_from_headers(headers).is_none();
        // A `least_tokens_queued` upstream queues the request's estimated
        // tokens; the token limits estimate them, and without limits they are
        // estimated here.
        let queue_provider = inference
            .filter(|_| !counts_tokens)
            .filter(|_| {
                let config = ctx
                    .config
                    .clone()
                    .unwrap_or_else(|| self.config_manager.current());
                route_balances_by_tokens(&config, route_config)
            })
            .map(|i| i.provider);
        // A virtual key with a model allowlist is checked on the body's
        // `model` as well as on a model header.
        let checks_key_model = ctx
            .inference_virtual_key
            .as_ref()
            .is_some_and(|key| key.restricts_models());
        // A route with a `response-cache` keys its entries on the body.
        let caches_responses = super::inference_cache::route_response_cache(ctx).is_some();
        if !counts_tokens
            && !routes_by_body
            && !maps_models
            && !checks_key_model
            && !caches_responses
            && queue_provider.is_none()
        {
            return Ok(());
        }
        // A body with a `Content-Encoding` is not decompressed here, so its
        // `model` is not read.
        let encoded = has_content_encoding(headers);

        let body = match &ctx.validated_request_body {
            Some(body) => body.clone(),
            None => {
                self.read_whole_request_body(session, ctx, "inference")
                    .await?
            }
        };
        if body.is_empty() {
            return Ok(());
        }
        if !encoded {
            ctx.inference_body_model = model_routing::extract_model_from_body(&body);
        }
        if let Some(provider) = queue_provider {
            let counter = crate::inference::TokenCounter::new(
                crate::inference::create_provider(&provider),
                zentinel_config::TokenEstimation::Chars,
            );
            ctx.inference_queue_estimate = counter
                .estimate_request(&session.req_header().headers, &body)
                .tokens;
        }
        trace!(
            correlation_id = %ctx.trace_id,
            body_bytes = body.len(),
            body_model = ?ctx.inference_body_model,
            "Read the inference request body before the upstream"
        );
        ctx.validated_request_body = Some(body);
        Ok(())
    }

    /// The virtual key of a request on an inference route with `keys`
    /// (#940).
    ///
    /// The key the client presents (`Authorization: Bearer`, else
    /// `x-api-key`, else `api-key`) is hashed and looked up among the
    /// route's keys. A known key is kept on the context, as the tenant and
    /// the provider credential to send upstream, and every client credential
    /// header is removed from the request, so nothing after this (agents,
    /// the upstream) sees the client's key. A request without a known key
    /// is refused with `401` under `unknown-key "reject"`, and forwarded
    /// unchanged under `unknown-key "pass"`.
    ///
    /// A route whose keys are not loaded (only between a reload storing a
    /// route and its keys being loaded) is refused with `503`.
    ///
    /// Returns `Ok(true)` when the response has been written and the request
    /// must not be forwarded.
    async fn check_inference_key(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
    ) -> Result<bool, Box<Error>> {
        let Some(route_config) = ctx.route_config.clone() else {
            return Ok(false);
        };
        let Some(inference) = route_config
            .inference
            .as_ref()
            .filter(|inference| !inference.keys.is_empty())
        else {
            return Ok(false);
        };
        if route_config.service_type != zentinel_config::ServiceType::Inference {
            return Ok(false);
        }
        let route_id = ctx.route_id.clone().unwrap_or_default();
        let Some(keys) = self.mcp_credentials.inference_keys(&route_id) else {
            warn!(
                correlation_id = %ctx.trace_id,
                route_id = %route_id,
                "Inference route has keys configured but none loaded; refusing"
            );
            return Err(Error::explain(
                ErrorType::HTTPStatus(503),
                "Inference keys are not loaded",
            ));
        };
        let presented = crate::inference::presented_key(&session.req_header().headers);
        let found = presented.and_then(|key| keys.lookup(key));
        let presented = presented.is_some();
        if let Some(key) = found {
            let req_header = session.req_header_mut();
            for name in crate::inference::CLIENT_CREDENTIAL_HEADERS {
                req_header.remove_header(name);
            }
            // The response belongs to the key's tenant: the response cache
            // treats it as an answer to an authenticated request, whichever
            // header the key came in.
            ctx.client_authorization = crate::cache_policy::RequestAuthorization::Present;
            trace!(
                correlation_id = %ctx.trace_id,
                route_id = %route_id,
                key = %key.name(),
                "Inference request with a virtual key"
            );
            ctx.inference_virtual_key = Some(key);
            return Ok(false);
        }
        if inference.unknown_key == zentinel_config::UnknownKeyAction::Pass {
            debug!(
                correlation_id = %ctx.trace_id,
                route_id = %route_id,
                presented,
                "Inference request without a known virtual key passed on (unknown-key \"pass\")"
            );
            return Ok(false);
        }
        warn!(
            correlation_id = %ctx.trace_id,
            route_id = %route_id,
            client_ip = %ctx.client_ip,
            presented,
            "Inference request without a known virtual key"
        );
        self.metrics.record_blocked_request("inference_unknown_key");
        let reason = if presented {
            "Unknown inference key"
        } else {
            "No inference key presented"
        };
        let audit_entry = AuditLogEntry::new(
            &ctx.trace_id,
            AuditEventType::Blocked,
            &ctx.method,
            &ctx.path,
            &ctx.client_ip,
        )
        .with_route_id(&route_id)
        .with_status_code(401)
        .with_reason(reason.to_string());
        self.log_manager.log_audit(&audit_entry);
        let refusal = json_refusal(
            401,
            "invalid_api_key",
            "Missing or unknown API key",
            vec![("WWW-Authenticate", "Bearer".to_string())],
        );
        self.write_proxy_error(session, ctx, refusal).await?;
        Ok(true)
    }

    /// The models a virtual key may request (its `models`), checked before
    /// any upstream is contacted.
    ///
    /// Every model the request names must be one of them: the one of an
    /// `x-model` / `x-model-id` header (what model routing reads first) and
    /// the body's `model` (what the provider reads). A request with a body
    /// that names no model the proxy can read (no `model`, not JSON, or a
    /// `Content-Encoding`) is refused too, as it cannot be checked; one
    /// without a body or a model header (`GET /v1/models`) is not.
    ///
    /// Returns `Ok(true)` when the response (`403`) has been written and
    /// the request must not be forwarded.
    async fn check_inference_key_model(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
    ) -> Result<bool, Box<Error>> {
        let Some(key) = ctx
            .inference_virtual_key
            .clone()
            .filter(|key| key.restricts_models())
        else {
            return Ok(false);
        };
        let header_model = model_routing::extract_model_from_headers(&session.req_header().headers);
        let body_model = ctx.inference_body_model.clone();
        let has_body = ctx
            .validated_request_body
            .as_ref()
            .is_some_and(|body| !body.is_empty());
        let refused: Option<String> = match (&header_model, &body_model) {
            (Some(model), _) if !key.allows_model(model) => Some(format!("model '{model}'")),
            (_, Some(model)) if !key.allows_model(model) => Some(format!("model '{model}'")),
            (_, None) if has_body => Some("a body that names no readable model".to_string()),
            _ => None,
        };
        let Some(refused) = refused else {
            return Ok(false);
        };
        let route_id = ctx.route_id.clone().unwrap_or_default();
        warn!(
            correlation_id = %ctx.trace_id,
            route_id = %route_id,
            key = %key.name(),
            refused = %log_prefix(&refused),
            "Inference request for a model its virtual key does not allow"
        );
        self.metrics
            .record_blocked_request("inference_model_not_allowed");
        let audit_entry = AuditLogEntry::new(
            &ctx.trace_id,
            AuditEventType::Blocked,
            &ctx.method,
            &ctx.path,
            &ctx.client_ip,
        )
        .with_route_id(&route_id)
        .with_status_code(403)
        .with_reason(format!(
            "Inference key '{}' does not allow {}",
            key.name(),
            log_prefix(&refused)
        ));
        self.log_manager.log_audit(&audit_entry);
        let refusal = json_refusal(
            403,
            "model_not_allowed",
            "The model is not allowed for this API key",
            Vec::new(),
        );
        self.write_proxy_error(session, ctx, refusal).await?;
        Ok(true)
    }

    /// Set the provider credential of the request's virtual key, replacing
    /// every client credential header, on each attempt (retries and
    /// fallbacks send the same one). Last, so that it also replaces any
    /// credential the route's header policy or filters set.
    ///
    /// Returns the header it was sent in, if any.
    fn apply_inference_key_credential(
        &self,
        upstream_request: &mut pingora::http::RequestHeader,
        ctx: &RequestContext,
    ) -> Result<Option<http::HeaderName>> {
        let Some(key) = ctx.inference_virtual_key.as_ref() else {
            return Ok(None);
        };
        for name in crate::inference::CLIENT_CREDENTIAL_HEADERS {
            upstream_request.remove_header(name);
        }
        upstream_request.insert_header(key.header().clone(), key.value().clone())?;
        Ok(Some(key.header().clone()))
    }

    /// Refuse a request without the header its route's token rate limit or
    /// budget is keyed by, under `missing-key "reject"`: `401 Unauthorized`,
    /// as for an agent's authentication challenge. The answer names the
    /// header, never a value.
    async fn refuse_missing_inference_key(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
        route_id: &str,
        missing: &crate::inference::MissingInferenceKey,
    ) -> Result<(), Box<Error>> {
        warn!(
            correlation_id = %ctx.trace_id,
            route_id = route_id,
            client_ip = %ctx.client_ip,
            block = missing.block,
            header = %missing.header,
            "Inference request without the header its token limit is keyed by"
        );
        self.metrics.record_blocked_request("inference_key_missing");
        let audit_entry = AuditLogEntry::new(
            &ctx.trace_id,
            AuditEventType::Blocked,
            &ctx.method,
            &ctx.path,
            &ctx.client_ip,
        )
        .with_route_id(route_id)
        .with_status_code(401)
        .with_reason(format!(
            "Missing {} header (inference {} key)",
            missing.header, missing.block
        ));
        self.log_manager.log_audit(&audit_entry);
        let body = format!("Missing {} header", missing.header);
        let refusal = rate_limit_refusal(401, &body, Vec::new());
        self.write_proxy_error(session, ctx, refusal).await
    }

    /// The token rate limit and the token budget of an inference route,
    /// checked on the estimate of the request body read by
    /// `read_inference_request_body`.
    ///
    /// Returns `Ok(true)` when the response has been written and the request
    /// must not be forwarded.
    async fn check_inference_limits(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
    ) -> Result<bool, Box<Error>> {
        if let Some(route_id) = ctx.route_id.as_deref() {
            if let Some(ref route_config) = ctx.route_config {
                if route_config.service_type == zentinel_config::ServiceType::Inference
                    && self.inference_rate_limit_manager.has_route(route_id)
                {
                    // The body was read whole by `read_inference_request_body`
                    // (empty for a request without one).
                    let body = ctx.validated_request_body.clone().unwrap_or_default();
                    let headers = &session.req_header().headers;

                    // The keys of the rate limit and the budget: the client
                    // (an IPv6 client by its network, like every other
                    // per-client limit) or, with `key "header:<name>"`, a hash
                    // of that header's value. The same keys record the actual
                    // usage once the response is in.
                    // A request with a virtual key is counted against the
                    // key's name.
                    let client_key = self.rate_limit_manager.client_key(&ctx.client_ip);
                    let virtual_key = ctx.inference_virtual_key.as_ref().map(|key| key.name());
                    let keys = match self.inference_rate_limit_manager.keys(
                        route_id,
                        &client_key,
                        headers,
                        virtual_key,
                    ) {
                        Some(Ok(keys)) => keys,
                        Some(Err(missing)) => {
                            let route_id = route_id.to_string();
                            self.refuse_missing_inference_key(session, ctx, &route_id, &missing)
                                .await?;
                            return Ok(true);
                        }
                        None => return Ok(false),
                    };
                    let rate_limit_key: &str = &keys.rate_limit;
                    let budget_key: &str = &keys.budget;

                    if let Some(check_result) = self.inference_rate_limit_manager.check(
                        route_id,
                        rate_limit_key,
                        headers,
                        &body,
                    ) {
                        // Store inference rate limiting context for recording actual tokens later
                        ctx.inference_rate_limit_enabled = true;
                        ctx.inference_estimated_tokens = check_result.estimated_tokens;
                        // The estimate is of the request: the input side of the
                        // reconciliation and of the cost.
                        ctx.inference_input_tokens = check_result.estimated_tokens;
                        ctx.inference_rate_limit_key = Some(rate_limit_key.to_string());
                        ctx.inference_budget_key = Some(budget_key.to_string());
                        // The model the request names, as model routing reads it
                        // (header first, then the body), else the provider's guess.
                        ctx.inference_model = model_routing::extract_model_from_headers(headers)
                            .or_else(|| ctx.inference_body_model.clone())
                            .or(check_result.model.clone());

                        if !check_result.is_allowed() {
                            let retry_after_ms = check_result.retry_after_ms();
                            let retry_after_secs = retry_after_ms.div_ceil(1000);

                            warn!(
                                correlation_id = %ctx.trace_id,
                                route_id = route_id,
                                client_ip = %ctx.client_ip,
                                limit_key = rate_limit_key,
                                estimated_tokens = check_result.estimated_tokens,
                                model = ?check_result.model,
                                retry_after_ms = retry_after_ms,
                                "Inference rate limit exceeded (tokens)"
                            );
                            self.metrics
                                .record_blocked_request("inference_rate_limited");
                            request_metrics::record_rate_limit_hit(
                                &self.scoped_metrics,
                                route_id,
                                "inference",
                                &ctx.scope(),
                            );

                            // Audit log the token rate limit
                            let audit_entry = AuditLogEntry::new(
                                &ctx.trace_id,
                                AuditEventType::RateLimitExceeded,
                                &ctx.method,
                                &ctx.path,
                                &ctx.client_ip,
                            )
                            .with_route_id(route_id)
                            .with_status_code(429)
                            .with_reason(format!(
                                "Token rate limit exceeded: estimated {} tokens, model={:?}",
                                check_result.estimated_tokens, check_result.model
                            ));
                            self.log_manager.log_audit(&audit_entry);

                            // Send 429 response with appropriate headers
                            let body = "Token rate limit exceeded";
                            let reset_at = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs()
                                + retry_after_secs;

                            // Use simplified error write for inference rate limit
                            let refusal = rate_limit_refusal(
                                429,
                                body,
                                handlers::rate_limit_headers(
                                    0, // No request limit
                                    0, // No remaining
                                    reset_at,
                                    retry_after_secs,
                                ),
                            );
                            self.write_proxy_error(session, ctx, refusal).await?;
                            return Ok(true); // Request complete, don't continue
                        }

                        trace!(
                            correlation_id = %ctx.trace_id,
                            route_id = route_id,
                            estimated_tokens = check_result.estimated_tokens,
                            model = ?check_result.model,
                            "Inference rate limit check passed"
                        );

                        // Check budget tracking (cumulative per-period limits)
                        if self.inference_rate_limit_manager.has_budget(route_id) {
                            ctx.inference_budget_enabled = true;

                            if let Some(budget_result) = self
                                .inference_rate_limit_manager
                                .check_budget(route_id, budget_key, check_result.estimated_tokens)
                            {
                                if !budget_result.is_allowed() {
                                    let retry_after_secs = budget_result.retry_after_secs();

                                    warn!(
                                        correlation_id = %ctx.trace_id,
                                        route_id = route_id,
                                        client_ip = %ctx.client_ip,
                                        limit_key = budget_key,
                                        estimated_tokens = check_result.estimated_tokens,
                                        retry_after_secs = retry_after_secs,
                                        "Token budget exhausted"
                                    );

                                    ctx.inference_budget_exhausted = true;
                                    self.metrics.record_blocked_request("budget_exhausted");

                                    // Audit log the budget exhaustion
                                    let audit_entry = AuditLogEntry::new(
                                        &ctx.trace_id,
                                        AuditEventType::RateLimitExceeded,
                                        &ctx.method,
                                        &ctx.path,
                                        &ctx.client_ip,
                                    )
                                    .with_route_id(route_id)
                                    .with_status_code(429)
                                    .with_reason("Token budget exhausted".to_string());
                                    self.log_manager.log_audit(&audit_entry);

                                    // Send 429 response with budget headers
                                    let body = "Token budget exhausted";
                                    let reset_at = std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .unwrap_or_default()
                                        .as_secs()
                                        + retry_after_secs;

                                    let refusal = rate_limit_refusal(
                                        429,
                                        body,
                                        handlers::rate_limit_headers(
                                            0,
                                            0,
                                            reset_at,
                                            retry_after_secs,
                                        ),
                                    );
                                    self.write_proxy_error(session, ctx, refusal).await?;
                                    return Ok(true);
                                }

                                // Capture budget status for response headers
                                let remaining = match &budget_result {
                                    zentinel_common::budget::BudgetCheckResult::Allowed {
                                        remaining,
                                    } => *remaining as i64,
                                    zentinel_common::budget::BudgetCheckResult::Soft {
                                        remaining,
                                        ..
                                    } => *remaining,
                                    _ => 0,
                                };
                                ctx.inference_budget_remaining = Some(remaining);

                                // Get period reset time from budget status
                                if let Some(status) = self
                                    .inference_rate_limit_manager
                                    .budget_status(route_id, budget_key)
                                {
                                    ctx.inference_budget_period_reset = Some(status.period_end);
                                }

                                trace!(
                                    correlation_id = %ctx.trace_id,
                                    route_id = route_id,
                                    budget_remaining = remaining,
                                    "Token budget check passed"
                                );
                            }
                        }

                        // Check if cost attribution is enabled
                        if self
                            .inference_rate_limit_manager
                            .has_cost_attribution(route_id)
                        {
                            ctx.inference_cost_enabled = true;
                        }
                    }
                }
            }
        }
        Ok(false)
    }

    /// The prompt check of an inference route: the `guardrails` block's
    /// `prompt-injection` entry.
    ///
    /// The check is made on the request body, so the whole body is read
    /// here, before an upstream is chosen, bounded by the route's body-size
    /// limit (413 above it). It is kept in `validated_request_body`, which
    /// is how `request_body_filter` hands it back to Pingora, and how API
    /// schema validation and `request-body-mode "inspect-first"` get the
    /// body they read next.
    ///
    /// A request without a body is not checked, nor is a WebSocket upgrade
    /// or a proxied MCP tool call. A body the check cannot read content
    /// from (not JSON, no message text, or a `Content-Encoding`, which is
    /// not undone here) and a check that fails follow the guardrail's
    /// `failure-mode`: `open` forwards the request, `closed` refuses it.
    ///
    /// Returns `Ok(true)` when the response has been written and the
    /// request must not be forwarded.
    async fn check_prompt_guardrail(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
    ) -> Result<bool, Box<Error>> {
        use zentinel_config::GuardrailFailureMode;

        let Some(route_config) = ctx.route_config.clone() else {
            return Ok(false);
        };
        let Some(pi_config) = route_config
            .inference
            .as_ref()
            .and_then(|inference| inference.guardrails.as_ref())
            .and_then(|guardrails| guardrails.prompt_injection.as_ref())
            .filter(|pi_config| pi_config.enabled)
        else {
            return Ok(false);
        };
        // A WebSocket upgrade without a body has nothing to check, and the
        // body of a proxied MCP tool call has been read already.
        if is_websocket_handshake_without_body(session, ctx) || ctx.mcp_proxied_call.is_some() {
            return Ok(false);
        }

        let body = match &ctx.validated_request_body {
            Some(body) => body.clone(),
            None => {
                self.read_whole_request_body(session, ctx, "prompt check")
                    .await?
            }
        };
        if body.is_empty() {
            return Ok(false);
        }
        ctx.validated_request_body = Some(body.clone());
        ctx.guardrails_enabled = true;

        // A body with a `Content-Encoding` is not decompressed here, so it has
        // no text to check.
        let content = if has_content_encoding(&session.req_header().headers) {
            None
        } else {
            extract_inference_content(&body)
        };
        let result = match content {
            Some(content) => {
                self.guardrail_processor
                    .check_prompt_injection(
                        pi_config,
                        &content,
                        ctx.inference_model.as_deref(),
                        ctx.route_id.as_deref(),
                        ctx.agent_correlation_id(),
                    )
                    .await
            }
            None => {
                warn!(
                    correlation_id = %ctx.trace_id,
                    route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                    failure_mode = ?pi_config.failure_mode,
                    "No message content to check in the request body"
                );
                match pi_config.failure_mode {
                    GuardrailFailureMode::Open => PromptInjectionResult::Clean,
                    GuardrailFailureMode::Closed => PromptInjectionResult::Blocked {
                        status: pi_config.block_status,
                        message: "Request blocked: its content could not be read for the check"
                            .to_string(),
                        detections: vec![],
                        cause: BlockCause::CheckFailed,
                    },
                }
            }
        };

        match result {
            PromptInjectionResult::Blocked {
                status,
                message,
                detections,
                cause,
            } => {
                // Told apart by the cause the check gave, not by what it
                // listed: an agent may report a detection without listing any.
                let check_failed = cause == BlockCause::CheckFailed;
                if check_failed {
                    warn!(
                        correlation_id = %ctx.trace_id,
                        route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                        status = status,
                        "Prompt check did not complete, blocking request"
                    );
                    self.metrics.record_blocked_request("prompt_check_failed");
                } else {
                    warn!(
                        correlation_id = %ctx.trace_id,
                        agent_correlation_id = %ctx.agent_correlation_id(),
                        route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                        detection_count = detections.len(),
                        "Prompt injection detected, blocking request"
                    );
                    self.metrics.record_blocked_request("prompt_injection");
                }

                // Store detection categories for logging
                ctx.guardrail_detection_categories =
                    detections.iter().map(|d| d.category.clone()).collect();

                // Audit log the block
                let audit_entry = AuditLogEntry::new(
                    &ctx.trace_id,
                    AuditEventType::Blocked,
                    &ctx.method,
                    &ctx.path,
                    &ctx.client_ip,
                )
                .with_route_id(ctx.route_id.as_deref().unwrap_or("unknown"))
                .with_status_code(status)
                .with_reason(
                    if check_failed {
                        "Prompt check did not complete"
                    } else {
                        "Prompt injection detected"
                    }
                    .to_string(),
                );
                self.log_manager.log_audit(&audit_entry);

                // Send error response
                // Same JSON as `write_json_error`
                // without a page for the status.
                let refusal = handlers::ProxyError {
                    status,
                    message: Some(&message),
                    default_body: bytes::Bytes::from(
                        serde_json::json!({
                            "error": "prompt_injection_blocked",
                            "message": message,
                        })
                        .to_string(),
                    ),
                    default_content_type: "application/json",
                    headers: Vec::new(),
                };
                self.write_proxy_error(session, ctx, refusal).await?;
                return Ok(true);
            }
            PromptInjectionResult::Detected { detections } => {
                // Log but allow
                warn!(
                    correlation_id = %ctx.trace_id,
                    route_id = ctx.route_id.as_deref().unwrap_or("unknown"),
                    detection_count = detections.len(),
                    "Prompt injection detected (logged only)"
                );
                ctx.guardrail_detection_categories =
                    detections.iter().map(|d| d.category.clone()).collect();
            }
            PromptInjectionResult::Warning { detections } => {
                // Set flag for response header
                ctx.guardrail_warning = true;
                ctx.guardrail_detection_categories =
                    detections.iter().map(|d| d.category.clone()).collect();
                debug!(
                    correlation_id = %ctx.trace_id,
                    "Prompt injection warning set"
                );
            }
            PromptInjectionResult::Clean => {
                trace!(
                    correlation_id = %ctx.trace_id,
                    "No prompt injection detected"
                );
            }
            PromptInjectionResult::Error { message } => {
                // Already logged in processor, just trace here
                trace!(
                    correlation_id = %ctx.trace_id,
                    error = %message,
                    "Prompt injection check error (failure mode applied)"
                );
            }
        }
        Ok(false)
    }

    /// The PII check of an inference route's request: the `guardrails`
    /// block's `pii-detection` entry with `action "block"`.
    ///
    /// Made on the request body, like the prompt check (see
    /// `check_prompt_guardrail`): the whole body is read before an upstream
    /// is chosen, bounded by the route's body-size limit (413 above it), and
    /// the text sent to the agent is taken from it by
    /// `extract_inference_content`. A request in which the agent detects PII
    /// is refused with the guardrail's `block-status` (default 400). When
    /// the check cannot be made, the guardrail's `failure-mode` applies:
    /// `open` forwards the request, `closed` refuses it with 504 (the
    /// guardrail's `timeout-ms` ran out), 503 (the agent's call failed) or
    /// `block-status` (the body has no text to check).
    ///
    /// With `action "log"` the request is not checked here. A request
    /// without a body, a WebSocket upgrade and a proxied MCP tool call are
    /// not checked.
    ///
    /// Returns `Ok(true)` when the response has been written and the
    /// request must not be forwarded.
    async fn check_pii_guardrail(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
    ) -> Result<bool, Box<Error>> {
        use zentinel_config::{GuardrailFailureMode, PiiAction};

        let Some(route_config) = ctx.route_config.clone() else {
            return Ok(false);
        };
        let Some(pii_config) = route_config
            .inference
            .as_ref()
            .and_then(|inference| inference.guardrails.as_ref())
            .and_then(|guardrails| guardrails.pii_detection.as_ref())
            .filter(|pii_config| pii_config.enabled && pii_config.action == PiiAction::Block)
        else {
            return Ok(false);
        };
        if is_websocket_handshake_without_body(session, ctx) || ctx.mcp_proxied_call.is_some() {
            return Ok(false);
        }

        let body = match &ctx.validated_request_body {
            Some(body) => body.clone(),
            None => {
                self.read_whole_request_body(session, ctx, "PII check")
                    .await?
            }
        };
        if body.is_empty() {
            return Ok(false);
        }
        ctx.validated_request_body = Some(body.clone());
        ctx.guardrails_enabled = true;

        let route = ctx.route_id.as_deref().unwrap_or("unknown").to_string();
        // A body with a `Content-Encoding` is not decompressed here, so it has
        // no text to check.
        let content = if has_content_encoding(&session.req_header().headers) {
            None
        } else {
            extract_inference_content(&body)
        };
        let no_text = content.is_none();
        let result = match content {
            Some(content) => {
                self.guardrail_processor
                    .check_pii(
                        pii_config,
                        &content,
                        ctx.route_id.as_deref(),
                        ctx.agent_correlation_id(),
                    )
                    .await
            }
            None => {
                warn!(
                    correlation_id = %ctx.trace_id,
                    route_id = %route,
                    failure_mode = ?pii_config.failure_mode,
                    "No message content to check for PII in the request body"
                );
                PiiCheckResult::Error {
                    message: "no text to check".to_string(),
                    timed_out: false,
                }
            }
        };

        // The refusal: (status, message, audit reason, metric reason).
        let refusal = match result {
            PiiCheckResult::Clean => {
                trace!(correlation_id = %ctx.trace_id, "No PII detected in request");
                return Ok(false);
            }
            PiiCheckResult::Detected { detections, .. } => {
                warn!(
                    correlation_id = %ctx.trace_id,
                    agent_correlation_id = %ctx.agent_correlation_id(),
                    route_id = %route,
                    detection_count = detections.len(),
                    "PII detected in request, blocking request"
                );
                for detection in &detections {
                    self.metrics
                        .record_pii_detected(&route, &detection.category);
                }
                ctx.pii_detection_categories =
                    detections.iter().map(|d| d.category.clone()).collect();
                (
                    pii_config.block_status,
                    pii_config
                        .block_message
                        .clone()
                        .unwrap_or_else(|| "Request blocked: personal data detected".to_string()),
                    "PII detected",
                    "pii",
                )
            }
            PiiCheckResult::Error { message, timed_out } => {
                if pii_config.failure_mode == GuardrailFailureMode::Open {
                    trace!(
                        correlation_id = %ctx.trace_id,
                        error = %message,
                        "PII check did not complete, forwarding (failure-mode open)"
                    );
                    return Ok(false);
                }
                let (status, message) = if no_text {
                    (
                        pii_config.block_status,
                        "Request blocked: its content could not be read for the check",
                    )
                } else if timed_out {
                    (504, "Guardrail check timed out")
                } else {
                    (503, "Guardrail check unavailable")
                };
                warn!(
                    correlation_id = %ctx.trace_id,
                    route_id = %route,
                    status = status,
                    "PII check did not complete, blocking request"
                );
                (
                    status,
                    message.to_string(),
                    "PII check did not complete",
                    "pii_check_failed",
                )
            }
        };
        let (status, message, audit_reason, metric_reason) = refusal;
        self.metrics.record_blocked_request(metric_reason);

        let audit_entry = AuditLogEntry::new(
            &ctx.trace_id,
            AuditEventType::Blocked,
            &ctx.method,
            &ctx.path,
            &ctx.client_ip,
        )
        .with_route_id(&route)
        .with_status_code(status)
        .with_reason(audit_reason.to_string());
        self.log_manager.log_audit(&audit_entry);

        // Same JSON as the prompt check's refusal.
        let refusal = handlers::ProxyError {
            status,
            message: Some(&message),
            default_body: bytes::Bytes::from(
                serde_json::json!({
                    "error": "pii_blocked",
                    "message": message,
                })
                .to_string(),
            ),
            default_content_type: "application/json",
            headers: Vec::new(),
        };
        self.write_proxy_error(session, ctx, refusal).await?;
        Ok(true)
    }

    /// Send buffered body to agents (buffer mode).
    /// `request-body-mode "inspect-first"` (#608): read the whole request
    /// body in `request_filter` and have the body agents decide on it
    /// before an upstream is chosen, so a refused request never reaches
    /// the upstream -- not even its headers -- and the agents'
    /// request-header changes on the body apply.
    ///
    /// Bounded by the route's body-size limit (413 above it), not the
    /// inspection limit. The body is then handed back to Pingora by
    /// `request_body_filter`, as for API schema validation, and is not
    /// inspected again there.
    async fn inspect_request_body_first(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
    ) -> Result<(), Box<Error>> {
        // A tool call on a multiplexing MCP route was read whole by
        // `serve_mcp_multiplex`, and `request_body_filter` forwards its
        // rewritten body without passing it to the agents. Whatever the
        // agents' body mode, it is inspected here, as the client sent it,
        // before the upstream is contacted.
        let proxied_mcp_call = ctx.mcp_proxied_call.is_some();
        if !ctx.body_inspection_enabled
            || ctx.body_inspection_agents.is_empty()
            || is_websocket_handshake_without_body(session, ctx)
            || (!proxied_mcp_call
                && ctx.request_body_streaming_mode
                    != zentinel_config::BodyStreamingMode::InspectFirst)
        {
            return Ok(());
        }

        // Already read whole for the prompt check, API schema validation or
        // a multiplexed MCP call, or read now.
        let body = match ctx.validated_request_body.take() {
            Some(body) => body,
            None if proxied_mcp_call => return Ok(()),
            None => {
                self.read_whole_request_body(session, ctx, "inspect-first")
                    .await?
            }
        };

        // Decided here: `request_body_filter` forwards the body as it is.
        ctx.body_inspection_enabled = false;
        ctx.request_body_decided = true;
        ctx.validated_request_body = Some(body.clone());
        if body.is_empty() {
            return Ok(());
        }

        debug!(
            correlation_id = %ctx.trace_id,
            agent_correlation_id = %ctx.agent_correlation_id(),
            body_bytes = body.len(),
            agent_count = ctx.body_inspection_agents.len(),
            "Inspecting the whole request body before the upstream (inspect-first)"
        );
        ctx.request_body_inspected_first = true;
        ctx.body_buffer = body.to_vec();
        ctx.body_bytes_inspected = body.len() as u64;
        // Nothing has gone upstream yet: a replacement of another length
        // is sent with its own Content-Length.
        let result = self.send_buffered_body_to_agents(true, true, ctx).await;
        ctx.body_buffer.clear();
        if let Some(replaced) = result? {
            if ctx.request_declared_length.is_some() {
                session
                    .req_header_mut()
                    .insert_header(http::header::CONTENT_LENGTH, replaced.len().to_string())
                    .ok();
                ctx.request_declared_length = Some(replaced.len() as u64);
            }
            ctx.validated_request_body = Some(replaced.clone());
            // Every attempt sends it, a retry too.
            ctx.request_body_replacement = Some(replaced);
        }

        // Allowed: the request-header changes the agents asked for on the
        // body go to the upstream request, whose headers are not sent yet.
        let ops = std::mem::take(&mut ctx.body_phase_request_headers);
        let req_header = session.req_header_mut();
        for op in ops {
            match op {
                zentinel_agent_protocol::HeaderOp::Set { name, value } => {
                    req_header.insert_header(name, &value).ok();
                }
                zentinel_agent_protocol::HeaderOp::Add { name, value } => {
                    req_header.append_header(name, &value).ok();
                }
                zentinel_agent_protocol::HeaderOp::Remove { name } => {
                    req_header.remove_header(&name);
                }
            }
        }
        Ok(())
    }

    /// A request body longer than `max_inspection_bytes` (buffer mode): the
    /// body agents are not sent the part that was buffered. Each agent's
    /// `failure-mode` decides, as for a body over its own limit: a `closed`
    /// one refuses the request with 413 and an `open` one is skipped, with
    /// a warning and a metric.
    ///
    /// A content-coded body that decodes to more than `max_inspection_bytes`
    /// is handled the same way, in every mode that decodes it (buffer,
    /// `hybrid` within its threshold, `inspect-first`).
    ///
    /// Before, the agents were sent the buffered start of the body as if it
    /// were the body, and the size check that applies the failure mode saw
    /// only that part's length, so it never found the body over the limit.
    async fn request_body_over_inspection_limit(
        &self,
        ctx: &mut RequestContext,
        max_inspection_bytes: u64,
    ) -> Result<(), Box<Error>> {
        // No agent is called; the id is for the logs, and is the one the
        // agent calls and refusals of this request are logged with.
        let correlation_id =
            zentinel_common::CorrelationId::from_string(ctx.agent_correlation_id());
        let decision = self
            .agent_manager
            .process_request_body_over_inspection_limit(
                &correlation_id,
                ctx.request_body_bytes as usize,
                max_inspection_bytes as usize,
                &ctx.body_inspection_agents,
            )
            .await;
        // A refusal is answered by `fail_to_proxy`, as for any decision on
        // the body.
        self.refuse_on_agent_request_decision(
            ctx,
            &decision,
            "request_body",
            "agent_body_inspection",
        )
    }

    /// A request body that is content-coded and is not decoded for the body
    /// agents (`RequestContext::body_not_decoded`) cannot be inspected as
    /// sent. Called when the first of its bytes is about to go to them: the
    /// body agents' filters decide, as for a body that cannot be
    /// decompressed. `closed` refuses the request with 415, before any of
    /// the body reaches the upstream. `open` goes on, with a warning and a
    /// `zentinel_decompression_total` count with the reason `not_decoded`;
    /// the agents are sent none of the body, as for a body over
    /// `max-inspection-bytes`, and the caller checks
    /// `body_not_decoded_applied` to skip them.
    ///
    /// Decided once per request.
    fn apply_body_not_decoded(&self, ctx: &mut RequestContext) -> Result<(), Box<Error>> {
        if ctx.body_not_decoded_applied {
            return Ok(());
        }
        let Some(undecoded) = ctx.body_not_decoded.clone() else {
            return Ok(());
        };
        ctx.body_not_decoded_applied = true;
        self.metrics
            .record_decompression_failure(undecoded.label, "not_decoded");

        if ctx.request_body_agents_fail_closed() {
            error!(
                correlation_id = %ctx.trace_id,
                encoding = %undecoded.declared,
                "Request body is not decoded for inspection, blocking (fail-closed)"
            );
            Err(body_coding_not_decoded())
        } else {
            warn!(
                correlation_id = %ctx.trace_id,
                encoding = %undecoded.declared,
                "Request body is not decoded for inspection, not sending it to the agents (fail-open)"
            );
            Ok(())
        }
    }

    /// Send the buffered request body (`ctx.body_buffer`) to the body
    /// agents and apply their decision.
    ///
    /// Returns what the caller forwards in place of the buffered body when an
    /// agent dropped or replaced it (`Some`), or `None` to forward it as it
    /// is. See [`Self::buffered_request_body_replacement`] for when a
    /// mutation can be applied; `length_can_change` says whether the
    /// upstream can still be told a new length.
    async fn send_buffered_body_to_agents(
        &self,
        end_of_stream: bool,
        length_can_change: bool,
        ctx: &mut RequestContext,
    ) -> Result<Option<Bytes>, Box<Error>> {
        // Only a body that is whole can be decoded. `hybrid` mode sends
        // what it has buffered when it reaches its threshold, with more to
        // come: a start that is cut short is not decoded.
        if !end_of_stream {
            ctx.body_goes_in_pieces();
        }
        if ctx.body_not_decoded.is_some() && !ctx.body_buffer.is_empty() {
            self.apply_body_not_decoded(ctx)?;
            // Allowed (`open`): the agents are sent none of it.
            return Ok(None);
        }

        debug!(
            correlation_id = %ctx.trace_id,
            agent_correlation_id = %ctx.agent_correlation_id(),
            buffer_size = ctx.body_buffer.len(),
            end_of_stream = end_of_stream,
            agent_count = ctx.body_inspection_agents.len(),
            decompression_enabled = ctx.decompression_enabled,
            "Sending buffered body to agents for inspection"
        );

        // Decompress body if enabled and we have a supported encoding
        let body_for_inspection = if ctx.decompression_enabled {
            if let Some(encoding) = ctx.body_content_encoding {
                let config = crate::decompression::DecompressionConfig {
                    max_ratio: ctx.max_decompression_ratio,
                    max_output_bytes: ctx.max_decompression_bytes,
                };

                match crate::decompression::decompress_body(&ctx.body_buffer, encoding, &config) {
                    Ok(result) => {
                        ctx.body_was_decompressed = true;
                        self.metrics
                            .record_decompression_success(encoding, result.ratio);
                        debug!(
                            correlation_id = %ctx.trace_id,
                            encoding = %encoding,
                            compressed_size = result.compressed_size,
                            decompressed_size = result.decompressed_size,
                            ratio = result.ratio,
                            "Body decompressed for agent inspection"
                        );
                        result.data
                    }
                    Err(e) => {
                        // Record failure metric
                        let failure_reason = match &e {
                            crate::decompression::DecompressionError::RatioExceeded { .. } => {
                                "ratio_exceeded"
                            }
                            crate::decompression::DecompressionError::SizeExceeded { .. } => {
                                "size_exceeded"
                            }
                            crate::decompression::DecompressionError::InvalidData { .. } => {
                                "invalid_data"
                            }
                            crate::decompression::DecompressionError::UnsupportedEncoding {
                                ..
                            } => "unsupported",
                            crate::decompression::DecompressionError::IoError(_) => "io_error",
                        };
                        self.metrics
                            .record_decompression_failure(encoding, failure_reason);

                        // Decoded, the body is longer than
                        // `max-inspection-bytes`: it is handled as a body
                        // that is over it as received, whichever mode it
                        // is held whole in.
                        if matches!(
                            e,
                            crate::decompression::DecompressionError::SizeExceeded { .. }
                        ) {
                            let limit = ctx.max_decompression_bytes as u64;
                            return self
                                .request_body_over_inspection_limit(ctx, limit)
                                .await
                                .map(|()| None);
                        }

                        // The body cannot be inspected as sent. Decided by
                        // the body agents' filters, else the route, as any
                        // failure on the body is (#597); it used to be the
                        // route's policy alone.
                        let fail_closed = ctx.request_body_agents_fail_closed();

                        if fail_closed {
                            error!(
                                correlation_id = %ctx.trace_id,
                                error = %e,
                                encoding = %encoding,
                                "Decompression failed, blocking (fail-closed)"
                            );
                            return Err(Error::explain(
                                ErrorType::HTTPStatus(400),
                                "Invalid compressed body",
                            ));
                        } else {
                            // The agents are sent none of the body, as for
                            // a body over `max-inspection-bytes`.
                            warn!(
                                correlation_id = %ctx.trace_id,
                                error = %e,
                                encoding = %encoding,
                                "Decompression failed, not sending the body to the agents (fail-open)"
                            );
                            return Ok(None);
                        }
                    }
                }
            } else {
                ctx.body_buffer.clone()
            }
        } else {
            ctx.body_buffer.clone()
        };

        let agent_ctx = crate::agents::AgentCallContext {
            correlation_id: zentinel_common::CorrelationId::from_string(ctx.agent_correlation_id()),
            metadata: zentinel_agent_protocol::RequestMetadata {
                correlation_id: ctx.agent_correlation_id().to_string(),
                request_id: ctx.trace_id.clone(),
                client_ip: ctx.client_ip.clone(),
                client_port: 0,
                server_name: ctx.host.clone(),
                protocol: "HTTP/1.1".to_string(),
                tls_version: None,
                tls_cipher: None,
                route_id: ctx.route_id.clone(),
                upstream_id: ctx.upstream.clone(),
                timestamp: chrono::Utc::now().to_rfc3339(),
                traceparent: ctx.traceparent(),
                client_cert_chain: ctx.client_cert_chain.as_deref().cloned(),
            },
            route_id: ctx.route_id.clone(),
            upstream_id: ctx.upstream.clone(),
            request_body: Some(body_for_inspection.clone()),
            response_body: None,
        };

        let agent_ids = ctx.body_inspection_agents.clone();
        match self
            .agent_manager
            .process_request_body(&agent_ctx, &body_for_inspection, end_of_stream, &agent_ids)
            .await
        {
            Ok(mut decision) => {
                // Anything but Allow is answered by `fail_to_proxy` (#557,
                // #595).
                self.refuse_on_agent_request_decision(
                    ctx,
                    &decision,
                    "request_body",
                    "agent_body_inspection",
                )?;
                // Allowed: keep its header changes (#596).
                Self::keep_body_phase_header_ops(ctx, &mut decision);

                trace!(
                    correlation_id = %ctx.trace_id,
                    "Agent allowed request body"
                );

                if let Some(mutation) = decision.request_body_mutation.take() {
                    return self.buffered_request_body_replacement(
                        ctx,
                        mutation,
                        length_can_change,
                    );
                }
            }
            Err(e) => {
                // Only a call that could not be dispatched; see the
                // streaming path above (#597).
                let fail_closed = ctx.request_body_agents_fail_closed();

                if fail_closed {
                    error!(
                        correlation_id = %ctx.trace_id,
                        agent_correlation_id = %ctx.agent_correlation_id(),
                        error = %e,
                        "Agent body inspection failed, blocking (fail-closed)"
                    );
                    self.log_manager.log_request_error(
                        "error",
                        "Agent body inspection failed, blocking (fail-closed)",
                        &ctx.trace_id,
                        ctx.route_id.as_deref(),
                        ctx.upstream.as_deref(),
                        Some(format!("error={}", e)),
                    );
                    return Err(Error::explain(
                        ErrorType::HTTPStatus(503),
                        "Service unavailable",
                    ));
                } else {
                    warn!(
                        correlation_id = %ctx.trace_id,
                        agent_correlation_id = %ctx.agent_correlation_id(),
                        error = %e,
                        "Agent body inspection failed, allowing (fail-open)"
                    );
                    self.log_manager.log_request_error(
                        "warn",
                        "Agent body inspection failed, allowing (fail-open)",
                        &ctx.trace_id,
                        ctx.route_id.as_deref(),
                        ctx.upstream.as_deref(),
                        Some(format!("error={}", e)),
                    );
                }
            }
        }

        Ok(None)
    }

    /// The body to forward in place of a buffered request body that a body
    /// agent dropped or replaced, by the rules of the streaming path
    /// (`process_body_chunk_streaming`): a drop is an empty body, a
    /// replacement is base64 decoded.
    ///
    /// A mutation that cannot be applied follows the body agents' failure
    /// mode, as a failed call does: `closed` refuses the request (503),
    /// `open` forwards the body as the client sent it (`None`), with a
    /// warning. An agent that replaces a body may be redacting it, so the
    /// original is never forwarded otherwise. It cannot be applied when:
    ///
    /// - the replacement is not valid base64;
    /// - the request declared its `Content-Length`, the upstream may already
    ///   have been sent it (`length_can_change` is false), and the new body
    ///   is of another length (#842). A drop is a body of length 0. A body
    ///   that declared no length is chunked, and any length goes;
    /// - the agents were sent the body decoded (`Content-Encoding`) and the
    ///   agent replaced it: the replacement cannot be encoded again;
    /// - the request is a proxied MCP tool call, whose upstream body is
    ///   rewritten from the client's.
    fn buffered_request_body_replacement(
        &self,
        ctx: &mut RequestContext,
        mutation: zentinel_agent_protocol::BodyMutation,
        length_can_change: bool,
    ) -> Result<Option<Bytes>, Box<Error>> {
        let original_len = ctx.body_buffer.len();
        let replacement = match mutation.data {
            // Pass through.
            None => return Ok(None),
            Some(data) if data.is_empty() => Ok(Bytes::new()),
            Some(data) => base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &data)
                .map(Bytes::from)
                .map_err(|e| format!("is not valid base64: {e}"))
                .and_then(|decoded| {
                    if ctx.body_was_decompressed {
                        Err(
                            "replaces a body the agents were sent decoded, which cannot be \
                             encoded again"
                                .to_string(),
                        )
                    } else {
                        Ok(decoded)
                    }
                }),
        }
        .and_then(|new_body| {
            if ctx.mcp_proxied_call.is_some() {
                return Err("applies to a proxied MCP tool call, whose body is rewritten".into());
            }
            match ctx.request_declared_length {
                Some(_) if !length_can_change && new_body.len() != original_len => Err(format!(
                    "is {} bytes for a body of {}, and the request declared its Content-Length",
                    new_body.len(),
                    original_len
                )),
                _ => Ok(new_body),
            }
        });
        match replacement {
            Ok(new_body) => {
                debug!(
                    correlation_id = %ctx.trace_id,
                    agent_correlation_id = %ctx.agent_correlation_id(),
                    original_size = original_len,
                    new_size = new_body.len(),
                    "Agent replaced request body"
                );
                Ok(Some(new_body))
            }
            Err(reason) if ctx.request_body_agents_fail_closed() => {
                error!(
                    correlation_id = %ctx.trace_id,
                    agent_correlation_id = %ctx.agent_correlation_id(),
                    "Agent request body replacement {reason}, blocking (fail-closed)"
                );
                Err(Error::explain(
                    ErrorType::HTTPStatus(503),
                    "Service unavailable",
                ))
            }
            Err(reason) => {
                warn!(
                    correlation_id = %ctx.trace_id,
                    agent_correlation_id = %ctx.agent_correlation_id(),
                    "Agent request body replacement {reason}, forwarding the original body (fail-open)"
                );
                Ok(None)
            }
        }
    }
}

/// Put the request's trace ID in its `X-Correlation-Id` header, replacing
/// every value the client sent, so agents (and the upstream) see the ID the
/// proxy logs the request with.
fn set_correlation_header(req_header: &mut pingora::http::RequestHeader, trace_id: &str) {
    req_header.insert_header("X-Correlation-Id", trace_id).ok();
}

/// Set `ctx.namespace` and `ctx.service` to `scope`, the scope of the route
/// the request matched. A global route leaves both unset.
fn apply_route_scope(ctx: &mut RequestContext, scope: &zentinel_common::ids::Scope) {
    ctx.namespace = scope.namespace().map(str::to_string);
    ctx.service = scope.service().map(str::to_string);
}

/// Record a completed request in the namespace- and service-labelled request
/// metrics, next to its [`RequestMetrics::record_request`] counterpart.
///
/// The `namespace` and `service` labels come from the route's scope in the
/// configuration (see [`apply_route_scope`]), never from the request, so they
/// add no more series than the configuration has scopes. A global route is
/// recorded with both labels empty.
pub(super) fn record_scoped_request(
    scoped: &ScopedMetrics,
    ctx: &RequestContext,
    status: u16,
    duration: Duration,
) {
    scoped.record_request(
        ctx.route_id.as_deref().unwrap_or("unknown"),
        &ctx.method,
        status,
        duration,
        &ctx.scope(),
    );
}

#[cfg(test)]
mod scoped_request_metrics_tests {
    use super::{apply_route_scope, record_scoped_request, RequestContext};
    use prometheus::proto::MetricFamily;
    use prometheus::Registry;
    use std::sync::Arc;
    use std::time::Duration;
    use zentinel_common::ScopedMetrics;

    const KDL: &str = r#"
        schema-version "1.0"
        system { worker-threads 1 }
        listeners {
            listener "public" { address "127.0.0.1:19490"; }
        }
        upstreams {
            upstream "shared" { target "127.0.0.1:3000"; }
        }
        routes {
            route "global" {
                matches { path-prefix "/global"; }
                upstream "shared"
            }
        }
        namespace "api" {
            routes {
                route "main" {
                    matches { path-prefix "/api/"; }
                    upstream "shared"
                }
            }
            service "users" {
                routes {
                    route "list" {
                        matches { path-prefix "/users/"; }
                        upstream "shared"
                    }
                }
            }
        }
    "#;

    /// A context for a request matched to `route_id`, with the scope resolved
    /// as `set_route_scope` resolves it.
    fn ctx_for(route_id: &str) -> RequestContext {
        let config = zentinel_config::Config::from_kdl(KDL)
            .expect("config parses")
            .lower_scopes();
        let mut ctx = RequestContext::new();
        ctx.route_id = Some(route_id.to_string());
        ctx.method = "GET".to_string();
        apply_route_scope(&mut ctx, &config.route_scope(route_id));
        ctx.config = Some(Arc::new(config));
        ctx
    }

    /// The `(namespace, service)` labels and sample count of each series in
    /// `family` for `route`.
    fn samples(families: &[MetricFamily], family: &str, route: &str) -> Vec<(String, String, u64)> {
        let family = families
            .iter()
            .find(|f| f.name() == family)
            .unwrap_or_else(|| panic!("{family} has no samples"));
        family
            .get_metric()
            .iter()
            .filter(|m| {
                m.get_label()
                    .iter()
                    .any(|l| l.name() == "route" && l.value() == route)
            })
            .map(|m| {
                let label = |name: &str| {
                    m.get_label()
                        .iter()
                        .find(|l| l.name() == name)
                        .map(|l| l.value().to_string())
                        .unwrap_or_default()
                };
                let count = if family.name().ends_with("_seconds") {
                    m.get_histogram().get_sample_count()
                } else {
                    m.get_counter().value() as u64
                };
                (label("namespace"), label("service"), count)
            })
            .collect()
    }

    /// #891: the scoped families were registered and exported but never
    /// recorded to, so they stayed empty.
    #[test]
    fn a_request_on_a_namespaced_route_is_recorded_with_its_scope() {
        let registry = Registry::new();
        let scoped = ScopedMetrics::new_with_registry(&registry).expect("scoped metrics register");

        for (route, namespace, service) in [
            ("api:main", "api", ""),
            ("api:users:list", "api", "users"),
            ("global", "", ""),
        ] {
            let ctx = ctx_for(route);
            record_scoped_request(&scoped, &ctx, 200, Duration::from_millis(5));

            let families = registry.gather();
            let expected = vec![(namespace.to_string(), service.to_string(), 1)];
            for family in [
                "zentinel_scoped_requests_total",
                "zentinel_scoped_request_duration_seconds",
            ] {
                assert_eq!(
                    samples(&families, family, route),
                    expected,
                    "{family}, route {route}"
                );
            }
        }
    }
}

#[cfg(test)]
mod correlation_header_tests {
    use super::{log_prefix, set_correlation_header};
    use pingora::http::RequestHeader;

    fn values(req: &RequestHeader) -> Vec<&str> {
        req.headers
            .get_all("x-correlation-id")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect()
    }

    #[test]
    fn unverified_values_are_cut_to_128_bytes_for_the_log() {
        assert_eq!(log_prefix("kid-1"), "kid-1");
        assert_eq!(log_prefix(&"a".repeat(500)).len(), 128);
        let wide = "é".repeat(100); // 200 bytes, two per character
        assert_eq!(log_prefix(&wide).len(), 128);
        assert!(log_prefix(&wide).chars().all(|c| c == 'é'));
    }

    #[test]
    fn the_trace_id_is_the_only_correlation_header() {
        let mut req = RequestHeader::build("GET", b"/index.html", None).unwrap();
        set_correlation_header(&mut req, "trace-1");
        assert_eq!(values(&req), ["trace-1"]);

        // Lines the client sent are replaced, not added to.
        let mut req = RequestHeader::build("GET", b"/index.html", None).unwrap();
        req.append_header("X-Correlation-Id", "client-a").unwrap();
        req.append_header("x-correlation-id", "client-b").unwrap();
        set_correlation_header(&mut req, "trace-2");
        assert_eq!(values(&req), ["trace-2"]);
    }
}

#[cfg(test)]
mod cache_status_tests {
    use super::{apply_cache_status, cache_status_member};
    use crate::proxy::context::CacheStatus;
    use pingora::http::ResponseHeader;

    #[test]
    fn members_describe_each_outcome() {
        assert_eq!(
            cache_status_member("edge", &CacheStatus::HitMemory),
            "edge; hit; detail=memory"
        );
        assert_eq!(
            cache_status_member("edge", &CacheStatus::HitDisk),
            "edge; hit; detail=disk"
        );
        assert_eq!(
            cache_status_member("edge", &CacheStatus::HitStale),
            "edge; fwd=stale"
        );
        assert_eq!(
            cache_status_member("edge", &CacheStatus::Miss),
            "edge; fwd=miss"
        );
        assert_eq!(
            cache_status_member("edge", &CacheStatus::Bypass("method")),
            "edge; fwd=bypass; detail=method"
        );
    }

    /// The regression: a response that already carries a `Cache-Status` from a
    /// cache nearer the origin must keep it. Zentinel used `insert_header`,
    /// which pingora documents as replacing every existing value under that
    /// name, so putting Zentinel in front of another cache erased the other
    /// cache's report — the tiered topology in zentinelproxy/zentinel#397 could
    /// not be observed at all.
    #[test]
    fn appending_preserves_an_upstream_caches_member() {
        let mut response = ResponseHeader::build(200, None).expect("response builds");
        // What a shield tier nearer the origin already reported.
        response
            .append_header("Cache-Status", "origin-shield; hit")
            .expect("shield member set");

        apply_cache_status(&mut response, "edge", &CacheStatus::Miss);

        let members: Vec<&str> = response
            .headers
            .get_all("Cache-Status")
            .iter()
            .map(|v| v.to_str().expect("ascii"))
            .collect();

        assert_eq!(
            members,
            vec!["origin-shield; hit", "edge; fwd=miss"],
            "both caches must appear, origin-closest first (RFC 9211 s.2)"
        );
    }

    /// Guard against a future edit reaching for `insert_header` again.
    #[test]
    fn inserting_would_destroy_the_chain() {
        let mut response = ResponseHeader::build(200, None).expect("response builds");
        response
            .append_header("Cache-Status", "origin-shield; hit")
            .expect("shield member set");
        response
            .insert_header("Cache-Status", "edge; fwd=miss")
            .expect("insert");

        assert_eq!(
            response.headers.get_all("Cache-Status").iter().count(),
            1,
            "insert_header replaces; this test documents why append is required"
        );
    }
}

#[cfg(test)]
mod target_outcome_tests {
    use super::{is_upstream_error, target_outcome, TargetOutcome};
    use pingora::{Error, ErrorType};

    #[test]
    fn only_an_error_from_the_upstream_side_is_the_upstreams() {
        let upstream = Error::new(ErrorType::ReadError).into_up();
        let downstream = Error::new(ErrorType::ReadError).into_down();
        let internal = Error::new(ErrorType::ReadError).into_in();
        let unset = Error::new(ErrorType::ReadError);
        assert!(is_upstream_error(&upstream));
        assert!(!is_upstream_error(&downstream));
        assert!(!is_upstream_error(&internal));
        assert!(!is_upstream_error(&unset));
    }

    #[test]
    fn a_status_below_500_is_a_success() {
        assert_eq!(target_outcome(None, 200, false), TargetOutcome::Success);
        assert_eq!(target_outcome(None, 404, false), TargetOutcome::Success);
        assert_eq!(target_outcome(None, 499, false), TargetOutcome::Success);
    }

    #[test]
    fn a_status_of_500_or_more_is_a_failure() {
        assert_eq!(target_outcome(None, 500, false), TargetOutcome::Failure);
        assert_eq!(target_outcome(None, 503, false), TargetOutcome::Failure);
    }

    #[test]
    fn a_websocket_upgrade_is_a_success_even_if_the_connection_later_errors() {
        // The 101 handshake is the health signal; the later close error is not.
        let upstream = Error::new(ErrorType::ReadError).into_up();
        assert_eq!(
            target_outcome(Some(&upstream), 101, false),
            TargetOutcome::Success
        );
        assert_eq!(target_outcome(None, 101, false), TargetOutcome::Success);
    }

    #[test]
    fn errors_of_the_upstream_are_failures_whatever_the_status() {
        for etype in [
            ErrorType::ConnectRefused,
            ErrorType::ConnectTimedout,
            ErrorType::ReadTimedout,
            ErrorType::WriteTimedout,
            ErrorType::ReadError,
            ErrorType::WriteError,
            ErrorType::ConnectionClosed,
        ] {
            let error = Error::new(etype.clone()).into_up();
            assert_eq!(
                target_outcome(Some(&error), 502, false),
                TargetOutcome::Failure,
                "{etype:?}"
            );
            // The response was under way when the upstream failed.
            assert_eq!(
                target_outcome(Some(&error), 200, false),
                TargetOutcome::Failure,
                "{etype:?} after the header"
            );
        }
    }

    #[test]
    fn errors_of_the_client_are_no_result_whatever_the_status() {
        for etype in [
            ErrorType::ConnectionClosed,
            ErrorType::ReadError,
            ErrorType::WriteError,
            ErrorType::HTTPStatus(413),
        ] {
            let error = Error::new(etype.clone()).into_down();
            for status in [0, 200, 413, 502] {
                assert_eq!(
                    target_outcome(Some(&error), status, false),
                    TargetOutcome::NoResult,
                    "{etype:?} with {status}"
                );
            }
        }
    }

    #[test]
    fn errors_raised_by_the_proxy_itself_are_no_result() {
        for error in [
            Error::new(ErrorType::HTTPStatus(503)),
            Error::new(ErrorType::InternalError).into_in(),
        ] {
            assert_eq!(
                target_outcome(Some(&error), 503, false),
                TargetOutcome::NoResult
            );
        }
    }

    #[test]
    fn a_refused_request_is_no_result_even_after_an_upstream_error() {
        let error = Error::new(ErrorType::ConnectionClosed).into_up();
        assert_eq!(
            target_outcome(Some(&error), 403, true),
            TargetOutcome::NoResult
        );
        assert_eq!(target_outcome(None, 403, true), TargetOutcome::NoResult);
        assert_eq!(target_outcome(None, 503, true), TargetOutcome::NoResult);
    }
}

#[cfg(test)]
mod replay_refusal_tests {
    use super::{
        attempts_used_up, upstream_did_not_process, ReplayCheck, ReplayRefusal, RetryOrigin,
    };
    use pingora::prelude::{ErrorType, RetryType};

    /// The check for a retry decided in `error_while_proxy`.
    fn refusal(
        method: &str,
        route_allows_non_idempotent: bool,
        retry_buffer_truncated: bool,
    ) -> Option<ReplayRefusal> {
        refusal_for(
            RetryOrigin::DecidedHere,
            method,
            route_allows_non_idempotent,
            retry_buffer_truncated,
        )
    }

    /// The check for an error that arrived already marked retryable.
    fn marked_refusal(
        method: &str,
        route_allows_non_idempotent: bool,
        retry_buffer_truncated: bool,
    ) -> Option<ReplayRefusal> {
        refusal_for(
            RetryOrigin::MarkedOnArrival,
            method,
            route_allows_non_idempotent,
            retry_buffer_truncated,
        )
    }

    fn refusal_for(
        origin: RetryOrigin,
        method: &str,
        route_allows_non_idempotent: bool,
        retry_buffer_truncated: bool,
    ) -> Option<ReplayRefusal> {
        ReplayCheck {
            origin,
            method,
            route_allows_non_idempotent,
            retry_buffer_truncated,
            attempts: 1,
            max_attempts: None,
        }
        .refusal()
    }

    fn refusal_after(attempts: u32, max_attempts: Option<u32>) -> Option<ReplayRefusal> {
        ReplayCheck {
            origin: RetryOrigin::DecidedHere,
            method: "GET",
            route_allows_non_idempotent: false,
            retry_buffer_truncated: false,
            attempts,
            max_attempts,
        }
        .refusal()
    }

    /// The check for an error that arrived already marked retryable, with the
    /// route's `max-attempts` set.
    fn marked_refusal_after(
        method: &str,
        retry_buffer_truncated: bool,
        attempts: u32,
        max_attempts: Option<u32>,
    ) -> Option<ReplayRefusal> {
        ReplayCheck {
            origin: RetryOrigin::MarkedOnArrival,
            method,
            route_allows_non_idempotent: false,
            retry_buffer_truncated,
            attempts,
            max_attempts,
        }
        .refusal()
    }

    const IDEMPOTENT: [&str; 6] = ["GET", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE"];

    #[test]
    fn an_idempotent_request_may_be_sent_again() {
        for method in IDEMPOTENT {
            assert_eq!(refusal(method, false, false), None, "{method}");
        }
    }

    #[test]
    fn a_request_that_is_not_idempotent_is_not_sent_again() {
        for method in ["POST", "PATCH", "CONNECT"] {
            assert_eq!(
                refusal(method, false, false),
                Some(ReplayRefusal::NonIdempotentMethod),
                "{method}"
            );
        }
    }

    #[test]
    fn an_extension_method_is_not_idempotent() {
        assert_eq!(
            refusal("PURGE", false, false),
            Some(ReplayRefusal::NonIdempotentMethod)
        );
    }

    /// QUERY is not in RFC 9110, although `http::Method::is_idempotent` says
    /// it is.
    #[test]
    fn query_is_not_idempotent() {
        let method = http::Method::from_bytes(b"QUERY").unwrap();
        assert_eq!(
            refusal(method.as_str(), false, false),
            Some(ReplayRefusal::NonIdempotentMethod)
        );
    }

    /// Method names are case-sensitive (RFC 9110 section 9.1).
    #[test]
    fn a_method_in_another_case_is_not_idempotent() {
        for method in ["get", "Get", "put", "delete"] {
            assert_eq!(
                refusal(method, false, false),
                Some(ReplayRefusal::NonIdempotentMethod),
                "{method}"
            );
        }
    }

    #[test]
    fn a_route_may_allow_a_request_that_is_not_idempotent_to_be_sent_again() {
        assert_eq!(refusal("POST", true, false), None);
    }

    #[test]
    fn a_request_whose_body_was_truncated_is_not_sent_again_whatever_its_method() {
        for method in IDEMPOTENT {
            assert_eq!(
                refusal(method, false, true),
                Some(ReplayRefusal::RetryBufferTruncated),
                "{method}"
            );
        }
        assert_eq!(
            refusal("POST", true, true),
            Some(ReplayRefusal::RetryBufferTruncated)
        );
    }

    /// An error Pingora's HTTP/2 client marked retryable (REFUSED_STREAM,
    /// GOAWAY with NO_ERROR): the upstream did not process the request, so
    /// the method does not matter.
    #[test]
    fn the_method_is_not_checked_for_an_error_marked_on_arrival() {
        for method in ["POST", "PATCH", "QUERY", "PURGE", "get"]
            .into_iter()
            .chain(IDEMPOTENT)
        {
            assert_eq!(marked_refusal(method, false, false), None, "{method}");
        }
    }

    /// Pingora's HTTP/2 client marks an `InvalidH2` error too, but it is the
    /// GOAWAY(PROTOCOL_ERROR) the `h2` library sends itself, which reaches
    /// every stream of the connection, the ones the upstream processed
    /// included. It is checked like a retry decided here.
    #[test]
    fn an_invalid_h2_error_is_checked_for_its_method_although_it_arrives_marked() {
        let origin = RetryOrigin::of(RetryType::Decided(true), &ErrorType::InvalidH2);
        assert_eq!(origin, RetryOrigin::DecidedHere);
        assert_eq!(
            refusal_for(origin, "POST", false, false),
            Some(ReplayRefusal::NonIdempotentMethod)
        );
        assert_eq!(refusal_for(origin, "POST", true, false), None);
        assert_eq!(refusal_for(origin, "GET", false, false), None);
        assert_eq!(
            refusal_for(origin, "GET", false, true),
            Some(ReplayRefusal::RetryBufferTruncated)
        );
    }

    #[test]
    fn the_origin_of_a_retry_follows_the_state_the_error_arrived_in() {
        for error_type in [
            ErrorType::H2Error,
            ErrorType::H2Downgrade,
            ErrorType::HTTPStatus(503),
        ] {
            assert_eq!(
                RetryOrigin::of(RetryType::Decided(true), &error_type),
                RetryOrigin::MarkedOnArrival,
                "{error_type:?}"
            );
        }
        assert_eq!(
            RetryOrigin::of(RetryType::ReusedOnly, &ErrorType::ConnectionClosed),
            RetryOrigin::DecidedHere
        );
    }

    /// The errors Pingora's HTTP/2 client marks for a stream the upstream
    /// refused or a GOAWAY that reached the stream are the ones the upstream
    /// did not process (RFC 9113 section 8.7).
    #[test]
    fn a_marked_h2_error_is_one_the_upstream_did_not_process() {
        let origin = RetryOrigin::of(RetryType::Decided(true), &ErrorType::H2Error);
        assert!(upstream_did_not_process(origin, &ErrorType::H2Error));
    }

    /// HTTP_1_1_REQUIRED is the upstream asking for HTTP/1.1, which section
    /// 8.7 does not cover; a status that `should_retry_response` approved is
    /// an answer; `InvalidH2` is decided here. All three are counted.
    #[test]
    fn the_other_marked_errors_are_not_ones_the_upstream_did_not_process() {
        for error_type in [
            ErrorType::H2Downgrade,
            ErrorType::HTTPStatus(503),
            ErrorType::InvalidH2,
        ] {
            let origin = RetryOrigin::of(RetryType::Decided(true), &error_type);
            assert!(
                !upstream_did_not_process(origin, &error_type),
                "{error_type:?}"
            );
        }
    }

    /// An `H2Error` that reaches the hook unmarked, such as an I/O error on a
    /// reused connection, is decided here: the upstream may have processed the
    /// request.
    #[test]
    fn an_unmarked_h2_error_is_not_one_the_upstream_did_not_process() {
        for arrived in [RetryType::ReusedOnly, RetryType::Decided(false)] {
            let origin = RetryOrigin::of(arrived, &ErrorType::H2Error);
            assert_eq!(origin, RetryOrigin::DecidedHere);
            assert!(!upstream_did_not_process(origin, &ErrorType::H2Error));
        }
    }

    #[test]
    fn a_truncated_body_is_not_sent_again_even_when_marked_on_arrival() {
        for method in ["POST", "PATCH"].into_iter().chain(IDEMPOTENT) {
            assert_eq!(
                marked_refusal(method, false, true),
                Some(ReplayRefusal::RetryBufferTruncated),
                "{method}"
            );
        }
        assert_eq!(
            marked_refusal("POST", true, true),
            Some(ReplayRefusal::RetryBufferTruncated)
        );
    }

    #[test]
    fn the_method_is_named_first_when_both_apply() {
        assert_eq!(
            refusal("POST", false, true),
            Some(ReplayRefusal::NonIdempotentMethod)
        );
    }

    #[test]
    fn a_request_is_sent_again_while_the_route_has_attempts_left() {
        assert_eq!(refusal_after(1, Some(3)), None);
        assert_eq!(refusal_after(2, Some(3)), None);
    }

    /// `max-attempts` counts the first try, so with 3 the third attempt is
    /// the last.
    #[test]
    fn a_request_is_not_sent_again_once_it_made_the_routes_max_attempts() {
        assert_eq!(refusal_after(3, Some(3)), Some(ReplayRefusal::MaxAttempts));
        assert_eq!(refusal_after(1, Some(1)), Some(ReplayRefusal::MaxAttempts));
    }

    #[test]
    fn a_route_without_a_retry_policy_sets_no_attempt_limit() {
        assert_eq!(refusal_after(16, None), None);
        assert!(!attempts_used_up(u32::MAX, None));
    }

    #[test]
    fn the_method_and_the_body_are_named_before_the_attempts() {
        let check = |method, retry_buffer_truncated| ReplayCheck {
            origin: RetryOrigin::DecidedHere,
            method,
            route_allows_non_idempotent: false,
            retry_buffer_truncated,
            attempts: 3,
            max_attempts: Some(3),
        };
        assert_eq!(
            check("POST", false).refusal(),
            Some(ReplayRefusal::NonIdempotentMethod)
        );
        assert_eq!(
            check("GET", true).refusal(),
            Some(ReplayRefusal::RetryBufferTruncated)
        );
        assert_eq!(
            check("GET", false).refusal(),
            Some(ReplayRefusal::MaxAttempts)
        );
    }

    /// An error Pingora's HTTP/2 client marked retryable is not looked at for
    /// its method, but it is one more attempt: the route's `max-attempts`
    /// stops it like any other retry.
    #[test]
    fn an_error_marked_on_arrival_is_sent_again_while_the_route_has_attempts_left() {
        for method in ["POST", "PATCH", "GET"] {
            assert_eq!(
                marked_refusal_after(method, false, 1, Some(3)),
                None,
                "{method}"
            );
            assert_eq!(
                marked_refusal_after(method, false, 2, Some(3)),
                None,
                "{method}"
            );
            assert_eq!(
                marked_refusal_after(method, false, 16, None),
                None,
                "{method}"
            );
        }
    }

    #[test]
    fn an_error_marked_on_arrival_is_not_sent_again_once_the_route_max_attempts_is_made() {
        for method in ["POST", "PATCH", "GET"] {
            assert_eq!(
                marked_refusal_after(method, false, 3, Some(3)),
                Some(ReplayRefusal::MaxAttempts),
                "{method}"
            );
            assert_eq!(
                marked_refusal_after(method, false, 1, Some(1)),
                Some(ReplayRefusal::MaxAttempts),
                "{method}"
            );
        }
    }

    #[test]
    fn the_body_is_named_before_the_attempts_for_an_error_marked_on_arrival() {
        assert_eq!(
            marked_refusal_after("POST", true, 3, Some(3)),
            Some(ReplayRefusal::RetryBufferTruncated)
        );
    }

    #[test]
    fn the_reasons_are_fixed_values() {
        assert_eq!(
            ReplayRefusal::NonIdempotentMethod.as_str(),
            "non_idempotent_method"
        );
        assert_eq!(
            ReplayRefusal::RetryBufferTruncated.as_str(),
            "retry_buffer_truncated"
        );
        assert_eq!(ReplayRefusal::MaxAttempts.as_str(), "max_attempts");
    }
}

#[cfg(test)]
mod proxy_error_body_tests {
    use super::proxy_error_body;

    fn error_field(status: u16) -> String {
        let body: serde_json::Value =
            serde_json::from_str(&proxy_error_body(status, "abc")).unwrap();
        assert_eq!(body["trace_id"], "abc");
        body["error"].as_str().unwrap().to_string()
    }

    #[test]
    fn the_reason_is_the_status_canonical_one() {
        assert_eq!(error_field(404), "404 Not Found");
        assert_eq!(error_field(413), "413 Payload Too Large");
        assert_eq!(error_field(403), "403 Forbidden");
        assert_eq!(error_field(429), "429 Too Many Requests");
        assert_eq!(error_field(500), "500 Internal Server Error");
        assert_eq!(error_field(502), "502 Bad Gateway");
        assert_eq!(error_field(503), "503 Service Unavailable");
    }

    #[test]
    fn a_status_without_a_canonical_reason_is_not_called_a_server_error() {
        assert_eq!(error_field(599), "599 Error");
    }
}

#[cfg(test)]
mod selection_error_type_tests {
    use super::*;
    use zentinel_common::errors::ZentinelError;

    #[test]
    fn no_selectable_target_is_503() {
        let error = ZentinelError::NoHealthyUpstream;
        assert_eq!(
            selection_error_type(Some(&error), ErrorType::InternalError),
            ErrorType::HTTPStatus(503)
        );
        assert_eq!(
            selection_error_type(Some(&error), ErrorType::HTTPStatus(502)),
            ErrorType::HTTPStatus(503)
        );
    }

    #[test]
    fn any_other_selection_failure_keeps_its_status() {
        let error = ZentinelError::upstream("u", "Failed to select upstream after max attempts");
        assert_eq!(
            selection_error_type(Some(&error), ErrorType::InternalError),
            ErrorType::InternalError
        );
        assert_eq!(
            selection_error_type(Some(&error), ErrorType::HTTPStatus(502)),
            ErrorType::HTTPStatus(502)
        );
        assert_eq!(
            selection_error_type(None, ErrorType::InternalError),
            ErrorType::InternalError
        );
    }
}

#[cfg(test)]
mod selection_context_tests {
    use super::*;

    /// The main proxy path passed no context to peer selection, so
    /// client-keyed balancers had nothing to key on.
    #[test]
    fn carries_client_ip_and_joined_headers() {
        let mut req = pingora::http::RequestHeader::build("GET", b"/x", None).unwrap();
        req.append_header("Cookie", "a=1").unwrap();
        req.append_header("Cookie", "zentinel_sticky=0.sig")
            .unwrap();
        req.append_header("X-Tenant", "t1").unwrap();
        let mut ctx = RequestContext::new();
        ctx.client_ip = "198.51.100.7".to_string();
        ctx.path = "/x".to_string();
        ctx.method = "GET".to_string();

        let sel = selection_context(&req, &ctx);
        assert_eq!(sel.client_ip, Some("198.51.100.7:0".parse().unwrap()));
        assert_eq!(
            sel.headers.get("cookie").map(String::as_str),
            Some("a=1; zentinel_sticky=0.sig")
        );
        assert_eq!(sel.headers.get("x-tenant").map(String::as_str), Some("t1"));
        assert_eq!(sel.path, "/x");
    }
}

#[cfg(test)]
mod media_type_essence_tests {
    use super::media_type_essence;

    #[test]
    fn readable_values_are_read_as_before() {
        for (value, essence) in [
            ("application/json", "application/json"),
            ("Application/JSON; charset=utf-8", "application/json"),
            (" text/event-stream ;x=y", "text/event-stream"),
            ("", ""),
        ] {
            let before = value.split(';').next().unwrap().trim().to_ascii_lowercase();
            assert_eq!(before, essence);
            assert_eq!(media_type_essence(value.as_bytes()), essence, "{value:?}");
        }
    }

    #[test]
    fn a_non_ascii_parameter_does_not_hide_the_media_type() {
        assert_eq!(
            media_type_essence(b"application/json; x=\xff"),
            "application/json"
        );
        assert_eq!(
            media_type_essence(b"TEXT/EVENT-STREAM;charset=caf\xc3\xa9"),
            "text/event-stream"
        );
    }
}

#[cfg(test)]
mod purged_entry_tests {
    use super::purged_entry_freshness;
    use pingora_cache::ForcedFreshness;

    #[test]
    fn a_client_request_treats_a_purged_entry_as_absent() {
        assert_eq!(purged_entry_freshness(false), ForcedFreshness::ForceMiss);
    }

    #[test]
    fn a_background_refresh_revalidates_a_purged_entry() {
        assert_eq!(purged_entry_freshness(true), ForcedFreshness::ForceExpired);
    }
}
