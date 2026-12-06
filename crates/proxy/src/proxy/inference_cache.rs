//! The exact-match response cache of inference routes in the request and
//! response phases (#941). The store, the key and the rules are in
//! [`crate::inference::response_cache`].
//!
//! On a route with a `response-cache` the request phase runs, in order:
//! the virtual key, reading the body, the key's model allowlist, the prompt
//! and PII guardrails, then [`ZentinelProxy::look_up_inference_cache`], then
//! (on a miss or bypass only) the token limits and budget. A hit is answered
//! by [`ZentinelProxy::serve_inference_cache_hit`] once the route's agents
//! have decided on the request, so it skips no check that would refuse the
//! same body; it contacts no upstream and is counted against no token limit,
//! budget or cost.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use pingora::http::ResponseHeader;
use pingora::prelude::*;
use pingora::proxy::Session;
use tracing::{debug, trace};

use crate::inference::get_inference_metrics;
use crate::inference::response_cache::{
    accepts_encoding, cache_key, credential_digest, request_cacheability, response_storability,
    CacheKeyParts, CacheOutcome, CacheTenant, CachedResponse, InferenceCacheRequest, PendingStore,
    CACHE_STATUS_HEADER,
};

use super::context::RequestContext;
use super::model_routing;
use super::ZentinelProxy;

/// The route's `response-cache`, on an inference route that has one.
pub(super) fn route_response_cache(
    ctx: &RequestContext,
) -> Option<&zentinel_config::InferenceResponseCacheConfig> {
    let route = ctx.route_config.as_deref()?;
    if route.service_type != zentinel_config::ServiceType::Inference {
        return None;
    }
    route.inference.as_ref()?.response_cache.as_ref()
}

fn route_label(ctx: &RequestContext) -> &str {
    ctx.route_id.as_deref().unwrap_or("unknown")
}

fn record_not_stored(ctx: &RequestContext, reason: &str) {
    trace!(
        correlation_id = %ctx.trace_id,
        route_id = route_label(ctx),
        reason,
        "Inference response not stored in the cache"
    );
    if let Some(metrics) = get_inference_metrics() {
        metrics.record_cache_not_stored(route_label(ctx), reason);
    }
}

impl ZentinelProxy {
    /// Look the request up in the inference response cache, on a route with
    /// a `response-cache`. Runs after the guardrails and before the token
    /// limits, on the body `read_inference_request_body` read.
    ///
    /// Records the outcome in `ctx.inference_cache`: a hit keeps the stored
    /// response to answer with once the route's agents have decided, a miss
    /// where its response is to be stored, and a request that cannot be
    /// cached is a bypass. A stored response with a `Content-Encoding` the
    /// client's `Accept-Encoding` does not allow is a miss.
    ///
    /// Returns whether it is a hit: the token limits and budget are then
    /// not checked, since nothing is sent to the provider.
    pub(super) fn look_up_inference_cache(
        &self,
        session: &Session,
        ctx: &mut RequestContext,
    ) -> bool {
        let Some(cache) = route_response_cache(ctx).cloned() else {
            return false;
        };
        let Some(provider) = ctx
            .route_config
            .as_ref()
            .and_then(|r| r.inference.as_ref())
            .map(|i| i.provider)
        else {
            return false;
        };
        let req = session.req_header();
        let body = ctx.validated_request_body.clone().unwrap_or_default();
        // Without a virtual key, the tenant is the client address and the
        // credential it presented; a request presenting none is not cached.
        let credential = match ctx.inference_virtual_key {
            Some(_) => Ok(None),
            None => credential_digest(&req.headers)
                .map(Some)
                .ok_or("no_credential"),
        };
        let checked = credential.and_then(|credential| {
            request_cacheability(&req.method, &req.headers, &body, cache.cache_sampled)
                .map(|value| (value, credential))
        });
        let (value, credential) = match checked {
            Ok(checked) => checked,
            Err(reason) => {
                trace!(
                    correlation_id = %ctx.trace_id,
                    route_id = route_label(ctx),
                    reason,
                    "Inference request bypasses the response cache"
                );
                ctx.inference_cache = Some(InferenceCacheRequest {
                    outcome: CacheOutcome::Bypass,
                    hit: None,
                    pending: None,
                });
                return false;
            }
        };

        // The model as requested, before any model mapping: a model header
        // first, as model routing reads it, else the body's `model`.
        let model = model_routing::extract_model_from_headers(&req.headers).or_else(|| {
            value
                .get("model")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        });
        let client_key = self.rate_limit_manager.client_key(&ctx.client_ip);
        let tenant = match (ctx.inference_virtual_key.as_ref(), credential) {
            (Some(key), _) => CacheTenant::Key(key.name()),
            (None, Some(credential)) => CacheTenant::Client {
                address: &client_key,
                credential,
            },
            // Not reached: a request without a key or a credential
            // bypassed above.
            (None, None) => return false,
        };
        let path = match req.uri.query() {
            Some(query) => format!("{}?{}", req.uri.path(), query),
            None => req.uri.path().to_string(),
        };
        let route_id = route_label(ctx).to_string();
        let key = cache_key(&CacheKeyParts {
            route: &route_id,
            provider,
            path: &path,
            model: model.as_deref(),
            tenant,
            headers: &req.headers,
            body: &value,
        });
        let generation = ctx.inference_cache_generation;
        let hit = self
            .inference_cache
            .get(&key, generation, Instant::now())
            .filter(|entry| match entry.headers.content_encoding.as_deref() {
                Some(coding) => accepts_encoding(&req.headers, coding),
                None => true,
            });

        let metrics = get_inference_metrics();
        if let Some(hit) = hit {
            debug!(
                correlation_id = %ctx.trace_id,
                route_id = %route_id,
                body_bytes = hit.body.len(),
                "Inference response cache hit"
            );
            ctx.inference_cache = Some(InferenceCacheRequest {
                outcome: CacheOutcome::Hit,
                hit: Some(hit),
                pending: None,
            });
            return true;
        }
        trace!(
            correlation_id = %ctx.trace_id,
            route_id = %route_id,
            "Inference response cache miss"
        );
        if let Some(metrics) = metrics {
            metrics.record_cache_miss(&route_id);
        }
        ctx.inference_cache = Some(InferenceCacheRequest {
            outcome: CacheOutcome::Miss,
            hit: None,
            pending: Some(PendingStore {
                key,
                generation,
                ttl: Duration::from_secs(cache.ttl_seconds),
                max_entry_bytes: cache.max_entry_bytes,
                headers: None,
                body: Vec::new(),
            }),
        });
        false
    }

    /// Answer a cache hit, once every check of the request phase has passed.
    ///
    /// The stored body is sent with its `content-type` and
    /// `content-encoding`, `x-zentinel-cache: hit`, the correlation id, and
    /// the route's response-header policy, response filters and the
    /// response-header changes agents asked for, as on a response written by
    /// the proxy itself. No upstream is contacted and no provider credential
    /// is set.
    ///
    /// Returns `Ok(true)` when the response has been written.
    pub(super) async fn serve_inference_cache_hit(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
    ) -> Result<bool, Box<Error>> {
        let Some(hit) = ctx
            .inference_cache
            .as_mut()
            .and_then(|cache| cache.hit.take())
        else {
            return Ok(false);
        };
        let header = self.cache_hit_header(ctx, &hit)?;
        let body: Bytes = hit.body.clone();
        ctx.response_bytes = body.len() as u64;
        session
            .write_response_header(Box::new(header), false)
            .await?;
        session.write_response_body(Some(body), true).await?;

        if let Some(metrics) = get_inference_metrics() {
            metrics.record_cache_hit(route_label(ctx));
        }
        let duration = ctx.elapsed();
        self.metrics
            .record_request(route_label(ctx), &ctx.method, 200, duration);
        super::http_trait::record_scoped_request(&self.scoped_metrics, ctx, 200, duration);
        Ok(true)
    }

    fn cache_hit_header(
        &self,
        ctx: &mut RequestContext,
        hit: &Arc<CachedResponse>,
    ) -> Result<ResponseHeader, Box<Error>> {
        let mut header = ResponseHeader::build(200, None)?;
        if let Some(content_type) = hit.headers.content_type.as_deref() {
            header.insert_header(http::header::CONTENT_TYPE, content_type)?;
        }
        if let Some(coding) = hit.headers.content_encoding.as_deref() {
            header.insert_header(http::header::CONTENT_ENCODING, coding)?;
        }
        header.insert_header(http::header::CONTENT_LENGTH, hit.body.len().to_string())?;
        header.insert_header("X-Correlation-Id", &ctx.trace_id)?;
        header.insert_header(CACHE_STATUS_HEADER, CacheOutcome::Hit.as_str())?;
        // As on a response the proxy writes itself (`write_http_response`):
        // the route's response-header policy and response filters, then the
        // response-header changes agents asked for on the request.
        if let Some(route_config) = ctx.route_config.clone() {
            super::filters::apply_response_header_policy(
                &mut header,
                &route_config.policies.response_headers,
            );
        }
        if let Some(config) = ctx.config.clone() {
            super::filters::apply_response_filters(&mut header, ctx, &config);
        }
        if !ctx.agent_response_headers.is_empty() {
            let ops = std::mem::take(&mut ctx.agent_response_headers);
            super::handlers::apply_agent_response_header_ops(&mut header, &ops);
        }
        Ok(header)
    }

    /// Mark the response of a request on a route with a `response-cache`
    /// (`x-zentinel-cache: miss` or `bypass`) and, on a miss, decide whether
    /// it can be stored, from its status and headers as the client will
    /// receive them. Called at the end of `response_filter`, after the
    /// agents and error pages had their say.
    pub(super) fn prepare_inference_cache_store(
        &self,
        response: &mut ResponseHeader,
        ctx: &mut RequestContext,
    ) {
        // A response from a fallback upstream answers another upstream (and
        // maybe another model) than the request's key names.
        let from_fallback = ctx.fallback_attempt > 0
            || ctx.original_upstream.is_some()
            || ctx.model_mapping_applied.is_some();
        let Some(cache) = ctx.inference_cache.as_mut() else {
            return;
        };
        response
            .insert_header(CACHE_STATUS_HEADER, cache.outcome.as_str())
            .ok();
        let Some(pending) = cache.pending.as_mut() else {
            return;
        };
        if from_fallback {
            cache.pending = None;
            record_not_stored(ctx, "fallback");
            return;
        }
        match response_storability(
            response.status.as_u16(),
            &response.headers,
            pending.max_entry_bytes,
        ) {
            Ok(headers) => pending.headers = Some(headers),
            Err(reason) => {
                cache.pending = None;
                record_not_stored(ctx, reason);
            }
        }
    }

    /// Collect the body of a response that may be stored, chunk by chunk as
    /// it is sent to the client (after the response agents), and store it
    /// once it is complete. A body longer than the route's
    /// `max-entry-bytes` is passed on and not stored.
    pub(super) fn collect_inference_cache_body(
        &self,
        body: Option<&Bytes>,
        end_of_stream: bool,
        ctx: &mut RequestContext,
    ) {
        let Some(pending) = ctx
            .inference_cache
            .as_mut()
            .and_then(|cache| cache.pending.as_mut())
            .filter(|pending| pending.headers.is_some())
        else {
            return;
        };
        if let Some(chunk) = body {
            if pending.body.len() + chunk.len() > pending.max_entry_bytes {
                if let Some(cache) = ctx.inference_cache.as_mut() {
                    cache.pending = None;
                }
                record_not_stored(ctx, "too_large");
                return;
            }
            pending.body.extend_from_slice(chunk);
        }
        if !end_of_stream {
            return;
        }
        let Some(pending) = ctx
            .inference_cache
            .as_mut()
            .and_then(|cache| cache.pending.take())
        else {
            return;
        };
        let headers = pending.headers.unwrap_or_default();
        // A body that is not coded is JSON (its content type says so): one
        // that does not parse was cut short, and is not stored.
        if headers.content_encoding.is_none()
            && serde_json::from_slice::<serde::de::IgnoredAny>(&pending.body).is_err()
        {
            record_not_stored(ctx, "incomplete");
            return;
        }
        let mut body = pending.body;
        // Only what the body takes is held, not the buffer's spare room.
        body.shrink_to_fit();
        let response = CachedResponse {
            body: Bytes::from(body),
            headers,
        };
        let body_bytes = response.body.len();
        match self.inference_cache.insert(
            pending.key,
            pending.generation,
            response,
            pending.ttl,
            Instant::now(),
        ) {
            Ok(evicted) => {
                debug!(
                    correlation_id = %ctx.trace_id,
                    route_id = route_label(ctx),
                    body_bytes,
                    evicted,
                    "Inference response stored in the cache"
                );
                if let Some(metrics) = get_inference_metrics() {
                    metrics.record_cache_store(route_label(ctx));
                }
            }
            Err(not_stored) => record_not_stored(ctx, not_stored.reason()),
        }
    }

    /// In `logging`: a miss whose response was not stored, because it was
    /// not completed (an upstream or agent error, or a refusal written in
    /// place of the upstream's response), is counted as not stored.
    pub(super) fn finish_inference_cache(&self, status: u16, ctx: &mut RequestContext) {
        let Some(pending) = ctx
            .inference_cache
            .as_mut()
            .and_then(|cache| cache.pending.take())
        else {
            return;
        };
        let reason = if pending.headers.is_none() && status != 200 {
            "status"
        } else {
            "incomplete"
        };
        record_not_stored(ctx, reason);
    }
}
