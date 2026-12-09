//! Built-in handlers for Zentinel proxy
//!
//! These handlers provide default responses for common endpoints like
//! status pages, health checks, and metrics. They are used when routes
//! are configured with `service-type: builtin`.

use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::Full;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{debug, info, trace, warn};

use zentinel_config::{BuiltinHandler, Config};

use crate::cache::{
    CacheManager, HttpCacheStats, PurgeCoverage, MAX_GLOB_REGEX_BYTES, MAX_PURGE_HOST_BYTES,
    MAX_PURGE_URL_BYTES,
};

/// Application state for builtin handlers
pub struct BuiltinHandlerState {
    /// Application start time
    start_time: Instant,
    /// Application version
    version: String,
    /// Instance ID
    instance_id: String,
}

impl BuiltinHandlerState {
    /// Create new handler state
    pub fn new(version: String, instance_id: String) -> Self {
        Self {
            start_time: Instant::now(),
            version,
            instance_id,
        }
    }

    /// Get uptime as a Duration
    pub fn uptime(&self) -> Duration {
        self.start_time.elapsed()
    }

    /// Format uptime as human-readable string
    pub fn uptime_string(&self) -> String {
        let uptime = self.uptime();
        let secs = uptime.as_secs();
        let days = secs / 86400;
        let hours = (secs % 86400) / 3600;
        let mins = (secs % 3600) / 60;
        let secs = secs % 60;

        if days > 0 {
            format!("{}d {}h {}m {}s", days, hours, mins, secs)
        } else if hours > 0 {
            format!("{}h {}m {}s", hours, mins, secs)
        } else if mins > 0 {
            format!("{}m {}s", mins, secs)
        } else {
            format!("{}s", secs)
        }
    }
}

/// Status response payload
#[derive(Debug, Serialize)]
pub struct StatusResponse {
    /// Service status
    pub status: &'static str,
    /// Service version
    pub version: String,
    /// Service uptime
    pub uptime: String,
    /// Uptime in seconds
    pub uptime_secs: u64,
    /// Instance identifier
    pub instance_id: String,
    /// Timestamp
    pub timestamp: String,
}

/// Health check response
#[derive(Debug, Serialize)]
pub struct HealthResponse {
    /// Health status
    pub status: &'static str,
    /// Timestamp
    pub timestamp: String,
}

/// Upstream health snapshot for the upstreams handler
#[derive(Debug, Clone, Default)]
pub struct UpstreamHealthSnapshot {
    /// Health status per upstream, keyed by upstream ID
    pub upstreams: HashMap<String, UpstreamStatus>,
}

/// Status of a single upstream
#[derive(Debug, Clone, Serialize)]
pub struct UpstreamStatus {
    /// Upstream ID
    pub id: String,
    /// Load balancing algorithm
    pub load_balancing: String,
    /// Target statuses
    pub targets: Vec<TargetStatus>,
}

/// Status of a single target within an upstream
#[derive(Debug, Clone, Serialize)]
pub struct TargetStatus {
    /// Target address
    pub address: String,
    /// Weight
    pub weight: u32,
    /// Health status
    pub status: TargetHealthStatus,
    /// Failure rate (0.0 - 1.0)
    pub failure_rate: Option<f64>,
    /// Last error message if unhealthy
    pub last_error: Option<String>,
}

/// Health status of a target
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TargetHealthStatus {
    /// Target is healthy
    Healthy,
    /// Target is unhealthy
    Unhealthy,
    /// Health status unknown (no checks yet)
    Unknown,
}

/// Cache purge request details
#[derive(Debug, Clone)]
pub struct CachePurgeRequest {
    /// The entries the purge can reach: those of the scope of the purge
    /// route, for the host of the request or, with `X-Purge-All-Hosts: true`,
    /// for every host
    pub coverage: PurgeCoverage,
    /// The URL to purge: a path and an optional query (`/p`, `/p?x=1`), or,
    /// for a wildcard purge, a glob matched against the path and the path
    /// with its query
    pub pattern: String,
    /// Whether `pattern` is a glob (`X-Purge-Wildcard: true`), purging every
    /// entry it matches
    pub wildcard: bool,
}

/// Execute a builtin handler
pub fn execute_handler(
    handler: BuiltinHandler,
    state: &BuiltinHandlerState,
    request_id: &str,
    config: Option<Arc<Config>>,
    upstreams: Option<UpstreamHealthSnapshot>,
    cache_stats: Option<Arc<HttpCacheStats>>,
    cache_purge: Option<CachePurgeRequest>,
    cache_manager: Option<&Arc<CacheManager>>,
) -> Response<Full<Bytes>> {
    trace!(
        handler = ?handler,
        request_id = %request_id,
        "Executing builtin handler"
    );

    let response = match handler {
        BuiltinHandler::Status => status_handler(state, request_id),
        BuiltinHandler::Health => health_handler(request_id),
        BuiltinHandler::Metrics => metrics_handler(request_id, cache_stats.as_ref()),
        BuiltinHandler::NotFound => not_found_handler(request_id),
        BuiltinHandler::Config => config_handler(config, request_id),
        BuiltinHandler::Upstreams => upstreams_handler(upstreams, request_id),
        BuiltinHandler::CachePurge => cache_purge_handler(cache_purge, cache_manager, request_id),
        BuiltinHandler::CacheStats => cache_stats_handler(cache_stats, request_id),
    };

    debug!(
        handler = ?handler,
        request_id = %request_id,
        status = response.status().as_u16(),
        "Builtin handler completed"
    );

    response
}

/// JSON status page handler
fn status_handler(state: &BuiltinHandlerState, request_id: &str) -> Response<Full<Bytes>> {
    trace!(
        request_id = %request_id,
        uptime_secs = state.uptime().as_secs(),
        "Generating status response"
    );

    let response = StatusResponse {
        status: "ok",
        version: state.version.clone(),
        uptime: state.uptime_string(),
        uptime_secs: state.uptime().as_secs(),
        instance_id: state.instance_id.clone(),
        timestamp: chrono::Utc::now().to_rfc3339(),
    };

    let body =
        serde_json::to_vec_pretty(&response).unwrap_or_else(|_| b"{\"status\":\"ok\"}".to_vec());

    Response::builder()
        .status(StatusCode::OK)
        .header("Content-Type", "application/json; charset=utf-8")
        .header("X-Request-Id", request_id)
        .header("Cache-Control", "no-cache, no-store, must-revalidate")
        .body(Full::new(Bytes::from(body)))
        .expect("static response builder with valid headers cannot fail")
}

/// Health check handler
fn health_handler(request_id: &str) -> Response<Full<Bytes>> {
    let response = HealthResponse {
        status: "healthy",
        timestamp: chrono::Utc::now().to_rfc3339(),
    };

    let body =
        serde_json::to_vec(&response).unwrap_or_else(|_| b"{\"status\":\"healthy\"}".to_vec());

    Response::builder()
        .status(StatusCode::OK)
        .header("Content-Type", "application/json; charset=utf-8")
        .header("X-Request-Id", request_id)
        .header("Cache-Control", "no-cache, no-store, must-revalidate")
        .body(Full::new(Bytes::from(body)))
        .expect("static response builder with valid headers cannot fail")
}

/// Content type for the Prometheus text exposition format.
pub(crate) const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Render the Prometheus exposition body.
///
/// Shared by the builtin `/metrics` route handler and the standalone metrics
/// server (see [`crate::metrics_server`]) so both expose identical output.
///
/// # Errors
///
/// Returns an error if the Prometheus encoder fails to serialize the gathered
/// metric families (in practice this does not happen for the text encoder).
pub(crate) fn render_prometheus_metrics(
    cache_stats: Option<&Arc<HttpCacheStats>>,
) -> Result<Vec<u8>, prometheus::Error> {
    use prometheus::{Encoder, TextEncoder};

    let encoder = TextEncoder::new();
    let metric_families = prometheus::gather();

    let mut buffer = Vec::new();
    encoder.encode(&metric_families, &mut buffer)?;

    // Add zentinel_up and build_info metrics
    let extra_metrics = format!(
        "# HELP zentinel_up Zentinel proxy is up and running\n\
         # TYPE zentinel_up gauge\n\
         zentinel_up 1\n\
         # HELP zentinel_build_info Build information\n\
         # TYPE zentinel_build_info gauge\n\
         zentinel_build_info{{version=\"{}\"}} 1\n",
        env!("CARGO_PKG_VERSION")
    );
    buffer.extend_from_slice(extra_metrics.as_bytes());

    // Add HTTP cache metrics if available
    if let Some(stats) = cache_stats {
        let cache_metrics = format!(
            "# HELP zentinel_cache_hits_total Total number of cache hits\n\
             # TYPE zentinel_cache_hits_total counter\n\
             zentinel_cache_hits_total {}\n\
             # HELP zentinel_cache_misses_total Total number of cache misses\n\
             # TYPE zentinel_cache_misses_total counter\n\
             zentinel_cache_misses_total {}\n\
             # HELP zentinel_cache_stores_total Total number of cache stores\n\
             # TYPE zentinel_cache_stores_total counter\n\
             zentinel_cache_stores_total {}\n\
             # HELP zentinel_cache_hit_ratio Cache hit ratio (0.0 to 1.0)\n\
             # TYPE zentinel_cache_hit_ratio gauge\n\
             zentinel_cache_hit_ratio {:.4}\n\
             # HELP zentinel_cache_memory_hits_total Cache hits from memory tier\n\
             # TYPE zentinel_cache_memory_hits_total counter\n\
             zentinel_cache_memory_hits_total {}\n\
             # HELP zentinel_cache_disk_hits_total Cache hits from disk tier\n\
             # TYPE zentinel_cache_disk_hits_total counter\n\
             zentinel_cache_disk_hits_total {}\n",
            stats.hits(),
            stats.misses(),
            stats.stores(),
            stats.hit_ratio(),
            stats.memory_hits(),
            stats.disk_hits()
        );
        buffer.extend_from_slice(cache_metrics.as_bytes());
    }

    Ok(buffer)
}

/// Prometheus metrics handler
fn metrics_handler(
    request_id: &str,
    cache_stats: Option<&Arc<HttpCacheStats>>,
) -> Response<Full<Bytes>> {
    match render_prometheus_metrics(cache_stats) {
        Ok(buffer) => Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", PROMETHEUS_CONTENT_TYPE)
            .header("X-Request-Id", request_id)
            .body(Full::new(Bytes::from(buffer)))
            .expect("static response builder with valid headers cannot fail"),
        Err(e) => {
            tracing::error!(error = %e, "Failed to encode Prometheus metrics");
            let error_body = format!("# ERROR: Failed to encode metrics: {}\n", e);
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .header("Content-Type", "text/plain; charset=utf-8")
                .header("X-Request-Id", request_id)
                .body(Full::new(Bytes::from(error_body)))
                .expect("static response builder with valid headers cannot fail")
        }
    }
}

/// 404 Not Found handler
fn not_found_handler(request_id: &str) -> Response<Full<Bytes>> {
    let body = serde_json::json!({
        "error": "Not Found",
        "status": 404,
        "message": "The requested resource could not be found.",
        "request_id": request_id,
        "timestamp": chrono::Utc::now().to_rfc3339(),
    });

    let body_bytes = serde_json::to_vec_pretty(&body)
        .unwrap_or_else(|_| b"{\"error\":\"Not Found\",\"status\":404}".to_vec());

    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header("Content-Type", "application/json; charset=utf-8")
        .header("X-Request-Id", request_id)
        .body(Full::new(Bytes::from(body_bytes)))
        .expect("static response builder with valid headers cannot fail")
}

/// Configuration dump handler
///
/// Returns the current running configuration as JSON. Sensitive fields like
/// TLS private keys are redacted for security.
fn config_handler(config: Option<Arc<Config>>, request_id: &str) -> Response<Full<Bytes>> {
    let body = match &config {
        Some(cfg) => {
            // Build a response with configuration details
            // The Config struct derives Serialize, so we can serialize directly
            // Note: sensitive fields should be redacted in production
            let response = serde_json::json!({
                "timestamp": chrono::Utc::now().to_rfc3339(),
                "request_id": request_id,
                "config": {
                    "server": &cfg.server,
                    "listeners": cfg.listeners.iter().map(|l| {
                        serde_json::json!({
                            "id": l.id,
                            "address": l.address,
                            "protocol": l.protocol,
                            "default_route": l.default_route,
                            "request_timeout_secs": l.request_timeout_secs,
                            "keepalive_timeout_secs": l.keepalive_timeout_secs,
                            // TLS config is redacted - only show if enabled
                            "tls_enabled": l.tls.is_some(),
                        })
                    }).collect::<Vec<_>>(),
                    "routes": cfg.routes.iter().map(|r| {
                        serde_json::json!({
                            "id": r.id,
                            "priority": r.priority,
                            "matches": r.matches,
                            "upstream": r.upstream,
                            "service_type": r.service_type,
                            "builtin_handler": r.builtin_handler,
                            "filters": r.filters,
                            "waf_enabled": r.waf_enabled,
                        })
                    }).collect::<Vec<_>>(),
                    "upstreams": cfg.upstreams.iter().map(|(id, u)| {
                        serde_json::json!({
                            "id": id,
                            "targets": u.targets.iter().map(|t| {
                                serde_json::json!({
                                    "address": t.address,
                                    "weight": t.weight,
                                })
                            }).collect::<Vec<_>>(),
                            "load_balancing": u.load_balancing,
                            "health_check": u.health_check.as_ref().map(|h| {
                                serde_json::json!({
                                    "interval_secs": h.interval_secs,
                                    "timeout_secs": h.timeout_secs,
                                    "healthy_threshold": h.healthy_threshold,
                                    "unhealthy_threshold": h.unhealthy_threshold,
                                })
                            }),
                            // TLS config redacted
                            "tls_enabled": u.tls.is_some(),
                        })
                    }).collect::<Vec<_>>(),
                    "agents": cfg.agents.iter().map(|a| {
                        serde_json::json!({
                            "id": a.id,
                            "agent_type": a.agent_type,
                            "timeout_ms": a.timeout_ms,
                        })
                    }).collect::<Vec<_>>(),
                    "filters": cfg.filters.keys().collect::<Vec<_>>(),
                    "waf": cfg.waf.as_ref().map(|w| {
                        serde_json::json!({
                            "mode": w.mode,
                            "engine": w.engine,
                            "audit_log": w.audit_log,
                        })
                    }),
                    "limits": &cfg.limits,
                }
            });

            serde_json::to_vec_pretty(&response).unwrap_or_else(|e| {
                serde_json::to_vec(&serde_json::json!({
                    "error": "Failed to serialize config",
                    "message": e.to_string(),
                }))
                .unwrap_or_default()
            })
        }
        None => serde_json::to_vec_pretty(&serde_json::json!({
            "error": "Configuration unavailable",
            "status": 503,
            "message": "Config manager not available",
            "request_id": request_id,
            "timestamp": chrono::Utc::now().to_rfc3339(),
        }))
        .unwrap_or_default(),
    };

    let status = if config.is_some() {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    Response::builder()
        .status(status)
        .header("Content-Type", "application/json; charset=utf-8")
        .header("X-Request-Id", request_id)
        .header("Cache-Control", "no-cache, no-store, must-revalidate")
        .body(Full::new(Bytes::from(body)))
        .expect("static response builder with valid headers cannot fail")
}

/// Upstream health status handler
///
/// Returns the health status of all configured upstreams and their targets.
fn upstreams_handler(
    snapshot: Option<UpstreamHealthSnapshot>,
    request_id: &str,
) -> Response<Full<Bytes>> {
    let body = match snapshot {
        Some(data) => {
            // Count healthy/unhealthy/unknown targets
            let mut total_healthy = 0;
            let mut total_unhealthy = 0;
            let mut total_unknown = 0;

            for upstream in data.upstreams.values() {
                for target in &upstream.targets {
                    match target.status {
                        TargetHealthStatus::Healthy => total_healthy += 1,
                        TargetHealthStatus::Unhealthy => total_unhealthy += 1,
                        TargetHealthStatus::Unknown => total_unknown += 1,
                    }
                }
            }

            let response = serde_json::json!({
                "timestamp": chrono::Utc::now().to_rfc3339(),
                "request_id": request_id,
                "summary": {
                    "total_upstreams": data.upstreams.len(),
                    "total_targets": total_healthy + total_unhealthy + total_unknown,
                    "healthy": total_healthy,
                    "unhealthy": total_unhealthy,
                    "unknown": total_unknown,
                },
                "upstreams": data.upstreams.values().collect::<Vec<_>>(),
            });

            serde_json::to_vec_pretty(&response).unwrap_or_else(|e| {
                serde_json::to_vec(&serde_json::json!({
                    "error": "Failed to serialize upstreams",
                    "message": e.to_string(),
                }))
                .unwrap_or_default()
            })
        }
        None => {
            // No upstreams configured or data unavailable
            serde_json::to_vec_pretty(&serde_json::json!({
                "timestamp": chrono::Utc::now().to_rfc3339(),
                "request_id": request_id,
                "summary": {
                    "total_upstreams": 0,
                    "total_targets": 0,
                    "healthy": 0,
                    "unhealthy": 0,
                    "unknown": 0,
                },
                "upstreams": [],
                "message": "No upstreams configured",
            }))
            .unwrap_or_default()
        }
    };

    Response::builder()
        .status(StatusCode::OK)
        .header("Content-Type", "application/json; charset=utf-8")
        .header("X-Request-Id", request_id)
        .header("Cache-Control", "no-cache, no-store, must-revalidate")
        .body(Full::new(Bytes::from(body)))
        .expect("static response builder with valid headers cannot fail")
}

/// Cache purge handler
///
/// Handles PURGE requests to invalidate cache entries. A purge names a URL
/// (path and optional query), or a glob over URLs when wildcard is enabled,
/// and reaches the entries its coverage names (scope and host).
/// It is recorded, and a stored response it matches is fetched again when it
/// is next requested if it was created before the purge. The response's
/// `purged_entries` is the number of purge records registered, not of entries
/// removed.
fn cache_purge_handler(
    purge_request: Option<CachePurgeRequest>,
    cache_manager: Option<&Arc<CacheManager>>,
    request_id: &str,
) -> Response<Full<Bytes>> {
    let (status, body) = match (&purge_request, cache_manager) {
        // Nothing is recorded or compiled for a URL or glob this long, and
        // only its length is logged.
        (Some(request), _) if request.pattern.len() > MAX_PURGE_URL_BYTES => {
            warn!(
                url_bytes = request.pattern.len(),
                limit = MAX_PURGE_URL_BYTES,
                wildcard = request.wildcard,
                request_id = %request_id,
                "Cache purge refused: the URL is too long"
            );
            (
                StatusCode::URI_TOO_LONG,
                error_body(
                    StatusCode::URI_TOO_LONG,
                    &format!(
                        "A cache purge names at most {MAX_PURGE_URL_BYTES} bytes of path and query; this one has {}. Purge a glob (X-Purge-Wildcard: true) for a longer URL.",
                        request.pattern.len()
                    ),
                    request_id,
                ),
            )
        }
        // Refused whether or not the URL could be recorded; only the length
        // is logged.
        (Some(request), _) if host_bytes(request) > MAX_PURGE_HOST_BYTES => {
            warn!(
                host_bytes = host_bytes(request),
                limit = MAX_PURGE_HOST_BYTES,
                wildcard = request.wildcard,
                request_id = %request_id,
                "Cache purge refused: the host is too long"
            );
            (
                StatusCode::BAD_REQUEST,
                error_body(
                    StatusCode::BAD_REQUEST,
                    &format!(
                        "A cache purge is for a host of at most {MAX_PURGE_HOST_BYTES} bytes; this one has {}. Purge every host (X-Purge-All-Hosts: true) for a longer one.",
                        host_bytes(request)
                    ),
                    request_id,
                ),
            )
        }
        (Some(request), Some(manager)) => {
            info!(
                scope = %request.coverage.scope(),
                host = request.coverage.host_name().unwrap_or("*"),
                pattern = %request.pattern,
                wildcard = request.wildcard,
                request_id = %request_id,
                "Processing cache purge request"
            );

            // Register the purge with the CacheManager
            let registered = if request.wildcard {
                // Wildcard purge - register pattern for matching
                manager.purge_wildcard(&request.coverage, &request.pattern)
            } else {
                // Exact purge - register the URL
                manager.purge(&request.coverage, &request.pattern)
            };

            if registered == 0 {
                // Only a glob can be refused here: the URL and the host are not
                // too long.
                warn!(
                    pattern_bytes = request.pattern.len(),
                    limit = MAX_GLOB_REGEX_BYTES,
                    request_id = %request_id,
                    "Cache purge refused: the glob cannot be compiled within the limit"
                );
                (
                    StatusCode::BAD_REQUEST,
                    error_body(
                        StatusCode::BAD_REQUEST,
                        &format!(
                            "The glob compiles to more than {MAX_GLOB_REGEX_BYTES} bytes. Use fewer wildcards."
                        ),
                        request_id,
                    ),
                )
            } else {
                info!(
                    scope = %request.coverage.scope(),
                    host = request.coverage.host_name().unwrap_or("*"),
                    pattern = %request.pattern,
                    wildcard = request.wildcard,
                    purges_registered = registered,
                    request_id = %request_id,
                    "Cache purge recorded"
                );

                (
                    StatusCode::OK,
                    serde_json::to_vec_pretty(&serde_json::json!({
                        "status": "ok",
                        "message": "Cache purge recorded; matching entries created before it are fetched again when next requested",
                        "pattern": request.pattern,
                        "wildcard": request.wildcard,
                        "scope": request.coverage.scope().to_string(),
                        "host": request.coverage.host_name(),
                        "all_hosts": request.coverage.host_name().is_none(),
                        "purged_entries": registered,
                        "active_purges": manager.active_purge_count(request.coverage.scope()),
                        "request_id": request_id,
                        "timestamp": chrono::Utc::now().to_rfc3339(),
                    }))
                    .unwrap_or_default(),
                )
            }
        }
        (Some(request), None) => {
            // Cache manager not available - log warning and acknowledge request
            tracing::warn!(
                pattern = %request.pattern,
                request_id = %request_id,
                "Cache purge requested but cache manager not available"
            );

            (
                StatusCode::OK,
                serde_json::to_vec_pretty(&serde_json::json!({
                    "status": "warning",
                    "message": "Cache purge acknowledged but cache manager unavailable",
                    "pattern": request.pattern,
                    "wildcard": request.wildcard,
                    "purged_entries": 0,
                    "request_id": request_id,
                    "timestamp": chrono::Utc::now().to_rfc3339(),
                }))
                .unwrap_or_default(),
            )
        }
        (None, _) => {
            // No purge request provided - return error
            (
                StatusCode::BAD_REQUEST,
                error_body(
                    StatusCode::BAD_REQUEST,
                    "Cache purge requires a URL. Use PURGE /path or PURGE /path?query.",
                    request_id,
                ),
            )
        }
    };

    Response::builder()
        .status(status)
        .header("Content-Type", "application/json; charset=utf-8")
        .header("X-Request-Id", request_id)
        .header("Cache-Control", "no-cache, no-store, must-revalidate")
        .body(Full::new(Bytes::from(body)))
        .expect("static response builder with valid headers cannot fail")
}

/// The length of the host a cache purge is for; 0 when it is for every host.
fn host_bytes(request: &CachePurgeRequest) -> usize {
    request.coverage.host_name().map_or(0, str::len)
}

/// The JSON body of a refused cache purge.
fn error_body(status: StatusCode, message: &str, request_id: &str) -> Vec<u8> {
    serde_json::to_vec_pretty(&serde_json::json!({
        "error": status.canonical_reason().unwrap_or("Error"),
        "status": status.as_u16(),
        "message": message,
        "request_id": request_id,
        "timestamp": chrono::Utc::now().to_rfc3339(),
    }))
    .unwrap_or_default()
}

/// Cache statistics response
#[derive(Debug, Serialize)]
struct CacheStatsResponse {
    /// Total cache hits
    hits: u64,
    /// Total cache misses
    misses: u64,
    /// Total cache stores
    stores: u64,
    /// Total cache evictions
    evictions: u64,
    /// Cache hit ratio (0.0 to 1.0)
    hit_ratio: f64,
    /// Memory-tier hits (hybrid cache)
    memory_hits: u64,
    /// Disk-tier hits (hybrid cache)
    disk_hits: u64,
    /// Request ID
    request_id: String,
    /// Timestamp
    timestamp: String,
}

/// Cache statistics handler
///
/// Returns current cache statistics including hits, misses, and hit ratio.
fn cache_stats_handler(
    cache_stats: Option<Arc<HttpCacheStats>>,
    request_id: &str,
) -> Response<Full<Bytes>> {
    let body = match cache_stats {
        Some(stats) => {
            let response = CacheStatsResponse {
                hits: stats.hits(),
                misses: stats.misses(),
                stores: stats.stores(),
                evictions: stats.evictions(),
                hit_ratio: stats.hit_ratio(),
                memory_hits: stats.memory_hits(),
                disk_hits: stats.disk_hits(),
                request_id: request_id.to_string(),
                timestamp: chrono::Utc::now().to_rfc3339(),
            };

            serde_json::to_vec_pretty(&response)
                .unwrap_or_else(|_| b"{\"error\":\"Failed to serialize stats\"}".to_vec())
        }
        None => serde_json::to_vec_pretty(&serde_json::json!({
            "hits": 0,
            "misses": 0,
            "stores": 0,
            "evictions": 0,
            "hit_ratio": 0.0,
            "memory_hits": 0,
            "disk_hits": 0,
            "message": "Cache statistics not available",
            "request_id": request_id,
            "timestamp": chrono::Utc::now().to_rfc3339(),
        }))
        .unwrap_or_default(),
    };

    Response::builder()
        .status(StatusCode::OK)
        .header("Content-Type", "application/json; charset=utf-8")
        .header("X-Request-Id", request_id)
        .header("Cache-Control", "no-cache, no-store, must-revalidate")
        .body(Full::new(Bytes::from(body)))
        .expect("static response builder with valid headers cannot fail")
}

#[cfg(test)]
mod tests {
    use super::*;
    use zentinel_common::ids::Scope;

    /// A purge made at the top level, for every host.
    fn everything() -> PurgeCoverage {
        PurgeCoverage::all_hosts(Scope::Global)
    }

    #[test]
    fn test_status_handler() {
        let state = BuiltinHandlerState::new("0.1.0".to_string(), "test-instance".to_string());

        let response = status_handler(&state, "test-request-id");
        assert_eq!(response.status(), StatusCode::OK);

        let content_type = response.headers().get("Content-Type").unwrap();
        assert_eq!(content_type, "application/json; charset=utf-8");
    }

    #[test]
    fn test_health_handler() {
        let response = health_handler("test-request-id");
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[test]
    fn test_metrics_handler() {
        let response = metrics_handler("test-request-id", None);
        assert_eq!(response.status(), StatusCode::OK);

        let content_type = response.headers().get("Content-Type").unwrap();
        assert!(content_type.to_str().unwrap().contains("text/plain"));
    }

    #[test]
    fn test_metrics_handler_with_cache_stats() {
        let stats = Arc::new(HttpCacheStats::default());
        stats.record_hit();
        stats.record_miss();
        stats.record_store();

        let response = metrics_handler("test-request-id", Some(&stats));
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[test]
    fn test_cache_purge_handler_with_request() {
        let cache_manager = Arc::new(CacheManager::new());
        let request = CachePurgeRequest {
            coverage: everything(),
            pattern: "/api/users/*".to_string(),
            wildcard: true,
        };
        let response = cache_purge_handler(Some(request), Some(&cache_manager), "test-request-id");
        assert_eq!(response.status(), StatusCode::OK);

        // Verify the purge was actually registered
        assert!(cache_manager.active_purge_count(&Scope::Global) > 0);
    }

    #[test]
    fn test_cache_purge_handler_single_entry() {
        let cache_manager = Arc::new(CacheManager::new());
        let request = CachePurgeRequest {
            coverage: everything(),
            pattern: "/api/users/123".to_string(),
            wildcard: false,
        };
        let response = cache_purge_handler(Some(request), Some(&cache_manager), "test-request-id");
        assert_eq!(response.status(), StatusCode::OK);

        // Verify the purge was registered
        let stored = crate::cache::StoredResponse {
            namespace: None,
            service: None,
            host: "example.com",
            url: "/api/users/123",
            created_at: std::time::SystemTime::UNIX_EPOCH,
        };
        assert!(cache_manager.should_invalidate(&stored));
    }

    #[test]
    fn a_cache_purge_url_over_the_limit_is_refused_with_414() {
        let cache_manager = Arc::new(CacheManager::new());
        for wildcard in [false, true] {
            let request = CachePurgeRequest {
                coverage: everything(),
                pattern: format!("/{}", "a".repeat(MAX_PURGE_URL_BYTES)),
                wildcard,
            };
            let before = cache_manager.active_purge_count(&Scope::Global);
            let response =
                cache_purge_handler(Some(request), Some(&cache_manager), "test-request-id");
            assert_eq!(response.status(), StatusCode::URI_TOO_LONG, "{wildcard}");
            assert_eq!(cache_manager.active_purge_count(&Scope::Global), before);
        }
    }

    #[test]
    fn a_cache_purge_url_at_the_limit_is_recorded() {
        let cache_manager = Arc::new(CacheManager::new());
        let request = CachePurgeRequest {
            coverage: everything(),
            pattern: format!("/{}", "a".repeat(MAX_PURGE_URL_BYTES - 1)),
            wildcard: false,
        };
        let response = cache_purge_handler(Some(request), Some(&cache_manager), "test-request-id");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(cache_manager.active_purge_count(&Scope::Global), 1);
    }

    #[test]
    fn a_cache_purge_for_a_host_over_the_limit_is_refused_with_400() {
        for wildcard in [false, true] {
            let cache_manager = Arc::new(CacheManager::new());
            let purge = |host_bytes: usize| CachePurgeRequest {
                coverage: PurgeCoverage::host(Scope::Global, &"a".repeat(host_bytes)),
                pattern: "/p".to_string(),
                wildcard,
            };
            let refused = cache_purge_handler(
                Some(purge(MAX_PURGE_HOST_BYTES + 1)),
                Some(&cache_manager),
                "test-request-id",
            );
            assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
            assert_eq!(cache_manager.active_purge_count(&Scope::Global), 0);

            let recorded = cache_purge_handler(
                Some(purge(MAX_PURGE_HOST_BYTES)),
                Some(&cache_manager),
                "test-request-id",
            );
            assert_eq!(recorded.status(), StatusCode::OK);
            assert_eq!(cache_manager.active_purge_count(&Scope::Global), 1);
        }
    }

    #[test]
    fn a_cache_purge_glob_that_compiles_too_large_is_refused_with_400() {
        let cache_manager = Arc::new(CacheManager::new());
        let request = CachePurgeRequest {
            coverage: everything(),
            pattern: "?".repeat(MAX_PURGE_URL_BYTES / 4),
            wildcard: true,
        };
        let response = cache_purge_handler(Some(request), Some(&cache_manager), "test-request-id");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(cache_manager.active_purge_count(&Scope::Global), 0);
    }

    #[test]
    fn test_cache_purge_handler_without_request() {
        let cache_manager = Arc::new(CacheManager::new());
        let response = cache_purge_handler(None, Some(&cache_manager), "test-request-id");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_cache_purge_handler_without_manager() {
        let request = CachePurgeRequest {
            coverage: everything(),
            pattern: "/api/users/*".to_string(),
            wildcard: true,
        };
        // Without cache manager, should still return OK but with warning
        let response = cache_purge_handler(Some(request), None, "test-request-id");
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[test]
    fn test_cache_stats_handler_with_stats() {
        let stats = Arc::new(HttpCacheStats::default());
        stats.record_hit();
        stats.record_hit();
        stats.record_miss();

        let response = cache_stats_handler(Some(stats), "test-request-id");
        assert_eq!(response.status(), StatusCode::OK);

        let content_type = response.headers().get("Content-Type").unwrap();
        assert_eq!(content_type, "application/json; charset=utf-8");
    }

    #[test]
    fn test_cache_stats_handler_without_stats() {
        let response = cache_stats_handler(None, "test-request-id");
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[test]
    fn test_not_found_handler() {
        let response = not_found_handler("test-request-id");
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn test_config_handler_with_config() {
        let config = Arc::new(Config::default_for_testing());
        let response = config_handler(Some(config), "test-request-id");
        assert_eq!(response.status(), StatusCode::OK);

        let content_type = response.headers().get("Content-Type").unwrap();
        assert_eq!(content_type, "application/json; charset=utf-8");
    }

    #[test]
    fn test_config_handler_without_config() {
        let response = config_handler(None, "test-request-id");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn test_upstreams_handler_with_data() {
        let mut upstreams = HashMap::new();
        upstreams.insert(
            "backend".to_string(),
            UpstreamStatus {
                id: "backend".to_string(),
                load_balancing: "round_robin".to_string(),
                targets: vec![
                    TargetStatus {
                        address: "10.0.0.1:8080".to_string(),
                        weight: 1,
                        status: TargetHealthStatus::Healthy,
                        failure_rate: Some(0.0),
                        last_error: None,
                    },
                    TargetStatus {
                        address: "10.0.0.2:8080".to_string(),
                        weight: 1,
                        status: TargetHealthStatus::Unhealthy,
                        failure_rate: Some(0.8),
                        last_error: Some("connection refused".to_string()),
                    },
                ],
            },
        );

        let snapshot = UpstreamHealthSnapshot { upstreams };
        let response = upstreams_handler(Some(snapshot), "test-request-id");
        assert_eq!(response.status(), StatusCode::OK);

        let content_type = response.headers().get("Content-Type").unwrap();
        assert_eq!(content_type, "application/json; charset=utf-8");
    }

    #[test]
    fn test_upstreams_handler_no_upstreams() {
        let response = upstreams_handler(None, "test-request-id");
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[test]
    fn test_uptime_formatting() {
        let state = BuiltinHandlerState::new("0.1.0".to_string(), "test".to_string());

        // Just verify it doesn't panic and returns a string
        let uptime = state.uptime_string();
        assert!(!uptime.is_empty());
    }
}
