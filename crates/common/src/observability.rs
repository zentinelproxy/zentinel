//! Observability module for Zentinel proxy
//!
//! Provides metrics, logging, and tracing infrastructure with a focus on
//! production reliability and sleepable operations.

use anyhow::{Context, Result};
use prometheus::{
    register_counter_vec_with_registry, register_gauge_with_registry,
    register_histogram_vec_with_registry, register_int_counter_vec_with_registry,
    register_int_gauge_vec_with_registry, register_int_gauge_with_registry, CounterVec, Gauge,
    HistogramVec, IntCounterVec, IntGauge, IntGaugeVec, Registry,
};
use std::time::Duration;
use tracing::{error, info};

use crate::types::CircuitBreakerState;
use tracing_subscriber::{fmt, prelude::*, EnvFilter};

/// Initialize the tracing/logging subsystem
pub fn init_tracing() -> Result<()> {
    // Use JSON format for structured logging in production
    let json_layer =
        if std::env::var("ZENTINEL_LOG_FORMAT").unwrap_or_else(|_| "json".to_string()) == "json" {
            Some(
                fmt::layer()
                    .json()
                    .with_target(true)
                    .with_thread_ids(true)
                    .with_thread_names(true)
                    .with_file(true)
                    .with_line_number(true),
            )
        } else {
            None
        };

    // Pretty format for development
    let pretty_layer = if std::env::var("ZENTINEL_LOG_FORMAT")
        .unwrap_or_else(|_| "json".to_string())
        == "pretty"
    {
        Some(
            fmt::layer()
                .pretty()
                .with_target(true)
                .with_thread_ids(true)
                .with_thread_names(true)
                .with_file(true)
                .with_line_number(true),
        )
    } else {
        None
    };

    // Configure log level from environment
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    tracing_subscriber::registry()
        .with(env_filter)
        .with(json_layer)
        .with(pretty_layer)
        .init();

    info!("Tracing initialized");
    Ok(())
}

/// One reading of the proxy process's resource use; see [`ProcessSampler`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProcessSample {
    /// Resident set size of the process, in bytes.
    pub resident_bytes: u64,
    /// CPU time the process used since the previous reading, in percent of
    /// one core. `None` on the first reading, which has nothing to compare
    /// with.
    pub cpu_percent: Option<f64>,
}

/// Reads the resident memory and CPU usage of the current process, for
/// `zentinel_memory_usage_bytes` and `zentinel_cpu_usage_percent`.
///
/// CPU usage is the CPU time used between two readings over the time between
/// them, so one sampler is kept and read periodically (see
/// [`RequestMetrics::update_system_metrics`]). Each reading refreshes this
/// one process only.
pub struct ProcessSampler {
    system: sysinfo::System,
    pid: sysinfo::Pid,
    readings: u64,
}

impl ProcessSampler {
    /// A sampler of the current process, or `None` where the platform does
    /// not support reading it.
    pub fn new() -> Option<Self> {
        let pid = sysinfo::get_current_pid().ok()?;
        let system = sysinfo::System::new_with_specifics(sysinfo::RefreshKind::nothing()).ok()?;
        Some(Self {
            system,
            pid,
            readings: 0,
        })
    }

    /// Read the process now. `None` if it could not be read.
    pub fn sample(&mut self) -> Option<ProcessSample> {
        self.system.refresh_processes_specifics(
            sysinfo::ProcessesToUpdate::Some(&[self.pid]),
            true,
            sysinfo::ProcessRefreshKind::nothing()
                .with_memory()
                .with_cpu(),
        );
        let process = self.system.process(self.pid)?;
        self.readings += 1;
        Some(ProcessSample {
            resident_bytes: process.memory(),
            cpu_percent: (self.readings > 1).then(|| f64::from(process.cpu_usage())),
        })
    }
}

/// Request metrics collector
pub struct RequestMetrics {
    /// Request latency histogram by route
    request_duration: HistogramVec,
    /// Request count by route and status code
    request_count: IntCounterVec,
    /// Active requests gauge
    active_requests: IntGauge,
    /// Upstream connection attempts
    upstream_attempts: IntCounterVec,
    /// Upstream failures
    upstream_failures: IntCounterVec,
    /// Requests not sent to the upstream again after an error, by reason
    retries_refused: IntCounterVec,
    /// Circuit breaker state per upstream target (0 = closed, 1 = open,
    /// 2 = half-open)
    circuit_breaker_state: IntGaugeVec,
    /// Agent call latency
    agent_latency: HistogramVec,
    /// Agent call timeouts
    agent_timeouts: IntCounterVec,
    /// Blocked requests by reason
    blocked_requests: CounterVec,
    /// MCP tool and resource calls, by route, method and target
    mcp_calls: IntCounterVec,
    mcp_listing_filtered: IntCounterVec,
    /// Authentication decisions on MCP routes with `authorization`
    mcp_auth_decisions: IntCounterVec,
    /// Key set fetches for MCP routes with `authorization`
    mcp_auth_jwks_refresh: IntCounterVec,
    /// Age of the key set in use, per MCP route with `authorization`
    mcp_auth_jwks_age: IntGaugeVec,
    /// Token requests for upstream MCP servers with `client-credentials`
    mcp_upstream_token_fetch: IntCounterVec,
    /// A2A calls, by route, method and decision
    a2a_calls: IntCounterVec,
    /// Agent-card capabilities turned off because the route refuses them
    a2a_card_filtered: IntCounterVec,
    /// Request body size histogram
    request_body_size: HistogramVec,
    /// Response body size histogram
    response_body_size: HistogramVec,
    /// TLS handshake duration
    tls_handshake_duration: HistogramVec,
    /// Resident memory of the proxy process
    memory_usage: IntGauge,
    /// CPU usage of the proxy process
    cpu_usage: Gauge,
    /// Client connections the proxy is serving
    open_connections: IntGauge,
    /// WebSocket metrics
    websocket_frames_total: IntCounterVec,
    websocket_connections_total: IntCounterVec,
    websocket_inspection_duration: HistogramVec,
    websocket_frame_size: HistogramVec,
    /// Request body chunks sent to body agents in `stream` / `hybrid` mode
    agent_body_chunks_total: IntCounterVec,
    /// Request body bytes sent to body agents in `stream` / `hybrid` mode
    agent_body_bytes_total: IntCounterVec,
    /// How long the body agents took over one streamed request body chunk
    agent_body_chunk_duration: HistogramVec,
    /// Request bodies whose agents spent their `body-agent-time-ms`
    agent_body_time_exceeded_total: IntCounterVec,
    /// Body decompression metrics
    decompression_total: IntCounterVec,
    decompression_ratio: HistogramVec,
    /// Shadow / traffic mirroring metrics
    shadow_requests_total: IntCounterVec,
    shadow_errors_total: IntCounterVec,
    shadow_latency_seconds: HistogramVec,
    /// Guardrail PII detection metrics
    pii_detected_total: IntCounterVec,
}

/// Lowest status code `http::StatusCode` accepts.
const STATUS_CODE_MIN: u16 = 100;
/// Highest status code `http::StatusCode` accepts.
const STATUS_CODE_MAX: u16 = 999;
/// Number of status codes in `STATUS_CODE_MIN..=STATUS_CODE_MAX`.
const STATUS_CODE_COUNT: usize = (STATUS_CODE_MAX - STATUS_CODE_MIN) as usize + 1;

/// Label used for values outside `STATUS_CODE_MIN..=STATUS_CODE_MAX`.
const STATUS_LABEL_OUT_OF_RANGE: &str = "<other>";

/// ASCII digits of every status code from 100 to 999, indexed by
/// `status - STATUS_CODE_MIN`. Built at compile time, so looking up a label
/// never allocates and never takes a lock. `http::StatusCode::as_str` is not
/// used because the `&str` it returns is not `'static`.
static STATUS_CODE_DIGITS: [[u8; 3]; STATUS_CODE_COUNT] = {
    let mut table = [[0u8; 3]; STATUS_CODE_COUNT];
    let mut i = 0;
    while i < STATUS_CODE_COUNT {
        let code = STATUS_CODE_MIN as usize + i;
        table[i] = [
            b'0' + (code / 100) as u8,
            b'0' + (code / 10 % 10) as u8,
            b'0' + (code % 10) as u8,
        ];
        i += 1;
    }
    table
};

/// Return the metrics label for an HTTP status code without allocating.
///
/// Codes from 100 to 999 (the range `http::StatusCode` accepts) are labelled
/// with their decimal digits. Any other value is labelled `"<other>"`, which
/// keeps the number of distinct label values bounded.
fn status_str(status: u16) -> &'static str {
    if !(STATUS_CODE_MIN..=STATUS_CODE_MAX).contains(&status) {
        return STATUS_LABEL_OUT_OF_RANGE;
    }
    let digits = &STATUS_CODE_DIGITS[usize::from(status - STATUS_CODE_MIN)];
    // The table holds only ASCII digits, so this cannot fail; the unit tests
    // check every code in the range.
    std::str::from_utf8(digits).unwrap_or(STATUS_LABEL_OUT_OF_RANGE)
}

impl RequestMetrics {
    /// Create new metrics collector and register with Prometheus
    pub fn new() -> Result<Self> {
        Self::new_with_registry(prometheus::default_registry())
    }

    /// Create a metrics collector registered with `registry` instead of the
    /// process-global default registry.
    ///
    /// The default registry accepts each metric name once per process, so a
    /// test that needs its own collector uses a registry of its own.
    pub fn new_with_registry(registry: &Registry) -> Result<Self> {
        // Define buckets for latency histograms (in seconds)
        let latency_buckets = vec![
            0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
        ];

        // Define buckets for body size (in bytes)
        let size_buckets = vec![
            100.0,
            1_000.0,
            10_000.0,
            100_000.0,
            1_000_000.0,
            10_000_000.0,
            100_000_000.0,
        ];

        let request_duration = register_histogram_vec_with_registry!(
            "zentinel_request_duration_seconds",
            "Request duration in seconds",
            &["route", "method"],
            latency_buckets.clone(),
            registry
        )
        .context("Failed to register request_duration metric")?;

        let request_count = register_int_counter_vec_with_registry!(
            "zentinel_requests_total",
            "Total number of requests",
            &["route", "method", "status"],
            registry
        )
        .context("Failed to register request_count metric")?;

        let active_requests = register_int_gauge_with_registry!(
            "zentinel_active_requests",
            "Number of currently active requests",
            registry
        )
        .context("Failed to register active_requests metric")?;

        let upstream_attempts = register_int_counter_vec_with_registry!(
            "zentinel_upstream_attempts_total",
            "Total attempts at sending a request to an upstream",
            &["upstream", "route"],
            registry
        )
        .context("Failed to register upstream_attempts metric")?;

        let upstream_failures = register_int_counter_vec_with_registry!(
            "zentinel_upstream_failures_total",
            "Total upstream attempts that failed, counted against the target's circuit breaker",
            &["upstream", "route", "reason"],
            registry
        )
        .context("Failed to register upstream_failures metric")?;

        let retries_refused = register_int_counter_vec_with_registry!(
            "zentinel_upstream_retries_refused_total",
            "Total requests not sent to the upstream again after an error, by reason",
            &["reason"],
            registry
        )
        .context("Failed to register retries_refused metric")?;

        let circuit_breaker_state = register_int_gauge_vec_with_registry!(
            "zentinel_circuit_breaker_state",
            "Circuit breaker state of an upstream target (0=closed, 1=open, 2=half-open)",
            &["upstream", "target"],
            registry
        )
        .context("Failed to register circuit_breaker_state metric")?;

        let agent_latency = register_histogram_vec_with_registry!(
            "zentinel_agent_latency_seconds",
            "Agent call latency in seconds",
            &["agent", "event"],
            latency_buckets.clone(),
            registry
        )
        .context("Failed to register agent_latency metric")?;

        let agent_timeouts = register_int_counter_vec_with_registry!(
            "zentinel_agent_timeouts_total",
            "Total agent call timeouts",
            &["agent", "event"],
            registry
        )
        .context("Failed to register agent_timeouts metric")?;

        let blocked_requests = register_counter_vec_with_registry!(
            "zentinel_blocked_requests_total",
            "Total blocked requests by reason",
            &["reason"],
            registry
        )
        .context("Failed to register blocked_requests metric")?;

        // `target` is resolved from the request body, so it is client-supplied
        // and would be unbounded as a label. The caller passes only names the
        // route's own configuration lists, and `<other>` for anything else, so
        // series count is bounded by config rather than by traffic.
        let mcp_calls = register_int_counter_vec_with_registry!(
            "zentinel_mcp_calls_total",
            "MCP calls by route, JSON-RPC method, target and decision",
            &["route", "method", "target", "decision"],
            registry
        )
        .context("Failed to register mcp_calls metric")?;

        // Counts entries, not responses: the useful question is how much of an
        // upstream's surface a route hides, and one response can hide many.
        // Both labels are bounded by configuration, not by traffic.
        let mcp_listing_filtered = register_int_counter_vec_with_registry!(
            "zentinel_mcp_listing_entries_hidden_total",
            "MCP listing entries removed from a response because the route forbids calling them",
            &["route", "method"],
            registry
        )
        .context("Failed to register mcp_listing_filtered metric")?;

        // Subject and client are deliberately not labels: both are unbounded.
        // `outcome` is one of a fixed set, `route` comes from config.
        let mcp_auth_decisions = register_int_counter_vec_with_registry!(
            "zentinel_mcp_auth_decisions_total",
            "Authentication decisions on MCP routes that are OAuth protected resources, by route \
             and outcome",
            &["route", "outcome"],
            registry
        )
        .context("Failed to register mcp_auth_decisions metric")?;

        let mcp_auth_jwks_refresh = register_int_counter_vec_with_registry!(
            "zentinel_mcp_auth_jwks_refresh_total",
            "Fetches of an MCP route's authorization server signing keys, by route and result",
            &["route", "result"],
            registry
        )
        .context("Failed to register mcp_auth_jwks_refresh metric")?;

        let mcp_upstream_token_fetch = register_int_counter_vec_with_registry!(
            "zentinel_mcp_upstream_token_fetch_total",
            "Access token requests the proxy made for an upstream MCP server with \
             client-credentials, by upstream and result",
            &["upstream", "result"],
            registry
        )
        .context("Failed to register mcp_upstream_token_fetch metric")?;

        let mcp_auth_jwks_age = register_int_gauge_vec_with_registry!(
            "zentinel_mcp_auth_jwks_age_seconds",
            "Seconds since an MCP route's signing keys were last fetched successfully",
            &["route"],
            registry
        )
        .context("Failed to register mcp_auth_jwks_age metric")?;

        // The A2A counterpart of `zentinel_mcp_calls_total`. The method comes
        // from the request body; the caller bounds it to the specification's
        // methods and those the route names, so series count is bounded by
        // the spec and config rather than by traffic.
        let a2a_calls = register_int_counter_vec_with_registry!(
            "zentinel_a2a_calls_total",
            "A2A calls by route, JSON-RPC method and decision",
            &["route", "method", "decision"],
            registry
        )
        .context("Failed to register a2a_calls metric")?;

        let a2a_card_filtered = register_int_counter_vec_with_registry!(
            "zentinel_a2a_card_capabilities_hidden_total",
            "Agent-card capabilities turned off in a response because the route refuses the method behind them",
            &["route"],
            registry
        )
        .context("Failed to register a2a_card_filtered metric")?;

        let request_body_size = register_histogram_vec_with_registry!(
            "zentinel_request_body_size_bytes",
            "Request body size in bytes",
            &["route"],
            size_buckets.clone(),
            registry
        )
        .context("Failed to register request_body_size metric")?;

        let response_body_size = register_histogram_vec_with_registry!(
            "zentinel_response_body_size_bytes",
            "Response body size in bytes",
            &["route"],
            size_buckets.clone(),
            registry
        )
        .context("Failed to register response_body_size metric")?;

        let tls_handshake_duration = register_histogram_vec_with_registry!(
            "zentinel_tls_handshake_duration_seconds",
            "TLS handshake duration in seconds",
            &["version"],
            latency_buckets,
            registry
        )
        .context("Failed to register tls_handshake_duration metric")?;

        let memory_usage = register_int_gauge_with_registry!(
            "zentinel_memory_usage_bytes",
            "Resident memory of the Zentinel process in bytes",
            registry
        )
        .context("Failed to register memory_usage metric")?;

        let cpu_usage = register_gauge_with_registry!(
            "zentinel_cpu_usage_percent",
            "CPU usage of the Zentinel process in percent of one core (above 100 when it uses more than one)",
            registry
        )
        .context("Failed to register cpu_usage metric")?;

        let open_connections = register_int_gauge_with_registry!(
            "zentinel_open_connections",
            "Client connections the proxy is serving",
            registry
        )
        .context("Failed to register open_connections metric")?;

        // WebSocket metrics
        let websocket_frames_total = register_int_counter_vec_with_registry!(
            "zentinel_websocket_frames_total",
            "Total WebSocket frames processed",
            &["route", "direction", "opcode", "decision"],
            registry
        )
        .context("Failed to register websocket_frames_total metric")?;

        let websocket_connections_total = register_int_counter_vec_with_registry!(
            "zentinel_websocket_connections_total",
            "Total WebSocket connections with inspection enabled",
            &["route"],
            registry
        )
        .context("Failed to register websocket_connections_total metric")?;

        // Use smaller latency buckets for frame inspection (typically fast)
        let frame_latency_buckets = vec![
            0.0001, 0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5,
        ];

        let websocket_inspection_duration = register_histogram_vec_with_registry!(
            "zentinel_websocket_inspection_duration_seconds",
            "WebSocket frame inspection duration in seconds",
            &["route"],
            frame_latency_buckets,
            registry
        )
        .context("Failed to register websocket_inspection_duration metric")?;

        // Frame size buckets (bytes)
        let frame_size_buckets = vec![
            64.0, 256.0, 1024.0, 4096.0, 16384.0, 65536.0, 262144.0, 1048576.0,
        ];

        let websocket_frame_size = register_histogram_vec_with_registry!(
            "zentinel_websocket_frame_size_bytes",
            "WebSocket frame payload size in bytes",
            &["route", "direction", "opcode"],
            frame_size_buckets,
            registry
        )
        .context("Failed to register websocket_frame_size metric")?;

        // Streamed request bodies sent to agents (#833)
        let agent_body_chunks_total = register_int_counter_vec_with_registry!(
            "zentinel_agent_body_chunks_total",
            "Request body chunks sent to body agents in stream or hybrid mode",
            &["route"],
            registry
        )
        .context("Failed to register agent_body_chunks_total metric")?;

        let agent_body_bytes_total = register_int_counter_vec_with_registry!(
            "zentinel_agent_body_bytes_total",
            "Request body bytes sent to body agents in stream or hybrid mode",
            &["route"],
            registry
        )
        .context("Failed to register agent_body_bytes_total metric")?;

        let agent_body_chunk_duration = register_histogram_vec_with_registry!(
            "zentinel_agent_body_chunk_duration_seconds",
            "How long the body agents took over one streamed request body chunk; \
             the upload waits this long",
            &["route"],
            vec![0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0],
            registry
        )
        .context("Failed to register agent_body_chunk_duration metric")?;

        let agent_body_time_exceeded_total = register_int_counter_vec_with_registry!(
            "zentinel_agent_body_time_exceeded_total",
            "Request bodies whose agents spent their body-agent-time-ms, by the \
             failure mode that answered them",
            &["route", "failure_mode"],
            registry
        )
        .context("Failed to register agent_body_time_exceeded_total metric")?;

        // Body decompression metrics
        let decompression_total = register_int_counter_vec_with_registry!(
            "zentinel_decompression_total",
            "Total body decompression operations",
            &["encoding", "result"],
            registry
        )
        .context("Failed to register decompression_total metric")?;

        // Decompression ratio buckets (compressed:decompressed)
        let ratio_buckets = vec![1.0, 2.0, 5.0, 10.0, 20.0, 50.0, 100.0, 200.0, 500.0, 1000.0];

        let decompression_ratio = register_histogram_vec_with_registry!(
            "zentinel_decompression_ratio",
            "Decompression ratio (decompressed_size / compressed_size)",
            &["encoding"],
            ratio_buckets,
            registry
        )
        .context("Failed to register decompression_ratio metric")?;

        // Shadow / traffic mirroring metrics
        let shadow_requests_total = register_int_counter_vec_with_registry!(
            "zentinel_shadow_requests_total",
            "Total shadow requests sent to mirror upstream",
            &["route", "upstream", "result"],
            registry
        )
        .context("Failed to register shadow_requests_total metric")?;

        let shadow_errors_total = register_int_counter_vec_with_registry!(
            "zentinel_shadow_errors_total",
            "Total shadow request errors",
            &["route", "upstream", "error_type"],
            registry
        )
        .context("Failed to register shadow_errors_total metric")?;

        // Shadow latency typically similar to regular request latency
        let shadow_latency_buckets = vec![
            0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
        ];

        let shadow_latency_seconds = register_histogram_vec_with_registry!(
            "zentinel_shadow_latency_seconds",
            "Shadow request latency in seconds",
            &["route", "upstream"],
            shadow_latency_buckets,
            registry
        )
        .context("Failed to register shadow_latency_seconds metric")?;

        let pii_detected_total = register_int_counter_vec_with_registry!(
            "zentinel_pii_detected_total",
            "Total PII detections in inference responses",
            &["route", "category"],
            registry
        )
        .context("Failed to register pii_detected_total metric")?;

        Ok(Self {
            request_duration,
            request_count,
            active_requests,
            upstream_attempts,
            upstream_failures,
            retries_refused,
            circuit_breaker_state,
            agent_latency,
            agent_timeouts,
            blocked_requests,
            mcp_calls,
            mcp_listing_filtered,
            mcp_auth_decisions,
            mcp_auth_jwks_refresh,
            mcp_auth_jwks_age,
            mcp_upstream_token_fetch,
            a2a_calls,
            a2a_card_filtered,
            request_body_size,
            response_body_size,
            tls_handshake_duration,
            memory_usage,
            cpu_usage,
            open_connections,
            websocket_frames_total,
            websocket_connections_total,
            websocket_inspection_duration,
            agent_body_chunks_total,
            agent_body_bytes_total,
            agent_body_chunk_duration,
            agent_body_time_exceeded_total,
            websocket_frame_size,
            decompression_total,
            decompression_ratio,
            shadow_requests_total,
            shadow_errors_total,
            shadow_latency_seconds,
            pii_detected_total,
        })
    }

    /// Label value used for every request method outside the standard set.
    ///
    /// `<` cannot appear in an HTTP method, which is a token (RFC 9110 section
    /// 5.6.2), so this value is never the same as a method a client sent.
    pub const METHOD_OTHER: &'static str = "<other>";

    /// Reduce a request method to a value that is safe to use as a label.
    ///
    /// HTTP accepts any token as a method, so the methods a proxy sees are not
    /// a fixed set. This returns the method itself when it is one of the nine
    /// methods defined by RFC 9110 and RFC 5789 (`GET`, `HEAD`, `POST`, `PUT`,
    /// `DELETE`, `CONNECT`, `OPTIONS`, `TRACE`, `PATCH`), and
    /// [`Self::METHOD_OTHER`] for anything else, so a metric has at most ten
    /// `method` values. Methods are case-sensitive, so `get` is not `GET`.
    ///
    /// Does not allocate. It only affects metric labels: logs, traces and the
    /// access log keep the method as received.
    #[must_use]
    pub fn bounded_method_label(method: &str) -> &'static str {
        match method {
            "GET" => "GET",
            "HEAD" => "HEAD",
            "POST" => "POST",
            "PUT" => "PUT",
            "DELETE" => "DELETE",
            "CONNECT" => "CONNECT",
            "OPTIONS" => "OPTIONS",
            "TRACE" => "TRACE",
            "PATCH" => "PATCH",
            _ => Self::METHOD_OTHER,
        }
    }

    /// Record a completed request.
    ///
    /// `method` is the request method as received; it is reduced with
    /// [`Self::bounded_method_label`] before it becomes a label, so a method
    /// outside the standard set is counted under `<other>`.
    pub fn record_request(&self, route: &str, method: &str, status: u16, duration: Duration) {
        let method = Self::bounded_method_label(method);

        self.request_duration
            .with_label_values(&[route, method])
            .observe(duration.as_secs_f64());

        self.request_count
            .with_label_values(&[route, method, status_str(status)])
            .inc();
    }

    /// Increment active request counter.
    ///
    /// The proxy counts a request from its first hook to its access-log hook;
    /// every increment is paired with one [`Self::dec_active_requests`].
    pub fn inc_active_requests(&self) {
        self.active_requests.inc();
    }

    /// Decrement active request counter
    pub fn dec_active_requests(&self) {
        self.active_requests.dec();
    }

    /// Record an attempt at sending a request to `upstream`: one per target
    /// selection, the first try and each retry alike.
    ///
    /// `upstream` and `route` are ids from the configuration.
    pub fn record_upstream_attempt(&self, upstream: &str, route: &str) {
        self.upstream_attempts
            .with_label_values(&[upstream, route])
            .inc();
    }

    /// Record an attempt that failed at the upstream, once per attempt, where
    /// the failure is reported to the target's circuit breaker.
    ///
    /// `reason` is one of a fixed set of values (see
    /// [`Self::UPSTREAM_FAILURE_REASONS`]), never taken from the request.
    pub fn record_upstream_failure(&self, upstream: &str, route: &str, reason: &str) {
        self.upstream_failures
            .with_label_values(&[upstream, route, reason])
            .inc();
    }

    /// Record a request that was not sent to the upstream again after an
    /// error because it might have been acted on, its body could not be
    /// replayed, or it had made the route's `max-attempts`.
    ///
    /// `reason` is one of a fixed set of values, `non_idempotent_method`,
    /// `retry_buffer_truncated` or `max_attempts`, never taken from the
    /// request.
    pub fn record_retry_refused(&self, reason: &str) {
        self.retries_refused.with_label_values(&[reason]).inc();
    }

    /// The `reason` values [`Self::record_upstream_failure`] is given.
    pub const UPSTREAM_FAILURE_REASONS: &'static [&'static str] = &[
        "connect_timeout",
        "connect_refused",
        "connect_error",
        "tls_error",
        "read_timeout",
        "write_timeout",
        "read_error",
        "write_error",
        "connection_closed",
        "h2_error",
        "status_5xx",
        "no_response",
        "other",
    ];

    /// The gauge value of a circuit breaker state: 0 closed, 1 open,
    /// 2 half-open.
    #[must_use]
    pub fn circuit_breaker_state_value(state: CircuitBreakerState) -> i64 {
        match state {
            CircuitBreakerState::Closed => 0,
            CircuitBreakerState::Open => 1,
            CircuitBreakerState::HalfOpen => 2,
        }
    }

    /// Set the circuit breaker state of `target` in `upstream`.
    ///
    /// `target` is the target as configured (or discovered), the key the
    /// upstream's breakers are kept under; never a value from the request.
    pub fn set_circuit_breaker_state(
        &self,
        upstream: &str,
        target: &str,
        state: CircuitBreakerState,
    ) {
        self.circuit_breaker_state
            .with_label_values(&[upstream, target])
            .set(Self::circuit_breaker_state_value(state));
    }

    /// Record agent call latency
    pub fn record_agent_latency(&self, agent: &str, event: &str, duration: Duration) {
        self.agent_latency
            .with_label_values(&[agent, event])
            .observe(duration.as_secs_f64());
    }

    /// Record agent timeout
    pub fn record_agent_timeout(&self, agent: &str, event: &str) {
        self.agent_timeouts.with_label_values(&[agent, event]).inc();
    }

    /// Record a blocked request
    pub fn record_blocked_request(&self, reason: &str) {
        self.blocked_requests.with_label_values(&[reason]).inc();
    }

    /// Placeholder used when a client-supplied MCP name is not one the route
    /// declares, so it cannot become its own metric series.
    pub const MCP_TARGET_OTHER: &'static str = "<other>";

    /// Record an MCP call.
    ///
    /// `method` and `target` come from the request *body*, which is where the
    /// policy engine resolves them: the mirrored `Mcp-Method` and `Mcp-Name`
    /// headers can disagree with it, and this must count what the server will
    /// actually execute.
    ///
    /// Both are client-supplied, so both are bounded before they become labels:
    /// use [`Self::bounded_mcp_label`] on each. Without that, a client can mint
    /// an unbounded number of series by calling `tools/call` with random names.
    ///
    /// `decision` is one of a fixed set: `allowed`, `denied`, `rate_limited`,
    /// `unsupported`, or `insufficient_scope` (outside the caller's grants).
    pub fn record_mcp_call(&self, route: &str, method: &str, target: &str, decision: &str) {
        self.mcp_calls
            .with_label_values(&[route, method, target, decision])
            .inc();
    }

    /// Count entries removed from a `tools/list`, `resources/list` or
    /// `prompts/list` response because the route forbids calling them.
    ///
    /// A route where this is persistently non-zero is one whose upstream offers
    /// more than the route permits -- normal for a gateway, and worth being
    /// able to see rather than infer.
    pub fn record_mcp_listing_filtered(&self, route: &str, method: &str, hidden: u64) {
        self.mcp_listing_filtered
            .with_label_values(&[route, method])
            .inc_by(hidden);
    }

    /// Count an authentication decision on an MCP route with
    /// `authorization`. `outcome` is `allowed`, `missing`, `invalid`,
    /// `expired`, `audience`, `issuer` or `unavailable`, or
    /// `insufficient_scope` for an authenticated request (already counted as
    /// `allowed`) that its grants then do not cover.
    pub fn record_mcp_auth_decision(&self, route: &str, outcome: &str) {
        self.mcp_auth_decisions
            .with_label_values(&[route, outcome])
            .inc();
    }

    /// Count a fetch of a route's signing keys. `result` is `success` or
    /// `failure`.
    pub fn record_mcp_auth_jwks_refresh(&self, route: &str, result: &str) {
        self.mcp_auth_jwks_refresh
            .with_label_values(&[route, result])
            .inc();
    }

    /// Count a token request for an upstream MCP server. `upstream` is the
    /// upstream's configured id, `result` is `success` or `failure`.
    pub fn record_mcp_upstream_token_fetch(&self, upstream: &str, result: &str) {
        self.mcp_upstream_token_fetch
            .with_label_values(&[upstream, result])
            .inc();
    }

    /// Set the age of the key set a route uses.
    pub fn set_mcp_auth_jwks_age(&self, route: &str, seconds: i64) {
        self.mcp_auth_jwks_age
            .with_label_values(&[route])
            .set(seconds);
    }

    /// Drop the key set age of a route that no longer has one.
    pub fn clear_mcp_auth_jwks_age(&self, route: &str) {
        let _ = self.mcp_auth_jwks_age.remove_label_values(&[route]);
    }

    /// Record an A2A call.
    ///
    /// `method` comes from the request body and must already be bounded (the
    /// proxy's `agentic::a2a::method_label`). `decision` is `allowed`,
    /// `denied` or `rate_limited`.
    pub fn record_a2a_call(&self, route: &str, method: &str, decision: &str) {
        self.a2a_calls
            .with_label_values(&[route, method, decision])
            .inc();
    }

    /// Count agent-card capabilities turned off because the route refuses the
    /// method a client would use them through.
    pub fn record_a2a_card_filtered(&self, route: &str, hidden: u64) {
        self.a2a_card_filtered
            .with_label_values(&[route])
            .inc_by(hidden);
    }

    /// Reduce a client-supplied MCP name to something safe to use as a label.
    ///
    /// Returns the name when the route's configuration mentions it, and
    /// [`Self::MCP_TARGET_OTHER`] otherwise, so the number of series a route can
    /// produce is bounded by how many names its own config lists.
    ///
    /// An empty `declared` means the route allows everything, which is a policy
    /// decision and not a licence to emit unbounded labels: everything is
    /// reported as `<other>` in that case.
    pub fn bounded_mcp_label<'a>(name: &str, declared: &'a [String]) -> &'a str {
        declared
            .iter()
            .find(|d| d.as_str() == name)
            .map(String::as_str)
            .unwrap_or(Self::MCP_TARGET_OTHER)
    }

    /// Record PII detection in inference response
    pub fn record_pii_detected(&self, route: &str, category: &str) {
        self.pii_detected_total
            .with_label_values(&[route, category])
            .inc();
    }

    /// Record request body size
    pub fn record_request_body_size(&self, route: &str, size_bytes: usize) {
        self.request_body_size
            .with_label_values(&[route])
            .observe(size_bytes as f64);
    }

    /// Record response body size
    pub fn record_response_body_size(&self, route: &str, size_bytes: usize) {
        self.response_body_size
            .with_label_values(&[route])
            .observe(size_bytes as f64);
    }

    /// Record TLS handshake duration
    pub fn record_tls_handshake(&self, version: &str, duration: Duration) {
        self.tls_handshake_duration
            .with_label_values(&[version])
            .observe(duration.as_secs_f64());
    }

    /// Set the process gauges from a fresh `sampler` reading. Nothing is
    /// set when the process cannot be read, so the gauges keep their last
    /// value rather than drop to zero.
    pub fn update_system_metrics(&self, sampler: &mut ProcessSampler) {
        let Some(sample) = sampler.sample() else {
            return;
        };
        self.memory_usage
            .set(i64::try_from(sample.resident_bytes).unwrap_or(i64::MAX));
        if let Some(cpu) = sample.cpu_percent {
            self.cpu_usage.set(cpu);
        }
    }

    /// Set open connections count
    pub fn set_open_connections(&self, count: i64) {
        self.open_connections.set(count);
    }

    // === WebSocket Metrics ===

    /// Record a WebSocket frame being processed
    ///
    /// # Arguments
    /// * `route` - The route ID
    /// * `direction` - Frame direction: "c2s" (client to server) or "s2c" (server to client)
    /// * `opcode` - Frame opcode: "text", "binary", "ping", "pong", "close", "continuation"
    /// * `decision` - Inspection decision: "allow", "drop", or "close"
    pub fn record_websocket_frame(
        &self,
        route: &str,
        direction: &str,
        opcode: &str,
        decision: &str,
    ) {
        self.websocket_frames_total
            .with_label_values(&[route, direction, opcode, decision])
            .inc();
    }

    /// Record a WebSocket connection with inspection enabled
    pub fn record_websocket_connection(&self, route: &str) {
        self.websocket_connections_total
            .with_label_values(&[route])
            .inc();
    }

    /// Record WebSocket frame inspection duration
    /// Record one streamed request body chunk sent to the body agents: its
    /// size, and how long the agents took over it.
    pub fn record_agent_body_chunk(&self, route: &str, bytes: usize, duration: Duration) {
        self.agent_body_chunks_total
            .with_label_values(&[route])
            .inc();
        self.agent_body_bytes_total
            .with_label_values(&[route])
            .inc_by(bytes as u64);
        self.agent_body_chunk_duration
            .with_label_values(&[route])
            .observe(duration.as_secs_f64());
    }

    /// Record a request body whose agents spent their `body-agent-time-ms`;
    /// `failure_mode` is `closed` (refused) or `open` (sent on without them).
    pub fn record_agent_body_time_exceeded(&self, route: &str, failure_mode: &str) {
        self.agent_body_time_exceeded_total
            .with_label_values(&[route, failure_mode])
            .inc();
    }

    pub fn record_websocket_inspection_duration(&self, route: &str, duration: Duration) {
        self.websocket_inspection_duration
            .with_label_values(&[route])
            .observe(duration.as_secs_f64());
    }

    /// Record WebSocket frame size
    ///
    /// # Arguments
    /// * `route` - The route ID
    /// * `direction` - Frame direction: "c2s" or "s2c"
    /// * `opcode` - Frame opcode
    /// * `size_bytes` - Frame payload size in bytes
    pub fn record_websocket_frame_size(
        &self,
        route: &str,
        direction: &str,
        opcode: &str,
        size_bytes: usize,
    ) {
        self.websocket_frame_size
            .with_label_values(&[route, direction, opcode])
            .observe(size_bytes as f64);
    }

    // === Decompression Metrics ===

    /// Record a successful body decompression
    ///
    /// # Arguments
    /// * `encoding` - Content-Encoding (gzip, deflate, br)
    /// * `ratio` - Decompression ratio (decompressed_size / compressed_size)
    pub fn record_decompression_success(&self, encoding: &str, ratio: f64) {
        self.decompression_total
            .with_label_values(&[encoding, "success"])
            .inc();
        self.decompression_ratio
            .with_label_values(&[encoding])
            .observe(ratio);
    }

    /// Record a failed body decompression, or a request body that is not
    /// decoded
    ///
    /// # Arguments
    /// * `encoding` - Content-Encoding (`gzip`, `deflate`, `br`, or `other`
    ///   for any other coding or for several): a fixed set, so the label
    ///   stays bounded
    /// * `reason` - Failure reason (ratio_exceeded, size_exceeded,
    ///   invalid_data, unsupported, io_error, not_decoded)
    pub fn record_decompression_failure(&self, encoding: &str, reason: &str) {
        self.decompression_total
            .with_label_values(&[encoding, reason])
            .inc();
    }

    /// Record a successful shadow request
    ///
    /// # Arguments
    /// * `route` - Route ID
    /// * `upstream` - Shadow upstream ID
    /// * `duration` - Shadow request duration
    pub fn record_shadow_success(&self, route: &str, upstream: &str, duration: Duration) {
        self.shadow_requests_total
            .with_label_values(&[route, upstream, "success"])
            .inc();
        self.shadow_latency_seconds
            .with_label_values(&[route, upstream])
            .observe(duration.as_secs_f64());
    }

    /// Record a failed shadow request
    ///
    /// # Arguments
    /// * `route` - Route ID
    /// * `upstream` - Shadow upstream ID
    /// * `error_type` - Error type (upstream_not_found, timeout, connection_failed, request_failed)
    pub fn record_shadow_error(&self, route: &str, upstream: &str, error_type: &str) {
        self.shadow_requests_total
            .with_label_values(&[route, upstream, "error"])
            .inc();
        self.shadow_errors_total
            .with_label_values(&[route, upstream, error_type])
            .inc();
    }

    /// Record a shadow request timeout
    ///
    /// # Arguments
    /// * `route` - Route ID
    /// * `upstream` - Shadow upstream ID
    /// * `duration` - Time before timeout
    pub fn record_shadow_timeout(&self, route: &str, upstream: &str, duration: Duration) {
        self.shadow_requests_total
            .with_label_values(&[route, upstream, "timeout"])
            .inc();
        self.shadow_errors_total
            .with_label_values(&[route, upstream, "timeout"])
            .inc();
        self.shadow_latency_seconds
            .with_label_values(&[route, upstream])
            .observe(duration.as_secs_f64());
    }
}

/// Structured log entry for audit logging
#[derive(Debug, serde::Serialize)]
pub struct AuditLogEntry {
    pub timestamp: String,
    pub correlation_id: String,
    pub event_type: String,
    pub route: Option<String>,
    pub client_addr: Option<String>,
    pub user_agent: Option<String>,
    pub method: String,
    pub path: String,
    pub status: Option<u16>,
    pub duration_ms: u64,
    pub upstream: Option<String>,
    pub waf_decision: Option<WafDecision>,
    pub agent_decisions: Vec<AgentDecision>,
    pub error: Option<String>,
    pub tags: Vec<String>,
}

/// WAF decision details for audit logging
#[derive(Debug, serde::Serialize)]
pub struct WafDecision {
    pub action: String,
    pub rule_ids: Vec<String>,
    pub confidence: f32,
    pub reason: String,
    pub matched_data: Option<String>,
}

/// Agent decision details for audit logging
#[derive(Debug, serde::Serialize)]
pub struct AgentDecision {
    pub agent_name: String,
    pub event: String,
    pub action: String,
    pub latency_ms: u64,
    pub metadata: serde_json::Value,
}

impl AuditLogEntry {
    /// Create a new audit log entry
    pub fn new(correlation_id: String, method: String, path: String) -> Self {
        Self {
            timestamp: chrono::Utc::now().to_rfc3339(),
            correlation_id,
            event_type: "request".to_string(),
            route: None,
            client_addr: None,
            user_agent: None,
            method,
            path,
            status: None,
            duration_ms: 0,
            upstream: None,
            waf_decision: None,
            agent_decisions: vec![],
            error: None,
            tags: vec![],
        }
    }

    /// Write the audit log entry
    pub fn write(&self) {
        match serde_json::to_string(self) {
            Ok(json) => println!("AUDIT: {}", json),
            Err(e) => error!("Failed to serialize audit log: {}", e),
        }
    }
}

/// Health check status for components
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum HealthStatus {
    Healthy,
    Degraded,
    Unhealthy,
}

/// Component health information
#[derive(Debug, Clone, serde::Serialize)]
pub struct ComponentHealth {
    pub name: String,
    pub status: HealthStatus,
    pub last_check: chrono::DateTime<chrono::Utc>,
    pub consecutive_failures: u32,
    pub error_message: Option<String>,
}

/// Global health status aggregator
///
/// Tracks the health of all system components (upstreams, agents, etc.)
/// and provides aggregate status for health endpoints.
pub struct ComponentHealthTracker {
    components: parking_lot::RwLock<Vec<ComponentHealth>>,
}

impl Default for ComponentHealthTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ComponentHealthTracker {
    /// Create new health checker
    pub fn new() -> Self {
        Self {
            components: parking_lot::RwLock::new(vec![]),
        }
    }

    /// Update component health
    pub fn update_component(&self, name: String, status: HealthStatus, error: Option<String>) {
        let mut components = self.components.write();

        if let Some(component) = components.iter_mut().find(|c| c.name == name) {
            component.status = status;
            component.last_check = chrono::Utc::now();
            component.error_message = error;

            if status != HealthStatus::Healthy {
                component.consecutive_failures += 1;
            } else {
                component.consecutive_failures = 0;
            }
        } else {
            components.push(ComponentHealth {
                name,
                status,
                last_check: chrono::Utc::now(),
                consecutive_failures: if status != HealthStatus::Healthy {
                    1
                } else {
                    0
                },
                error_message: error,
            });
        }
    }

    /// Get overall health status
    pub fn get_status(&self) -> HealthStatus {
        let components = self.components.read();

        if components.is_empty() {
            return HealthStatus::Healthy;
        }

        let unhealthy_count = components
            .iter()
            .filter(|c| c.status == HealthStatus::Unhealthy)
            .count();
        let degraded_count = components
            .iter()
            .filter(|c| c.status == HealthStatus::Degraded)
            .count();

        if unhealthy_count > 0 {
            HealthStatus::Unhealthy
        } else if degraded_count > 0 {
            HealthStatus::Degraded
        } else {
            HealthStatus::Healthy
        }
    }

    /// Get detailed health report
    pub fn get_report(&self) -> Vec<ComponentHealth> {
        self.components.read().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_metrics_creation() {
        let metrics = RequestMetrics::new().expect("Failed to create metrics");

        // Record a request
        metrics.record_request("test_route", "GET", 200, Duration::from_millis(100));

        // Verify active requests tracking
        metrics.inc_active_requests();
        metrics.dec_active_requests();

        // Record upstream attempt
        metrics.record_upstream_attempt("backend1", "test_route");
    }

    #[test]
    fn status_label_is_the_decimal_code_for_every_valid_status() {
        for status in 100..=999u16 {
            assert_eq!(status_str(status), status.to_string());
        }
    }

    #[test]
    fn status_label_is_the_same_string_on_every_call() {
        // Common codes (200, 404, 503) and uncommon ones, including both ends
        // of the range (100, 299, 418, 599, 999).
        for status in [100u16, 200, 299, 404, 418, 503, 599, 999] {
            let first = status_str(status);
            let second = status_str(status);
            assert_eq!(first, status.to_string());
            assert_eq!(
                first.as_ptr(),
                second.as_ptr(),
                "status {status} produced a new string on the second call"
            );
        }
    }

    #[test]
    fn status_label_groups_values_outside_the_status_code_range() {
        for status in [0u16, 1, 99, 1000, 1234, u16::MAX] {
            assert_eq!(status_str(status), "<other>", "status {status}");
        }
    }

    #[test]
    fn bounded_method_label_keeps_standard_methods() {
        for method in [
            "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH",
        ] {
            assert_eq!(RequestMetrics::bounded_method_label(method), method);
        }
    }

    #[test]
    fn bounded_method_label_maps_other_methods_to_one_value() {
        for method in ["PURGE", "PROPFIND", "X-Custom", "GETX", "GE", ""] {
            assert_eq!(
                RequestMetrics::bounded_method_label(method),
                RequestMetrics::METHOD_OTHER,
                "{method:?}"
            );
        }
    }

    #[test]
    fn bounded_method_label_is_case_sensitive() {
        for method in ["get", "Get", "post", "patch", "Options"] {
            assert_eq!(
                RequestMetrics::bounded_method_label(method),
                RequestMetrics::METHOD_OTHER,
                "{method:?}"
            );
        }
    }

    #[test]
    fn bounded_method_label_is_the_same_string_on_every_call() {
        // The standard methods, and values that map to `<other>`.
        for method in [
            "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH",
            "PURGE", "get", "",
        ] {
            let first = RequestMetrics::bounded_method_label(method);
            let second = RequestMetrics::bounded_method_label(method);
            assert_eq!(
                first.as_ptr(),
                second.as_ptr(),
                "method {method:?} produced a new string on the second call"
            );
        }
    }

    /// The process gauges hold this process's own readings: its resident
    /// memory (not the machine's total), and its CPU usage only from the
    /// second reading on, when there is an interval to measure it over.
    #[test]
    fn system_metrics_are_the_process_readings() {
        let registry = Registry::new();
        let metrics = RequestMetrics::new_with_registry(&registry).expect("metrics register");
        let Some(mut sampler) = ProcessSampler::new() else {
            // Not supported on this platform: nothing to check.
            return;
        };
        let gauge = |name: &str| {
            registry
                .gather()
                .iter()
                .find(|f| f.name() == name)
                .map(|f| f.get_metric()[0].get_gauge().value())
        };

        metrics.update_system_metrics(&mut sampler);
        let resident = gauge("zentinel_memory_usage_bytes").expect("memory gauge");
        assert!(resident > 0.0, "resident memory {resident}");
        assert_eq!(
            gauge("zentinel_cpu_usage_percent"),
            Some(0.0),
            "no CPU reading before there is an interval"
        );

        // Use some CPU, so the second reading has something to report.
        let start = std::time::Instant::now();
        let mut x = 0u64;
        while start.elapsed() < Duration::from_millis(300) {
            x = std::hint::black_box(x.wrapping_add(1));
        }
        let second = sampler.sample().expect("second reading");
        assert!(second.resident_bytes > 0);
        let cpu = second.cpu_percent.expect("CPU usage on the second reading");
        assert!(cpu >= 0.0, "cpu {cpu}");
    }

    #[test]
    fn test_audit_log() {
        let mut entry = AuditLogEntry::new(
            "test-correlation-id".to_string(),
            "GET".to_string(),
            "/api/test".to_string(),
        );

        entry.status = Some(200);
        entry.duration_ms = 150;
        entry.tags.push("test".to_string());

        // This would write to stdout in production
        // For testing, we just verify it serializes correctly
        let json = serde_json::to_string(&entry).expect("Failed to serialize audit log");
        assert!(json.contains("test-correlation-id"));
    }

    #[test]
    fn test_health_checker() {
        let checker = ComponentHealthTracker::new();

        // Initially healthy
        assert_eq!(checker.get_status(), HealthStatus::Healthy);

        // Add healthy component
        checker.update_component("upstream1".to_string(), HealthStatus::Healthy, None);
        assert_eq!(checker.get_status(), HealthStatus::Healthy);

        // Add degraded component
        checker.update_component(
            "agent1".to_string(),
            HealthStatus::Degraded,
            Some("Slow response".to_string()),
        );
        assert_eq!(checker.get_status(), HealthStatus::Degraded);

        // Add unhealthy component
        checker.update_component(
            "upstream2".to_string(),
            HealthStatus::Unhealthy,
            Some("Connection refused".to_string()),
        );
        assert_eq!(checker.get_status(), HealthStatus::Unhealthy);
    }
}

#[cfg(test)]
mod mcp_label_bounding_tests {
    use super::*;

    #[test]
    fn a_declared_name_is_reported_as_itself() {
        let declared = vec!["get_weather".to_string(), "search_docs".to_string()];
        assert_eq!(
            RequestMetrics::bounded_mcp_label("get_weather", &declared),
            "get_weather"
        );
    }

    #[test]
    fn an_undeclared_name_cannot_mint_a_series() {
        // The point of the bound: a client calling tools/call with arbitrary
        // names must not be able to create unbounded Prometheus series.
        let declared = vec!["get_weather".to_string()];
        for attacker_supplied in ["../../etc/passwd", "a".repeat(4096).as_str(), "🙂", ""] {
            assert_eq!(
                RequestMetrics::bounded_mcp_label(attacker_supplied, &declared),
                RequestMetrics::MCP_TARGET_OTHER
            );
        }
    }

    #[test]
    fn allowing_everything_still_bounds_the_label() {
        // An empty allowlist means the route permits any tool. That is a policy
        // decision, not permission to emit a label per distinct name.
        let declared: Vec<String> = Vec::new();
        assert_eq!(
            RequestMetrics::bounded_mcp_label("anything_at_all", &declared),
            RequestMetrics::MCP_TARGET_OTHER
        );
    }

    #[test]
    fn matching_is_exact_rather_than_prefix() {
        let declared = vec!["get_weather".to_string()];
        assert_eq!(
            RequestMetrics::bounded_mcp_label("get_weather_secret", &declared),
            RequestMetrics::MCP_TARGET_OTHER
        );
    }
}
