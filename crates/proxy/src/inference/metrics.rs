//! Inference-specific metrics for budget and cost tracking.
//!
//! Provides Prometheus metrics for:
//! - Token budget usage per tenant
//! - Budget alerts and exhaustion events
//! - Cost attribution per model and route

use anyhow::{Context, Result};
use prometheus::{
    register_counter_vec, register_histogram_vec, register_int_counter, register_int_counter_vec,
    register_int_gauge, register_int_gauge_vec, CounterVec, HistogramVec, IntCounter,
    IntCounterVec, IntGauge, IntGaugeVec,
};

use std::sync::{Arc, OnceLock};

use zentinel_common::budget::{BudgetAlert, BudgetCheckResult, CostResult};
use zentinel_common::ids::Scope;

/// The process's inference metrics, registered once.
static INFERENCE_METRICS: OnceLock<Arc<InferenceMetrics>> = OnceLock::new();

/// The inference metrics, if `init_inference_metrics` registered them.
pub fn get_inference_metrics() -> Option<Arc<InferenceMetrics>> {
    INFERENCE_METRICS.get().cloned()
}

/// Register the inference metrics with the default Prometheus registry (the
/// one the metrics endpoint serves). Returns them when already registered.
pub fn init_inference_metrics() -> Result<Arc<InferenceMetrics>> {
    if let Some(metrics) = INFERENCE_METRICS.get() {
        return Ok(metrics.clone());
    }
    let metrics = Arc::new(InferenceMetrics::new()?);
    Ok(INFERENCE_METRICS.get_or_init(|| metrics).clone())
}

/// Inference-specific metrics collector.
///
/// Tracks token budgets, costs, and inference-specific metrics with
/// namespace/service labels for multi-tenant observability.
pub struct InferenceMetrics {
    // Budget metrics
    /// Budget limit by tenant (gauge)
    budget_limit: IntGaugeVec,
    /// Tokens used in current period (counter)
    budget_used: IntCounterVec,
    /// Budget remaining (gauge, can be negative)
    budget_remaining: IntGaugeVec,
    /// Budget exhausted events (counter)
    budget_exhausted: IntCounterVec,
    /// Budget alerts fired (counter)
    budget_alerts: IntCounterVec,

    // Cost metrics
    /// Total cost by model and route (counter)
    cost_total: CounterVec,
    /// Input tokens by model and route (counter)
    input_tokens_total: IntCounterVec,
    /// Output tokens by model and route (counter)
    output_tokens_total: IntCounterVec,
    /// Request cost histogram (histogram)
    cost_per_request: HistogramVec,

    // Virtual key metrics. The key label is a key name from the
    // configuration, never a value a client sent.
    /// Total cost by virtual key (counter)
    key_cost_total: CounterVec,
    /// Tokens by virtual key and direction (counter)
    key_tokens_total: IntCounterVec,

    // Exact-match response cache metrics (#941)
    /// Requests answered from the cache, by route
    cache_hits: IntCounterVec,
    /// Cacheable requests not in the cache, by route
    cache_misses: IntCounterVec,
    /// Responses stored, by route
    cache_stores: IntCounterVec,
    /// Responses to misses not stored, by route and reason
    cache_not_stored: IntCounterVec,
    /// Entries evicted to make room
    cache_evictions: IntCounter,
    /// Bytes the stored entries are counted as
    cache_bytes: IntGauge,
}

impl InferenceMetrics {
    /// Create new inference metrics and register with Prometheus.
    pub fn new() -> Result<Self> {
        // Cost buckets in dollars (from 0.0001 to 10.0)
        let cost_buckets = vec![
            0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0, 10.0,
        ];

        let budget_limit = register_int_gauge_vec!(
            "zentinel_inference_budget_limit",
            "Token budget limit per tenant",
            &["namespace", "service", "route", "tenant"]
        )
        .context("Failed to register inference_budget_limit metric")?;

        let budget_used = register_int_counter_vec!(
            "zentinel_inference_budget_used_total",
            "Total tokens consumed against budget",
            &["namespace", "service", "route", "tenant"]
        )
        .context("Failed to register inference_budget_used metric")?;

        let budget_remaining = register_int_gauge_vec!(
            "zentinel_inference_budget_remaining",
            "Tokens remaining in budget (can be negative if over)",
            &["namespace", "service", "route", "tenant"]
        )
        .context("Failed to register inference_budget_remaining metric")?;

        let budget_exhausted = register_int_counter_vec!(
            "zentinel_inference_budget_exhausted_total",
            "Number of requests blocked due to exhausted budget",
            &["namespace", "service", "route", "tenant"]
        )
        .context("Failed to register inference_budget_exhausted metric")?;

        let budget_alerts = register_int_counter_vec!(
            "zentinel_inference_budget_alerts_total",
            "Number of budget alert thresholds crossed",
            &["namespace", "service", "route", "tenant", "threshold"]
        )
        .context("Failed to register inference_budget_alerts metric")?;

        let cost_total = register_counter_vec!(
            "zentinel_inference_cost_total",
            "Total cost of inference requests",
            &["namespace", "service", "route", "model", "currency"]
        )
        .context("Failed to register inference_cost_total metric")?;

        let input_tokens_total = register_int_counter_vec!(
            "zentinel_inference_input_tokens_total",
            "Total input tokens processed",
            &["namespace", "service", "route", "model"]
        )
        .context("Failed to register inference_input_tokens metric")?;

        let output_tokens_total = register_int_counter_vec!(
            "zentinel_inference_output_tokens_total",
            "Total output tokens generated",
            &["namespace", "service", "route", "model"]
        )
        .context("Failed to register inference_output_tokens metric")?;

        let cost_per_request = register_histogram_vec!(
            "zentinel_inference_cost_per_request",
            "Cost per inference request in dollars",
            &["namespace", "service", "route", "model"],
            cost_buckets
        )
        .context("Failed to register inference_cost_per_request metric")?;

        let key_cost_total = register_counter_vec!(
            "zentinel_inference_key_cost_total",
            "Total cost of inference requests per virtual key",
            &["namespace", "service", "route", "key", "currency"]
        )
        .context("Failed to register inference_key_cost_total metric")?;

        let key_tokens_total = register_int_counter_vec!(
            "zentinel_inference_key_tokens_total",
            "Tokens of inference requests per virtual key, by direction (input or output)",
            &["namespace", "service", "route", "key", "direction"]
        )
        .context("Failed to register inference_key_tokens_total metric")?;

        let cache_hits = register_int_counter_vec!(
            "zentinel_inference_cache_hits_total",
            "Inference requests answered from the response cache",
            &["route"]
        )
        .context("Failed to register inference_cache_hits metric")?;

        let cache_misses = register_int_counter_vec!(
            "zentinel_inference_cache_misses_total",
            "Cacheable inference requests not found in the response cache",
            &["route"]
        )
        .context("Failed to register inference_cache_misses metric")?;

        let cache_stores = register_int_counter_vec!(
            "zentinel_inference_cache_stores_total",
            "Inference responses stored in the response cache",
            &["route"]
        )
        .context("Failed to register inference_cache_stores metric")?;

        let cache_not_stored = register_int_counter_vec!(
            "zentinel_inference_cache_not_stored_total",
            "Responses to cache misses that were not stored, by reason",
            &["route", "reason"]
        )
        .context("Failed to register inference_cache_not_stored metric")?;

        let cache_evictions = register_int_counter!(
            "zentinel_inference_cache_evictions_total",
            "Entries evicted from the inference response cache to make room"
        )
        .context("Failed to register inference_cache_evictions metric")?;

        let cache_bytes = register_int_gauge!(
            "zentinel_inference_cache_bytes",
            "Bytes held by the inference response cache"
        )
        .context("Failed to register inference_cache_bytes metric")?;

        Ok(Self {
            budget_limit,
            budget_used,
            budget_remaining,
            budget_exhausted,
            budget_alerts,
            cost_total,
            input_tokens_total,
            output_tokens_total,
            cost_per_request,
            key_cost_total,
            key_tokens_total,
            cache_hits,
            cache_misses,
            cache_stores,
            cache_not_stored,
            cache_evictions,
            cache_bytes,
        })
    }

    /// Record a request on `route` answered from the response cache.
    pub fn record_cache_hit(&self, route: &str) {
        self.cache_hits.with_label_values(&[route]).inc();
    }

    /// Record a cacheable request on `route` not found in the response cache.
    pub fn record_cache_miss(&self, route: &str) {
        self.cache_misses.with_label_values(&[route]).inc();
    }

    /// Record a response of `route` stored in the response cache.
    pub fn record_cache_store(&self, route: &str) {
        self.cache_stores.with_label_values(&[route]).inc();
    }

    /// Record a response to a miss on `route` that was not stored.
    pub fn record_cache_not_stored(&self, route: &str, reason: &str) {
        self.cache_not_stored
            .with_label_values(&[route, reason])
            .inc();
    }

    /// Record entries evicted from the response cache.
    pub fn record_cache_evictions(&self, count: u64) {
        self.cache_evictions.inc_by(count);
    }

    /// Set the bytes the response cache holds.
    pub fn set_cache_bytes(&self, bytes: usize) {
        self.cache_bytes
            .set(i64::try_from(bytes).unwrap_or(i64::MAX));
    }

    /// Extract namespace and service strings from a scope.
    #[inline]
    fn scope_labels(scope: &Scope) -> (&str, &str) {
        match scope {
            Scope::Global => ("", ""),
            Scope::Namespace(ns) => (ns.as_str(), ""),
            Scope::Service { namespace, service } => (namespace.as_str(), service.as_str()),
        }
    }

    /// Record a budget check result.
    pub fn record_budget_check(
        &self,
        route: &str,
        tenant: &str,
        result: &BudgetCheckResult,
        budget_limit: u64,
        scope: &Scope,
    ) {
        let (namespace, service) = Self::scope_labels(scope);

        // Set the budget limit gauge
        self.budget_limit
            .with_label_values(&[namespace, service, route, tenant])
            .set(budget_limit as i64);

        // Record exhausted events
        if matches!(result, BudgetCheckResult::Exhausted { .. }) {
            self.budget_exhausted
                .with_label_values(&[namespace, service, route, tenant])
                .inc();
        }
    }

    /// Record token usage against a budget.
    pub fn record_budget_usage(
        &self,
        route: &str,
        tenant: &str,
        tokens: u64,
        remaining: i64,
        scope: &Scope,
    ) {
        let (namespace, service) = Self::scope_labels(scope);

        self.budget_used
            .with_label_values(&[namespace, service, route, tenant])
            .inc_by(tokens);

        self.budget_remaining
            .with_label_values(&[namespace, service, route, tenant])
            .set(remaining);
    }

    /// Record a budget alert.
    pub fn record_budget_alert(&self, route: &str, alert: &BudgetAlert, scope: &Scope) {
        let (namespace, service) = Self::scope_labels(scope);

        // Format threshold as percentage string
        let threshold_str = format!("{:.0}", alert.threshold * 100.0);

        self.budget_alerts
            .with_label_values(&[namespace, service, route, &alert.tenant, &threshold_str])
            .inc();
    }

    /// Record the cost of a request made with the virtual key named `key`.
    pub fn record_key_cost(&self, route: &str, key: &str, cost: &CostResult, scope: &Scope) {
        let (namespace, service) = Self::scope_labels(scope);
        self.key_cost_total
            .with_label_values(&[namespace, service, route, key, &cost.currency])
            .inc_by(cost.total_cost);
        self.key_tokens_total
            .with_label_values(&[namespace, service, route, key, "input"])
            .inc_by(cost.input_tokens);
        self.key_tokens_total
            .with_label_values(&[namespace, service, route, key, "output"])
            .inc_by(cost.output_tokens);
    }

    /// Record a cost result.
    pub fn record_cost(&self, route: &str, cost: &CostResult, scope: &Scope) {
        let (namespace, service) = Self::scope_labels(scope);

        // Record total cost
        self.cost_total
            .with_label_values(&[namespace, service, route, &cost.model, &cost.currency])
            .inc_by(cost.total_cost);

        // Record token counts
        self.input_tokens_total
            .with_label_values(&[namespace, service, route, &cost.model])
            .inc_by(cost.input_tokens);

        self.output_tokens_total
            .with_label_values(&[namespace, service, route, &cost.model])
            .inc_by(cost.output_tokens);

        // Record cost histogram
        self.cost_per_request
            .with_label_values(&[namespace, service, route, &cost.model])
            .observe(cost.total_cost);
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // Note: Prometheus metric registration is global and can conflict between tests.
    // These tests are disabled by default to avoid conflicts.

    #[test]
    #[ignore = "Requires isolated Prometheus registry"]
    fn test_metrics_creation() {
        let metrics = InferenceMetrics::new();
        assert!(metrics.is_ok());
    }

    #[test]
    fn test_scope_labels() {
        let (ns, svc) = InferenceMetrics::scope_labels(&Scope::Global);
        assert_eq!(ns, "");
        assert_eq!(svc, "");

        let ns_scope = Scope::Namespace("api".to_string());
        let (ns, svc) = InferenceMetrics::scope_labels(&ns_scope);
        assert_eq!(ns, "api");
        assert_eq!(svc, "");

        let svc_scope = Scope::Service {
            namespace: "api".to_string(),
            service: "payments".to_string(),
        };
        let (ns, svc) = InferenceMetrics::scope_labels(&svc_scope);
        assert_eq!(ns, "api");
        assert_eq!(svc, "payments");
    }
}
