//! Token budget tracker for per-tenant cumulative usage tracking.
//!
//! Unlike rate limiting (tokens per minute), budgets track cumulative usage
//! over longer periods (hourly, daily, monthly) with optional enforcement.

use dashmap::DashMap;
use prometheus::{register_int_counter_vec, register_int_gauge_vec, IntCounterVec, IntGaugeVec};
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::LazyLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::{debug, info, trace, warn};

use zentinel_common::budget::{
    BudgetAlert, BudgetCheckResult, TenantBudgetStatus, TokenBudgetConfig,
};

/// Prometheus metrics for tenant budget maps.
struct BudgetTrackerMetrics {
    /// Distinct tenants currently tracked, per route
    tenants: IntGaugeVec,
    /// Tenants evicted to enforce the max-tenants bound, per route
    evictions: IntCounterVec,
}

static TRACKER_METRICS: LazyLock<Option<BudgetTrackerMetrics>> = LazyLock::new(|| {
    let tenants = register_int_gauge_vec!(
        "zentinel_inference_budget_tenants",
        "Distinct tenants currently tracked by token budget trackers",
        &["route"]
    )
    .ok()?;
    let evictions = register_int_counter_vec!(
        "zentinel_inference_budget_tenant_evictions_total",
        "Tenant budget states evicted to enforce the max-tenants bound",
        &["route"]
    )
    .ok()?;
    Some(BudgetTrackerMetrics { tenants, evictions })
});

/// Per-tenant budget state tracking
struct TenantBudgetState {
    /// Period start time
    period_start: Instant,
    /// Period start time as Unix timestamp (for reporting)
    period_start_unix: u64,
    /// Tokens used in current period
    tokens_used: AtomicU64,
    /// Unused tokens of the previous period carried into this one (with
    /// `rollover`), on top of the configured limit. Set when the period
    /// starts and fixed for its length.
    carried_over: u64,
    /// Bitmask of alert thresholds that have been triggered
    /// Bit 0 = first threshold, Bit 1 = second, etc.
    alerts_fired: AtomicU8,
}

impl TenantBudgetState {
    fn new() -> Self {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        Self {
            period_start: Instant::now(),
            period_start_unix: now_unix,
            tokens_used: AtomicU64::new(0),
            carried_over: 0,
            alerts_fired: AtomicU8::new(0),
        }
    }

    /// The tokens this period allows: the configured `limit` plus what was
    /// carried over into it.
    fn allowance(&self, limit: u64) -> u64 {
        limit.saturating_add(self.carried_over)
    }

    fn tokens_used(&self) -> u64 {
        self.tokens_used.load(Ordering::Acquire)
    }

    fn add_tokens(&self, tokens: u64) {
        self.tokens_used.fetch_add(tokens, Ordering::AcqRel);
    }

    fn elapsed(&self) -> Duration {
        self.period_start.elapsed()
    }

    /// Start a new period, with `carried_over` unused tokens of the last one
    /// added to its allowance.
    fn reset(&mut self, carried_over: u64) {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        self.period_start = Instant::now();
        self.period_start_unix = now_unix;
        self.tokens_used.store(0, Ordering::Release);
        self.carried_over = carried_over;
        self.alerts_fired.store(0, Ordering::Release);
    }

    fn has_fired_alert(&self, threshold_index: u8) -> bool {
        let mask = 1u8 << threshold_index;
        (self.alerts_fired.load(Ordering::Acquire) & mask) != 0
    }

    fn mark_alert_fired(&self, threshold_index: u8) {
        let mask = 1u8 << threshold_index;
        self.alerts_fired.fetch_or(mask, Ordering::AcqRel);
    }
}

/// Token budget tracker for per-tenant usage tracking.
///
/// Tracks cumulative token usage over configurable periods (hourly, daily, monthly)
/// with support for:
/// - Configurable alert thresholds
/// - Hard or soft enforcement
/// - Optional burst allowance
/// - Period rollover
///
/// # Rollover
///
/// With `rollover`, the tokens a tenant left unused in a period raise its
/// allowance for the next one: the next period allows `limit` plus the
/// carry-over. The carry-over is capped at one period's `limit`, so a period
/// never allows more than twice the limit and unused tokens do not pile up
/// across periods. A period that went by without any request carried the
/// whole cap. The carry-over counts like the limit everywhere: in the check,
/// the alert thresholds, the burst allowance (which stays a fraction of the
/// configured limit, on top of the allowance) and [`status`](Self::status).
pub struct TokenBudgetTracker {
    /// Budget configuration
    config: TokenBudgetConfig,
    /// Per-tenant budget state
    tenants: DashMap<String, TenantBudgetState>,
    /// Route ID for logging
    route_id: String,
}

impl TokenBudgetTracker {
    /// Create a new token budget tracker with the given configuration.
    pub fn new(config: TokenBudgetConfig, route_id: impl Into<String>) -> Self {
        let route_id = route_id.into();

        info!(
            route_id = %route_id,
            period = ?config.period,
            limit = config.limit,
            enforce = config.enforce,
            rollover = config.rollover,
            "Created token budget tracker"
        );

        Self {
            config,
            tenants: DashMap::new(),
            route_id,
        }
    }

    /// Check if a request with the given token count is allowed.
    ///
    /// This does NOT consume tokens - call `record()` after the request completes.
    pub fn check(&self, tenant: &str, estimated_tokens: u64) -> BudgetCheckResult {
        let state = self.current_period_state(tenant);
        let period_secs = self.config.period.as_secs();
        let elapsed = state.elapsed();

        let current_used = state.tokens_used();
        let would_use = current_used + estimated_tokens;
        let allowance = state.allowance(self.config.limit);

        // Check against the period's allowance
        if would_use <= allowance {
            let remaining = allowance.saturating_sub(would_use);
            trace!(
                route_id = %self.route_id,
                tenant = tenant,
                current_used = current_used,
                estimated_tokens = estimated_tokens,
                remaining = remaining,
                "Budget check: allowed"
            );
            return BudgetCheckResult::Allowed { remaining };
        }

        // Check burst allowance
        if let Some(burst) = self.config.burst_allowance {
            let burst_limit = allowance + (self.config.limit as f64 * burst) as u64;
            if would_use <= burst_limit {
                let over_by = would_use - allowance;
                let remaining = (allowance as i64) - (would_use as i64);
                trace!(
                    route_id = %self.route_id,
                    tenant = tenant,
                    over_by = over_by,
                    "Budget check: soft limit (burst)"
                );
                return BudgetCheckResult::Soft { remaining, over_by };
            }
        }

        // Budget exhausted
        if self.config.enforce {
            let retry_after = period_secs.saturating_sub(elapsed.as_secs());
            debug!(
                route_id = %self.route_id,
                tenant = tenant,
                current_used = current_used,
                limit = allowance,
                retry_after_secs = retry_after,
                "Budget exhausted"
            );
            BudgetCheckResult::Exhausted {
                retry_after_secs: retry_after,
            }
        } else {
            // Not enforcing, just log and allow
            let over_by = would_use - allowance;
            let remaining = (allowance as i64) - (would_use as i64);
            debug!(
                route_id = %self.route_id,
                tenant = tenant,
                over_by = over_by,
                "Budget exceeded (not enforced)"
            );
            BudgetCheckResult::Soft { remaining, over_by }
        }
    }

    /// Record actual token usage after a request completes.
    ///
    /// Returns any budget alerts that should be fired.
    pub fn record(&self, tenant: &str, actual_tokens: u64) -> Vec<BudgetAlert> {
        let state = self.current_period_state(tenant);

        // Add tokens
        state.add_tokens(actual_tokens);
        let new_total = state.tokens_used();
        let allowance = state.allowance(self.config.limit);

        trace!(
            route_id = %self.route_id,
            tenant = tenant,
            tokens = actual_tokens,
            total = new_total,
            limit = allowance,
            "Recorded token usage"
        );

        // Check for alert thresholds, as fractions of the period's allowance
        let mut alerts = Vec::new();
        let usage_pct = new_total as f64 / allowance as f64;

        for (idx, &threshold) in self.config.alert_thresholds.iter().enumerate() {
            if usage_pct >= threshold && !state.has_fired_alert(idx as u8) {
                state.mark_alert_fired(idx as u8);

                let alert = BudgetAlert {
                    tenant: tenant.to_string(),
                    threshold,
                    tokens_used: new_total,
                    tokens_limit: allowance,
                    period_start: state.period_start_unix,
                };

                info!(
                    route_id = %self.route_id,
                    tenant = tenant,
                    threshold_pct = threshold * 100.0,
                    tokens_used = new_total,
                    tokens_limit = allowance,
                    "Budget alert threshold crossed"
                );

                alerts.push(alert);
            }
        }

        alerts
    }

    /// Get the current budget status for a tenant.
    ///
    /// `tokens_limit` is the period's allowance: the configured limit plus
    /// any tokens carried over into it (`tokens_carried_over`), and
    /// `tokens_remaining`, `usage_percent` and `exhausted` are against it.
    pub fn status(&self, tenant: &str) -> TenantBudgetStatus {
        let state = self.current_period_state(tenant);
        let period_secs = self.config.period.as_secs();

        let tokens_used = state.tokens_used();
        let allowance = state.allowance(self.config.limit);
        let tokens_remaining = allowance.saturating_sub(tokens_used);
        let usage_percent = (tokens_used as f64 / allowance as f64) * 100.0;
        let period_end = state.period_start_unix + period_secs;

        TenantBudgetStatus {
            tokens_used,
            tokens_limit: allowance,
            tokens_carried_over: state.carried_over,
            tokens_remaining,
            usage_percent,
            period_start: state.period_start_unix,
            period_end,
            exhausted: tokens_used >= allowance && self.config.enforce,
        }
    }

    /// Reset the budget period for a tenant.
    ///
    /// With `rollover`, the tokens the tenant left unused in the period that
    /// ends raise the allowance of the one that starts, up to one period's
    /// limit (see [`TokenBudgetTracker`]).
    pub fn reset_period(&self, tenant: &str) {
        if let Some(mut state) = self.tenants.get_mut(tenant) {
            let old_tokens = state.tokens_used();

            if self.config.rollover {
                let carried_over = self.carry_over(&state);
                state.reset(carried_over);
                info!(
                    route_id = %self.route_id,
                    tenant = tenant,
                    previous_tokens = old_tokens,
                    rollover_tokens = carried_over,
                    "Period reset with rollover"
                );
            } else {
                state.reset(0);
                debug!(
                    route_id = %self.route_id,
                    tenant = tenant,
                    previous_tokens = old_tokens,
                    "Period reset"
                );
            }
        }
    }

    /// The unused tokens of `state`'s period that the next one gets, capped
    /// at one period's limit.
    ///
    /// A period starts when the tenant is next seen after the last one
    /// ended. When a whole period or more went by in between, that period
    /// was not used at all, and the cap is carried.
    fn carry_over(&self, state: &TenantBudgetState) -> u64 {
        let limit = self.config.limit;
        let period_secs = self.config.period.as_secs();
        if period_secs > 0 && state.elapsed().as_secs() >= period_secs.saturating_mul(2) {
            return limit;
        }
        state
            .allowance(limit)
            .saturating_sub(state.tokens_used())
            .min(limit)
    }

    /// The configuration this tracker was built from.
    pub fn config(&self) -> &TokenBudgetConfig {
        &self.config
    }

    /// Get the number of tracked tenants.
    pub fn tenant_count(&self) -> usize {
        self.tenants.len()
    }

    /// Get the period duration in seconds.
    pub fn period_secs(&self) -> u64 {
        self.config.period.as_secs()
    }

    /// Get the budget limit.
    pub fn limit(&self) -> u64 {
        self.config.limit
    }

    /// Check if enforcement is enabled.
    pub fn is_enforced(&self) -> bool {
        self.config.enforce
    }

    /// Get the tenant's state, first starting a new period if the current one
    /// has ended.
    ///
    /// `check()`, `record()` and `status()` all read the state through this,
    /// so none of them sees the usage of a period that is already over.
    fn current_period_state(
        &self,
        tenant: &str,
    ) -> dashmap::mapref::one::Ref<'_, String, TenantBudgetState> {
        let state = self.get_or_create_tenant(tenant);
        if state.elapsed().as_secs() < self.config.period.as_secs() {
            return state;
        }

        // `reset_period` takes the entry mutably, so release the shared guard.
        drop(state);
        self.reset_period(tenant);
        self.get_or_create_tenant(tenant)
    }

    fn get_or_create_tenant(
        &self,
        tenant: &str,
    ) -> dashmap::mapref::one::Ref<'_, String, TenantBudgetState> {
        if !self.tenants.contains_key(tenant) && self.tenants.len() >= self.config.max_tenants {
            self.evict_tenants();
        }

        // Keep the entry locked from insertion to the return. Looking it up
        // again after releasing it would let a concurrent `evict_tenants`
        // remove the state this call just created.
        //
        // The count below is taken while the guard is held. That relies on
        // dashmap's documented locking for `len`: it may deadlock only when
        // called while holding a mutable reference, and this guard is shared.
        let state = self
            .tenants
            .entry(tenant.to_string())
            .or_insert_with(TenantBudgetState::new)
            .downgrade();

        if let Some(metrics) = TRACKER_METRICS.as_ref() {
            metrics
                .tenants
                .with_label_values(&[&self.route_id])
                .set(self.tenants.len() as i64);
        }

        state
    }

    /// Evict tenant state so a new tenant can be admitted without unbounded growth.
    ///
    /// Tenants whose period has expired are dropped first — their state is
    /// equivalent to a fresh one (with rollover enabled, one extra period is
    /// kept so unused tokens can still roll over on next access). If the map
    /// is still at capacity, the tenants with the oldest periods are evicted
    /// down to 90% of the bound.
    fn evict_tenants(&self) {
        let period_secs = self.config.period.as_secs();
        let keep_secs = if self.config.rollover {
            period_secs.saturating_mul(2)
        } else {
            period_secs
        };

        let before = self.tenants.len();
        self.tenants
            .retain(|_, state| state.elapsed().as_secs() < keep_secs);

        if self.tenants.len() >= self.config.max_tenants {
            let target = (self.config.max_tenants * 9).div_ceil(10);
            let mut entries: Vec<(String, u64)> = self
                .tenants
                .iter()
                .map(|e| (e.key().clone(), e.value().period_start_unix))
                .collect();
            entries.sort_by_key(|(_, start)| *start);
            let excess = self.tenants.len().saturating_sub(target);
            for (tenant, _) in entries.iter().take(excess) {
                self.tenants.remove(tenant);
            }
        }

        let evicted = before.saturating_sub(self.tenants.len());
        if evicted > 0 {
            warn!(
                route_id = %self.route_id,
                evicted = evicted,
                remaining = self.tenants.len(),
                max_tenants = self.config.max_tenants,
                "Tenant budget map at capacity, evicted tenant state"
            );
            if let Some(metrics) = TRACKER_METRICS.as_ref() {
                metrics
                    .evictions
                    .with_label_values(&[&self.route_id])
                    .inc_by(evicted as u64);
            }
        }
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use zentinel_common::budget::BudgetPeriod;

    fn test_config() -> TokenBudgetConfig {
        TokenBudgetConfig {
            period: BudgetPeriod::Custom { seconds: 60 },
            limit: 1000,
            alert_thresholds: vec![0.50, 0.80, 0.95],
            enforce: true,
            rollover: false,
            burst_allowance: None,
            max_tenants: 10_000,
            key: Default::default(),
            missing_key: Default::default(),
        }
    }

    #[test]
    fn test_check_allowed() {
        let tracker = TokenBudgetTracker::new(test_config(), "test-route");

        let result = tracker.check("tenant-1", 100);
        assert!(result.is_allowed());

        if let BudgetCheckResult::Allowed { remaining } = result {
            assert_eq!(remaining, 900);
        } else {
            panic!("Expected Allowed result");
        }
    }

    #[test]
    fn test_check_exhausted() {
        let tracker = TokenBudgetTracker::new(test_config(), "test-route");

        // Use up the budget
        tracker.record("tenant-1", 1000);

        // Next check should be exhausted
        let result = tracker.check("tenant-1", 100);
        assert!(!result.is_allowed());

        if let BudgetCheckResult::Exhausted { retry_after_secs } = result {
            assert!(retry_after_secs > 0);
        } else {
            panic!("Expected Exhausted result");
        }
    }

    #[test]
    fn test_record_alerts() {
        let tracker = TokenBudgetTracker::new(test_config(), "test-route");

        // Record 500 tokens (50% threshold)
        let alerts = tracker.record("tenant-1", 500);
        assert_eq!(alerts.len(), 1);
        assert!((alerts[0].threshold - 0.50).abs() < 0.001);

        // Record 300 more tokens (80% threshold)
        let alerts = tracker.record("tenant-1", 300);
        assert_eq!(alerts.len(), 1);
        assert!((alerts[0].threshold - 0.80).abs() < 0.001);

        // Record 200 more tokens (95% + 100% threshold, but 100% not in thresholds)
        let alerts = tracker.record("tenant-1", 200);
        assert_eq!(alerts.len(), 1);
        assert!((alerts[0].threshold - 0.95).abs() < 0.001);

        // No more alerts
        let alerts = tracker.record("tenant-1", 100);
        assert!(alerts.is_empty());
    }

    #[test]
    fn test_status() {
        let tracker = TokenBudgetTracker::new(test_config(), "test-route");

        tracker.record("tenant-1", 400);

        let status = tracker.status("tenant-1");
        assert_eq!(status.tokens_used, 400);
        assert_eq!(status.tokens_limit, 1000);
        assert_eq!(status.tokens_remaining, 600);
        assert!((status.usage_percent - 40.0).abs() < 0.001);
        assert!(!status.exhausted);
    }

    /// Move the tenant's period start back by `secs`, as if that much time
    /// had passed.
    fn age_period(tracker: &TokenBudgetTracker, tenant: &str, secs: u64) {
        let mut state = tracker.tenants.get_mut(tenant).unwrap();
        state.period_start = state
            .period_start
            .checked_sub(Duration::from_secs(secs))
            .expect("monotonic clock too close to its origin");
        state.period_start_unix -= secs;
    }

    #[test]
    fn status_after_period_end_shows_new_period() {
        let tracker = TokenBudgetTracker::new(test_config(), "test-route");

        tracker.record("tenant-1", 1000);
        let before = tracker.status("tenant-1");
        assert!(before.exhausted);

        // The 60s period ends without any further check() or record().
        age_period(&tracker, "tenant-1", 61);

        let after = tracker.status("tenant-1");
        assert_eq!(after.tokens_used, 0);
        assert_eq!(after.tokens_remaining, 1000);
        assert!(!after.exhausted);
        assert!(after.period_start >= before.period_start);
        assert_eq!(after.period_end, after.period_start + 60);
    }

    #[test]
    fn test_burst_allowance() {
        let mut config = test_config();
        config.burst_allowance = Some(0.10); // 10% burst

        let tracker = TokenBudgetTracker::new(config, "test-route");

        // Use 1050 tokens (5% over limit, within burst)
        tracker.record("tenant-1", 950);

        let result = tracker.check("tenant-1", 100);
        assert!(result.is_allowed());

        if let BudgetCheckResult::Soft { remaining, over_by } = result {
            assert_eq!(over_by, 50);
            assert_eq!(remaining, -50);
        } else {
            panic!("Expected Soft result");
        }
    }

    #[test]
    fn test_no_enforcement() {
        let mut config = test_config();
        config.enforce = false;

        let tracker = TokenBudgetTracker::new(config, "test-route");

        // Use up budget
        tracker.record("tenant-1", 1000);

        // Should still be allowed (soft)
        let result = tracker.check("tenant-1", 100);
        assert!(result.is_allowed());
    }

    #[test]
    fn test_period_reset() {
        let tracker = TokenBudgetTracker::new(test_config(), "test-route");

        tracker.record("tenant-1", 500);
        assert_eq!(tracker.status("tenant-1").tokens_used, 500);

        tracker.reset_period("tenant-1");
        assert_eq!(tracker.status("tenant-1").tokens_used, 0);
    }

    fn rollover_tracker() -> TokenBudgetTracker {
        let mut config = test_config();
        config.rollover = true;
        TokenBudgetTracker::new(config, "test-route")
    }

    /// #897: the unused tokens used to be added to the new period's usage,
    /// which shrank its budget to 300 instead of growing it to 1700.
    #[test]
    fn test_rollover() {
        let tracker = rollover_tracker();

        // Use 300 tokens (700 unused)
        tracker.record("tenant-1", 300);

        // Reset with rollover
        tracker.reset_period("tenant-1");

        // The new period starts unused, and allows its limit plus the 700
        let status = tracker.status("tenant-1");
        assert_eq!(status.tokens_used, 0);
        assert_eq!(status.tokens_carried_over, 700);
        assert_eq!(status.tokens_limit, 1700);
        assert_eq!(status.tokens_remaining, 1700);
        assert!(!status.exhausted);

        // The check and the alerts count against the same allowance
        assert_eq!(
            tracker.check("tenant-1", 1700),
            BudgetCheckResult::Allowed { remaining: 0 }
        );
        assert!(!tracker.check("tenant-1", 1701).is_allowed());
        let alerts = tracker.record("tenant-1", 850);
        assert_eq!(alerts.len(), 1, "850 of 1700 is the 50% threshold only");
        assert_eq!(alerts[0].tokens_limit, 1700);

        let status = tracker.status("tenant-1");
        assert_eq!(status.tokens_remaining, 850);
        assert!((status.usage_percent - 50.0).abs() < 0.001);
    }

    #[test]
    fn rollover_is_capped_at_one_periods_limit() {
        let tracker = rollover_tracker();

        // Nothing used: the whole 1000 carries over.
        tracker.record("tenant-1", 0);
        tracker.reset_period("tenant-1");
        assert_eq!(tracker.status("tenant-1").tokens_limit, 2000);

        // 2000 unused in that period, but no more than 1000 carries over:
        // the allowance does not keep growing.
        tracker.reset_period("tenant-1");
        let status = tracker.status("tenant-1");
        assert_eq!(status.tokens_carried_over, 1000);
        assert_eq!(status.tokens_limit, 2000);

        // A period that used more than its limit leaves less to carry.
        tracker.record("tenant-1", 1600);
        tracker.reset_period("tenant-1");
        assert_eq!(tracker.status("tenant-1").tokens_carried_over, 400);

        // One that used all of its allowance carries nothing.
        tracker.record("tenant-1", 1400);
        tracker.reset_period("tenant-1");
        let status = tracker.status("tenant-1");
        assert_eq!(status.tokens_carried_over, 0);
        assert_eq!(status.tokens_limit, 1000);
    }

    #[test]
    fn rollover_applies_when_the_period_ends_on_its_own() {
        let tracker = rollover_tracker();
        tracker.record("tenant-1", 300);

        // The 60s period ends; the next access starts the new one.
        age_period(&tracker, "tenant-1", 61);
        let status = tracker.status("tenant-1");
        assert_eq!(status.tokens_used, 0);
        assert_eq!(status.tokens_limit, 1700);

        // A whole period went by without a request: it carried the cap.
        tracker.record("tenant-1", 1700);
        age_period(&tracker, "tenant-1", 121);
        assert_eq!(tracker.status("tenant-1").tokens_limit, 2000);
    }

    #[test]
    fn without_rollover_nothing_carries_over() {
        let tracker = TokenBudgetTracker::new(test_config(), "test-route");
        tracker.record("tenant-1", 300);
        tracker.reset_period("tenant-1");
        let status = tracker.status("tenant-1");
        assert_eq!(status.tokens_carried_over, 0);
        assert_eq!(status.tokens_limit, 1000);
    }

    #[test]
    fn test_multiple_tenants() {
        let tracker = TokenBudgetTracker::new(test_config(), "test-route");

        tracker.record("tenant-1", 500);
        tracker.record("tenant-2", 200);

        assert_eq!(tracker.status("tenant-1").tokens_used, 500);
        assert_eq!(tracker.status("tenant-2").tokens_used, 200);
        assert_eq!(tracker.tenant_count(), 2);
    }

    #[test]
    fn tenant_map_never_exceeds_max_tenants() {
        let mut config = test_config();
        config.max_tenants = 10;
        let tracker = TokenBudgetTracker::new(config, "test-route");

        for i in 0..100 {
            tracker.record(&format!("tenant-{i}"), 1);
        }

        assert!(
            tracker.tenant_count() <= 10,
            "tenant map grew past max_tenants: {}",
            tracker.tenant_count()
        );
    }

    #[test]
    fn tracker_still_enforces_budget_after_eviction() {
        let mut config = test_config();
        config.max_tenants = 5;
        let tracker = TokenBudgetTracker::new(config, "test-route");

        // Force evictions with many distinct tenants
        for i in 0..50 {
            tracker.record(&format!("tenant-{i}"), 1);
        }

        // A fresh tenant must still get correct budget accounting
        tracker.record("fresh", 1000);
        let result = tracker.check("fresh", 100);
        assert!(
            !result.is_allowed(),
            "exhausted tenant must still be blocked after evictions"
        );
    }

    /// Admitting tenants from several threads while the map is at capacity
    /// evicts state concurrently with the lookups that just created it. Every
    /// call must still get the state it asked for.
    #[test]
    fn concurrent_admission_at_capacity_returns_every_tenant_it_created() {
        let mut config = test_config();
        config.max_tenants = 4;
        let tracker = TokenBudgetTracker::new(config, "test-route");

        std::thread::scope(|scope| {
            for worker in 0..8 {
                let tracker = &tracker;
                scope.spawn(move || {
                    for i in 0..2_000 {
                        let tenant = format!("tenant-{worker}-{i}");
                        assert!(tracker.check(&tenant, 1).is_allowed());
                    }
                });
            }
        });
    }
}
