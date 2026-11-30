//! Recording of the request-path metric families that are kept both
//! unscoped ([`RequestMetrics`]) and with `namespace` / `service` labels
//! ([`ScopedMetrics`]): active requests, upstream attempts, upstream failures,
//! rate-limit refusals and circuit-breaker state (#896).
//!
//! Every label value here comes from the configuration (route, upstream and
//! target ids, the scope of the route) or from a fixed set of values, never
//! from the request, so each family has at most as many series as the
//! configuration allows.

use std::sync::Arc;

use pingora::{Error, ErrorType};
use zentinel_common::ids::Scope;
use zentinel_common::observability::RequestMetrics;
use zentinel_common::types::CircuitBreakerState;
use zentinel_common::ScopedMetrics;

/// A request counted in the active-requests gauges until it is dropped.
///
/// Started in `early_request_filter`, the first hook of every request, and
/// dropped in `logging`, the last; held in the request context, so a request
/// that ends without reaching `logging` is still taken off when its context
/// is dropped. The scoped gauge counts the request under the global scope
/// until its route is known, then under the route's scope, so at any time
/// the scoped series add up to the unscoped one.
pub(crate) struct ActiveRequest {
    metrics: Arc<RequestMetrics>,
    scoped: Arc<ScopedMetrics>,
    scope: Scope,
}

impl ActiveRequest {
    /// Count a request that has just arrived.
    pub(crate) fn start(metrics: Arc<RequestMetrics>, scoped: Arc<ScopedMetrics>) -> Self {
        let scope = Scope::Global;
        metrics.inc_active_requests();
        scoped.inc_active_requests(&scope);
        Self {
            metrics,
            scoped,
            scope,
        }
    }

    /// Count the request under `scope` from now on: the scope of the route it
    /// matched.
    pub(crate) fn set_scope(&mut self, scope: Scope) {
        if scope == self.scope {
            return;
        }
        self.scoped.inc_active_requests(&scope);
        self.scoped.dec_active_requests(&self.scope);
        self.scope = scope;
    }
}

impl Drop for ActiveRequest {
    fn drop(&mut self) {
        self.metrics.dec_active_requests();
        self.scoped.dec_active_requests(&self.scope);
    }
}

impl std::fmt::Debug for ActiveRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveRequest")
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

/// Record an attempt at sending a request to `upstream`: one per selection of
/// a target, which is what the route's `max-attempts` counts.
pub(crate) fn record_upstream_attempt(
    metrics: &RequestMetrics,
    scoped: &ScopedMetrics,
    upstream: &str,
    route: &str,
    scope: &Scope,
) {
    metrics.record_upstream_attempt(upstream, route);
    scoped.record_upstream_attempt(upstream, route, scope);
}

/// Record an attempt that failed at the upstream. Called where the failure
/// is reported to the target's circuit breaker, which happens once per
/// attempt (see `attempt_failure_reported`).
pub(crate) fn record_upstream_failure(
    metrics: &RequestMetrics,
    scoped: &ScopedMetrics,
    upstream: &str,
    route: &str,
    reason: &'static str,
    scope: &Scope,
) {
    metrics.record_upstream_failure(upstream, route, reason);
    scoped.record_upstream_failure(upstream, route, reason, scope);
}

/// The `reason` label of an upstream failure: the error's type reduced to a
/// fixed set (see [`RequestMetrics::UPSTREAM_FAILURE_REASONS`]), or, for an
/// attempt that ended without an error, its status.
pub(crate) fn upstream_failure_reason(error: Option<&Error>, status: u16) -> &'static str {
    let Some(error) = error else {
        return if status >= 500 {
            "status_5xx"
        } else {
            "no_response"
        };
    };
    match error.etype() {
        ErrorType::ConnectTimedout => "connect_timeout",
        ErrorType::ConnectRefused => "connect_refused",
        ErrorType::ConnectNoRoute
        | ErrorType::ConnectError
        | ErrorType::BindError
        | ErrorType::SocketError
        | ErrorType::ConnectProxyFailure => "connect_error",
        ErrorType::TLSWantX509Lookup
        | ErrorType::TLSHandshakeFailure
        | ErrorType::TLSHandshakeTimedout
        | ErrorType::InvalidCert
        | ErrorType::HandshakeError => "tls_error",
        ErrorType::ReadTimedout => "read_timeout",
        ErrorType::WriteTimedout => "write_timeout",
        ErrorType::ReadError => "read_error",
        ErrorType::WriteError => "write_error",
        ErrorType::ConnectionClosed => "connection_closed",
        ErrorType::H2Error | ErrorType::InvalidH2 | ErrorType::H2Downgrade => "h2_error",
        ErrorType::HTTPStatus(code) if *code >= 500 => "status_5xx",
        _ => "other",
    }
}

/// Set the circuit-breaker gauges of `target` in `upstream` to `state`.
pub(crate) fn record_breaker_state(
    metrics: &RequestMetrics,
    scoped: &ScopedMetrics,
    upstream: &str,
    target: &str,
    state: CircuitBreakerState,
    scope: &Scope,
) {
    metrics.set_circuit_breaker_state(upstream, target, state);
    scoped.set_circuit_breaker_state(upstream, target, state, scope);
}

/// Bring the circuit-breaker gauges of `target` in `pool` up to date.
///
/// Called after the proxy has touched the target's breaker: after a target
/// is selected (which is where an open breaker turns half-open) and after a
/// result is reported (where it opens or closes). Does nothing when the pool
/// no longer has a breaker for the target.
pub(crate) async fn refresh_breaker_state(
    metrics: &RequestMetrics,
    scoped: &ScopedMetrics,
    pool: &crate::upstream::UpstreamPool,
    target: &str,
    scope: &Scope,
) {
    if let Some(state) = pool.circuit_breaker_state(target).await {
        record_breaker_state(metrics, scoped, pool.id().as_str(), target, state, scope);
    }
}

/// The `policy` label of a rate-limit refusal by the request-rate limiters:
/// `global` for the global limit, `route` for a route's own.
pub(crate) fn rate_limit_policy(limiter: &str) -> &'static str {
    if limiter == "global" {
        "global"
    } else {
        "route"
    }
}

/// Record a request a rate limit refused. The unscoped count of the same
/// refusals is `zentinel_blocked_requests_total{reason="rate_limited"}`
/// (`inference_rate_limited` for token limits).
pub(crate) fn record_rate_limit_hit(
    scoped: &ScopedMetrics,
    route: &str,
    policy: &'static str,
    scope: &Scope,
) {
    scoped.record_rate_limit_hit(route, policy, scope);
}

#[cfg(test)]
mod tests {
    use super::*;
    use prometheus::proto::MetricFamily;
    use prometheus::Registry;

    fn collectors() -> (Registry, Arc<RequestMetrics>, Arc<ScopedMetrics>) {
        let registry = Registry::new();
        let metrics =
            Arc::new(RequestMetrics::new_with_registry(&registry).expect("metrics register"));
        let scoped =
            Arc::new(ScopedMetrics::new_with_registry(&registry).expect("scoped metrics register"));
        (registry, metrics, scoped)
    }

    fn api() -> Scope {
        Scope::Namespace("api".to_string())
    }

    fn label(m: &prometheus::proto::Metric, name: &str) -> String {
        m.get_label()
            .iter()
            .find(|l| l.name() == name)
            .map(|l| l.value().to_string())
            .unwrap_or_default()
    }

    /// Every series of `family` as its labels (in `names` order) and value.
    fn series(registry: &Registry, family: &str, names: &[&str]) -> Vec<(Vec<String>, f64)> {
        let families: Vec<MetricFamily> = registry.gather();
        let Some(family) = families.iter().find(|f| f.name() == family) else {
            return Vec::new();
        };
        let counter = family.name().ends_with("_total");
        let mut out: Vec<_> = family
            .get_metric()
            .iter()
            .map(|m| {
                let labels: Vec<String> = names.iter().map(|n| label(m, n)).collect();
                let value = if counter {
                    m.get_counter().value()
                } else {
                    m.get_gauge().value()
                };
                (labels, value)
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    fn v(labels: &[&str], value: f64) -> (Vec<String>, f64) {
        (labels.iter().map(|s| s.to_string()).collect(), value)
    }

    #[test]
    fn an_active_request_is_counted_until_dropped_under_its_route_scope() {
        let (registry, metrics, scoped) = collectors();
        let active = |r: &Registry| {
            series(r, "zentinel_active_requests", &[])
                .first()
                .map(|s| s.1)
                .unwrap_or_default()
        };
        let scoped_active = |r: &Registry| {
            series(
                r,
                "zentinel_scoped_active_requests",
                &["namespace", "service"],
            )
        };

        let mut first = ActiveRequest::start(metrics.clone(), scoped.clone());
        let second = ActiveRequest::start(metrics.clone(), scoped.clone());
        assert_eq!(active(&registry), 2.0);
        assert_eq!(scoped_active(&registry), vec![v(&["", ""], 2.0)]);

        // The route is matched: the request moves to its scope. Setting the
        // same scope again (both places that match a route do) changes nothing.
        first.set_scope(api());
        first.set_scope(api());
        assert_eq!(active(&registry), 2.0);
        assert_eq!(
            scoped_active(&registry),
            vec![v(&["", ""], 1.0), v(&["api", ""], 1.0)]
        );

        drop(first);
        drop(second);
        assert_eq!(active(&registry), 0.0);
        assert_eq!(
            scoped_active(&registry),
            vec![v(&["", ""], 0.0), v(&["api", ""], 0.0)]
        );
    }

    #[test]
    fn upstream_attempts_and_failures_are_recorded_scoped_and_unscoped() {
        let (registry, metrics, scoped) = collectors();
        record_upstream_attempt(&metrics, &scoped, "backend", "api:main", &api());
        record_upstream_attempt(&metrics, &scoped, "backend", "api:main", &api());
        record_upstream_failure(
            &metrics,
            &scoped,
            "backend",
            "api:main",
            "connect_refused",
            &api(),
        );

        assert_eq!(
            series(
                &registry,
                "zentinel_upstream_attempts_total",
                &["upstream", "route"]
            ),
            vec![v(&["backend", "api:main"], 2.0)]
        );
        assert_eq!(
            series(
                &registry,
                "zentinel_scoped_upstream_attempts_total",
                &["namespace", "service", "upstream", "route"]
            ),
            vec![v(&["api", "", "backend", "api:main"], 2.0)]
        );
        assert_eq!(
            series(
                &registry,
                "zentinel_upstream_failures_total",
                &["upstream", "route", "reason"]
            ),
            vec![v(&["backend", "api:main", "connect_refused"], 1.0)]
        );
        assert_eq!(
            series(
                &registry,
                "zentinel_scoped_upstream_failures_total",
                &["namespace", "service", "upstream", "route", "reason"]
            ),
            vec![v(
                &["api", "", "backend", "api:main", "connect_refused"],
                1.0
            )]
        );
    }

    #[test]
    fn failure_reasons_come_from_a_fixed_set() {
        let cases = [
            (Some(ErrorType::ConnectTimedout), 0, "connect_timeout"),
            (Some(ErrorType::ConnectRefused), 0, "connect_refused"),
            (Some(ErrorType::ConnectNoRoute), 0, "connect_error"),
            (Some(ErrorType::TLSHandshakeFailure), 0, "tls_error"),
            (Some(ErrorType::ReadTimedout), 0, "read_timeout"),
            (Some(ErrorType::WriteTimedout), 0, "write_timeout"),
            (Some(ErrorType::ReadError), 0, "read_error"),
            (Some(ErrorType::WriteError), 0, "write_error"),
            (Some(ErrorType::ConnectionClosed), 0, "connection_closed"),
            (Some(ErrorType::InvalidH2), 0, "h2_error"),
            (Some(ErrorType::HTTPStatus(503)), 0, "status_5xx"),
            (Some(ErrorType::HTTPStatus(404)), 0, "other"),
            (Some(ErrorType::Custom("made up")), 0, "other"),
            (None, 502, "status_5xx"),
            (None, 0, "no_response"),
        ];
        for (etype, status, expected) in cases {
            let error = etype.map(|t| Error::explain(t, "test"));
            let reason = upstream_failure_reason(error.as_deref(), status);
            assert_eq!(reason, expected, "{error:?} / {status}");
            assert!(RequestMetrics::UPSTREAM_FAILURE_REASONS.contains(&reason));
        }
    }

    #[test]
    fn breaker_state_is_a_gauge_per_upstream_and_target() {
        let (registry, metrics, scoped) = collectors();
        for state in [
            CircuitBreakerState::Open,
            CircuitBreakerState::HalfOpen,
            CircuitBreakerState::Closed,
        ] {
            record_breaker_state(&metrics, &scoped, "backend", "10.0.0.1:80", state, &api());
            let expected = RequestMetrics::circuit_breaker_state_value(state) as f64;
            assert_eq!(
                series(
                    &registry,
                    "zentinel_circuit_breaker_state",
                    &["upstream", "target"]
                ),
                vec![v(&["backend", "10.0.0.1:80"], expected)]
            );
            assert_eq!(
                series(
                    &registry,
                    "zentinel_scoped_circuit_breaker_state",
                    &["namespace", "service", "upstream", "target"]
                ),
                vec![v(&["api", "", "backend", "10.0.0.1:80"], expected)]
            );
        }
        assert_eq!(
            RequestMetrics::circuit_breaker_state_value(CircuitBreakerState::HalfOpen),
            2
        );
    }

    /// The gauge follows the breaker of a real pool: closed, then open after
    /// the failure that trips it.
    #[tokio::test]
    async fn refreshing_reads_the_state_of_the_pools_breaker() {
        use std::collections::HashMap;
        use zentinel_common::types::{CircuitBreakerConfig, LoadBalancingAlgorithm};
        use zentinel_config::{
            ConnectionPoolConfig, HttpVersionConfig, UpstreamConfig, UpstreamTimeouts,
        };

        let pool = crate::upstream::UpstreamPool::new(UpstreamConfig {
            id: "backend".to_string(),
            targets: vec![zentinel_config::UpstreamTarget {
                address: "127.0.0.1:19497".to_string(),
                weight: 1,
                max_requests: None,
                metadata: HashMap::new(),
            }],
            load_balancing: LoadBalancingAlgorithm::RoundRobin,
            sticky_session: None,
            health_check: None,
            connection_pool: ConnectionPoolConfig::default(),
            circuit_breaker: Some(CircuitBreakerConfig {
                failure_threshold: 1,
                success_threshold: 1,
                timeout_seconds: 60,
                half_open_max_requests: 1,
            }),
            timeouts: UpstreamTimeouts::default(),
            tls: None,
            http_version: HttpVersionConfig::default(),
            discovery: None,
        })
        .await
        .expect("pool builds");
        let (registry, metrics, scoped) = collectors();
        let target = "127.0.0.1:19497";
        let gauge = |r: &Registry| {
            series(r, "zentinel_circuit_breaker_state", &["upstream", "target"])
                .first()
                .map(|s| s.1)
        };

        refresh_breaker_state(&metrics, &scoped, &pool, target, &Scope::Global).await;
        assert_eq!(gauge(&registry), Some(0.0));

        pool.report_result(target, false).await;
        refresh_breaker_state(&metrics, &scoped, &pool, target, &Scope::Global).await;
        assert_eq!(gauge(&registry), Some(1.0));

        // A target the pool has no breaker for is left alone.
        refresh_breaker_state(&metrics, &scoped, &pool, "10.9.9.9:1", &Scope::Global).await;
        assert_eq!(
            series(
                &registry,
                "zentinel_circuit_breaker_state",
                &["upstream", "target"]
            )
            .len(),
            1
        );
    }

    #[test]
    fn rate_limit_refusals_are_recorded_by_scope_and_policy() {
        let (registry, _metrics, scoped) = collectors();
        record_rate_limit_hit(&scoped, "api:main", rate_limit_policy("global"), &api());
        record_rate_limit_hit(&scoped, "api:main", rate_limit_policy("api:main"), &api());
        record_rate_limit_hit(&scoped, "api:main", "inference", &api());
        assert_eq!(
            series(
                &registry,
                "zentinel_scoped_rate_limit_hits_total",
                &["namespace", "service", "route", "policy"]
            ),
            vec![
                v(&["api", "", "api:main", "global"], 1.0),
                v(&["api", "", "api:main", "inference"], 1.0),
                v(&["api", "", "api:main", "route"], 1.0),
            ]
        );
    }
}
