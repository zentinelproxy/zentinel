//! The gauges that are read periodically rather than set where an event
//! happens: `zentinel_open_connections` (client connections the proxy is
//! serving) and the process's `zentinel_memory_usage_bytes` and
//! `zentinel_cpu_usage_percent`.

use std::sync::Arc;
use std::time::Duration;

use zentinel_common::limits::ConnectionLimiter;
use zentinel_common::observability::{ProcessSampler, RequestMetrics};

/// How often the gauges are read.
pub const SAMPLE_INTERVAL: Duration = Duration::from_secs(5);

/// Set the gauges from one reading: the connections holding a slot in
/// `connections` (every connection of the HTTP listeners, see
/// `connection_limit`), and the process's memory and CPU from `sampler`.
pub fn sample(
    metrics: &RequestMetrics,
    connections: &ConnectionLimiter,
    sampler: Option<&mut ProcessSampler>,
) {
    metrics.set_open_connections(i64::try_from(connections.total()).unwrap_or(i64::MAX));
    if let Some(sampler) = sampler {
        metrics.update_system_metrics(sampler);
    }
}

/// Read the gauges every `interval`, for as long as the process runs.
pub async fn run(
    metrics: Arc<RequestMetrics>,
    connections: Arc<ConnectionLimiter>,
    interval: Duration,
) {
    let mut sampler = ProcessSampler::new();
    if sampler.is_none() {
        tracing::debug!("Process memory and CPU cannot be read on this platform");
    }
    let mut ticks = tokio::time::interval(interval);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        sample(&metrics, &connections, sampler.as_mut());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prometheus::Registry;

    fn gauge(registry: &Registry, name: &str) -> Option<f64> {
        registry
            .gather()
            .iter()
            .find(|f| f.name() == name)
            .map(|f| f.get_metric()[0].get_gauge().value())
    }

    #[test]
    fn open_connections_follow_the_connection_count() {
        let registry = Registry::new();
        let metrics = RequestMetrics::new_with_registry(&registry).expect("metrics register");
        let connections = ConnectionLimiter::new();

        let first = connections.try_acquire(None, None, None).expect("slot");
        let second = connections.try_acquire(None, None, None).expect("slot");
        sample(&metrics, &connections, None);
        assert_eq!(gauge(&registry, "zentinel_open_connections"), Some(2.0));

        drop(first);
        drop(second);
        sample(&metrics, &connections, None);
        assert_eq!(gauge(&registry, "zentinel_open_connections"), Some(0.0));
    }

    #[test]
    fn the_process_memory_is_read() {
        let registry = Registry::new();
        let metrics = RequestMetrics::new_with_registry(&registry).expect("metrics register");
        let Some(mut sampler) = ProcessSampler::new() else {
            return;
        };
        sample(&metrics, &ConnectionLimiter::new(), Some(&mut sampler));
        assert!(gauge(&registry, "zentinel_memory_usage_bytes").is_some_and(|v| v > 0.0));
    }
}
