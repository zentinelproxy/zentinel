//! Inference rate limit manager
//!
//! Manages token-based rate limiters, budgets, and cost calculators per route,
//! integrating with the request flow for inference endpoints.

use dashmap::DashMap;
use http::HeaderMap;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tracing::{debug, info, trace};

use zentinel_common::budget::{
    BudgetAlert, BudgetCheckResult, CostResult, InferenceLimitKey, MissingKeyAction,
};
use zentinel_config::{InferenceConfig, InferenceKey, InferenceProvider, TokenEstimation};

use super::budget::TokenBudgetTracker;
use super::cost::CostCalculator;
use super::providers::create_provider;
use super::rate_limit::{TokenRateLimitResult, TokenRateLimiter};
use super::tokens::{TokenCounter, TokenEstimate, TokenSource};
use super::virtual_keys::{tenant_key, TENANT_PREFIX};

/// The token rate limit and budget a virtual key has of its own, in place of
/// the route's.
struct KeyLimits {
    /// The key's own rate limiter, kept across a reload that leaves it as
    /// it is, like the route's.
    rate_limiter: Option<Arc<TokenRateLimiter>>,
    /// The token counter of the key's own rate limit (its estimation
    /// method), when it has one.
    token_counter: Option<TokenCounter>,
    /// The key's own budget tracker, kept like the rate limiter.
    budget_tracker: Option<Arc<TokenBudgetTracker>>,
}

/// Whether a virtual key has a token rate limit or budget of its own.
fn has_own_limits(key: &InferenceKey) -> bool {
    key.rate_limit.is_some() || key.budget.is_some()
}

/// Per-route inference state with rate limiter, budget, and cost tracking.
struct RouteInferenceState {
    /// The provider the token counter reads
    provider: InferenceProvider,
    /// Token rate limiter (per-minute). Shared with the state that replaces
    /// this one when a reload leaves the route's `rate-limit` as it is, so the
    /// buckets stay.
    rate_limiter: Option<Arc<TokenRateLimiter>>,
    /// Token budget tracker (per-period cumulative). Shared like the rate
    /// limiter, so the usage of the period stays.
    budget_tracker: Option<Arc<TokenBudgetTracker>>,
    /// Cost calculator
    cost_calculator: Option<CostCalculator>,
    /// Token counter (for estimation and actual counting)
    token_counter: TokenCounter,
    /// What the rate limiter counts a request against
    rate_limit_key: (InferenceLimitKey, MissingKeyAction),
    /// What the budget counts a request against
    budget_key: (InferenceLimitKey, MissingKeyAction),
    /// The limits of the virtual keys that have their own, by key name.
    /// Built from the configuration only.
    keys: HashMap<String, KeyLimits>,
}

impl RouteInferenceState {
    /// Whether this state is what registering `config` would build: the same
    /// provider, `rate-limit`, `budget` and `cost-attribution`. The rest of an
    /// `inference` block (routing, guardrails) is not part of the state.
    fn is_built_from(&self, config: &InferenceConfig) -> bool {
        self.provider == config.provider
            && self.rate_limiter.as_deref().map(TokenRateLimiter::config)
                == config.rate_limit.as_ref()
            && self
                .budget_tracker
                .as_deref()
                .map(TokenBudgetTracker::config)
                == config.budget.as_ref()
            && self.cost_calculator.as_ref().map(CostCalculator::config)
                == config.cost_attribution.as_ref()
            && self.keys.len() == config.keys.iter().filter(|k| has_own_limits(k)).count()
            && config.keys.iter().filter(|k| has_own_limits(k)).all(|key| {
                self.keys.get(&key.name).is_some_and(|limits| {
                    limits.rate_limiter.as_deref().map(TokenRateLimiter::config)
                        == key.rate_limit.as_ref()
                        && limits
                            .budget_tracker
                            .as_deref()
                            .map(TokenBudgetTracker::config)
                            == key.budget.as_ref()
                })
            })
    }

    /// The limits of the tenant `key`, when it is a virtual key with limits
    /// of its own.
    fn key_limits(&self, key: &str) -> Option<&KeyLimits> {
        self.keys.get(key.strip_prefix(TENANT_PREFIX)?)
    }

    /// The rate limiter `key` is counted by: its virtual key's own, else the
    /// route's.
    fn rate_limiter_for(&self, key: &str) -> Option<&Arc<TokenRateLimiter>> {
        match self.key_limits(key) {
            Some(limits) if limits.rate_limiter.is_some() => limits.rate_limiter.as_ref(),
            _ => self.rate_limiter.as_ref(),
        }
    }

    /// The token counter that estimates the requests of `key`.
    fn token_counter_for(&self, key: &str) -> &TokenCounter {
        self.key_limits(key)
            .and_then(|limits| limits.token_counter.as_ref())
            .unwrap_or(&self.token_counter)
    }

    /// The budget tracker `key` is counted by: its virtual key's own, else
    /// the route's.
    fn budget_tracker_for(&self, key: &str) -> Option<&Arc<TokenBudgetTracker>> {
        match self.key_limits(key) {
            Some(limits) if limits.budget_tracker.is_some() => limits.budget_tracker.as_ref(),
            _ => self.budget_tracker.as_ref(),
        }
    }

    /// Every rate limiter: the route's and the keys' own.
    fn rate_limiters(&self) -> impl Iterator<Item = &Arc<TokenRateLimiter>> {
        self.rate_limiter
            .iter()
            .chain(self.keys.values().filter_map(|k| k.rate_limiter.as_ref()))
    }
}

/// What registering a route did to its registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Registration {
    /// The route was not registered, and is now
    Added,
    /// The route was registered with something else, and the new state
    /// replaced it
    Replaced,
    /// The route was registered with what it lists, and is left as it was
    Unchanged,
    /// The route was registered, and lists no token limit, budget or cost
    /// attribution any more: its registration was removed
    Removed,
    /// The route was not registered and lists none of them
    NotRegistered,
}

/// A route of a configuration, and the `inference` block that gives it token
/// limits, or `None` if it gets none (it has no `inference` block, or is not
/// an inference route).
pub type InferenceRoute<'a> = (&'a str, Option<&'a InferenceConfig>);

/// What [`InferenceRateLimitManager::add_listed`] and
/// [`InferenceRateLimitManager::remove_unlisted`] changed, counted in routes.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct InferenceReconcile {
    /// Routes registered that were not
    pub added: usize,
    /// Routes whose registration was replaced because the route lists
    /// something else
    pub replaced: usize,
    /// Registrations removed: those of routes that list no token limit, budget
    /// or cost attribution any more, and those of routes the configuration no
    /// longer has
    pub removed: usize,
    /// Routes left as they were
    pub unchanged: usize,
}

/// The keys a request is counted against by its route's token rate limit
/// and budget. The pre-check and the recording of the actual usage use the
/// same keys.
///
/// A key is the client key (the client address, an IPv6 client by its
/// network) or, for `key "header:<name>"`, `key:` followed by the first 16
/// hex digits of the SHA-256 of the header's value. The value itself (an API
/// key, say) is never kept, logged or used as a metric label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InferenceKeys {
    /// The key of the token rate limiter
    pub rate_limit: String,
    /// The key of the token budget
    pub budget: String,
}

/// A request refused because it lacks the header its route's token rate
/// limit or budget is keyed by, under `missing-key "reject"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingInferenceKey {
    /// `rate-limit` or `budget`
    pub block: &'static str,
    /// The header (lowercase)
    pub header: String,
}

/// The key of one block (`block` names it), or the refusal of a request
/// without its header under `missing-key "reject"`.
fn limit_key(
    block: &'static str,
    (key, missing): &(InferenceLimitKey, MissingKeyAction),
    client_key: &str,
    headers: &HeaderMap,
) -> Result<String, MissingInferenceKey> {
    let InferenceLimitKey::Header(name) = key else {
        return Ok(client_key.to_string());
    };
    // The first value; an empty one is no key.
    let value = headers
        .get(name.as_str())
        .map(|value| value.as_bytes().trim_ascii())
        .filter(|value| !value.is_empty());
    match (value, missing) {
        (Some(value), _) => Ok(hashed_key(value)),
        (None, MissingKeyAction::ClientIp) => Ok(client_key.to_string()),
        (None, MissingKeyAction::Reject) => Err(MissingInferenceKey {
            block,
            header: name.clone(),
        }),
    }
}

/// `key:` and the first 16 hex digits of the SHA-256 of a header value.
/// The prefix keeps it apart from a client address.
pub fn hashed_key(value: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(value);
    format!("key:{}", hex::encode(&digest[..8]))
}

/// Manager for inference rate limiting, budgets, and cost tracking.
///
/// Each route with inference configuration gets its own TokenRateLimiter,
/// TokenBudgetTracker, and CostCalculator based on the route's configuration.
pub struct InferenceRateLimitManager {
    /// Per-route inference state (keyed by route ID)
    routes: DashMap<String, Arc<RouteInferenceState>>,
}

impl InferenceRateLimitManager {
    /// Create a new inference rate limit manager
    pub fn new() -> Self {
        Self {
            routes: DashMap::new(),
        }
    }

    /// Register a route with inference configuration.
    ///
    /// Creates a TokenRateLimiter, TokenBudgetTracker, and CostCalculator
    /// as configured for the route.
    ///
    /// A route that is registered already is brought up to date with `config`:
    /// a `rate-limit` or `budget` that is the same as the registered one keeps
    /// its state (the buckets, the usage of the period), one that differs
    /// starts new, and a route that lists none of the three is no longer
    /// registered.
    pub fn register_route(&self, route_id: &str, config: &InferenceConfig) {
        self.register(route_id, config);
    }

    /// Register the routes `routes` lists with token limits, a budget or cost
    /// attribution that this manager does not have, and replace the ones whose
    /// `inference` block changed (the provider, the `rate-limit`, the `budget`
    /// or the `cost-attribution`). A route whose block keeps a `rate-limit` or
    /// a `budget` as it was keeps the state of that one (its buckets, the usage
    /// of its period); one that changed starts new, as it does after a restart.
    ///
    /// A route `routes` lists that gets no token limits, budget or cost
    /// attribution any more is no longer registered. Routes `routes` does not
    /// list stay in place: the routes of the previous configuration may still
    /// be serving. Drop them with [`Self::remove_unlisted`] once the new routes
    /// are live.
    ///
    /// Run this before the new routes go live, so a route the reload added, or
    /// whose limits it changed, is never served without its new ones. The
    /// returned counts have `removed` at the routes that lost their limits.
    pub fn add_listed(&self, routes: &[InferenceRoute<'_>]) -> InferenceReconcile {
        let mut changes = InferenceReconcile::default();
        for &(route_id, config) in routes {
            let registration = match config {
                Some(config) => self.register(route_id, config),
                None => self.unregister(route_id),
            };
            match registration {
                Registration::Added => changes.added += 1,
                Registration::Replaced => changes.replaced += 1,
                Registration::Unchanged => changes.unchanged += 1,
                Registration::Removed => changes.removed += 1,
                Registration::NotRegistered => {}
            }
        }
        changes
    }

    /// Remove the registration of every route `routes` does not list. Returns
    /// how many.
    ///
    /// Run this once the new routes are live, with the routes that were
    /// limited by them gone.
    pub fn remove_unlisted(&self, routes: &[InferenceRoute<'_>]) -> usize {
        let listed: HashSet<&str> = routes.iter().map(|&(route_id, _)| route_id).collect();
        let mut removed = 0;
        self.routes.retain(|route_id, _| {
            let keep = listed.contains(route_id.as_str());
            if !keep {
                removed += 1;
            }
            keep
        });
        removed
    }

    /// Drop the registration of `route_id`, if it has one.
    fn unregister(&self, route_id: &str) -> Registration {
        match self.routes.remove(route_id) {
            Some(_) => Registration::Removed,
            None => Registration::NotRegistered,
        }
    }

    /// Bring the registration of `route_id` up to date with `config`.
    ///
    /// The parts that hold state, the rate limiter and the budget tracker, are
    /// kept when `config` lists the same as they were built from. The rest of
    /// the state (the token counter, the cost calculator, the keys) holds none
    /// and is built again. Only what is created is logged.
    fn register(&self, route_id: &str, config: &InferenceConfig) -> Registration {
        let previous = self
            .routes
            .get(route_id)
            .map(|state| Arc::clone(state.value()));

        // Only register if at least one feature is enabled
        if config.rate_limit.is_none()
            && config.budget.is_none()
            && config.cost_attribution.is_none()
            && !config.keys.iter().any(has_own_limits)
        {
            return self.unregister(route_id);
        }
        if previous
            .as_ref()
            .is_some_and(|previous| previous.is_built_from(config))
        {
            return Registration::Unchanged;
        }

        let provider = create_provider(&config.provider);

        // Determine estimation method (from rate_limit or default)
        let estimation_method = config
            .rate_limit
            .as_ref()
            .map(|rl| rl.estimation_method)
            .unwrap_or(TokenEstimation::Chars);

        let token_counter = TokenCounter::new(provider, estimation_method);

        // Create rate limiter if configured, or keep the one of the same
        // configuration (and its buckets)
        let rate_limiter = config.rate_limit.as_ref().map(|rl| {
            let kept = previous
                .as_ref()
                .and_then(|previous| previous.rate_limiter.as_ref())
                .filter(|limiter| limiter.config() == rl);
            if let Some(kept) = kept {
                return Arc::clone(kept);
            }
            info!(
                route_id = route_id,
                tokens_per_minute = rl.tokens_per_minute,
                requests_per_minute = ?rl.requests_per_minute,
                burst_tokens = rl.burst_tokens,
                "Registered inference rate limiter"
            );
            Arc::new(TokenRateLimiter::new(rl.clone()))
        });

        // Create budget tracker if configured, or keep the one of the same
        // configuration (and the usage of its period)
        let budget_tracker = config.budget.as_ref().map(|budget| {
            let kept = previous
                .as_ref()
                .and_then(|previous| previous.budget_tracker.as_ref())
                .filter(|tracker| tracker.config() == budget);
            if let Some(kept) = kept {
                return Arc::clone(kept);
            }
            info!(
                route_id = route_id,
                period = ?budget.period,
                limit = budget.limit,
                enforce = budget.enforce,
                "Registered token budget tracker"
            );
            Arc::new(TokenBudgetTracker::new(budget.clone(), route_id))
        });

        // Create cost calculator if configured
        let cost_calculator = config.cost_attribution.as_ref().map(|cost| {
            let unchanged = previous
                .as_ref()
                .and_then(|previous| previous.cost_calculator.as_ref())
                .is_some_and(|calculator| calculator.config() == cost);
            if !unchanged {
                info!(
                    route_id = route_id,
                    enabled = cost.enabled,
                    pricing_rules = cost.pricing.len(),
                    "Registered cost calculator"
                );
            }
            CostCalculator::new(cost.clone(), route_id)
        });

        let rate_limit_key = config
            .rate_limit
            .as_ref()
            .map(|rl| (rl.key.clone(), rl.missing_key))
            .unwrap_or_default();
        let budget_key = config
            .budget
            .as_ref()
            .map(|budget| (budget.key.clone(), budget.missing_key))
            .unwrap_or_default();
        // The limits of the virtual keys that have their own, each kept
        // across a reload that leaves it as it is.
        let previous_key = |name: &str| {
            previous
                .as_ref()
                .and_then(|previous| previous.keys.get(name))
        };
        let keys = config
            .keys
            .iter()
            .filter(|key| has_own_limits(key))
            .map(|key| {
                let kept = previous_key(&key.name);
                let rate_limiter = key.rate_limit.as_ref().map(|rl| {
                    kept.and_then(|k| k.rate_limiter.as_ref())
                        .filter(|limiter| limiter.config() == rl)
                        .map(Arc::clone)
                        .unwrap_or_else(|| {
                            info!(
                                route_id = route_id,
                                key = %key.name,
                                tokens_per_minute = rl.tokens_per_minute,
                                "Registered inference rate limiter of a virtual key"
                            );
                            Arc::new(TokenRateLimiter::new(rl.clone()))
                        })
                });
                let budget_tracker = key.budget.as_ref().map(|budget| {
                    kept.and_then(|k| k.budget_tracker.as_ref())
                        .filter(|tracker| tracker.config() == budget)
                        .map(Arc::clone)
                        .unwrap_or_else(|| {
                            info!(
                                route_id = route_id,
                                key = %key.name,
                                period = ?budget.period,
                                limit = budget.limit,
                                "Registered token budget tracker of a virtual key"
                            );
                            Arc::new(TokenBudgetTracker::new(budget.clone(), route_id))
                        })
                });
                let token_counter = key.rate_limit.as_ref().map(|rl| {
                    TokenCounter::new(create_provider(&config.provider), rl.estimation_method)
                });
                (
                    key.name.clone(),
                    KeyLimits {
                        rate_limiter,
                        token_counter,
                        budget_tracker,
                    },
                )
            })
            .collect();

        let state = RouteInferenceState {
            provider: config.provider,
            rate_limiter,
            budget_tracker,
            cost_calculator,
            token_counter,
            rate_limit_key,
            budget_key,
            keys,
        };

        self.routes.insert(route_id.to_string(), Arc::new(state));

        info!(
            route_id = route_id,
            provider = ?config.provider,
            has_rate_limit = config.rate_limit.is_some(),
            has_budget = config.budget.is_some(),
            has_cost = config.cost_attribution.is_some(),
            "Registered inference route"
        );

        if previous.is_some() {
            Registration::Replaced
        } else {
            Registration::Added
        }
    }

    /// Check if a route has inference configuration registered.
    pub fn has_route(&self, route_id: &str) -> bool {
        self.routes.contains_key(route_id)
    }

    /// Check if a route has budget tracking enabled: a budget of its own, or
    /// one of its virtual keys'.
    pub fn has_budget(&self, route_id: &str) -> bool {
        self.routes
            .get(route_id)
            .map(|s| {
                s.budget_tracker.is_some() || s.keys.values().any(|k| k.budget_tracker.is_some())
            })
            .unwrap_or(false)
    }

    /// Check if a route has cost attribution enabled.
    pub fn has_cost_attribution(&self, route_id: &str) -> bool {
        self.routes
            .get(route_id)
            .map(|s| {
                s.cost_calculator
                    .as_ref()
                    .map(|c| c.is_enabled())
                    .unwrap_or(false)
            })
            .unwrap_or(false)
    }

    /// The keys a request is counted against by the route's token rate limit
    /// and budget, from its client key (the client address, an IPv6 client
    /// by its network) and its headers.
    ///
    /// A request that presented a virtual key (`virtual_key`, its name) is
    /// counted against the key's name by both: the key is the tenant.
    ///
    /// Returns `Err` for a request without the header a block is keyed by
    /// under `missing-key "reject"` (the rate limit is looked at first), and
    /// `None` for a route that is not registered.
    pub fn keys(
        &self,
        route_id: &str,
        client_key: &str,
        headers: &HeaderMap,
        virtual_key: Option<&str>,
    ) -> Option<Result<InferenceKeys, MissingInferenceKey>> {
        let state = self.routes.get(route_id)?;
        if let Some(name) = virtual_key {
            let tenant = tenant_key(name);
            return Some(Ok(InferenceKeys {
                rate_limit: tenant.clone(),
                budget: tenant,
            }));
        }
        let keys = || -> Result<InferenceKeys, MissingInferenceKey> {
            let rate_limit = match state.rate_limiter {
                Some(_) => limit_key("rate-limit", &state.rate_limit_key, client_key, headers)?,
                None => client_key.to_string(),
            };
            let budget = match state.budget_tracker {
                Some(_) => limit_key("budget", &state.budget_key, client_key, headers)?,
                None => client_key.to_string(),
            };
            Ok(InferenceKeys { rate_limit, budget })
        };
        Some(keys())
    }

    /// Check rate limit for a request.
    ///
    /// Returns the rate limit result and the estimated token count.
    pub fn check(
        &self,
        route_id: &str,
        key: &str,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Option<InferenceCheckResult> {
        let state = self.routes.get(route_id)?;

        // Estimate tokens for the request
        let estimate = state.token_counter_for(key).estimate_request(headers, body);

        trace!(
            route_id = route_id,
            key = key,
            estimated_tokens = estimate.tokens,
            model = ?estimate.model,
            "Checking inference rate limit"
        );

        // Check rate limit if configured
        let rate_limit_result = if let Some(rate_limiter) = state.rate_limiter_for(key) {
            rate_limiter.check(key, estimate.tokens)
        } else {
            TokenRateLimitResult::Allowed
        };

        Some(InferenceCheckResult {
            result: rate_limit_result,
            estimated_tokens: estimate.tokens,
            model: estimate.model,
        })
    }

    /// Check budget for a request.
    ///
    /// Returns the budget check result, or None if no budget is configured.
    pub fn check_budget(
        &self,
        route_id: &str,
        tenant: &str,
        estimated_tokens: u64,
    ) -> Option<BudgetCheckResult> {
        let state = self.routes.get(route_id)?;
        let budget_tracker = state.budget_tracker_for(tenant)?;

        Some(budget_tracker.check(tenant, estimated_tokens))
    }

    /// Record budget usage after a request completes.
    ///
    /// Returns any budget alerts that were triggered.
    pub fn record_budget(
        &self,
        route_id: &str,
        tenant: &str,
        actual_tokens: u64,
    ) -> Vec<BudgetAlert> {
        if let Some(state) = self.routes.get(route_id) {
            if let Some(budget_tracker) = state.budget_tracker_for(tenant) {
                return budget_tracker.record(tenant, actual_tokens);
            }
        }
        Vec::new()
    }

    /// Get budget status for a tenant.
    pub fn budget_status(
        &self,
        route_id: &str,
        tenant: &str,
    ) -> Option<zentinel_common::budget::TenantBudgetStatus> {
        let state = self.routes.get(route_id)?;
        let budget_tracker = state.budget_tracker_for(tenant)?;
        Some(budget_tracker.status(tenant))
    }

    /// Calculate cost for a request.
    ///
    /// Returns the cost result, or None if cost attribution is not configured.
    pub fn calculate_cost(
        &self,
        route_id: &str,
        model: &str,
        input_tokens: u64,
        output_tokens: u64,
    ) -> Option<CostResult> {
        let state = self.routes.get(route_id)?;
        let cost_calculator = state.cost_calculator.as_ref()?;

        if !cost_calculator.is_enabled() {
            return None;
        }

        Some(cost_calculator.calculate(model, input_tokens, output_tokens))
    }

    /// Record actual token usage from response.
    ///
    /// This adjusts the rate limiter based on actual vs estimated usage.
    /// `provider` is the provider of the upstream that answered when it is
    /// not the route's (model routing or a fallback chose it): the response
    /// is read as that provider writes it.
    pub fn record_actual(
        &self,
        route_id: &str,
        key: &str,
        headers: &HeaderMap,
        body: &[u8],
        estimated_tokens: u64,
        provider: Option<InferenceProvider>,
    ) -> Option<TokenEstimate> {
        let state = self.routes.get(route_id)?;

        // Get actual token count from response
        let actual = match provider {
            // Reading a response does not estimate, so the method is moot.
            Some(provider) => TokenCounter::new(create_provider(&provider), TokenEstimation::Chars)
                .tokens_from_response(headers, body),
            None => state.token_counter.tokens_from_response(headers, body),
        };

        // Only record if we got actual tokens
        if actual.tokens > 0 && actual.source != TokenSource::Estimated {
            // Update rate limiter if configured
            if let Some(rate_limiter) = state.rate_limiter_for(key) {
                rate_limiter.record_actual(key, actual.tokens, estimated_tokens);
            }

            debug!(
                route_id = route_id,
                key = key,
                actual_tokens = actual.tokens,
                estimated_tokens = estimated_tokens,
                source = ?actual.source,
                "Recorded actual token usage"
            );
        }

        Some(actual)
    }

    /// Get the number of registered routes
    pub fn route_count(&self) -> usize {
        self.routes.len()
    }

    /// Get stats for a route.
    pub fn route_stats(&self, route_id: &str) -> Option<InferenceRouteStats> {
        let state = self.routes.get(route_id)?;

        // Get rate limit stats if available
        let (active_keys, tokens_per_minute, requests_per_minute) =
            if let Some(ref rate_limiter) = state.rate_limiter {
                let stats = rate_limiter.stats();
                (
                    stats.active_keys,
                    stats.tokens_per_minute,
                    stats.requests_per_minute,
                )
            } else {
                (0, 0, None)
            };

        Some(InferenceRouteStats {
            route_id: route_id.to_string(),
            active_keys,
            tokens_per_minute,
            requests_per_minute,
            has_budget: state.budget_tracker.is_some(),
            has_cost_attribution: state
                .cost_calculator
                .as_ref()
                .map(|c| c.is_enabled())
                .unwrap_or(false),
        })
    }

    /// Drop the rate limit buckets of idle clients on every route (called
    /// periodically). Returns how many were dropped.
    pub fn cleanup(&self) -> usize {
        let removed: usize = self
            .routes
            .iter()
            .map(|state| {
                state
                    .rate_limiters()
                    .map(|l| l.remove_idle())
                    .sum::<usize>()
            })
            .sum();
        trace!(removed, "Inference rate limit cleanup");
        removed
    }
}

impl Default for InferenceRateLimitManager {
    fn default() -> Self {
        Self::new()
    }
}

/// Result of an inference rate limit check
#[derive(Debug)]
pub struct InferenceCheckResult {
    /// Rate limit decision
    pub result: TokenRateLimitResult,
    /// Estimated tokens for this request
    pub estimated_tokens: u64,
    /// Model name if detected
    pub model: Option<String>,
}

impl InferenceCheckResult {
    /// Returns true if the request is allowed
    pub fn is_allowed(&self) -> bool {
        self.result.is_allowed()
    }

    /// Get retry-after value in milliseconds (0 if allowed)
    pub fn retry_after_ms(&self) -> u64 {
        self.result.retry_after_ms()
    }
}

/// Stats for a route's inference configuration.
#[derive(Debug, Clone)]
pub struct InferenceRouteStats {
    /// Route ID
    pub route_id: String,
    /// Number of active rate limit keys
    pub active_keys: usize,
    /// Configured tokens per minute (0 if no rate limiting)
    pub tokens_per_minute: u64,
    /// Configured requests per minute (if any)
    pub requests_per_minute: Option<u64>,
    /// Whether budget tracking is enabled
    pub has_budget: bool,
    /// Whether cost attribution is enabled
    pub has_cost_attribution: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use zentinel_config::TokenRateLimit;

    fn test_inference_config() -> InferenceConfig {
        InferenceConfig {
            provider: InferenceProvider::OpenAi,
            model_header: None,
            rate_limit: Some(TokenRateLimit {
                tokens_per_minute: 10000,
                requests_per_minute: Some(100),
                burst_tokens: 2000,
                estimation_method: TokenEstimation::Chars,
                key: Default::default(),
                missing_key: Default::default(),
            }),
            budget: None,
            cost_attribution: None,
            routing: None,
            model_routing: None,
            guardrails: None,
            keys: Vec::new(),
            unknown_key: Default::default(),
            response_cache: None,
        }
    }

    #[test]
    fn test_register_route() {
        let manager = InferenceRateLimitManager::new();
        manager.register_route("test-route", &test_inference_config());

        assert!(manager.has_route("test-route"));
        assert!(!manager.has_route("other-route"));
    }

    #[test]
    fn test_check_rate_limit() {
        let manager = InferenceRateLimitManager::new();
        manager.register_route("test-route", &test_inference_config());

        let headers = HeaderMap::new();
        let body = br#"{"messages": [{"content": "Hello world"}]}"#;

        let result = manager.check("test-route", "client-1", &headers, body);
        assert!(result.is_some());

        let check = result.unwrap();
        assert!(check.is_allowed());
        assert!(check.estimated_tokens > 0);
    }

    /// A response from an upstream of another provider than the route's
    /// (a fallback's `provider`) is read as that provider writes it.
    #[test]
    fn test_record_actual_reads_the_provider_that_answered() {
        let manager = InferenceRateLimitManager::new();
        manager.register_route("test-route", &test_inference_config());
        let headers = HeaderMap::new();
        let body = br#"{"usage":{"input_tokens":12,"output_tokens":30}}"#;

        // The route's provider (OpenAI) finds no `total_tokens`.
        let actual = manager
            .record_actual("test-route", "k", &headers, body, 100, None)
            .unwrap();
        assert_eq!(actual.source, TokenSource::Estimated);

        let actual = manager
            .record_actual(
                "test-route",
                "k",
                &headers,
                body,
                100,
                Some(InferenceProvider::Anthropic),
            )
            .unwrap();
        assert_eq!((actual.tokens, actual.source), (42, TokenSource::Body));
    }

    #[test]
    fn test_no_rate_limit_config() {
        let manager = InferenceRateLimitManager::new();

        // Config without any features should not register
        let config = InferenceConfig {
            provider: InferenceProvider::OpenAi,
            model_header: None,
            rate_limit: None,
            budget: None,
            cost_attribution: None,
            routing: None,
            model_routing: None,
            guardrails: None,
            keys: Vec::new(),
            unknown_key: Default::default(),
            response_cache: None,
        };
        manager.register_route("no-limit-route", &config);

        assert!(!manager.has_route("no-limit-route"));
    }

    #[test]
    fn test_budget_only_config() {
        use zentinel_common::budget::{BudgetPeriod, TokenBudgetConfig};

        let manager = InferenceRateLimitManager::new();

        let config = InferenceConfig {
            provider: InferenceProvider::OpenAi,
            model_header: None,
            rate_limit: None,
            budget: Some(TokenBudgetConfig {
                period: BudgetPeriod::Daily,
                limit: 100000,
                alert_thresholds: vec![0.80, 0.90],
                enforce: true,
                rollover: false,
                burst_allowance: None,
                max_tenants: 10_000,
                key: Default::default(),
                missing_key: Default::default(),
            }),
            cost_attribution: None,
            routing: None,
            model_routing: None,
            guardrails: None,
            keys: Vec::new(),
            unknown_key: Default::default(),
            response_cache: None,
        };
        manager.register_route("budget-route", &config);

        assert!(manager.has_route("budget-route"));
        assert!(manager.has_budget("budget-route"));
        assert!(!manager.has_cost_attribution("budget-route"));
    }

    /// A route keyed by `x-api-key` for the rate limit and by `x-org-id`
    /// for the budget, with the given `missing-key` for both.
    fn keyed_manager(missing: MissingKeyAction) -> InferenceRateLimitManager {
        let mut config = test_inference_config();
        if let Some(rate_limit) = config.rate_limit.as_mut() {
            rate_limit.key = InferenceLimitKey::Header("x-api-key".into());
            rate_limit.missing_key = missing;
        }
        config.budget = Some(zentinel_common::budget::TokenBudgetConfig {
            key: InferenceLimitKey::Header("x-org-id".into()),
            missing_key: missing,
            ..Default::default()
        });
        let manager = InferenceRateLimitManager::new();
        manager.register_route("keyed", &config);
        manager
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(*name, value.parse().unwrap());
        }
        headers
    }

    #[test]
    fn keys_default_to_the_client_key() {
        let manager = InferenceRateLimitManager::new();
        manager.register_route("r", &test_inference_config());
        let keys = manager
            .keys("r", "10.0.0.1", &headers(&[("x-api-key", "secret")]), None)
            .unwrap()
            .unwrap();
        assert_eq!(keys.rate_limit, "10.0.0.1");
        assert_eq!(keys.budget, "10.0.0.1");
        assert!(manager
            .keys("other", "10.0.0.1", &HeaderMap::new(), None)
            .is_none());
    }

    #[test]
    fn header_keys_are_hashed_per_block() {
        let manager = keyed_manager(MissingKeyAction::ClientIp);
        let keys = manager
            .keys(
                "keyed",
                "10.0.0.1",
                &headers(&[("x-api-key", "sk-secret-1"), ("x-org-id", "acme")]),
                None,
            )
            .unwrap()
            .unwrap();
        assert_eq!(keys.rate_limit, hashed_key(b"sk-secret-1"));
        assert_eq!(keys.budget, hashed_key(b"acme"));
        assert!(!keys.rate_limit.contains("secret"));
        assert_eq!(keys.rate_limit.len(), "key:".len() + 16);
        // The same key from another address is the same key; another key is
        // another.
        let again = manager
            .keys(
                "keyed",
                "10.0.0.2",
                &headers(&[("x-api-key", "sk-secret-1")]),
                None,
            )
            .unwrap()
            .unwrap();
        assert_eq!(again.rate_limit, keys.rate_limit);
        let other = manager
            .keys(
                "keyed",
                "10.0.0.1",
                &headers(&[("x-api-key", "sk-secret-2")]),
                None,
            )
            .unwrap()
            .unwrap();
        assert_ne!(other.rate_limit, keys.rate_limit);
    }

    #[test]
    fn the_first_header_value_is_the_key_and_an_empty_one_is_missing() {
        let manager = keyed_manager(MissingKeyAction::ClientIp);
        let keys = manager
            .keys(
                "keyed",
                "10.0.0.1",
                &headers(&[("x-api-key", "first"), ("x-api-key", "second")]),
                None,
            )
            .unwrap()
            .unwrap();
        assert_eq!(keys.rate_limit, hashed_key(b"first"));
        let keys = manager
            .keys("keyed", "10.0.0.1", &headers(&[("x-api-key", "")]), None)
            .unwrap()
            .unwrap();
        assert_eq!(keys.rate_limit, "10.0.0.1");
        // Without `x-org-id` the budget falls back to the client.
        assert_eq!(keys.budget, "10.0.0.1");
    }

    #[test]
    fn a_missing_key_is_refused_with_reject() {
        let manager = keyed_manager(MissingKeyAction::Reject);
        let refused = manager
            .keys("keyed", "10.0.0.1", &headers(&[("x-org-id", "acme")]), None)
            .unwrap()
            .unwrap_err();
        assert_eq!(
            refused,
            MissingInferenceKey {
                block: "rate-limit",
                header: "x-api-key".into()
            }
        );
        let refused = manager
            .keys(
                "keyed",
                "10.0.0.1",
                &headers(&[("x-api-key", "k"), ("x-org-id", " ")]),
                None,
            )
            .unwrap()
            .unwrap_err();
        assert_eq!(refused.block, "budget");
    }

    // -----------------------------------------------------------------------
    // Reload: add_listed and remove_unlisted
    // -----------------------------------------------------------------------

    /// A `rate-limit` of `tokens_per_minute` and a burst of 100 tokens.
    fn rate_limit(tokens_per_minute: u64) -> TokenRateLimit {
        TokenRateLimit {
            tokens_per_minute,
            requests_per_minute: None,
            burst_tokens: 100,
            estimation_method: TokenEstimation::Chars,
            key: Default::default(),
            missing_key: Default::default(),
        }
    }

    /// A `budget` of `limit` tokens a day.
    fn budget(limit: u64) -> zentinel_common::budget::TokenBudgetConfig {
        zentinel_common::budget::TokenBudgetConfig {
            period: zentinel_common::budget::BudgetPeriod::Daily,
            limit,
            alert_thresholds: vec![0.80, 0.90, 0.95],
            enforce: true,
            rollover: false,
            burst_allowance: None,
            max_tenants: 10_000,
            key: Default::default(),
            missing_key: Default::default(),
        }
    }

    /// A `cost-attribution` block with no pricing rules.
    fn cost_attribution(enabled: bool) -> zentinel_common::budget::CostAttributionConfig {
        zentinel_common::budget::CostAttributionConfig {
            enabled,
            pricing: Vec::new(),
            default_input_cost: 1.0,
            default_output_cost: 2.0,
            currency: "USD".to_string(),
        }
    }

    /// An `inference` block with the given settings.
    fn inference(
        rate_limit: Option<TokenRateLimit>,
        budget: Option<zentinel_common::budget::TokenBudgetConfig>,
        cost_attribution: Option<zentinel_common::budget::CostAttributionConfig>,
    ) -> InferenceConfig {
        InferenceConfig {
            provider: InferenceProvider::OpenAi,
            model_header: None,
            rate_limit,
            budget,
            cost_attribution,
            routing: None,
            model_routing: None,
            guardrails: None,
            keys: Vec::new(),
            unknown_key: Default::default(),
            response_cache: None,
        }
    }

    /// A request of 400 characters, estimated at 100 tokens: all of a bucket
    /// of `rate_limit`. Whether the route's token rate limit lets it pass.
    fn request_of_100_tokens(manager: &InferenceRateLimitManager, route_id: &str) -> bool {
        // 29 characters of JSON around the content.
        let body = format!(r#"{{"messages":[{{"content":"{}"}}]}}"#, "a".repeat(371));
        assert_eq!(body.len(), 400);
        manager
            .check(route_id, "client", &HeaderMap::new(), body.as_bytes())
            .expect("the route is registered")
            .is_allowed()
    }

    fn reconcile(
        added: usize,
        replaced: usize,
        removed: usize,
        unchanged: usize,
    ) -> InferenceReconcile {
        InferenceReconcile {
            added,
            replaced,
            removed,
            unchanged,
        }
    }

    /// A reload registers what the new configuration lists, replacing the
    /// registration of a route whose block changed, and takes out what it no
    /// longer lists only when asked to, so the previous routes keep theirs
    /// until then.
    #[test]
    fn add_listed_adds_replaces_and_removes_and_remove_unlisted_removes_the_rest() {
        let (same, changed, other) = (
            inference(Some(rate_limit(600)), None, None),
            inference(Some(rate_limit(300)), None, None),
            inference(None, Some(budget(500)), None),
        );
        // A block with none of the three registers nothing.
        let nothing = inference(None, None, None);
        let manager = InferenceRateLimitManager::new();
        let first = [
            ("kept", Some(&same)),
            ("changed", Some(&same)),
            ("unlimited", Some(&same)),
            ("dropped", Some(&same)),
            ("nothing", Some(&nothing)),
        ];
        assert_eq!(manager.add_listed(&first), reconcile(4, 0, 0, 0));
        assert_eq!(manager.route_count(), 4);

        let new = [
            ("kept", Some(&same)),
            ("changed", Some(&changed)),
            // Listed, but without an `inference` block that gives it limits.
            ("unlimited", None),
            ("added", Some(&other)),
            ("nothing", None),
        ];
        assert_eq!(manager.add_listed(&new), reconcile(1, 1, 1, 1));
        assert_eq!(
            manager
                .route_stats("changed")
                .map(|stats| stats.tokens_per_minute),
            Some(300)
        );
        assert!(manager.has_budget("added"));
        assert!(!manager.has_route("unlimited"));
        // The one the new configuration drops stays until it is asked to go.
        assert!(manager.has_route("dropped"));

        assert_eq!(manager.remove_unlisted(&new), 1);
        assert!(!manager.has_route("dropped"));
        assert_eq!(manager.route_count(), 3);
        assert_eq!(manager.remove_unlisted(&new), 0);
        // The same configuration again changes nothing.
        assert_eq!(manager.add_listed(&new), reconcile(0, 0, 0, 3));
    }

    /// A `rate-limit` that is the same keeps its buckets, whatever else of the
    /// route changes; one that is not starts with full buckets.
    #[test]
    fn a_rate_limit_that_does_not_change_keeps_its_buckets() {
        let manager = InferenceRateLimitManager::new();
        manager.register_route("r", &inference(Some(rate_limit(60)), None, None));
        assert!(request_of_100_tokens(&manager, "r"));
        assert!(!request_of_100_tokens(&manager, "r"), "the bucket is empty");

        // The budget and the cost attribution of the route change.
        let with_others = inference(
            Some(rate_limit(60)),
            Some(budget(500)),
            Some(cost_attribution(false)),
        );
        let route = [("r", Some(&with_others))];
        assert_eq!(manager.add_listed(&route), reconcile(0, 1, 0, 0));
        assert!(
            !request_of_100_tokens(&manager, "r"),
            "the bucket was filled again by a reload that left the rate limit as it was"
        );
        // So does the provider, which the token counter reads.
        let mut other_provider = with_others.clone();
        other_provider.provider = InferenceProvider::Anthropic;
        assert_eq!(
            manager.add_listed(&[("r", Some(&other_provider))]),
            reconcile(0, 1, 0, 0)
        );
        assert!(!request_of_100_tokens(&manager, "r"));

        // A changed rate limit starts new, as after a restart.
        let changed = inference(Some(rate_limit(120)), None, None);
        assert_eq!(
            manager.add_listed(&[("r", Some(&changed))]),
            reconcile(0, 1, 0, 0)
        );
        assert!(request_of_100_tokens(&manager, "r"));
    }

    /// A `budget` that is the same keeps the usage of its period, whatever
    /// else of the route changes; one that is not starts a new period.
    #[test]
    fn a_budget_that_does_not_change_keeps_its_usage() {
        let manager = InferenceRateLimitManager::new();
        manager.register_route("r", &inference(None, Some(budget(500)), None));
        manager.record_budget("r", "tenant", 600);
        let exhausted = |manager: &InferenceRateLimitManager| {
            manager
                .check_budget("r", "tenant", 1)
                .is_some_and(|result| !result.is_allowed())
        };
        assert!(exhausted(&manager));

        // The route gets a cost attribution and a rate limit.
        let with_others = inference(
            Some(rate_limit(60)),
            Some(budget(500)),
            Some(cost_attribution(false)),
        );
        assert_eq!(
            manager.add_listed(&[("r", Some(&with_others))]),
            reconcile(0, 1, 0, 0)
        );
        assert!(
            exhausted(&manager),
            "the usage was given back by a reload that left the budget as it was"
        );
        assert_eq!(
            manager.budget_status("r", "tenant").map(|s| s.tokens_used),
            Some(600)
        );

        // Only the cost attribution changes.
        let mut priced = with_others.clone();
        priced.cost_attribution = Some(cost_attribution(true));
        assert_eq!(
            manager.add_listed(&[("r", Some(&priced))]),
            reconcile(0, 1, 0, 0)
        );
        assert!(exhausted(&manager));

        // A changed budget starts a new period, as after a restart.
        let changed = inference(None, Some(budget(501)), None);
        assert_eq!(
            manager.add_listed(&[("r", Some(&changed))]),
            reconcile(0, 1, 0, 0)
        );
        assert!(!exhausted(&manager));
        assert_eq!(
            manager.budget_status("r", "tenant").map(|s| s.tokens_used),
            Some(0)
        );
    }

    // -----------------------------------------------------------------------
    // Virtual keys
    // -----------------------------------------------------------------------

    /// A virtual key named `name`, with its own `rate-limit` and `budget`.
    fn virtual_key(
        name: &str,
        rate_limit: Option<TokenRateLimit>,
        budget: Option<zentinel_common::budget::TokenBudgetConfig>,
    ) -> InferenceKey {
        InferenceKey {
            name: name.to_string(),
            hash: format!("sha256:{}", "0".repeat(64)),
            credential: zentinel_config::InferenceKeyCredential {
                bearer_env: Some("UNUSED".to_string()),
                bearer_file: None,
                header: None,
            },
            models: Vec::new(),
            rate_limit,
            budget,
        }
    }

    /// The tenant of a request with a virtual key is the key, whatever its
    /// address or headers.
    #[test]
    fn a_virtual_key_is_the_tenant_of_both_blocks() {
        let manager = InferenceRateLimitManager::new();
        manager.register_route(
            "r",
            &inference(Some(rate_limit(600)), Some(budget(500)), None),
        );
        let keys = manager
            .keys(
                "r",
                "10.0.0.1",
                &headers(&[("x-api-key", "x")]),
                Some("team-a"),
            )
            .unwrap()
            .unwrap();
        assert_eq!(keys.rate_limit, "vkey:team-a");
        assert_eq!(keys.budget, "vkey:team-a");
    }

    /// Keys without limits of their own are counted by the route's, apart
    /// from each other; a key with its own is counted by that instead.
    #[test]
    fn keys_are_counted_apart_and_a_keys_own_limit_replaces_the_routes() {
        let mut config = inference(Some(rate_limit(100)), Some(budget(500)), None);
        let own_limit = TokenRateLimit {
            burst_tokens: 1000,
            ..rate_limit(1000)
        };
        config.keys = vec![
            virtual_key("a", None, None),
            virtual_key("b", None, None),
            virtual_key("own", Some(own_limit), Some(budget(50))),
        ];
        let manager = InferenceRateLimitManager::new();
        manager.register_route("r", &config);
        let body = format!(r#"{{"messages":[{{"content":"{}"}}]}}"#, "a".repeat(371));
        let allowed = |key: &str| {
            manager
                .check("r", key, &HeaderMap::new(), body.as_bytes())
                .unwrap()
                .is_allowed()
        };
        // The route's bucket holds one request of 100 tokens per key.
        assert!(allowed("vkey:a"));
        assert!(!allowed("vkey:a"));
        assert!(allowed("vkey:b"));
        // The key's own bucket of 1000 holds many more.
        for _ in 0..5 {
            assert!(allowed("vkey:own"));
        }
        // Its own budget of 50 replaces the route's of 500.
        manager.record_budget("r", "vkey:own", 60);
        assert!(!manager
            .check_budget("r", "vkey:own", 1)
            .unwrap()
            .is_allowed());
        manager.record_budget("r", "vkey:a", 60);
        assert!(manager.check_budget("r", "vkey:a", 1).unwrap().is_allowed());
    }

    /// A route whose only limits are its keys' own is registered, and a
    /// reload that leaves a key's limit as it is keeps its bucket.
    #[test]
    fn a_keys_own_limit_registers_the_route_and_survives_an_unchanged_reload() {
        let mut config = inference(None, None, None);
        config.keys = vec![virtual_key("own", Some(rate_limit(100)), None)];
        let manager = InferenceRateLimitManager::new();
        assert_eq!(
            manager.add_listed(&[("r", Some(&config))]),
            reconcile(1, 0, 0, 0)
        );
        let body = format!(r#"{{"messages":[{{"content":"{}"}}]}}"#, "a".repeat(371));
        let allowed = |key: &str| {
            manager
                .check("r", key, &HeaderMap::new(), body.as_bytes())
                .unwrap()
                .is_allowed()
        };
        assert!(allowed("vkey:own"));
        assert!(!allowed("vkey:own"));
        // A request without a key has no limit on this route.
        assert!(allowed("10.0.0.1"));
        assert!(allowed("10.0.0.1"));

        assert_eq!(
            manager.add_listed(&[("r", Some(&config))]),
            reconcile(0, 0, 0, 1)
        );
        assert!(!allowed("vkey:own"), "the bucket was kept");

        config.keys = vec![virtual_key("own", Some(rate_limit(200)), None)];
        assert_eq!(
            manager.add_listed(&[("r", Some(&config))]),
            reconcile(0, 1, 0, 0)
        );
        assert!(allowed("vkey:own"), "a changed limit starts new");
    }
}
