//! Fallback routing decision logic for inference backends.
//!
//! This module provides the `FallbackEvaluator` which determines when to trigger
//! fallback routing based on configurable conditions (health failures, budget
//! exhaustion, error codes, connection errors).
//!
//! It also handles cross-provider model mapping (e.g., `gpt-4` → `claude-3-opus`)
//! with support for glob patterns in model names.

use zentinel_config::{FallbackConfig, FallbackUpstream, InferenceProvider};

use super::context::FallbackReason;

/// Decision to fall back to an alternative upstream.
#[derive(Debug, Clone)]
pub struct FallbackDecision {
    /// The upstream to fall back to
    pub next_upstream: String,
    /// Why fallback was triggered
    pub reason: FallbackReason,
    /// Model mapping to apply: (original_model, mapped_model)
    pub model_mapping: Option<(String, String)>,
    /// The provider the fallback upstream speaks (its `provider`), which
    /// reads the tokens of its responses; `None` keeps the route's.
    pub provider: Option<InferenceProvider>,
}

/// What the route's fallback makes of a condition it was asked about.
#[derive(Debug, Clone)]
pub enum FallbackOutcome {
    /// The fallback does not catch it: no trigger names it.
    NotTriggered,
    /// A trigger caught it, and no fallback is left: each upstream of the
    /// list was tried (or is skipped as unhealthy), or the fallback's
    /// `max-attempts` is used up.
    Exhausted,
    /// The request goes to the fallback the decision names.
    Fallback(FallbackDecision),
}

impl FallbackOutcome {
    /// The decision, when the request goes to a fallback.
    pub fn into_decision(self) -> Option<FallbackDecision> {
        match self {
            FallbackOutcome::Fallback(decision) => Some(decision),
            FallbackOutcome::NotTriggered | FallbackOutcome::Exhausted => None,
        }
    }
}

/// A fallback decided when an attempt failed (a connection error, an error
/// status listed in `on-error-codes`), applied by the attempt that follows:
/// `upstream_peer`, which Pingora re-enters to retry, sends it to
/// `decision.next_upstream`.
#[derive(Debug, Clone)]
pub struct PendingFallback {
    /// The upstream the failed attempt was sent to.
    pub from_upstream: String,
    /// Where the next attempt goes, and why.
    pub decision: FallbackDecision,
}

/// Evaluates fallback conditions and selects alternative upstreams.
///
/// The evaluator checks both pre-request conditions (health, budget) and
/// the conditions of a failed attempt (an error status, a connection error)
/// to determine if a fallback should be triggered.
pub struct FallbackEvaluator<'a> {
    config: &'a FallbackConfig,
    tried_upstreams: &'a [String],
    current_attempt: u32,
    /// Fallback upstreams with no healthy target: one marked
    /// `skip-if-unhealthy` is passed over.
    unhealthy: &'a [String],
}

impl<'a> FallbackEvaluator<'a> {
    /// Create a new fallback evaluator.
    ///
    /// # Arguments
    /// * `config` - The fallback configuration from the route
    /// * `tried_upstreams` - List of upstreams that have already been tried
    /// * `current_attempt` - Current fallback attempt number (0 = primary)
    pub fn new(
        config: &'a FallbackConfig,
        tried_upstreams: &'a [String],
        current_attempt: u32,
    ) -> Self {
        Self {
            config,
            tried_upstreams,
            current_attempt,
            unhealthy: &[],
        }
    }

    /// Pass over the fallback upstreams marked `skip-if-unhealthy` among
    /// `unhealthy` (those with no healthy target).
    pub fn skipping_unhealthy(mut self, unhealthy: &'a [String]) -> Self {
        self.unhealthy = unhealthy;
        self
    }

    /// Check if more fallback attempts are allowed.
    pub fn can_attempt_fallback(&self) -> bool {
        self.current_attempt < self.config.max_attempts
    }

    /// Check pre-request conditions to determine if fallback should be used.
    ///
    /// This checks conditions that can be evaluated before sending the request:
    /// - Health check failures (if `on_health_failure` is enabled)
    /// - Budget exhaustion (if `on_budget_exhausted` is enabled)
    ///
    /// # Arguments
    /// * `upstream_id` - The upstream that would be used
    /// * `is_healthy` - Whether the upstream is currently healthy
    /// * `is_budget_exhausted` - Whether the token budget is exhausted
    /// * `current_model` - The model being requested (for model mapping)
    pub fn should_fallback_before_request(
        &self,
        _upstream_id: &str,
        is_healthy: bool,
        is_budget_exhausted: bool,
        current_model: Option<&str>,
    ) -> FallbackOutcome {
        // Check health failure trigger
        if self.config.triggers.on_health_failure && !is_healthy {
            return self.decide(FallbackReason::HealthCheckFailed, current_model);
        }

        // Check budget exhaustion trigger
        if self.config.triggers.on_budget_exhausted && is_budget_exhausted {
            return self.decide(FallbackReason::BudgetExhausted, current_model);
        }

        FallbackOutcome::NotTriggered
    }

    /// Check whether an upstream that has no target to select (each one
    /// failing its health check, or held open by its circuit breaker) sends
    /// the request to the next fallback: `on-health-failure`, as for a
    /// primary that fails its health check before the request.
    pub fn should_fallback_on_no_target(
        &self,
        _upstream_id: &str,
        current_model: Option<&str>,
    ) -> FallbackOutcome {
        if self.config.triggers.on_health_failure {
            return self.decide(FallbackReason::NoHealthyTarget, current_model);
        }
        FallbackOutcome::NotTriggered
    }

    /// Check whether the status the upstream answered with should send the
    /// request to the next fallback instead (`on-error-codes`).
    ///
    /// The caller is responsible for the rest of what decides it: that no
    /// byte of the response has reached the client yet, and that the request
    /// can be sent again.
    ///
    /// # Arguments
    /// * `upstream_id` - The upstream that answered
    /// * `status_code` - HTTP status code of its response
    /// * `current_model` - The model being requested (for model mapping)
    pub fn should_fallback_after_response(
        &self,
        _upstream_id: &str,
        status_code: u16,
        current_model: Option<&str>,
    ) -> FallbackOutcome {
        if self.config.triggers.on_error_codes.contains(&status_code) {
            return self.decide(FallbackReason::ErrorCode(status_code), current_model);
        }

        FallbackOutcome::NotTriggered
    }

    /// Check if fallback should be triggered due to a connection error.
    ///
    /// # Arguments
    /// * `upstream_id` - The upstream that failed to connect
    /// * `error_message` - Description of the connection error
    /// * `current_model` - The model being requested (for model mapping)
    pub fn should_fallback_on_connection_error(
        &self,
        _upstream_id: &str,
        error_message: &str,
        current_model: Option<&str>,
    ) -> FallbackOutcome {
        if self.config.triggers.on_connection_error {
            return self.decide(
                FallbackReason::ConnectionError(error_message.to_string()),
                current_model,
            );
        }

        FallbackOutcome::NotTriggered
    }

    /// Get the next untried fallback upstream.
    ///
    /// This returns the first fallback upstream, in the order listed, that
    /// has not been tried yet and is not marked `skip-if-unhealthy` while it
    /// has no healthy target (see [`Self::skipping_unhealthy`]).
    pub fn next_fallback(&self) -> Option<&FallbackUpstream> {
        self.config.upstreams.iter().find(|fb| {
            !self.tried_upstreams.contains(&fb.upstream)
                && !(fb.skip_if_unhealthy && self.unhealthy.contains(&fb.upstream))
        })
    }

    /// Apply model mapping for a fallback upstream.
    ///
    /// Supports glob patterns like `gpt-4*` to match `gpt-4`, `gpt-4-turbo`, etc.
    ///
    /// # Arguments
    /// * `upstream` - The fallback upstream configuration
    /// * `model` - The original model name
    ///
    /// # Returns
    /// The mapped model name, or the original if no mapping matches.
    pub fn map_model(&self, upstream: &FallbackUpstream, model: &str) -> String {
        // Try exact match first
        if let Some(mapped) = upstream.model_mapping.get(model) {
            return mapped.to_string();
        }

        // Try glob pattern matching
        for (pattern, mapped) in &upstream.model_mapping {
            if glob_match(pattern, model) {
                return mapped.to_string();
            }
        }

        // No mapping found - return original
        model.to_string()
    }

    /// The fallback a trigger that caught `reason` sends the request to:
    /// the next one available while the fallback's `max-attempts` allows
    /// another hop, else [`FallbackOutcome::Exhausted`].
    pub fn decide(&self, reason: FallbackReason, current_model: Option<&str>) -> FallbackOutcome {
        if !self.can_attempt_fallback() {
            return FallbackOutcome::Exhausted;
        }
        let Some(next) = self.next_fallback() else {
            return FallbackOutcome::Exhausted;
        };

        let model_mapping = current_model.and_then(|model| {
            let mapped = self.map_model(next, model);
            if mapped != model {
                Some((model.to_string(), mapped))
            } else {
                None
            }
        });

        FallbackOutcome::Fallback(FallbackDecision {
            next_upstream: next.upstream.clone(),
            reason,
            model_mapping,
            provider: next.provider,
        })
    }
}

/// The request body with the model a fallback maps rewritten: the string
/// value of each top-level `model` key that names `original` is replaced by
/// `mapped`, and every other byte is kept as the client sent it (key order,
/// whitespace, number formatting, escapes elsewhere).
///
/// Returns `None` when the body is not a JSON object or names no top-level
/// `model` equal to `original`; the body is then forwarded unchanged.
pub fn rewrite_body_model(body: &[u8], original: &str, mapped: &str) -> Option<Vec<u8>> {
    // Only valid JSON is edited, so the scan below can trust its structure.
    serde_json::from_slice::<serde::de::IgnoredAny>(body).ok()?;
    let spans: Vec<(usize, usize)> = top_level_model_values(body)?
        .into_iter()
        .filter(|&(start, end)| {
            serde_json::from_slice::<String>(&body[start..end]).is_ok_and(|m| m == original)
        })
        .collect();
    if spans.is_empty() {
        return None;
    }
    let replacement = serde_json::to_string(mapped).ok()?;
    let mut out = Vec::with_capacity(body.len() + replacement.len());
    let mut at = 0;
    for (start, end) in spans {
        out.extend_from_slice(&body[at..start]);
        out.extend_from_slice(replacement.as_bytes());
        at = end;
    }
    out.extend_from_slice(&body[at..]);
    Some(out)
}

/// The byte ranges (quotes included) of the string values of the top-level
/// `model` keys of a JSON object. `body` must be valid JSON.
fn top_level_model_values(body: &[u8]) -> Option<Vec<(usize, usize)>> {
    let mut i = skip_whitespace(body, 0);
    if body.get(i) != Some(&b'{') {
        return None;
    }
    i += 1;
    let mut spans = Vec::new();
    loop {
        i = skip_whitespace(body, i);
        match body.get(i)? {
            b'}' => return Some(spans),
            b',' => {
                i += 1;
                continue;
            }
            b'"' => {}
            _ => return None,
        }
        let key_end = json_string_end(body, i)?;
        let is_model =
            serde_json::from_slice::<String>(&body[i..key_end]).is_ok_and(|k| k == "model");
        i = skip_whitespace(body, key_end);
        if body.get(i) != Some(&b':') {
            return None;
        }
        i = skip_whitespace(body, i + 1);
        let value_end = json_value_end(body, i)?;
        if is_model && body[i] == b'"' {
            spans.push((i, value_end));
        }
        i = value_end;
    }
}

fn skip_whitespace(body: &[u8], mut i: usize) -> usize {
    while body.get(i).is_some_and(|b| b.is_ascii_whitespace()) {
        i += 1;
    }
    i
}

/// The index just past the string that starts (with its quote) at `start`.
fn json_string_end(body: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    loop {
        match body.get(i)? {
            b'\\' => i += 2,
            b'"' => return Some(i + 1),
            _ => i += 1,
        }
    }
}

/// The index just past the value that starts at `start`.
fn json_value_end(body: &[u8], start: usize) -> Option<usize> {
    match body.get(start)? {
        b'"' => json_string_end(body, start),
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut i = start;
            loop {
                match body.get(i)? {
                    b'"' => {
                        i = json_string_end(body, i)?;
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(i + 1);
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
        }
        _ => {
            let mut i = start;
            while body
                .get(i)
                .is_some_and(|b| !matches!(b, b',' | b'}' | b']') && !b.is_ascii_whitespace())
            {
                i += 1;
            }
            Some(i)
        }
    }
}

/// Simple glob pattern matching for model names.
///
/// Supports:
/// - `*` matches any sequence of characters
/// - All other characters match literally
///
/// # Examples
/// - `gpt-4*` matches `gpt-4`, `gpt-4-turbo`, `gpt-4o`
/// - `claude-*-sonnet` matches `claude-3-sonnet`, `claude-3.5-sonnet`
fn glob_match(pattern: &str, text: &str) -> bool {
    let pattern_chars: Vec<char> = pattern.chars().collect();
    let text_chars: Vec<char> = text.chars().collect();

    glob_match_recursive(&pattern_chars, &text_chars, 0, 0)
}

fn glob_match_recursive(pattern: &[char], text: &[char], p_idx: usize, t_idx: usize) -> bool {
    // End of pattern
    if p_idx >= pattern.len() {
        return t_idx >= text.len();
    }

    // Wildcard match
    if pattern[p_idx] == '*' {
        // Try matching zero or more characters
        for i in t_idx..=text.len() {
            if glob_match_recursive(pattern, text, p_idx + 1, i) {
                return true;
            }
        }
        return false;
    }

    // Exact character match
    if t_idx < text.len() && pattern[p_idx] == text[t_idx] {
        return glob_match_recursive(pattern, text, p_idx + 1, t_idx + 1);
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use zentinel_config::{FallbackTriggers, InferenceProvider};

    fn create_test_config() -> FallbackConfig {
        FallbackConfig {
            upstreams: vec![
                FallbackUpstream {
                    upstream: "anthropic-fallback".to_string(),
                    provider: Some(InferenceProvider::Anthropic),
                    model_mapping: {
                        let mut map = HashMap::new();
                        map.insert("gpt-4".to_string(), "claude-3-opus".to_string());
                        map.insert("gpt-4o".to_string(), "claude-3-5-sonnet".to_string());
                        map.insert("gpt-3.5-turbo".to_string(), "claude-3-haiku".to_string());
                        map
                    },
                    skip_if_unhealthy: true,
                },
                FallbackUpstream {
                    upstream: "local-gpu".to_string(),
                    provider: None,
                    model_mapping: {
                        let mut map = HashMap::new();
                        map.insert("gpt-4*".to_string(), "llama-3-70b".to_string());
                        map.insert("gpt-3.5*".to_string(), "llama-3-8b".to_string());
                        map
                    },
                    skip_if_unhealthy: true,
                },
            ],
            triggers: FallbackTriggers {
                on_health_failure: true,
                on_budget_exhausted: true,
                on_latency_threshold_ms: Some(5000),
                on_error_codes: vec![429, 500, 502, 503, 504],
                on_connection_error: true,
            },
            max_attempts: 2,
        }
    }

    #[test]
    fn test_glob_match_exact() {
        assert!(glob_match("gpt-4", "gpt-4"));
        assert!(!glob_match("gpt-4", "gpt-4-turbo"));
    }

    #[test]
    fn test_glob_match_suffix_wildcard() {
        assert!(glob_match("gpt-4*", "gpt-4"));
        assert!(glob_match("gpt-4*", "gpt-4-turbo"));
        assert!(glob_match("gpt-4*", "gpt-4o"));
        assert!(!glob_match("gpt-4*", "gpt-3.5-turbo"));
    }

    #[test]
    fn test_glob_match_middle_wildcard() {
        assert!(glob_match("claude-*-sonnet", "claude-3-sonnet"));
        assert!(glob_match("claude-*-sonnet", "claude-3.5-sonnet"));
        assert!(!glob_match("claude-*-sonnet", "claude-3-opus"));
    }

    #[test]
    fn test_glob_match_prefix_wildcard() {
        assert!(glob_match("*-turbo", "gpt-4-turbo"));
        assert!(glob_match("*-turbo", "gpt-3.5-turbo"));
        assert!(!glob_match("*-turbo", "gpt-4"));
    }

    #[test]
    fn test_can_attempt_fallback() {
        let config = create_test_config();

        let evaluator = FallbackEvaluator::new(&config, &[], 0);
        assert!(evaluator.can_attempt_fallback());

        let evaluator = FallbackEvaluator::new(&config, &[], 1);
        assert!(evaluator.can_attempt_fallback());

        let evaluator = FallbackEvaluator::new(&config, &[], 2);
        assert!(!evaluator.can_attempt_fallback());
    }

    #[test]
    fn test_fallback_on_health_failure() {
        let config = create_test_config();
        let evaluator = FallbackEvaluator::new(&config, &[], 0);

        // Should trigger fallback when unhealthy
        let decision = evaluator
            .should_fallback_before_request(
                "openai-primary",
                false, // unhealthy
                false,
                Some("gpt-4"),
            )
            .into_decision();

        assert!(decision.is_some());
        let decision = decision.unwrap();
        assert_eq!(decision.next_upstream, "anthropic-fallback");
        assert!(matches!(decision.reason, FallbackReason::HealthCheckFailed));
        assert_eq!(
            decision.model_mapping,
            Some(("gpt-4".to_string(), "claude-3-opus".to_string()))
        );
    }

    #[test]
    fn test_fallback_on_budget_exhausted() {
        let config = create_test_config();
        let evaluator = FallbackEvaluator::new(&config, &[], 0);

        let decision = evaluator
            .should_fallback_before_request(
                "openai-primary",
                true, // healthy
                true, // budget exhausted
                Some("gpt-4o"),
            )
            .into_decision();

        assert!(decision.is_some());
        let decision = decision.unwrap();
        assert_eq!(decision.next_upstream, "anthropic-fallback");
        assert!(matches!(decision.reason, FallbackReason::BudgetExhausted));
        assert_eq!(
            decision.model_mapping,
            Some(("gpt-4o".to_string(), "claude-3-5-sonnet".to_string()))
        );
    }

    #[test]
    fn test_fallback_on_error_code() {
        let config = create_test_config();
        let evaluator = FallbackEvaluator::new(&config, &[], 0);

        // 503 should trigger fallback
        let decision = evaluator
            .should_fallback_after_response("openai-primary", 503, Some("gpt-4"))
            .into_decision();
        assert!(decision.is_some());

        // 200 should not trigger fallback
        let decision = evaluator
            .should_fallback_after_response("openai-primary", 200, Some("gpt-4"))
            .into_decision();
        assert!(decision.is_none());

        // 404 should not trigger fallback (not in the list)
        let decision = evaluator
            .should_fallback_after_response("openai-primary", 404, Some("gpt-4"))
            .into_decision();
        assert!(decision.is_none());
    }

    #[test]
    fn test_fallback_on_connection_error() {
        let config = create_test_config();
        let evaluator = FallbackEvaluator::new(&config, &[], 0);

        let decision = evaluator
            .should_fallback_on_connection_error(
                "openai-primary",
                "connection refused",
                Some("gpt-4"),
            )
            .into_decision();

        assert!(decision.is_some());
        let decision = decision.unwrap();
        assert!(matches!(
            decision.reason,
            FallbackReason::ConnectionError(_)
        ));
    }

    #[test]
    fn test_next_fallback_skips_tried() {
        let config = create_test_config();

        // No upstreams tried yet
        let evaluator = FallbackEvaluator::new(&config, &[], 0);
        let next = evaluator.next_fallback().unwrap();
        assert_eq!(next.upstream, "anthropic-fallback");

        // First fallback already tried
        let tried = vec!["anthropic-fallback".to_string()];
        let evaluator = FallbackEvaluator::new(&config, &tried, 1);
        let next = evaluator.next_fallback().unwrap();
        assert_eq!(next.upstream, "local-gpu");

        // Both fallbacks tried
        let tried = vec!["anthropic-fallback".to_string(), "local-gpu".to_string()];
        let evaluator = FallbackEvaluator::new(&config, &tried, 2);
        assert!(evaluator.next_fallback().is_none());
    }

    #[test]
    fn test_next_fallback_skips_an_unhealthy_one_marked_skip_if_unhealthy() {
        let mut config = create_test_config();
        let unhealthy = vec!["anthropic-fallback".to_string()];

        // Marked `skip-if-unhealthy`: passed over.
        let evaluator = FallbackEvaluator::new(&config, &[], 0).skipping_unhealthy(&unhealthy);
        assert_eq!(evaluator.next_fallback().unwrap().upstream, "local-gpu");

        // Not marked: still the next one, unhealthy or not.
        config.upstreams[0].skip_if_unhealthy = false;
        let evaluator = FallbackEvaluator::new(&config, &[], 0).skipping_unhealthy(&unhealthy);
        assert_eq!(
            evaluator.next_fallback().unwrap().upstream,
            "anthropic-fallback"
        );
    }

    #[test]
    fn test_a_trigger_with_no_fallback_left_is_exhausted() {
        let config = create_test_config();
        let tried = vec!["anthropic-fallback".to_string(), "local-gpu".to_string()];

        // Each upstream tried.
        let evaluator = FallbackEvaluator::new(&config, &tried, 1);
        assert!(matches!(
            evaluator.should_fallback_after_response("p", 503, None),
            FallbackOutcome::Exhausted
        ));
        // The fallback's `max-attempts` used up.
        let evaluator = FallbackEvaluator::new(&config, &[], 2);
        assert!(matches!(
            evaluator.should_fallback_on_connection_error("p", "ConnectRefused", None),
            FallbackOutcome::Exhausted
        ));
        // A status no trigger lists is not a trigger, exhausted or not.
        assert!(matches!(
            evaluator.should_fallback_after_response("p", 404, None),
            FallbackOutcome::NotTriggered
        ));
    }

    #[test]
    fn test_no_selectable_target_follows_on_health_failure() {
        let mut config = create_test_config();
        let decision = FallbackEvaluator::new(&config, &[], 0)
            .should_fallback_on_no_target("p", Some("gpt-4"))
            .into_decision()
            .unwrap();
        assert_eq!(decision.next_upstream, "anthropic-fallback");
        assert!(matches!(decision.reason, FallbackReason::NoHealthyTarget));
        assert_eq!(decision.provider, Some(InferenceProvider::Anthropic));

        config.triggers.on_health_failure = false;
        assert!(matches!(
            FallbackEvaluator::new(&config, &[], 0).should_fallback_on_no_target("p", None),
            FallbackOutcome::NotTriggered
        ));
    }

    #[test]
    fn test_model_mapping_exact() {
        let config = create_test_config();
        let evaluator = FallbackEvaluator::new(&config, &[], 0);
        let upstream = &config.upstreams[0]; // anthropic-fallback

        assert_eq!(evaluator.map_model(upstream, "gpt-4"), "claude-3-opus");
        assert_eq!(evaluator.map_model(upstream, "gpt-4o"), "claude-3-5-sonnet");
        assert_eq!(
            evaluator.map_model(upstream, "gpt-3.5-turbo"),
            "claude-3-haiku"
        );
        // Unknown model returns as-is
        assert_eq!(
            evaluator.map_model(upstream, "unknown-model"),
            "unknown-model"
        );
    }

    #[test]
    fn test_model_mapping_glob() {
        let config = create_test_config();
        let evaluator = FallbackEvaluator::new(&config, &[], 0);
        let upstream = &config.upstreams[1]; // local-gpu

        assert_eq!(evaluator.map_model(upstream, "gpt-4"), "llama-3-70b");
        assert_eq!(evaluator.map_model(upstream, "gpt-4-turbo"), "llama-3-70b");
        assert_eq!(evaluator.map_model(upstream, "gpt-4o"), "llama-3-70b");
        assert_eq!(evaluator.map_model(upstream, "gpt-3.5-turbo"), "llama-3-8b");
    }

    #[test]
    fn test_no_fallback_when_healthy_and_budget_ok() {
        let config = create_test_config();
        let evaluator = FallbackEvaluator::new(&config, &[], 0);

        let decision = evaluator
            .should_fallback_before_request(
                "openai-primary",
                true,  // healthy
                false, // budget OK
                Some("gpt-4"),
            )
            .into_decision();

        assert!(decision.is_none());
    }

    #[test]
    fn test_no_fallback_when_max_attempts_reached() {
        let config = create_test_config();
        let evaluator = FallbackEvaluator::new(&config, &[], 2); // At max

        // Even with unhealthy upstream, should not fallback
        let decision = evaluator
            .should_fallback_before_request(
                "openai-primary",
                false, // unhealthy
                false,
                Some("gpt-4"),
            )
            .into_decision();

        assert!(decision.is_none());
    }

    #[test]
    fn test_rewrite_body_model_changes_only_the_model() {
        let body = br#"{ "temperature":1.50, "model" : "gpt-4",
  "messages":[{"role":"user","content":"say \"model\": \"gpt-4\"","model":"gpt-4"}],
  "max_tokens":1e3,"stream":false}"#;
        let rewritten = rewrite_body_model(body, "gpt-4", "claude-3-opus").unwrap();
        let expected = String::from_utf8_lossy(body).replacen(
            r#""model" : "gpt-4""#,
            r#""model" : "claude-3-opus""#,
            1,
        );
        assert_eq!(String::from_utf8(rewritten).unwrap(), expected);
    }

    #[test]
    fn test_rewrite_body_model_escapes_the_mapped_name() {
        let rewritten = rewrite_body_model(br#"{"model":"gpt-4"}"#, "gpt-4", r#"a"b"#).unwrap();
        assert_eq!(rewritten, br#"{"model":"a\"b"}"#);
        // An escaped original is matched by its value.
        let rewritten = rewrite_body_model(br#"{"model":"gpt\u002d4"}"#, "gpt-4", "x").unwrap();
        assert_eq!(rewritten, br#"{"model":"x"}"#);
    }

    #[test]
    fn test_rewrite_body_model_leaves_other_bodies_alone() {
        // Another model, a nested model only, no model, not an object, not JSON.
        assert!(rewrite_body_model(br#"{"model":"gpt-3.5"}"#, "gpt-4", "x").is_none());
        assert!(rewrite_body_model(br#"{"a":{"model":"gpt-4"}}"#, "gpt-4", "x").is_none());
        assert!(rewrite_body_model(br#"{"model":4}"#, "gpt-4", "x").is_none());
        assert!(rewrite_body_model(br#"["model","gpt-4"]"#, "gpt-4", "x").is_none());
        assert!(rewrite_body_model(br#"{"model":"gpt-4""#, "gpt-4", "x").is_none());
    }
}
