//! Inference routing module for LLM/AI traffic patterns
//!
//! This module provides:
//! - Token-based rate limiting (tokens/minute instead of requests/second)
//! - Token budget tracking (cumulative usage per period)
//! - Cost attribution (per-model pricing)
//! - Multi-provider token counting (OpenAI, Anthropic, generic)
//! - Model-aware load balancing (LeastTokensQueued strategy)
//!
//! # Example Usage
//!
//! ```kdl
//! route "/v1/chat/completions" {
//!     inference {
//!         provider "openai"
//!         rate-limit {
//!             tokens-per-minute 100000
//!             burst-tokens 10000
//!         }
//!         budget {
//!             period "daily"
//!             limit 1000000
//!             enforce #true
//!         }
//!         cost-attribution {
//!             pricing {
//!                 model "gpt-4*" {
//!                     input-cost-per-million 30.0
//!                     output-cost-per-million 60.0
//!                 }
//!             }
//!         }
//!     }
//!     upstream "llm-pool"
//! }
//!
//! upstreams {
//!     upstream "llm-pool" {
//!         target "10.0.1.10:8000"
//!         // The strategy is a setting of the upstream
//!         load-balancing "least_tokens_queued"
//!     }
//! }
//! ```

mod budget;
mod cost;
mod guardrails;
mod manager;
mod metrics;
mod providers;
mod rate_limit;
pub mod response_cache;
mod streaming;
mod tiktoken;
mod tokens;
mod virtual_keys;

pub use budget::TokenBudgetTracker;
pub use cost::CostCalculator;
pub use guardrails::{
    extract_inference_content, BlockCause, GuardrailProcessor, PiiCheckResult,
    PromptInjectionResult,
};
pub use manager::{
    InferenceCheckResult, InferenceKeys, InferenceRateLimitManager, InferenceReconcile,
    InferenceRoute, InferenceRouteStats, MissingInferenceKey,
};
pub use metrics::{get_inference_metrics, init_inference_metrics, InferenceMetrics};
pub use providers::{create_provider, InferenceProviderAdapter};
pub use rate_limit::{TokenRateLimitResult, TokenRateLimiter};
pub use response_cache::{
    CacheOutcome, InferenceCacheRequest, InferenceResponseCache, CACHE_STATUS_HEADER,
};
pub use streaming::{
    is_sse_response, StreamingTokenCounter, StreamingTokenResult, TokenCountSource,
};
pub use tiktoken::{tiktoken_manager, TiktokenEncoding, TiktokenManager};
pub use tokens::{usage_from_body, TokenCounter, TokenEstimate, TokenSource};
pub use virtual_keys::{
    presented_key, tenant_key, RouteKeys, VirtualKey, CLIENT_CREDENTIAL_HEADERS,
};

use zentinel_config::InferenceConfig;

/// Create a provider adapter based on the configured provider type
pub fn create_inference_provider(config: &InferenceConfig) -> Box<dyn InferenceProviderAdapter> {
    create_provider(&config.provider)
}
