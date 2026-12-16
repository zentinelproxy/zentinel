//! Configuration module for Zentinel proxy
//!
//! This module provides configuration parsing, validation, and hot-reload support
//! with a focus on safety, security-first defaults, and operational clarity.
//!
//! # Module Organization
//!
//! - [`server`]: Server and listener configuration
//! - [`routes`]: Route configuration and match conditions
//! - [`upstreams`]: Upstream backend configuration
//! - [`agents`]: External processing agent configuration
//! - [`waf`]: WAF (Web Application Firewall) configuration
//! - [`observability`]: Metrics, logging, and tracing configuration
//! - [`filters`]: Filter types for request/response processing
//! - [`validation`]: Configuration validation functions
//! - `kdl`: KDL format parsing
//! - `defaults`: Default embedded configuration
//! - [`multi_file`]: Multi-file configuration loading

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
#[cfg(feature = "runtime")]
use std::collections::HashSet;
use std::path::Path;
#[cfg(feature = "runtime")]
use std::path::PathBuf;
use tracing::{debug, info, trace, warn};
use validator::Validate;

use zentinel_common::{
    errors::{ZentinelError, ZentinelResult},
    limits::Limits,
    types::Priority,
};

// ============================================================================
// Module Declarations
// ============================================================================

pub mod agentic;
pub mod agents;
mod defaults;
pub mod filters;
pub mod flatten;
mod kdl;
#[cfg(feature = "runtime")]
pub mod multi_file;
pub mod namespace;
pub mod observability;
pub mod resolution;
pub mod routes;
pub mod scopes;
pub mod server;
#[cfg(test)]
mod test_log;
pub mod upstreams;
pub mod validate;
pub mod validation;
pub mod waf;

// ============================================================================
// Re-exports
// ============================================================================

// Agents
pub use agents::{
    AgentConfig, AgentEvent, AgentPoolConfig, AgentTlsConfig, AgentTransport, AgentType,
    BodyStreamingMode, LoadBalanceStrategy,
};

// Defaults
pub use defaults::{create_default_config, DEFAULT_CONFIG_KDL};

// Filters
pub use filters::*;
// Explicit re-exports for gateway controller
pub use filters::{Filter, FilterConfig, PathModifier, RedirectFilter, UrlRewriteFilter};

// Multi-file (runtime only - uses glob which requires std::fs)
#[cfg(feature = "runtime")]
pub use multi_file::{ConfigDirectory, MultiFileLoader};

// Namespace
pub use namespace::{ExportConfig, NamespaceConfig, ServiceConfig};

// Flatten
pub use flatten::FlattenedConfig;

// Resolution
pub use resolution::ResourceResolver;

// Lowering namespaces and services into the configuration the proxy runs
pub use scopes::ScopeIndex;

// Observability
pub use observability::{
    AccessLogConfig, AccessLogFields, AuditLogConfig, ErrorLogConfig, LoggingConfig, MetricsConfig,
    ObservabilityConfig, TracingBackend, TracingConfig,
};

// Routes
pub use routes::{
    ApiSchemaConfig, BuiltinHandler, CacheBackend, CacheStorageConfig, ErrorFormat, ErrorPage,
    ErrorPageConfig, FailureMode, FallbackConfig, FallbackTriggers, FallbackUpstream,
    GuardrailAction, GuardrailFailureMode, GuardrailsConfig, HeaderModifications,
    InferenceCacheConfig, InferenceConfig, InferenceKey, InferenceKeyCredential, InferenceProvider,
    InferenceResponseCacheConfig, InferenceRouting, InferenceRoutingStrategy, MatchCondition,
    ModelRoutingConfig, ModelUpstreamMapping, PiiAction, PiiDetectionConfig, PromptInjectionConfig,
    PurgeScope, RateLimitPolicy, RouteCacheConfig, RouteConfig, RoutePolicies, ServiceType,
    StaticFileConfig, TokenEstimation, TokenRateLimit, UnknownKeyAction,
    DEFAULT_WEBSOCKET_MAX_FRAME_SIZE, MAX_WEBSOCKET_MAX_FRAME_SIZE,
};

// Server
pub use server::{
    CertFolderReloadMode, IpCidr, ListenerConfig, ListenerProtocol, ProxyProtocolMode,
    ServerConfig, SniCertFolder, SniCertificate, TlsConfig,
};

// Re-export TraceIdFormat from common for convenience
pub use zentinel_common::TraceIdFormat;

// Re-export budget types from common for convenience
pub use zentinel_common::budget::{
    BudgetPeriod, CostAttributionConfig, InferenceLimitKey, MissingKeyAction, ModelPricing,
    TokenBudgetConfig,
};

// Upstreams
pub use upstreams::{
    ConnectionPoolConfig, HealthCheck, HttpVersionConfig, UpstreamConfig, UpstreamDiscovery,
    UpstreamPeer, UpstreamTarget, UpstreamTimeouts, UpstreamTlsConfig,
};

// Validation
pub use validation::ValidationContext;

// WAF
pub use waf::{
    BodyInspectionPolicy, ExclusionScope, RuleExclusion, WafConfig, WafEngine, WafMode, WafRuleset,
};

// Common types re-exported for convenience
pub use zentinel_common::types::LoadBalancingAlgorithm;

// ============================================================================
// Main Configuration Structure
// ============================================================================

/// Current schema version supported by this build
pub const CURRENT_SCHEMA_VERSION: &str = "1.0";

/// Minimum schema version supported by this build
pub const MIN_SCHEMA_VERSION: &str = "1.0";

/// Main configuration structure for Zentinel proxy
#[derive(Debug, Clone, Serialize, Deserialize, Validate)]
#[validate(schema(function = "validation::validate_config_semantics"))]
pub struct Config {
    /// Configuration schema version for compatibility checking
    /// If not specified, defaults to current version
    #[serde(default = "default_schema_version")]
    pub schema_version: String,

    /// Global server configuration
    pub server: ServerConfig,

    /// Listener configurations
    #[validate(length(min = 1, message = "At least one listener is required"))]
    pub listeners: Vec<ListenerConfig>,

    /// Route configurations
    pub routes: Vec<RouteConfig>,

    /// Upstream pool configurations (can be empty if all routes are static)
    #[serde(default)]
    pub upstreams: HashMap<String, UpstreamConfig>,

    /// Named filter configurations (referenced by routes)
    #[serde(default)]
    pub filters: HashMap<String, FilterConfig>,

    /// Agent configurations
    #[serde(default)]
    pub agents: Vec<AgentConfig>,

    /// WAF configuration
    #[serde(default)]
    pub waf: Option<WafConfig>,

    /// Namespace configurations for hierarchical organization.
    ///
    /// Namespaces provide domain-driven boundaries within the configuration,
    /// grouping related resources (routes, upstreams, agents, etc.) together.
    /// Resources within namespaces can reference each other without qualification,
    /// and can optionally be exported for global visibility.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub namespaces: Vec<NamespaceConfig>,

    /// Global limits configuration
    #[serde(default)]
    pub limits: Limits,

    /// Observability configuration
    #[serde(default)]
    pub observability: ObservabilityConfig,

    /// Global rate limit configuration
    #[serde(default)]
    pub rate_limits: GlobalRateLimitConfig,

    /// Global cache storage configuration
    #[serde(default)]
    pub cache: Option<CacheStorageConfig>,

    /// The store of the inference routes' `response-cache` (#941). Its
    /// defaults apply when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inference_cache: Option<InferenceCacheConfig>,

    /// Default upstream for Phase 0 testing
    #[serde(skip)]
    pub default_upstream: Option<UpstreamPeer>,

    /// Where the resources [`Config::lower_scopes`] moved out of namespaces
    /// and services came from. Empty for a configuration as written.
    #[serde(skip)]
    pub scope_index: ScopeIndex,
}

/// Default schema version (current version)
fn default_schema_version() -> String {
    CURRENT_SCHEMA_VERSION.to_string()
}

/// Schema version compatibility result
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaCompatibility {
    /// Version matches exactly
    Exact,
    /// Version is compatible (within supported range)
    Compatible,
    /// Version is newer than supported - may have unsupported features
    Newer {
        config_version: String,
        max_supported: String,
    },
    /// Version is older than minimum supported
    Older {
        config_version: String,
        min_supported: String,
    },
    /// Version format is invalid
    Invalid {
        config_version: String,
        reason: String,
    },
}

impl SchemaCompatibility {
    /// Returns true if the config can be loaded (Exact, Compatible, or Newer with warning)
    pub fn is_loadable(&self) -> bool {
        matches!(self, Self::Exact | Self::Compatible | Self::Newer { .. })
    }

    /// Returns a warning message if applicable
    pub fn warning(&self) -> Option<String> {
        match self {
            Self::Newer { config_version, max_supported } => Some(format!(
                "Config schema version {} is newer than supported version {}. Some features may not work.",
                config_version, max_supported
            )),
            _ => None,
        }
    }

    /// Returns an error message if not loadable
    pub fn error(&self) -> Option<String> {
        match self {
            Self::Older { config_version, min_supported } => Some(format!(
                "Config schema version {} is older than minimum supported version {}. Please update your configuration.",
                config_version, min_supported
            )),
            Self::Invalid { config_version, reason } => Some(format!(
                "Invalid schema version '{}': {}",
                config_version, reason
            )),
            _ => None,
        }
    }
}

/// Parse a version string into (major, minor) tuple
fn parse_version(version: &str) -> Option<(u32, u32)> {
    let parts: Vec<&str> = version.trim().split('.').collect();
    if parts.len() != 2 {
        return None;
    }
    let major = parts[0].parse().ok()?;
    let minor = parts[1].parse().ok()?;
    Some((major, minor))
}

/// Check schema version compatibility
pub fn check_schema_compatibility(config_version: &str) -> SchemaCompatibility {
    let config_ver = match parse_version(config_version) {
        Some(v) => v,
        None => {
            return SchemaCompatibility::Invalid {
                config_version: config_version.to_string(),
                reason: "Expected format: major.minor (e.g., '1.0')".to_string(),
            }
        }
    };

    let current_ver = parse_version(CURRENT_SCHEMA_VERSION).unwrap();
    let min_ver = parse_version(MIN_SCHEMA_VERSION).unwrap();

    // Check if older than minimum
    if config_ver < min_ver {
        return SchemaCompatibility::Older {
            config_version: config_version.to_string(),
            min_supported: MIN_SCHEMA_VERSION.to_string(),
        };
    }

    // Check if newer than current
    if config_ver > current_ver {
        return SchemaCompatibility::Newer {
            config_version: config_version.to_string(),
            max_supported: CURRENT_SCHEMA_VERSION.to_string(),
        };
    }

    // Check if exact match
    if config_ver == current_ver {
        return SchemaCompatibility::Exact;
    }

    // Within range
    SchemaCompatibility::Compatible
}

// ============================================================================
// Config Implementation
// ============================================================================

impl Config {
    /// Load configuration from a file, or from a directory of KDL files.
    ///
    /// A directory is handed to [`Config::from_directory`]. This is the one
    /// entry point the CLI, the proxy and reload all go through, so accepting a
    /// directory here is what makes `zentinel -c <dir>` work everywhere at once;
    /// it used to fail with "Is a directory" (#541).
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();

        if path.is_dir() {
            return Self::load_directory(path);
        }

        trace!(
            path = %path.display(),
            "Loading configuration from file"
        );

        let content = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read config file: {:?}", path))?;

        let extension = path
            .extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or("kdl");

        debug!(
            path = %path.display(),
            format = extension,
            content_length = content.len(),
            "Read configuration file"
        );

        let config = match extension {
            "kdl" => {
                let expanded = Self::expand_kdl_includes(&content, path)?;
                Self::from_kdl(&expanded)
            }
            "json" => Self::from_json(&content),
            "toml" => Self::from_toml(&content),
            _ => Err(anyhow::anyhow!("Unsupported config format: {}", extension)),
        }?;

        info!(
            path = %path.display(),
            routes = config.routes.len(),
            upstreams = config.upstreams.len(),
            agents = config.agents.len(),
            listeners = config.listeners.len(),
            "Configuration loaded successfully"
        );

        Ok(config)
    }

    /// Expand `include` directives in KDL content.
    ///
    /// This pre-processes the KDL string, resolving any `include` directives
    /// by reading the referenced files (supporting glob patterns) and
    /// recursively expanding their includes. Returns a single KDL string
    /// with all includes inlined.
    #[cfg(feature = "runtime")]
    fn expand_kdl_includes(content: &str, source_path: &Path) -> Result<String> {
        // Quick check: if there are no include directives, return as-is
        let doc: ::kdl::KdlDocument = content
            .parse()
            .map_err(|e| anyhow::anyhow!("KDL parse error during include expansion: {}", e))?;

        let has_includes = doc.nodes().iter().any(|n| n.name().value() == "include");
        if !has_includes {
            return Ok(content.to_string());
        }

        let mut visited = HashSet::new();
        let mut files = Vec::new();
        Self::expand_includes_recursive(content, source_path, &mut visited, &mut files)
    }

    #[cfg(feature = "runtime")]
    fn load_directory(path: &Path) -> Result<Self> {
        Self::from_directory(path)
    }

    #[cfg(not(feature = "runtime"))]
    fn load_directory(path: &Path) -> Result<Self> {
        Err(anyhow::anyhow!(
            "'{}' is a directory; loading a directory of configuration files requires \
             the 'runtime' feature",
            path.display()
        ))
    }

    /// Every file that loading `path` reads, in the order they are read.
    ///
    /// For a single file that is the file itself followed by whatever its
    /// `include` directives pull in; for a directory, every file the directory
    /// loader reads. Checks that work on KDL source text rather than on the
    /// parsed `Config` (the unknown-key check: by the time a `Config` exists,
    /// keys no parser reads are gone) need this list, or they only ever see the
    /// entry file and miss everything included.
    #[cfg(feature = "runtime")]
    pub fn source_files(path: impl AsRef<Path>) -> Result<Vec<PathBuf>> {
        let path = path.as_ref();
        if path.is_dir() {
            return Ok(MultiFileLoader::new(path).read()?.files);
        }
        let is_kdl = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_none_or(|ext| ext == "kdl");
        if !is_kdl {
            return Ok(vec![path.to_path_buf()]);
        }
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read config file: {:?}", path))?;
        let mut visited = HashSet::new();
        let mut files = Vec::new();
        Self::expand_includes_recursive(&content, path, &mut visited, &mut files)?;
        Ok(files)
    }

    /// Fallback when the `runtime` feature is not enabled.
    #[cfg(not(feature = "runtime"))]
    fn expand_kdl_includes(content: &str, source_path: &Path) -> Result<String> {
        // Check if the content has include directives
        let doc: ::kdl::KdlDocument = content
            .parse()
            .map_err(|e| anyhow::anyhow!("KDL parse error during include expansion: {}", e))?;

        let has_includes = doc.nodes().iter().any(|n| n.name().value() == "include");
        if has_includes {
            return Err(anyhow::anyhow!(
                "The 'include' directive in '{}' requires the 'runtime' feature.\n\
                 Build with: cargo build --features runtime",
                source_path.display()
            ));
        }

        Ok(content.to_string())
    }

    /// Recursively expand include directives in a KDL file.
    ///
    /// Parses the KDL content, replaces `include` nodes with the contents of
    /// the referenced files, and returns the merged KDL string.
    ///
    /// Each file is read once. A file reached a second time by another path
    /// (a "diamond": two included files both including a third) is skipped,
    /// its content already being in place; reading it again would define its
    /// routes twice. A file that includes itself, directly or through other
    /// files, is a circular include and an error.
    ///
    /// `visited` holds the canonical path of every file read so far, and
    /// `files` receives each file read, in order, as the path it was reached by.
    #[cfg(feature = "runtime")]
    pub(crate) fn expand_includes_recursive(
        content: &str,
        source_path: &Path,
        visited: &mut HashSet<PathBuf>,
        files: &mut Vec<PathBuf>,
    ) -> Result<String> {
        let mut including = Vec::new();
        Self::expand_includes_inner(content, source_path, visited, &mut including, files)
    }

    /// [`Self::expand_includes_recursive`], with `including` holding the
    /// chain of files whose includes led to `source_path`.
    #[cfg(feature = "runtime")]
    fn expand_includes_inner(
        content: &str,
        source_path: &Path,
        visited: &mut HashSet<PathBuf>,
        including: &mut Vec<(PathBuf, PathBuf)>,
        files: &mut Vec<PathBuf>,
    ) -> Result<String> {
        let canonical = source_path
            .canonicalize()
            .with_context(|| format!("Failed to resolve config path: {}", source_path.display()))?;

        if including.iter().any(|(c, _)| c == &canonical) {
            let chain = including
                .iter()
                .map(|(_, p)| format!("'{}'", p.display()))
                .chain(std::iter::once(format!("'{}'", source_path.display())))
                .collect::<Vec<_>>()
                .join(" -> ");
            return Err(anyhow::anyhow!(
                "Circular include detected: '{}' includes itself ({})",
                source_path.display(),
                chain
            ));
        }
        if !visited.insert(canonical.clone()) {
            // Reached again through another include: already read.
            debug!(
                include = %source_path.display(),
                "Config file already included, not reading it again"
            );
            return Ok(String::new());
        }
        files.push(source_path.to_path_buf());
        including.push((canonical.clone(), source_path.to_path_buf()));
        let expanded =
            Self::expand_includes_body(content, source_path, &canonical, visited, including, files);
        including.pop();
        expanded
    }

    /// Expand the include directives of one file whose path is already
    /// checked and recorded; see [`Self::expand_includes_inner`].
    #[cfg(feature = "runtime")]
    fn expand_includes_body(
        content: &str,
        source_path: &Path,
        canonical: &Path,
        visited: &mut HashSet<PathBuf>,
        including: &mut Vec<(PathBuf, PathBuf)>,
        files: &mut Vec<PathBuf>,
    ) -> Result<String> {
        let base_dir = canonical.parent().ok_or_else(|| {
            anyhow::anyhow!(
                "Config file has no parent directory: {}",
                source_path.display()
            )
        })?;

        let doc: ::kdl::KdlDocument = content.parse().map_err(|e| {
            anyhow::anyhow!("KDL parse error in '{}': {}", source_path.display(), e)
        })?;

        let mut output = String::new();

        for node in doc.nodes() {
            if node.name().value() == "include" {
                let pattern = node
                    .entries()
                    .iter()
                    .find_map(|e| {
                        if e.name().is_none() {
                            e.value().as_string().map(|s| s.to_string())
                        } else {
                            None
                        }
                    })
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "The 'include' directive requires a string argument, e.g.: include \"routes/*.kdl\"\n\
                             Found in: {}",
                            source_path.display()
                        )
                    })?;

                // Resolve pattern relative to source file's directory
                let full_pattern = base_dir.join(&pattern);
                let pattern_str = full_pattern.to_str().ok_or_else(|| {
                    anyhow::anyhow!("Include pattern contains invalid UTF-8: {:?}", full_pattern)
                })?;

                let mut matched_any = false;
                let mut paths: Vec<PathBuf> = Vec::new();

                for entry in glob::glob(pattern_str).with_context(|| {
                    format!(
                        "Invalid glob pattern '{}' in {}",
                        pattern,
                        source_path.display()
                    )
                })? {
                    let path = entry.with_context(|| {
                        format!(
                            "Error reading glob match for '{}' in {}",
                            pattern,
                            source_path.display()
                        )
                    })?;
                    paths.push(path);
                }

                // Sort for deterministic include order
                paths.sort();

                for path in paths {
                    matched_any = true;
                    debug!(
                        include = %path.display(),
                        from = %source_path.display(),
                        "Including config file"
                    );

                    let included_content = std::fs::read_to_string(&path).with_context(|| {
                        format!(
                            "Failed to read included config file '{}' (included from '{}')",
                            path.display(),
                            source_path.display()
                        )
                    })?;

                    let expanded = Self::expand_includes_inner(
                        &included_content,
                        &path,
                        visited,
                        including,
                        files,
                    )?;
                    output.push_str(&expanded);
                    output.push('\n');
                }

                if !matched_any {
                    warn!(
                        pattern = %pattern,
                        source = %source_path.display(),
                        "Include pattern matched no files"
                    );
                }
            } else {
                // Serialize the node back to KDL
                output.push_str(&node.to_string());
                output.push('\n');
            }
        }

        Ok(output)
    }

    /// Load the default embedded configuration.
    ///
    /// This is used when no configuration file is provided. It parses the
    /// embedded KDL configuration, falling back to the programmatic default
    /// if KDL parsing fails for any reason.
    pub fn default_embedded() -> Result<Self> {
        trace!("Loading embedded default configuration");

        Self::from_kdl(DEFAULT_CONFIG_KDL).or_else(|e| {
            warn!(
                error = %e,
                "Failed to parse embedded KDL config, using programmatic default"
            );
            Ok(create_default_config())
        })
    }

    /// Parse configuration from KDL format
    pub fn from_kdl(content: &str) -> Result<Self> {
        trace!(content_length = content.len(), "Parsing KDL configuration");
        let doc: ::kdl::KdlDocument = content.parse().map_err(|e: ::kdl::KdlError| {
            use miette::Diagnostic;

            let mut error_msg = String::new();
            error_msg.push_str("KDL configuration parse error:\n\n");

            let mut found_details = false;
            if let Some(related) = e.related() {
                for diagnostic in related {
                    let diag_str = format!("{}", diagnostic);
                    error_msg.push_str(&format!("  {}\n", diag_str));
                    found_details = true;

                    if let Some(labels) = diagnostic.labels() {
                        for label in labels {
                            let offset = label.offset();
                            let (line, col) = kdl::offset_to_line_col(content, offset);
                            error_msg
                                .push_str(&format!("\n  --> at line {}, column {}\n", line, col));

                            let lines: Vec<&str> = content.lines().collect();

                            if line > 1 {
                                if let Some(lc) = lines.get(line.saturating_sub(2)) {
                                    error_msg.push_str(&format!("{:>4} | {}\n", line - 1, lc));
                                }
                            }

                            if let Some(line_content) = lines.get(line.saturating_sub(1)) {
                                error_msg.push_str(&format!("{:>4} | {}\n", line, line_content));
                                error_msg.push_str(&format!(
                                    "     | {}^",
                                    " ".repeat(col.saturating_sub(1))
                                ));
                                if let Some(label_msg) = label.label() {
                                    error_msg.push_str(&format!(" {}", label_msg));
                                }
                                error_msg.push('\n');
                            }

                            if let Some(lc) = lines.get(line) {
                                error_msg.push_str(&format!("{:>4} | {}\n", line + 1, lc));
                            }
                        }
                    }

                    if let Some(help) = diagnostic.help() {
                        error_msg.push_str(&format!("\n  Help: {}\n", help));
                    }
                }
            }

            if !found_details {
                error_msg.push_str(&format!("  {}\n", e));
                error_msg.push_str("\n  Note: Check your KDL syntax. Common issues:\n");
                error_msg.push_str("    - Unclosed strings (missing closing quote)\n");
                error_msg.push_str("    - Unclosed blocks (missing closing brace)\n");
                error_msg.push_str("    - Invalid node names or values\n");
            }

            if let Some(help) = e.help() {
                error_msg.push_str(&format!("\n  Help: {}\n", help));
            }

            anyhow::anyhow!("{}", error_msg)
        })?;

        kdl::parse_kdl_document(doc)
    }

    /// Parse configuration from JSON format
    pub fn from_json(content: &str) -> Result<Self> {
        trace!(content_length = content.len(), "Parsing JSON configuration");
        let config: Self =
            serde_json::from_str(content).context("Failed to parse JSON configuration")?;
        config.warn_unapplied_values();
        Ok(config)
    }

    /// Parse configuration from TOML format
    pub fn from_toml(content: &str) -> Result<Self> {
        trace!(content_length = content.len(), "Parsing TOML configuration");
        let config: Self = toml::from_str(content).context("Failed to parse TOML configuration")?;
        config.warn_unapplied_values();
        Ok(config)
    }

    /// Log the values that a configuration with no KDL source carries and the
    /// proxy does not apply. A KDL file is reported from its source.
    fn warn_unapplied_values(&self) {
        for warning in validation::unapplied_value_warnings(self) {
            warn!("Unwired feature: {}", warning);
        }
    }

    /// Check schema version compatibility
    pub fn check_schema_version(&self) -> SchemaCompatibility {
        check_schema_compatibility(&self.schema_version)
    }

    /// Validate the configuration
    pub fn validate(&self) -> ZentinelResult<()> {
        trace!(
            routes = self.routes.len(),
            upstreams = self.upstreams.len(),
            agents = self.agents.len(),
            schema_version = %self.schema_version,
            "Starting configuration validation"
        );

        // Check schema version compatibility
        let compat = self.check_schema_version();
        if let Some(warning) = compat.warning() {
            warn!("{}", warning);
        }
        if !compat.is_loadable() {
            return Err(ZentinelError::Config {
                message: compat
                    .error()
                    .unwrap_or_else(|| "Unknown schema version error".to_string()),
                source: None,
            });
        }
        trace!(
            schema_version = %self.schema_version,
            compatibility = ?compat,
            "Schema version check passed"
        );

        Validate::validate(self).map_err(|e| ZentinelError::Config {
            message: format!("Configuration validation failed: {}", e),
            source: None,
        })?;

        trace!("Schema validation passed");

        self.validate_listeners()?;
        trace!("Listener validation passed");

        self.validate_routes()?;
        trace!("Route validation passed");

        self.validate_upstreams()?;
        trace!("Upstream validation passed");

        self.validate_agents()?;
        trace!("Agent validation passed");

        self.limits.validate()?;
        trace!("Limits validation passed");

        debug!(
            routes = self.routes.len(),
            upstreams = self.upstreams.len(),
            agents = self.agents.len(),
            "Configuration validation successful"
        );

        Ok(())
    }

    /// Every listener address must be a literal `IP:PORT`.
    ///
    /// `ListenerConfig::address` carries a `validate_socket_addr` attribute, but
    /// `listeners` is not `#[validate(nested)]`, so that check never ran: an
    /// address like `${ZT_ADDR}` passed `zentinel test` and then panicked inside
    /// Pingora at bind time (#520). Checking here, with the listener's id in the
    /// message, makes the failure a configuration error instead.
    ///
    /// Configuration values are not run through environment-variable
    /// substitution, so a `${...}` value is called out explicitly.
    fn validate_listeners(&self) -> ZentinelResult<()> {
        for listener in &self.listeners {
            if let Err(message) = validation::check_listen_address(&listener.address) {
                return Err(ZentinelError::Config {
                    message: format!("Listener '{}': {}", listener.id, message),
                    source: None,
                });
            }
        }

        // The metrics address may be a hostname, so it is not parsed here, but
        // an unsubstituted placeholder cannot be one. Left alone it only logs
        // "Failed to bind metrics server" at startup and silently runs without
        // metrics.
        let metrics = &self.observability.metrics;
        if metrics.enabled && metrics.address.contains("${") {
            return Err(ZentinelError::Config {
                message: format!(
                    "observability.metrics address '{}' {}",
                    metrics.address,
                    validation::NO_ENV_SUBSTITUTION
                ),
                source: None,
            });
        }
        Ok(())
    }

    fn validate_routes(&self) -> ZentinelResult<()> {
        for route in &self.routes {
            if let Some(upstream) = &route.upstream {
                if !self.upstreams.contains_key(upstream) {
                    return Err(ZentinelError::Config {
                        message: format!(
                            "Route '{}' references non-existent upstream '{}'",
                            route.id, upstream
                        ),
                        source: None,
                    });
                }
            }

            for filter_id in &route.filters {
                if !self.filters.contains_key(filter_id) {
                    return Err(ZentinelError::Config {
                        message: format!(
                            "Route '{}' references non-existent filter '{}'",
                            route.id, filter_id
                        ),
                        source: None,
                    });
                }
            }
        }

        for (filter_id, filter_config) in &self.filters {
            if let Filter::Agent(agent_filter) = &filter_config.filter {
                if !self.agents.iter().any(|a| a.id == agent_filter.agent) {
                    return Err(ZentinelError::Config {
                        message: format!(
                            "Filter '{}' references non-existent agent '{}'",
                            filter_id, agent_filter.agent
                        ),
                        source: None,
                    });
                }
            }
        }

        Ok(())
    }

    fn validate_upstreams(&self) -> ZentinelResult<()> {
        for (id, upstream) in &self.upstreams {
            // Discovery-backed upstreams are populated at runtime; see
            // `validate_upstream` in `validation.rs` for the same exemption.
            if upstream.targets.is_empty() && upstream.discovery.is_none() {
                return Err(ZentinelError::Config {
                    message: format!("Upstream '{}' has no targets", id),
                    source: None,
                });
            }
            // Targets may be hostnames, so only the placeholder is rejected:
            // otherwise it passes validation and fails DNS on every request.
            if let Some(target) = upstream.targets.iter().find(|t| t.address.contains("${")) {
                return Err(ZentinelError::Config {
                    message: format!(
                        "Upstream '{}': target address '{}' {}",
                        id,
                        target.address,
                        validation::NO_ENV_SUBSTITUTION
                    ),
                    source: None,
                });
            }
        }
        Ok(())
    }

    fn validate_agents(&self) -> ZentinelResult<()> {
        for agent in &self.agents {
            if agent.timeout_ms == 0 {
                return Err(ZentinelError::Config {
                    message: format!("Agent '{}' has invalid timeout", agent.id),
                    source: None,
                });
            }

            let tls = match &agent.transport {
                AgentTransport::Grpc { address, tls } => tls.as_ref().map(|t| (address, t)),
                // `validate_agent_transports` refuses an `http` agent before this runs.
                AgentTransport::Http { .. } => None,
                AgentTransport::UnixSocket { .. } => None,
            };
            if let Some((address, tls)) = tls {
                tls.check(address, validation::HAS_FILESYSTEM)
                    .map_err(|e| ZentinelError::Config {
                        message: format!("Agent '{}': {}", agent.id, e),
                        source: None,
                    })?;
            }

            if let AgentTransport::UnixSocket { path } = &agent.transport {
                if validation::HAS_FILESYSTEM
                    && !path.exists()
                    && !path.parent().is_some_and(|p| p.exists())
                {
                    return Err(ZentinelError::Config {
                        message: format!(
                            "Agent '{}' unix socket path parent directory doesn't exist: {:?}",
                            agent.id, path
                        ),
                        source: None,
                    });
                }
            }
        }
        Ok(())
    }

    /// Create a default configuration for testing
    pub fn default_for_testing() -> Self {
        use zentinel_common::types::LoadBalancingAlgorithm;

        let mut upstreams = HashMap::new();
        upstreams.insert(
            "default".to_string(),
            UpstreamConfig {
                id: "default".to_string(),
                targets: vec![UpstreamTarget {
                    address: "127.0.0.1:8081".to_string(),
                    weight: 1,
                    max_requests: None,
                    metadata: HashMap::new(),
                }],
                load_balancing: LoadBalancingAlgorithm::RoundRobin,
                sticky_session: None,
                health_check: None,
                circuit_breaker: None,
                connection_pool: ConnectionPoolConfig::default(),
                timeouts: UpstreamTimeouts::default(),
                tls: None,
                http_version: HttpVersionConfig::default(),
                discovery: None,
            },
        );

        Self {
            scope_index: Default::default(),
            schema_version: CURRENT_SCHEMA_VERSION.to_string(),
            server: ServerConfig {
                worker_threads: 4,
                max_connections: 1000,
                graceful_shutdown_timeout_secs: 30,
                daemon: false,
                pid_file: None,
                user: None,
                group: None,
                working_directory: None,
                trace_id_format: Default::default(),
                auto_reload: false,
                route_cache_size: 1000,
                client_ipv6_prefix_length: Default::default(),
                resolvers: Vec::new(),
            },
            listeners: vec![ListenerConfig {
                service: None,
                id: "http".to_string(),
                address: "0.0.0.0:8080".to_string(),
                protocol: ListenerProtocol::Http,
                tls: None,
                default_route: Some("default".to_string()),
                namespace: None,
                request_timeout_secs: 60,
                keepalive_timeout_secs: 75,
                max_concurrent_streams: 100,
                keepalive_max_requests: None,
                header_timeout_secs: 30,
                h2_idle_timeout_secs: 120,
                trusted_proxies: Vec::new(),
                proxy_protocol: Default::default(),
            }],
            routes: vec![RouteConfig {
                id: "default".to_string(),
                priority: Priority::NORMAL,
                matches: vec![MatchCondition::PathPrefix("/".to_string())],
                upstream: Some("default".to_string()),
                service_type: ServiceType::Web,
                policies: RoutePolicies::default(),
                filters: vec![],
                builtin_handler: None,
                purge_scope: None,
                waf_enabled: false,
                retry_policy: None,
                static_files: None,
                api_schema: None,
                inference: None,
                mcp: None,
                a2a: None,
                error_pages: None,
                websocket: false,
                websocket_inspection: false,
                websocket_max_frame_size: crate::routes::DEFAULT_WEBSOCKET_MAX_FRAME_SIZE,
                shadow: None,
                fallback: None,
            }],
            upstreams,
            filters: HashMap::new(),
            agents: vec![],
            waf: None,
            namespaces: vec![],
            limits: Limits::for_testing(),
            observability: ObservabilityConfig::default(),
            rate_limits: GlobalRateLimitConfig::default(),
            cache: None,
            inference_cache: None,
            default_upstream: Some(UpstreamPeer {
                address: "127.0.0.1:8081".to_string(),
                tls: false,
                host: "localhost".to_string(),
                connect_timeout_secs: 10,
                read_timeout_secs: 30,
                write_timeout_secs: 30,
            }),
        }
    }

    /// Reload configuration from the same file path
    pub fn reload(&mut self, path: impl AsRef<Path>) -> ZentinelResult<()> {
        let path = path.as_ref();
        debug!(
            path = %path.display(),
            "Reloading configuration"
        );

        let new_config = Self::from_file(path).map_err(|e| ZentinelError::Config {
            message: format!("Failed to reload configuration: {}", e),
            source: None,
        })?;

        new_config.validate()?;

        info!(
            path = %path.display(),
            routes = new_config.routes.len(),
            upstreams = new_config.upstreams.len(),
            "Configuration reloaded successfully"
        );

        *self = new_config;
        Ok(())
    }

    /// Get a route by ID
    pub fn get_route(&self, id: &str) -> Option<&RouteConfig> {
        self.routes.iter().find(|r| r.id == id)
    }

    /// Get an upstream by ID
    pub fn get_upstream(&self, id: &str) -> Option<&UpstreamConfig> {
        self.upstreams.get(id)
    }

    /// Get an agent by ID
    pub fn get_agent(&self, id: &str) -> Option<&AgentConfig> {
        self.agents.iter().find(|a| a.id == id)
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_version() {
        assert_eq!(parse_version("1.0"), Some((1, 0)));
        assert_eq!(parse_version("2.5"), Some((2, 5)));
        assert_eq!(parse_version("10.20"), Some((10, 20)));
        assert_eq!(parse_version("1"), None);
        assert_eq!(parse_version("1.0.0"), None);
        assert_eq!(parse_version("abc"), None);
        assert_eq!(parse_version(""), None);
    }

    #[test]
    fn test_schema_compatibility_exact() {
        let compat = check_schema_compatibility(CURRENT_SCHEMA_VERSION);
        assert_eq!(compat, SchemaCompatibility::Exact);
        assert!(compat.is_loadable());
        assert!(compat.warning().is_none());
        assert!(compat.error().is_none());
    }

    #[test]
    fn test_schema_compatibility_newer() {
        let compat = check_schema_compatibility("99.0");
        assert!(matches!(compat, SchemaCompatibility::Newer { .. }));
        assert!(compat.is_loadable()); // Newer versions are loadable with warning
        assert!(compat.warning().is_some());
        assert!(compat.error().is_none());
    }

    #[test]
    fn test_schema_compatibility_older() {
        // This test assumes MIN_SCHEMA_VERSION is "1.0"
        let compat = check_schema_compatibility("0.5");
        assert!(matches!(compat, SchemaCompatibility::Older { .. }));
        assert!(!compat.is_loadable());
        assert!(compat.warning().is_none());
        assert!(compat.error().is_some());
    }

    #[test]
    fn test_schema_compatibility_invalid() {
        let compat = check_schema_compatibility("not-a-version");
        assert!(matches!(compat, SchemaCompatibility::Invalid { .. }));
        assert!(!compat.is_loadable());
        assert!(compat.error().is_some());

        let compat = check_schema_compatibility("1.0.0");
        assert!(matches!(compat, SchemaCompatibility::Invalid { .. }));
    }

    #[test]
    fn test_default_schema_version() {
        let config = Config::default_for_testing();
        assert_eq!(config.schema_version, CURRENT_SCHEMA_VERSION);
    }

    #[test]
    fn test_kdl_with_schema_version() {
        let kdl = r#"
            schema-version "1.0"
            server {
                worker-threads 4
            }
            listeners {
                listener "http" {
                    address "0.0.0.0:8080"
                    protocol "http"
                }
            }
        "#;
        let config = Config::from_kdl(kdl).unwrap();
        assert_eq!(config.schema_version, "1.0");
    }

    #[test]
    fn test_kdl_without_schema_version_uses_default() {
        let kdl = r#"
            server {
                worker-threads 4
            }
            listeners {
                listener "http" {
                    address "0.0.0.0:8080"
                    protocol "http"
                }
            }
        "#;
        let config = Config::from_kdl(kdl).unwrap();
        assert_eq!(config.schema_version, CURRENT_SCHEMA_VERSION);
    }

    #[test]
    fn test_from_kdl_rejects_include_directive() {
        let kdl = r#"
            include "routes/*.kdl"
            system {
                worker-threads 4
            }
            listeners {
                listener "http" {
                    address "0.0.0.0:8080"
                    protocol "http"
                }
            }
        "#;
        let err = Config::from_kdl(kdl).unwrap_err();
        assert!(
            err.to_string()
                .contains("not supported when parsing raw KDL strings"),
            "Expected helpful include error, got: {}",
            err
        );
    }

    #[test]
    fn test_from_file_with_include() {
        let dir = tempfile::tempdir().unwrap();

        // Write an included file with routes
        let routes_dir = dir.path().join("routes");
        std::fs::create_dir(&routes_dir).unwrap();
        std::fs::write(
            routes_dir.join("api.kdl"),
            r#"
routes {
    route "api" {
        match {
            path-prefix "/api"
        }
        upstream "backend"
    }
}
"#,
        )
        .unwrap();

        // Write the main config that includes the routes file
        let main_config = dir.path().join("zentinel.kdl");
        std::fs::write(
            &main_config,
            r#"
schema-version "1.0"
system {
    worker-threads 4
}
listeners {
    listener "http" {
        address "0.0.0.0:8080"
        protocol "http"
    }
}
upstreams {
    upstream "backend" {
        target "127.0.0.1:9000"
    }
}
include "routes/*.kdl"
"#,
        )
        .unwrap();

        let config = Config::from_file(&main_config).unwrap();
        assert_eq!(config.routes.len(), 1);
        assert_eq!(config.routes[0].id, "api");
    }

    #[test]
    fn test_from_file_with_no_includes_still_works() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("zentinel.kdl");
        std::fs::write(
            &config_path,
            r#"
schema-version "1.0"
system {
    worker-threads 4
}
listeners {
    listener "http" {
        address "0.0.0.0:8080"
        protocol "http"
    }
}
"#,
        )
        .unwrap();

        let config = Config::from_file(&config_path).unwrap();
        assert_eq!(config.listeners.len(), 1);
    }

    #[test]
    fn test_include_circular_detection() {
        let dir = tempfile::tempdir().unwrap();

        let a_path = dir.path().join("a.kdl");
        let b_path = dir.path().join("b.kdl");

        std::fs::write(&a_path, format!("include \"{}\"", b_path.display())).unwrap();
        std::fs::write(&b_path, format!("include \"{}\"", a_path.display())).unwrap();

        let err = Config::from_file(&a_path).unwrap_err();
        assert!(
            err.to_string().contains("Circular include detected"),
            "Expected circular include error, got: {}",
            err
        );
    }

    /// #553: two included files that both include a third (a "diamond")
    /// load, and the shared file is read once -- reading it twice would
    /// define its upstream twice.
    #[test]
    fn an_include_diamond_reads_the_shared_file_once() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, content: &str| {
            let path = dir.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, content).unwrap();
            path
        };
        let main = write(
            "zentinel.kdl",
            "system { worker-threads 1 }\n\
             listeners { listener \"http\" { address \"127.0.0.1:8080\"; protocol \"http\" } }\n\
             include \"routes/*.kdl\"\n",
        );
        let route = |id: &str| {
            format!(
                "include \"../shared/upstreams.kdl\"\n\
                 routes {{ route \"{id}\" {{ matches {{ path-prefix \"/{id}\" }}; upstream \"backend\" }} }}\n"
            )
        };
        write("routes/a.kdl", &route("a"));
        write("routes/b.kdl", &route("b"));
        write(
            "shared/upstreams.kdl",
            "upstreams { upstream \"backend\" { target \"127.0.0.1:9000\" } }\n",
        );

        let config = Config::from_file(&main).expect("a diamond loads");
        assert_eq!(config.routes.len(), 2);
        assert_eq!(config.upstreams.len(), 1);

        let files = Config::source_files(&main).unwrap();
        let shared = files
            .iter()
            .filter(|f| f.ends_with("shared/upstreams.kdl"))
            .count();
        assert_eq!(shared, 1, "{files:?}");
        assert_eq!(files.len(), 4, "{files:?}");
    }

    /// A file including itself through another is still a cycle, and the
    /// error names the chain.
    #[test]
    fn an_include_cycle_through_a_diamond_is_still_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        std::fs::write(path("main.kdl"), "include \"a.kdl\"\ninclude \"b.kdl\"\n").unwrap();
        std::fs::write(path("a.kdl"), "include \"shared.kdl\"\n").unwrap();
        std::fs::write(path("b.kdl"), "include \"shared.kdl\"\n").unwrap();
        std::fs::write(path("shared.kdl"), "include \"a.kdl\"\n").unwrap();

        let err = format!("{:#}", Config::from_file(path("main.kdl")).unwrap_err());
        assert!(err.contains("Circular include detected"), "{err}");
        assert!(err.contains("shared.kdl"), "{err}");

        std::fs::write(path("self.kdl"), "include \"self.kdl\"\n").unwrap();
        let err = format!("{:#}", Config::from_file(path("self.kdl")).unwrap_err());
        assert!(err.contains("Circular include detected"), "{err}");
    }

    #[test]
    fn test_include_no_match_warns_but_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("zentinel.kdl");
        std::fs::write(
            &config_path,
            r#"
system {
    worker-threads 4
}
listeners {
    listener "http" {
        address "0.0.0.0:8080"
        protocol "http"
    }
}
include "nonexistent/*.kdl"
"#,
        )
        .unwrap();

        // Should succeed even with no matching files
        let config = Config::from_file(&config_path).unwrap();
        assert_eq!(config.listeners.len(), 1);
    }

    #[test]
    fn test_multi_file_routes_merge() {
        let dir = tempfile::tempdir().unwrap();
        let vhosts_dir = dir.path().join("vhosts");
        std::fs::create_dir(&vhosts_dir).unwrap();

        // First vhost file with routes and upstreams
        std::fs::write(
            vhosts_dir.join("api.kdl"),
            r#"
upstreams {
    upstream "api-backend" {
        target "127.0.0.1:3000"
    }
}
routes {
    route "api" {
        matches { path-prefix "/api" }
        upstream "api-backend"
    }
}
"#,
        )
        .unwrap();

        // Second vhost file with routes and upstreams
        std::fs::write(
            vhosts_dir.join("web.kdl"),
            r#"
upstreams {
    upstream "web-backend" {
        target "127.0.0.1:3001"
    }
}
routes {
    route "web" {
        matches { path-prefix "/" }
        upstream "web-backend"
    }
}
"#,
        )
        .unwrap();

        let main_config = dir.path().join("zentinel.kdl");
        std::fs::write(
            &main_config,
            r#"
schema-version "1.0"
system {
    worker-threads 4
}
listeners {
    listener "http" {
        address "0.0.0.0:8080"
        protocol "http"
    }
}
include "vhosts/*.kdl"
"#,
        )
        .unwrap();

        let config = Config::from_file(&main_config).unwrap();
        assert_eq!(
            config.routes.len(),
            2,
            "Should merge routes from both files"
        );
        assert_eq!(
            config.upstreams.len(),
            2,
            "Should merge upstreams from both files"
        );
        assert!(config.routes.iter().any(|r| r.id == "api"));
        assert!(config.routes.iter().any(|r| r.id == "web"));
        assert!(config.upstreams.contains_key("api-backend"));
        assert!(config.upstreams.contains_key("web-backend"));
    }

    #[test]
    fn test_multi_file_duplicate_route_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let vhosts_dir = dir.path().join("vhosts");
        std::fs::create_dir(&vhosts_dir).unwrap();

        // Both files define the same route ID
        std::fs::write(
            vhosts_dir.join("a.kdl"),
            r#"
routes {
    route "same-id" {
        matches { path-prefix "/a" }
    }
}
"#,
        )
        .unwrap();

        std::fs::write(
            vhosts_dir.join("b.kdl"),
            r#"
routes {
    route "same-id" {
        matches { path-prefix "/b" }
    }
}
"#,
        )
        .unwrap();

        let main_config = dir.path().join("zentinel.kdl");
        std::fs::write(
            &main_config,
            r#"
schema-version "1.0"
system {
    worker-threads 4
}
listeners {
    listener "http" {
        address "0.0.0.0:8080"
        protocol "http"
    }
}
include "vhosts/*.kdl"
"#,
        )
        .unwrap();

        let err = Config::from_file(&main_config).unwrap_err();
        assert!(
            err.to_string().contains("Duplicate route ID 'same-id'"),
            "Should reject duplicate route IDs, got: {}",
            err
        );
    }

    #[test]
    fn test_multi_file_duplicate_upstream_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let vhosts_dir = dir.path().join("vhosts");
        std::fs::create_dir(&vhosts_dir).unwrap();

        // Both files define the same upstream ID
        std::fs::write(
            vhosts_dir.join("a.kdl"),
            r#"
upstreams {
    upstream "backend" {
        target "127.0.0.1:3000"
    }
}
"#,
        )
        .unwrap();

        std::fs::write(
            vhosts_dir.join("b.kdl"),
            r#"
upstreams {
    upstream "backend" {
        target "127.0.0.1:3001"
    }
}
"#,
        )
        .unwrap();

        let main_config = dir.path().join("zentinel.kdl");
        std::fs::write(
            &main_config,
            r#"
schema-version "1.0"
system {
    worker-threads 4
}
listeners {
    listener "http" {
        address "0.0.0.0:8080"
        protocol "http"
    }
}
include "vhosts/*.kdl"
"#,
        )
        .unwrap();

        let err = Config::from_file(&main_config).unwrap_err();
        assert!(
            err.to_string().contains("Duplicate upstream ID 'backend'"),
            "Should reject duplicate upstream IDs, got: {}",
            err
        );
    }

    #[test]
    fn test_multi_file_cross_file_duplicate_route_rejected() {
        let dir = tempfile::tempdir().unwrap();

        // Create two separate include directories to ensure detection across file boundaries
        let dir_a = dir.path().join("a");
        let dir_b = dir.path().join("b");
        std::fs::create_dir(&dir_a).unwrap();
        std::fs::create_dir(&dir_b).unwrap();

        std::fs::write(
            dir_a.join("first.kdl"),
            r#"
routes {
    route "shared-id" {
        matches { path-prefix "/first" }
    }
}
"#,
        )
        .unwrap();

        std::fs::write(
            dir_b.join("second.kdl"),
            r#"
routes {
    route "shared-id" {
        matches { path-prefix "/second" }
    }
}
"#,
        )
        .unwrap();

        let main_config = dir.path().join("zentinel.kdl");
        std::fs::write(
            &main_config,
            r#"
schema-version "1.0"
system {
    worker-threads 4
}
listeners {
    listener "http" {
        address "0.0.0.0:8080"
        protocol "http"
    }
}
include "a/*.kdl"
include "b/*.kdl"
"#,
        )
        .unwrap();

        let err = Config::from_file(&main_config).unwrap_err();
        assert!(
            err.to_string().contains("Duplicate route ID 'shared-id'"),
            "Should reject duplicate route IDs across separate include boundaries, got: {}",
            err
        );
    }
}
