//! Configuration validators for hot reload.
//!
//! These validators perform runtime-specific validation that complements
//! the schema-level validation in zentinel-config.

use tracing::{debug, trace, warn};
use zentinel_common::errors::{ZentinelError, ZentinelResult};
use zentinel_config::Config;

use super::ConfigValidator;
use crate::geo_filter::GeoFilterManager;

/// Route configuration validator
///
/// Performs runtime-specific route validation that complements the schema-level
/// validation in zentinel-config. This validator focuses on aspects that may
/// change during hot reload.
pub struct RouteValidator;

#[async_trait::async_trait]
impl ConfigValidator for RouteValidator {
    async fn validate(&self, config: &Config) -> ZentinelResult<()> {
        trace!(route_count = config.routes.len(), "Running route validator");

        // Most validation is now handled by Config's validate_config_semantics
        // This validator handles runtime-specific checks

        // Check for routes with both upstream and static-files (ambiguous config)
        for route in &config.routes {
            trace!(route_id = %route.id, "Validating route");

            if route.upstream.is_some() && route.static_files.is_some() {
                warn!(
                    route_id = %route.id,
                    "Route has both upstream and static-files configured"
                );
                return Err(ZentinelError::Config {
                    message: format!(
                        "Route '{}' has both 'upstream' and 'static-files' configured.\n\
                         A route can only be one type. Choose either:\n\
                         - Remove 'upstream' to serve static files\n\
                         - Remove 'static-files' to proxy to upstream",
                        route.id
                    ),
                    source: None,
                });
            }
        }

        // Check for static routes with non-existent root directories
        for route in &config.routes {
            if let Some(ref static_config) = route.static_files {
                trace!(
                    route_id = %route.id,
                    root = %static_config.root.display(),
                    "Checking static files root directory"
                );

                if !static_config.root.exists() {
                    warn!(
                        route_id = %route.id,
                        root = %static_config.root.display(),
                        "Static files root directory does not exist"
                    );
                    return Err(ZentinelError::Config {
                        message: format!(
                            "Route '{}' static files root directory '{}' does not exist.\n\
                             Hint: Create the directory or update the path:\n\
                             \n\
                             mkdir -p {}\n\
                             \n\
                             Or change the configuration:\n\
                             static-files {{\n\
                                 root \"/path/to/existing/directory\"\n\
                             }}",
                            route.id,
                            static_config.root.display(),
                            static_config.root.display()
                        ),
                        source: None,
                    });
                }

                if !static_config.root.is_dir() {
                    warn!(
                        route_id = %route.id,
                        root = %static_config.root.display(),
                        "Static files root is not a directory"
                    );
                    return Err(ZentinelError::Config {
                        message: format!(
                            "Route '{}' static files root '{}' is not a directory.\n\
                             The 'root' must be a directory path, not a file.",
                            route.id,
                            static_config.root.display()
                        ),
                        source: None,
                    });
                }
            }
        }

        debug!("Route validation passed");
        Ok(())
    }

    fn name(&self) -> &str {
        "RouteValidator"
    }
}

/// Rejects a configuration whose routes cannot be compiled into the route
/// matchers the proxy would build from it: the one of the global listeners
/// and one per namespace or service scope that has a listener.
///
/// `Config::validate` does not compile route patterns, so an invalid
/// `path-regex` on a global route passed it. On reload that configuration was
/// stored as `current()` and the handler then failed to build its routes,
/// leaving the proxy on a mix of old routes and new everything else (#577).
/// Rejected here, it is never stored.
pub struct RouteMatcherValidator;

#[async_trait::async_trait]
impl ConfigValidator for RouteMatcherValidator {
    async fn validate(&self, config: &Config) -> ZentinelResult<()> {
        // Validators see the configuration as loaded; the proxy builds its
        // matchers from the lowered one. Lowering is idempotent, so this is
        // also right for the already-lowered configuration a rollback
        // re-validates.
        let config = config.lower_scopes();
        for (scope, routes) in crate::routing::route_sets(&config) {
            crate::routing::compile_route_set(&config, &scope, routes).map_err(|e| {
                ZentinelError::Config {
                    message: format!("Configuration rejected: {e}"),
                    source: None,
                }
            })?;
        }
        debug!("Route matcher validation passed");
        Ok(())
    }

    fn name(&self) -> &str {
        "RouteMatcherValidator"
    }
}

/// Rejects a configuration with a geo filter whose database does not open.
///
/// The reload handler registers each geo filter by opening its database. A
/// configuration with a database that does not open is rejected before it is
/// stored, and the proxy keeps running on the current configuration. The error
/// names each filter, its `database-path` and the reason.
///
/// Every geo filter is opened, including the ones the running proxy already
/// has open, one after the other; the files are read and then closed again.
pub struct GeoDatabaseValidator;

#[async_trait::async_trait]
impl ConfigValidator for GeoDatabaseValidator {
    async fn validate(&self, config: &Config) -> ZentinelResult<()> {
        // As for the route matchers: lowered, so the filters of namespaces and
        // services are checked under the ids the proxy gives them.
        let config = config.lower_scopes();
        let checked =
            tokio::task::spawn_blocking(move || GeoFilterManager::check_databases(&config)).await;
        match checked {
            Ok(Ok(())) => {
                debug!("Geo database validation passed");
                Ok(())
            }
            Ok(Err(e)) => Err(ZentinelError::Config {
                message: format!("Configuration rejected: {e:#}"),
                source: None,
            }),
            Err(e) => Err(ZentinelError::Config {
                message: format!(
                    "Configuration rejected: the check of the geo databases did not finish: {e}"
                ),
                source: None,
            }),
        }
    }

    fn name(&self) -> &str {
        "GeoDatabaseValidator"
    }
}

/// Rejects a configuration with an MCP upstream credential that cannot be
/// read.
///
/// The reload handler reads every `credentials` block of every MCP route
/// (an environment variable or a file) before the routes go live. One that
/// cannot be read -- an unset variable, a missing, unreadable or empty file
/// -- would leave the upstream without the credential it needs, so the
/// configuration is rejected before it is stored, and the proxy keeps
/// running on the current configuration and its credentials. The error
/// names each route, entry and source, never a credential.
pub struct McpCredentialsValidator;

#[async_trait::async_trait]
impl ConfigValidator for McpCredentialsValidator {
    async fn validate(&self, config: &Config) -> ZentinelResult<()> {
        // Lowered, so a scoped route is named by the id the proxy gives it.
        let config = config.lower_scopes();
        let checked = tokio::task::spawn_blocking(move || {
            crate::agentic::credentials::UpstreamCredentials::check(&config)
        })
        .await;
        match checked {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(ZentinelError::Config {
                message: format!("Configuration rejected: {e:#}"),
                source: None,
            }),
            Err(e) => Err(ZentinelError::Config {
                message: format!(
                    "Configuration rejected: the check of the MCP upstream credentials did not \
                     finish: {e}"
                ),
                source: None,
            }),
        }
    }

    fn name(&self) -> &str {
        "McpCredentialsValidator"
    }
}

/// Rejects a configuration with an `api-schema` whose validator cannot be
/// built: a `schema-file` that cannot be read, a document or schema that
/// does not parse or compile.
///
/// The reload handler builds each API route's validator before the routes go
/// live, and a route is never served without the validation it was
/// configured with. Rejected here, the configuration is never stored, and the
/// proxy keeps running on the current configuration and its validators.
pub struct ApiSchemaValidator;

#[async_trait::async_trait]
impl ConfigValidator for ApiSchemaValidator {
    async fn validate(&self, config: &Config) -> ZentinelResult<()> {
        // Lowered, so a scoped route is named by the id the proxy gives it.
        let config = config.lower_scopes();
        let checked = tokio::task::spawn_blocking(move || {
            crate::validation::build_route_validators(&config).map(|_| ())
        })
        .await;
        match checked {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(ZentinelError::Config {
                message: format!("Configuration rejected: {e:#}"),
                source: None,
            }),
            Err(e) => Err(ZentinelError::Config {
                message: format!(
                    "Configuration rejected: the check of the API schemas did not finish: {e}"
                ),
                source: None,
            }),
        }
    }

    fn name(&self) -> &str {
        "ApiSchemaValidator"
    }
}

/// Upstream configuration validator
///
/// Performs runtime-specific upstream validation. The schema-level validation
/// in zentinel-config handles most checks; this focuses on network reachability
/// and runtime concerns.
pub struct UpstreamValidator;

#[async_trait::async_trait]
impl ConfigValidator for UpstreamValidator {
    async fn validate(&self, config: &Config) -> ZentinelResult<()> {
        trace!(
            upstream_count = config.upstreams.len(),
            "Running upstream validator"
        );

        // Most validation is now handled by Config's validate_config_semantics
        // This validator handles runtime-specific checks

        for (name, upstream) in &config.upstreams {
            trace!(
                upstream_id = %name,
                target_count = upstream.targets.len(),
                "Validating upstream"
            );

            // Validate target addresses can be parsed (supports hostnames)
            for (i, target) in upstream.targets.iter().enumerate() {
                trace!(
                    upstream_id = %name,
                    target_index = i,
                    address = %target.address,
                    "Validating target address"
                );

                // Try as socket address first
                if target.address.parse::<std::net::SocketAddr>().is_ok() {
                    continue;
                }

                // Try as host:port format
                let parts: Vec<&str> = target.address.rsplitn(2, ':').collect();
                if parts.len() == 2 {
                    if let Ok(port) = parts[0].parse::<u16>() {
                        if port > 0 {
                            continue; // Valid host:port format
                        }
                    }
                }

                warn!(
                    upstream_id = %name,
                    target_index = i,
                    address = %target.address,
                    "Invalid target address format"
                );

                return Err(ZentinelError::Config {
                    message: format!(
                        "Upstream '{}' target #{} has invalid address '{}'.\n\
                         \n\
                         Expected format: HOST:PORT\n\
                         \n\
                         Valid examples:\n\
                         - 127.0.0.1:8080 (IPv4)\n\
                         - [::1]:8080 (IPv6)\n\
                         - backend.local:8080 (hostname)\n\
                         - api-server:3000 (service name)",
                        name,
                        i + 1,
                        target.address
                    ),
                    source: None,
                });
            }

            // Warn about upstreams with only one target (no redundancy)
            if upstream.targets.len() == 1 {
                warn!(
                    upstream_id = %name,
                    "Upstream has only one target - consider adding more for redundancy"
                );
            }
        }

        debug!("Upstream validation passed");
        Ok(())
    }

    fn name(&self) -> &str {
        "UpstreamValidator"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(routes: &str, extra: &str) -> Config {
        Config::from_kdl(&format!(
            r#"
            schema-version "1.0"
            system {{ worker-threads 0 }}
            listeners {{ listener "public" {{ address "127.0.0.1:18080" }} }}
            routes {{ {routes} }}
            {extra}
            "#
        ))
        .expect("config parses")
    }

    const BROKEN: &str = r#"route "broken" {
        matches { path-regex "^/(unclosed" }
        builtin-handler "status"
    }"#;

    const FINE: &str = r#"route "fine" {
        matches { path-regex "^/fine" }
        builtin-handler "status"
    }"#;

    #[tokio::test]
    async fn rejects_a_global_route_that_does_not_compile() {
        let config = config(BROKEN, "");
        // The gap this validator closes: schema validation passes it.
        config
            .validate()
            .expect("Config::validate does not compile route patterns");
        let err = RouteMatcherValidator
            .validate(&config)
            .await
            .expect_err("an invalid path-regex must be rejected");
        let msg = err.to_string();
        assert!(msg.contains("global listeners"), "{msg}");
        assert!(msg.contains("^/(unclosed"), "{msg}");
    }

    fn geo_filter(id: &str, database: &str) -> String {
        format!(
            r#"filter "{id}" {{
                type "geo"
                database-path "{database}"
                countries "RU" "CN"
            }}"#
        )
    }

    #[tokio::test]
    async fn rejects_a_geo_filter_whose_database_does_not_open() {
        let config = config(
            FINE,
            &format!(
                "filters {{ {} }}",
                geo_filter("region-block", "/nonexistent/geo/country.mmdb")
            ),
        );
        config
            .validate()
            .expect("Config::validate does not open databases");
        let err = GeoDatabaseValidator
            .validate(&config)
            .await
            .expect_err("a database that does not open must be rejected");
        let msg = err.to_string();
        assert!(msg.contains("'region-block'"), "{msg}");
        assert!(msg.contains("'/nonexistent/geo/country.mmdb'"), "{msg}");
    }

    #[tokio::test]
    async fn rejects_a_geo_filter_of_a_namespace_under_its_qualified_id() {
        let namespace = format!(
            r#"namespace "api" {{
                listeners {{ listener "api" {{ address "127.0.0.1:18081" }} }}
                routes {{ {FINE} }}
                filters {{ {} }}
            }}"#,
            geo_filter("regional", "/nonexistent/geo/regional.mmdb")
        );
        let config = config(FINE, &namespace);
        let err = GeoDatabaseValidator
            .validate(&config)
            .await
            .expect_err("a database that does not open must be rejected");
        let msg = err.to_string();
        assert!(msg.contains("'api:regional'"), "{msg}");
        // Already lowered, as on rollback.
        GeoDatabaseValidator
            .validate(&config.lower_scopes())
            .await
            .expect_err("lowering is idempotent");
    }

    #[tokio::test]
    async fn accepts_a_configuration_without_geo_filters() {
        GeoDatabaseValidator
            .validate(&config(FINE, ""))
            .await
            .expect("nothing to open");
    }

    #[tokio::test]
    async fn accepts_routes_that_compile_in_every_scope() {
        let namespace = format!(
            r#"namespace "api" {{
                listeners {{ listener "api" {{ address "127.0.0.1:18081" }} }}
                routes {{ {FINE} }}
            }}"#
        );
        let config = config(FINE, &namespace);
        RouteMatcherValidator
            .validate(&config)
            .await
            .expect("routes that compile pass");
        // Already lowered, as on rollback.
        RouteMatcherValidator
            .validate(&config.lower_scopes())
            .await
            .expect("lowering is idempotent");
    }
}
