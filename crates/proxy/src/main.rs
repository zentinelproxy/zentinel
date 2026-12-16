// Allow field reassignment for Pingora's Opt/ServerConf structs
#![allow(clippy::field_reassign_with_default)]

//! Zentinel Proxy - Main entry point
//!
//! A security-first reverse proxy built on Pingora with sleepable ops at the edge.

// Use jemalloc as the global allocator for better performance
// jemalloc is optimized for multi-threaded allocation-heavy workloads
#[cfg(not(target_env = "msvc"))]
use tikv_jemallocator::Jemalloc;

#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use pingora::prelude::*;
use std::sync::Arc;
use tracing::{debug, error, info, warn};

use zentinel_config::server::{AcmeChallengeType, AcmeConfig};
use zentinel_config::Config;
use zentinel_proxy::acme::{
    AcmeClient, AcmeError, CertificateStorage, ChallengeManager, RenewalScheduler,
};
use zentinel_proxy::bundle::{run_bundle_command, BundleArgs};
use zentinel_proxy::tls::{self, CertificateReloader, HotReloadableSniResolver};
use zentinel_proxy::{ReloadTrigger, SignalManager, SignalType, ZentinelProxy};

/// Version string combining Cargo semver and CalVer release tag
const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (release ",
    env!("ZENTINEL_CALVER"),
    ", commit ",
    env!("ZENTINEL_COMMIT"),
    ")"
);

/// Zentinel - A security-first reverse proxy built on Pingora
#[derive(Parser, Debug)]
#[command(name = "zentinel")]
#[command(author, version = VERSION, about, long_about = None)]
#[command(propagate_version = true)]
struct Cli {
    /// Configuration file, or a directory of KDL files read as one
    /// configuration. Zentinel stops if the path cannot be read; with no path
    /// it uses the embedded default configuration
    #[arg(short = 'c', long = "config", env = "ZENTINEL_CONFIG")]
    config: Option<String>,

    /// Test configuration and exit
    #[arg(short = 't', long = "test")]
    test: bool,

    /// Enable verbose logging (debug level)
    #[arg(long = "verbose")]
    verbose: bool,

    /// Run in daemon mode (background)
    #[arg(short = 'd', long = "daemon")]
    daemon: bool,

    /// Upgrade from a running instance
    #[arg(short = 'u', long = "upgrade")]
    upgrade: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Validate configuration file and exit
    Test {
        /// Configuration file (or directory) to test
        #[arg(short = 'c', long = "config")]
        config: Option<String>,

        /// Fail if any setting is being ignored (unknown keys, run-together
        /// lines, values that fall back to a default, settings the proxy
        /// reads and does not apply)
        #[arg(long = "strict")]
        strict: bool,
    },
    /// Run the proxy server (default)
    Run {
        /// Configuration file (or directory)
        #[arg(short = 'c', long = "config")]
        config: Option<String>,
    },
    /// Validate configuration with connectivity checks
    Validate {
        /// Configuration file (or directory) to validate
        #[arg(short = 'c', long = "config")]
        config: Option<String>,

        /// Skip network connectivity checks
        #[arg(long = "skip-network")]
        skip_network: bool,

        /// Skip agent connectivity checks
        #[arg(long = "skip-agents")]
        skip_agents: bool,

        /// Skip certificate validation
        #[arg(long = "skip-certs")]
        skip_certs: bool,
    },
    /// Lint configuration for best practices
    Lint {
        /// Configuration file (or directory) to lint
        #[arg(short = 'c', long = "config")]
        config: Option<String>,
    },

    /// Manage bundled agents (install, status, update)
    Bundle(BundleArgs),
}

fn main() -> Result<()> {
    // Install rustls crypto provider before any TLS operations
    // This must be done before Pingora initializes its TLS contexts
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("Failed to install rustls crypto provider");

    let cli = Cli::parse();

    // Handle test flag or test subcommand
    if cli.test {
        return test_config(cli.config.as_deref(), false);
    }

    // Handle subcommands
    match cli.command {
        Some(Commands::Test { config, strict }) => {
            test_config(config.as_deref().or(cli.config.as_deref()), strict)
        }
        Some(Commands::Run { config }) => {
            run_server(config.or(cli.config), cli.verbose, cli.daemon, cli.upgrade)
        }
        Some(Commands::Validate {
            config,
            skip_network,
            skip_agents,
            skip_certs,
        }) => validate_config(
            config.as_deref().or(cli.config.as_deref()),
            skip_network,
            skip_agents,
            skip_certs,
        ),
        Some(Commands::Lint { config }) => lint_config(config.as_deref().or(cli.config.as_deref())),
        Some(Commands::Bundle(args)) => {
            // Initialize minimal logging for bundle commands
            tracing_subscriber::fmt()
                .with_target(false)
                .with_level(true)
                .init();
            run_bundle_command(args)
        }
        None => {
            // Default: run the server
            run_server(cli.config, cli.verbose, cli.daemon, cli.upgrade)
        }
    }
}

/// Test configuration file and exit
///
/// Also prints every setting that is being ignored -- the findings of the
/// unknown-key check that `lint` runs, without lint's best-practice advice.
/// `test` is what operators run before a reload, so a typo'd key reported
/// only by `lint` reached almost nobody. The findings are warnings and leave
/// the exit code alone, since such configs have always passed; `strict` makes
/// them fatal.
fn test_config(config_path: Option<&str>, strict: bool) -> Result<()> {
    // Initialize minimal logging for config test
    tracing_subscriber::fmt()
        .with_target(false)
        .with_level(true)
        .init();

    let config = match config_path {
        Some(path) => {
            info!("Testing configuration file: {}", path);
            Config::from_file(path).context("Failed to load configuration file")?
        }
        None => {
            info!("Testing embedded default configuration");
            Config::default_embedded().context("Failed to load embedded configuration")?
        }
    };

    // Validate the configuration
    config
        .validate()
        .context("Configuration validation failed")?;

    // Startup refuses a TLS listener whose certificate or key cannot be
    // loaded, so this is an error here too, with or without `--strict`.
    check_tls_listeners(&config).context("Configuration validation failed")?;

    check_api_schemas(&config)?;

    let geo_databases = open_geo_databases(&config)?;
    if geo_databases > 0 {
        info!("  - {} geo filter database(s) open", geo_databases);
    }

    // Additional validation checks
    let route_count = config.routes.len();
    let upstream_count = config.upstreams.len();
    let listener_count = config.listeners.len();

    info!("Configuration test successful:");
    info!("  - {} listener(s)", listener_count);
    info!("  - {} route(s)", route_count);
    info!("  - {} upstream(s)", upstream_count);

    // Check for potential issues
    for route in &config.routes {
        if let Some(ref upstream) = route.upstream {
            if !config.upstreams.contains_key(upstream) {
                warn!(
                    "Route '{}' references undefined upstream '{}'",
                    route.id, upstream
                );
            }
        }
    }

    let mut ignored = ignored_settings(config_path);
    // Namespace and service settings the proxy cannot apply, such as a
    // service listener on an address another listener binds (#548).
    ignored.extend(scope_problems(&config));
    for message in &ignored {
        println!("  ⚠  {}", message);
    }
    if strict && !ignored.is_empty() {
        anyhow::bail!(
            "configuration file {} has {} setting(s) that are being ignored (--strict)",
            config_path.unwrap_or("(embedded)"),
            ignored.len()
        );
    }

    println!(
        "zentinel: configuration file {} test is successful",
        config_path.unwrap_or("(embedded)")
    );

    Ok(())
}

/// Open the database of every geo filter, as the proxy does at startup, and
/// return how many there are.
///
/// A configuration that passes `test` or `validate` then does not stop startup
/// on a database that will not open. The filters of namespaces and services
/// are included, under the ids the proxy gives them.
///
/// # Errors
///
/// Fails when any database does not open; the error names each filter, its
/// `database-path` and the reason.
fn open_geo_databases(config: &Config) -> Result<usize> {
    let (lowered, _) = config.lower_scopes_reporting();
    let manager = zentinel_proxy::geo_filter::GeoFilterManager::from_config(&lowered)
        .context("Geo filter database check failed")?;
    Ok(manager.filter_ids().len())
}

/// Build the API schema validator of every route, as the proxy does at
/// startup.
///
/// A configuration that passes `test` or `validate` then does not stop
/// startup on a `schema-file` that cannot be read or a schema that does not
/// compile. The routes of namespaces and services are included, under the ids
/// the proxy gives them.
fn check_api_schemas(config: &Config) -> Result<()> {
    let (lowered, _) = config.lower_scopes_reporting();
    zentinel_proxy::validation::build_route_validators(&lowered)
        .map(|_| ())
        .context("API schema check failed")
}

/// Settings in the configuration file that no parser applies.
///
/// This needs the source text rather than the parsed config: by the time a
/// `Config` exists, keys no parser recognised have already been dropped. So it
/// is only meaningful for a configuration read from files, and the embedded
/// default yields nothing.
///
/// Every file the configuration is read from is checked -- the files of a
/// directory, and whatever `include` pulls in. Only the named file used to be,
/// so `test --strict` passed a typo in any included file. When there is more
/// than one file, each warning starts with the file it is in.
/// Namespace and service settings the proxy does not apply (#548): a scoped
/// listener it cannot bind, a scoped route that does not compile, a qualified
/// id another resource already has.
fn scope_problems(config: &Config) -> Vec<String> {
    let (lowered, mut problems) = config.lower_scopes_reporting();
    problems.extend(zentinel_proxy::routing::unservable_scoped_routes(&lowered));
    problems
}

fn ignored_settings(config_path: Option<&str>) -> Vec<String> {
    let Some(path) = config_path else {
        return Vec::new();
    };
    let read = || -> Result<Vec<(std::path::PathBuf, String)>> {
        Config::source_files(path)?
            .into_iter()
            .map(|file| {
                let text = std::fs::read_to_string(&file)
                    .with_context(|| format!("Failed to read {}", file.display()))?;
                Ok((file, text))
            })
            .collect()
    };
    match read() {
        Ok(sources) => {
            let mut result = zentinel_config::validate::ValidationResult::new();
            if let [(_, source)] = sources.as_slice() {
                zentinel_config::validate::unknown_keys::check_unknown_keys(source, &mut result);
            } else {
                zentinel_config::validate::unknown_keys::check_unknown_keys_in_files(
                    &sources,
                    &mut result,
                );
            }
            result.warnings.into_iter().map(|w| w.message).collect()
        }
        Err(e) => {
            warn!(path = %path, error = %e, "Could not re-read config to check for ignored settings");
            Vec::new()
        }
    }
}

/// Validate configuration with connectivity checks
fn validate_config(
    config_path: Option<&str>,
    skip_network: bool,
    skip_agents: bool,
    skip_certs: bool,
) -> Result<()> {
    // Initialize minimal logging
    tracing_subscriber::fmt()
        .with_target(false)
        .with_level(true)
        .init();

    // Load configuration
    let config = match config_path {
        Some(path) => {
            info!("Validating configuration file: {}", path);
            Config::from_file(path).context("Failed to load configuration file")?
        }
        None => {
            info!("Validating embedded default configuration");
            Config::default_embedded().context("Failed to load embedded configuration")?
        }
    };

    // Schema validation (sync)
    config
        .validate()
        .context("Configuration schema validation failed")?;

    println!("✓ Configuration schema valid");

    check_api_schemas(&config)?;

    let geo_databases = open_geo_databases(&config)?;
    if geo_databases > 0 {
        println!("✓ {} geo filter database(s) open", geo_databases);
    }

    // Runtime validation (async)
    let rt = tokio::runtime::Runtime::new()?;
    let result = rt.block_on(async {
        use zentinel_config::validate::*;

        let opts = ValidationOpts {
            skip_network,
            skip_agents,
            skip_certs,
        };

        let mut result = ValidationResult::new();

        // Network validation
        if !opts.skip_network {
            println!("Checking upstream connectivity...");
            result.merge(network::validate_upstreams(&config).await);
        }

        // Certificate validation
        if !opts.skip_certs {
            println!("Validating TLS certificates...");
            result.merge(certs::validate_certificates(&config).await);
        }

        // Agent validation
        if !opts.skip_agents {
            println!("Checking agent connectivity...");
            result.merge(agents::validate_agents(&config).await);
        }

        result
    });

    // Print results
    if result.errors.is_empty() {
        println!("✓ All validation checks passed");

        if !result.warnings.is_empty() {
            println!("\nWarnings:");
            for warning in &result.warnings {
                println!("  ⚠  {}", warning.message);
            }
        }

        std::process::exit(0);
    } else {
        println!("✗ Validation failed\n");
        println!("Errors:");
        for error in &result.errors {
            println!("  ✗ {}", error.message);
        }

        if !result.warnings.is_empty() {
            println!("\nWarnings:");
            for warning in &result.warnings {
                println!("  ⚠  {}", warning.message);
            }
        }

        std::process::exit(1);
    }
}

/// Lint configuration for best practices
fn lint_config(config_path: Option<&str>) -> Result<()> {
    // Initialize minimal logging
    tracing_subscriber::fmt()
        .with_target(false)
        .with_level(true)
        .init();

    // Load configuration
    let config = match config_path {
        Some(path) => {
            info!("Linting configuration file: {}", path);
            Config::from_file(path).context("Failed to load configuration file")?
        }
        None => {
            info!("Linting embedded default configuration");
            Config::default_embedded().context("Failed to load embedded configuration")?
        }
    };

    // Schema validation first
    config
        .validate()
        .context("Configuration schema validation failed")?;

    // Lint for best practices
    let mut result = zentinel_config::validate::lint::lint_config(&config);

    for message in ignored_settings(config_path)
        .into_iter()
        .chain(scope_problems(&config))
    {
        result.add_warning(zentinel_config::validate::ValidationWarning::new(message));
    }

    // Print results
    if result.warnings.is_empty() {
        println!("✓ No best practice issues found");
        std::process::exit(0);
    } else {
        println!(
            "⚠  Configuration has {} best practice warnings:\n",
            result.warnings.len()
        );
        for warning in &result.warnings {
            println!("  ⚠  {}", warning.message);
        }

        // Lint exits with 0 even with warnings (they're recommendations)
        std::process::exit(0);
    }
}

/// State produced by ACME initialization, used to wire components into the proxy
struct AcmeState {
    /// Challenge manager for HTTP-01 challenge handling
    challenge_manager: Arc<ChallengeManager>,
    /// Renewal schedulers (one per ACME configuration block)
    schedulers: Vec<RenewalScheduler>,
}

/// Initialize ACME for all listeners and SNI certificates that have ACME configured
///
/// This function:
/// 1. Creates storage, client, and challenge manager for each ACME configuration
/// 2. Initializes (or loads) the ACME account with Let's Encrypt
/// 3. Obtains initial certificates if they don't exist yet
/// 4. Returns the ACME state for wiring into the proxy and background schedulers
///
/// For HTTP-01 challenges during initial issuance, a temporary HTTP server is
/// spawned to serve challenge responses (since Pingora isn't running yet).
///
/// `cert_reloader` is the registry the listeners add their certificate
/// resolvers to once they are built, which happens after this function
/// returns. Each renewal scheduler keeps a handle on it so that a renewed
/// certificate reaches the listeners that serve it.
async fn initialize_acme(
    config: &Config,
    cert_reloader: &Arc<CertificateReloader>,
) -> Result<Option<AcmeState>, AcmeError> {
    // Collect all ACME configurations from listeners and SNI blocks
    let mut acme_configs: Vec<(String, AcmeConfig)> = Vec::new();

    for listener in &config.listeners {
        if serves_tls(listener.protocol) {
            if let Some(ref tls) = listener.tls {
                // Root-level ACME
                if let Some(ref acme) = tls.acme {
                    acme_configs.push((format!("listener '{}' (root)", listener.id), acme.clone()));
                }

                // SNI-level ACME
                for (i, sni) in tls.additional_certs.iter().enumerate() {
                    if let Some(ref acme) = sni.acme {
                        acme_configs.push((
                            format!("listener '{}' (sni cert #{})", listener.id, i),
                            acme.clone(),
                        ));
                    }
                }
            }
        }
    }

    if acme_configs.is_empty() {
        return Ok(None);
    }

    info!(
        config_count = acme_configs.len(),
        "Initializing ACME certificate management for multiple configurations"
    );

    // Shared challenge manager for all HTTP-01 challenges on this proxy instance
    let challenge_manager = Arc::new(ChallengeManager::new());
    let mut schedulers = Vec::new();

    for (description, acme_config) in acme_configs {
        info!(
            source = %description,
            domains = ?acme_config.domains,
            staging = acme_config.staging,
            challenge_type = ?acme_config.challenge_type,
            "Initializing ACME for {}", description
        );

        // Create storage
        let storage = Arc::new(CertificateStorage::new(&acme_config.storage)?);

        // Create client and renewal scheduler first so that even if
        // init_account transiently fails, the pushed scheduler already
        // carries the DNS manager and the background RenewalScheduler can
        // retry with full context.
        let acme_client = Arc::new(AcmeClient::new(acme_config.clone(), Arc::clone(&storage)));
        let mut scheduler = RenewalScheduler::new(
            Arc::clone(&acme_client),
            Arc::clone(&challenge_manager),
            Some(Arc::clone(cert_reloader)),
        );

        // If DNS-01, set up DNS challenge manager
        if acme_config.challenge_type == AcmeChallengeType::Dns01 {
            if let Some(ref dns_config) = acme_config.dns_provider {
                let provider = zentinel_proxy::acme::dns::create_provider(dns_config)?;

                let mut nameservers: Vec<std::net::IpAddr> = dns_config
                    .propagation
                    .nameservers
                    .iter()
                    .filter_map(|s| s.parse().ok())
                    .collect();
                if nameservers.is_empty() {
                    // Fall back to the same public resolvers that
                    // PropagationConfig::default() uses. hickory 0.26's
                    // ResolverConfig::default() yields zero nameservers
                    // (not resolv.conf / 127.0.0.11); lookups then fail
                    // with "no connections available", which check_record
                    // swallows as not-propagated. Explicitly logged to
                    // satisfy "No implicit behavior".
                    tracing::info!(
                        "propagation nameservers not configured, falling back to public resolvers 8.8.8.8, 1.1.1.1, 9.9.9.9"
                    );
                    nameservers =
                        zentinel_proxy::acme::dns::PropagationConfig::default().nameservers;
                }

                let propagation_config = zentinel_proxy::acme::dns::PropagationConfig {
                    initial_delay: std::time::Duration::from_secs(
                        dns_config.propagation.initial_delay_secs,
                    ),
                    check_interval: std::time::Duration::from_secs(
                        dns_config.propagation.check_interval_secs,
                    ),
                    timeout: std::time::Duration::from_secs(dns_config.propagation.timeout_secs),
                    nameservers,
                };

                let dns_manager = Arc::new(zentinel_proxy::acme::dns::Dns01ChallengeManager::new(
                    provider,
                    propagation_config,
                )?);
                scheduler = scheduler.with_dns_manager(dns_manager);
            }
        }

        // Initialize ACME account. init_account already retries transient
        // Connect/TLS EOF with exponential backoff. If it still fails,
        // keep the proxy ready only for renewals (cert already present)
        // and let the background RenewalScheduler retry. For first
        // issuance (no cert files yet) the listener would remain
        // unbound because hot-reload only swaps certs on live
        // listeners, so fail fast instead of deferring silently.
        let primary_domain_for_account = acme_config.domains.first().cloned();
        if let Err(e) = acme_client.init_account().await {
            use zentinel_proxy::acme::is_retryable_acme_error;
            if is_retryable_acme_error(&e) {
                let has_cert = primary_domain_for_account
                    .as_deref()
                    .and_then(|d| storage.certificate_paths(d))
                    .is_some();
                if has_cert {
                    tracing::warn!(
                        source = %description,
                        error = %e,
                        "ACME account init transient failure, proxy will stay ready and retry in background (renewal)"
                    );
                    schedulers.push(scheduler);
                    continue;
                }
                tracing::error!(
                    source = %description,
                    error = %e,
                    "ACME account init transient failure during first issuance, failing fast (no cert to serve)"
                );
                return Err(e);
            } else {
                return Err(e);
            }
        }

        // Check if initial certificate issuance is needed
        let primary_domain = acme_config.domains.first().ok_or_else(|| {
            AcmeError::OrderCreation(format!("No domains configured for ACME in {}", description))
        })?;

        if acme_client.needs_renewal(primary_domain)? {
            // Issuance at startup: defer only for renewals (cert
            // already present). First issuance with no cert files
            // cannot be deferred — startup stops when the listener's
            // cert files are absent (`build_tls_listener`), and
            // hot-reload never adds a listener.
            let issuance_result: Result<(), AcmeError> = async {
                info!(
                    source = %description,
                    domain = %primary_domain,
                    "Initial certificate issuance required"
                );
                match acme_config.challenge_type {
                    AcmeChallengeType::Http01 => {
                        let http_addr = config
                            .listeners
                            .iter()
                            .find(|l| l.protocol == zentinel_config::ListenerProtocol::Http)
                            .map(|l| l.address.clone())
                            .unwrap_or_else(|| "0.0.0.0:80".to_string());
                        info!(
                            address = %http_addr,
                            "Starting temporary HTTP challenge server for initial certificate acquisition"
                        );
                        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
                        let cm_clone = Arc::clone(&challenge_manager);
                        let _server_handle = tokio::spawn(async move {
                            zentinel_proxy::acme::challenge_server::run_challenge_server(
                                &http_addr,
                                cm_clone,
                                shutdown_rx,
                            )
                            .await
                        });
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        let result = scheduler.ensure_certificates().await;
                        let _ = shutdown_tx.send(true);
                        result
                    }
                    AcmeChallengeType::Dns01 => scheduler.ensure_certificates().await,
                }
            }
            .await;
            if let Err(e) = issuance_result {
                use zentinel_proxy::acme::is_retryable_acme_error;
                if is_retryable_acme_error(&e) {
                    let has_cert = storage.certificate_paths(primary_domain).is_some();
                    if has_cert {
                        tracing::warn!(
                            source = %description,
                            domain = %primary_domain,
                            error = %e,
                            "Initial ACME renewal transient failure, deferring to background renewal"
                        );
                    } else {
                        tracing::error!(
                            source = %description,
                            domain = %primary_domain,
                            error = %e,
                            "Initial ACME issuance transient failure during first issuance, failing fast (no cert to serve)"
                        );
                        return Err(e);
                    }
                } else {
                    return Err(e);
                }
            }
        }

        schedulers.push(scheduler);
    }

    Ok(Some(AcmeState {
        challenge_manager,
        schedulers,
    }))
}

/// Messages produced before the log subscriber exists.
///
/// Config discovery runs before logging is configured, because
/// `logging { timestamps }` must be known to build the subscriber and a
/// subscriber can only be installed once. Those messages are the ones that
/// explain which configuration file the proxy actually chose, so they are held
/// here and emitted the moment logging is up rather than dropped.
///
/// Bounded by construction: config discovery emits at most a handful of lines
/// and runs exactly once.
#[derive(Default)]
struct StartupLog(Vec<(tracing::Level, String)>);

impl StartupLog {
    fn info(&mut self, message: String) {
        self.0.push((tracing::Level::INFO, message));
    }

    fn warn(&mut self, message: String) {
        self.0.push((tracing::Level::WARN, message));
    }

    /// Emit everything buffered, in the order it happened.
    fn emit(self) {
        for (level, message) in self.0 {
            match level {
                tracing::Level::WARN => warn!("{message}"),
                _ => info!("{message}"),
            }
        }
    }
}

/// Read the logging configuration the subscriber needs.
///
/// This parses the configuration a second time — `ZentinelProxy::new` parses it
/// again for real — because the subscriber has to exist before the proxy is
/// built. It happens once at startup and buys the ability to honour
/// `logging { timestamps }` at all.
///
/// A configuration that fails to parse here is not reported as an error: the
/// proxy is about to load the same file and will fail with a far better message
/// than this function could. Defaults are used so that failure is still logged.
fn resolve_logging_config(
    config_path: Option<&str>,
    startup_log: &mut StartupLog,
) -> zentinel_config::LoggingConfig {
    let parsed = match config_path {
        Some(path) => zentinel_config::Config::from_file(path).ok(),
        None => zentinel_config::Config::default_embedded().ok(),
    };

    match parsed {
        Some(config) => config.observability.logging,
        None => {
            startup_log.warn(
                "Could not read logging configuration; using defaults until the \
                 configuration is loaded"
                    .to_string(),
            );
            zentinel_config::LoggingConfig::default()
        }
    }
}

/// Install the log subscriber.
///
/// `timestamps` comes from `logging { timestamps }`. Turning it off is for
/// environments whose log transport stamps arrival time itself — systemd
/// journal, Docker, most log shippers — where a second timestamp on every line
/// is noise.
fn init_logging(verbose: bool, timestamps: bool) {
    let log_level = if verbose { "debug" } else { "info" };
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(log_level));

    // A broken stdout must not panic the thread that logs (#576).
    let writer = zentinel_proxy::logging::DropOnWriteError(std::io::stdout);

    // The two branches differ in the formatter's type, so they cannot be
    // collapsed into one builder expression.
    if timestamps {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(writer)
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(writer)
            .without_time()
            .init();
    }
}

/// Pingora's command-line options, from the CLI flags.
///
/// `daemon` is always off: in daemon mode the proxy has already forked by the
/// time Pingora runs (see `zentinel_proxy::daemon`), and Pingora must not fork
/// a second time.
fn pingora_options(upgrade: bool) -> Opt {
    let mut opt = Opt::default();
    opt.daemon = false;
    opt.upgrade = upgrade;
    opt
}

/// How long an h2c listener waits for a connection's HTTP/2 preface (24
/// bytes, the first thing a prior-knowledge client sends) before refusing it,
/// unless a listener's `header-timeout-secs` is shorter.
const H2C_PREFACE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// A TLS listener that has been built and is ready to be added to the service.
struct TlsListener<'a> {
    tls_config: &'a zentinel_config::TlsConfig,
    /// The default certificate file, for the startup log.
    cert_path: std::path::PathBuf,
    /// The resolver the listener's connections consult. The certificate
    /// reloader has to refresh this same object, or a reload updates
    /// something no live connection consults.
    resolver: Arc<HotReloadableSniResolver>,
    settings: pingora::listeners::tls::TlsSettings,
}

/// The certificate and key files a `tls` block names itself, as opposed to
/// the ones an `acme` block has issued.
fn manual_cert_files(
    tls_config: &zentinel_config::TlsConfig,
) -> Option<(&std::path::Path, &std::path::Path)> {
    match (&tls_config.cert_file, &tls_config.key_file) {
        (Some(cert), Some(key)) => Some((cert, key)),
        _ => None,
    }
}

/// Whether listeners of this protocol terminate TLS, so that their `tls`
/// block applies: the certificate resolver is built from it and an `acme`
/// block in it is initialized.
///
/// `https` and `h2` are built the same way. `h3` is not: configuration
/// validation and startup both reject it, so no TLS listener is ever built for
/// one and nothing is issued for it.
///
/// Every protocol is listed, with no wildcard arm, so that a new protocol does
/// not compile until it is decided here. The match on the protocol in
/// `run_server` is exhaustive in the same way, and its TLS arm covers the same
/// protocols as this function.
fn serves_tls(protocol: zentinel_config::ListenerProtocol) -> bool {
    use zentinel_config::ListenerProtocol;

    match protocol {
        ListenerProtocol::Https | ListenerProtocol::Http2 => true,
        ListenerProtocol::Http | ListenerProtocol::H2c | ListenerProtocol::Http3 => false,
    }
}

/// Whether ACME initialization issues this listener's default certificate.
fn default_cert_issued_by_acme(listener: &zentinel_config::ListenerConfig) -> bool {
    serves_tls(listener.protocol)
        && listener
            .tls
            .as_ref()
            .is_some_and(|tls| tls.acme.is_some() && manual_cert_files(tls).is_none())
}

fn describe_listener(listener: &zentinel_config::ListenerConfig) -> String {
    format!("TLS listener '{}' ({})", listener.id, listener.address)
}

/// Build what a TLS listener is started with: the certificate resolver, the
/// rustls configuration and Pingora's TLS settings.
///
/// Startup and `zentinel test` both build listeners here, so apart from
/// certificates that ACME has yet to issue, a listener that `zentinel test`
/// accepts is one startup can build.
///
/// # Errors
///
/// Returns an error naming the listener, its address and the file at fault
/// when the certificate or key file does not exist or is not readable as PEM,
/// when an SNI certificate cannot be loaded, or when the TLS settings cannot
/// be built. Startup stops on it: a listener that is left out leaves the
/// process running without listening on its port.
fn build_tls_listener(listener: &zentinel_config::ListenerConfig) -> Result<TlsListener<'_>> {
    let describe = || describe_listener(listener);
    let tls_config = listener
        .tls
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("{} has no tls block", describe()))?;

    // Determine certificate paths: manual or ACME-managed
    let acme_managed = manual_cert_files(tls_config).is_none() && tls_config.acme.is_some();
    let (cert_path, key_path) = if let Some((cert, key)) = manual_cert_files(tls_config) {
        (cert.to_path_buf(), key.to_path_buf())
    } else if let Some(acme_config) = &tls_config.acme {
        let primary_domain = acme_config
            .domains
            .first()
            .ok_or_else(|| anyhow::anyhow!("{}: the acme block has no domains", describe()))?;
        let domain_dir = acme_config.storage.join("domains").join(primary_domain);
        (domain_dir.join("cert.pem"), domain_dir.join("key.pem"))
    } else {
        anyhow::bail!(
            "{}: the tls block needs cert-file and key-file, or an acme block",
            describe()
        );
    };

    // For ACME-managed certificates this runs after ACME initialization, so
    // a missing file means issuance did not leave one behind.
    for (what, path) in [("certificate", &cert_path), ("key", &key_path)] {
        if !path.exists() {
            let hint = if acme_managed {
                " (expected from the acme block's storage after ACME initialization)"
            } else {
                ""
            };
            anyhow::bail!(
                "{}: {what} file not found: {}{hint}",
                describe(),
                path.display()
            );
        }
    }

    // Build the certificate resolver first and keep a handle on it. The
    // resolver installed in the ServerConfig has to be the same object the
    // reloader refreshes, or a reload updates something no live connection
    // consults.
    let resolver = HotReloadableSniResolver::from_config(tls_config.clone(), listener.id.clone())
        .map(Arc::new)
        .with_context(|| format!("{}: failed to load TLS certificates", describe()))?;

    // Everything the operator configured -- SNI certificates, client auth,
    // protocol versions, cipher suites, session resumption -- is expressed
    // here and handed to the listener as a complete rustls ServerConfig.
    let server_config = tls::build_server_config_with_resolver(tls_config, resolver.clone())
        .with_context(|| format!("{}: failed to build TLS configuration", describe()))?;

    let mut settings = pingora::listeners::tls::TlsSettings::with_server_config(server_config)
        .with_context(|| format!("{}: failed to create TLS settings", describe()))?;
    settings.enable_h2();
    // With client authentication, keep the chain the handshake verified so
    // agents can be told which certificate the client presented.
    if tls_config.client_auth {
        settings.set_callbacks(Box::new(crate::tls::ClientCertCapture));
    }

    Ok(TlsListener {
        tls_config,
        cert_path,
        resolver,
        settings,
    })
}

/// Enters `system { working-directory }` and goes back when dropped.
///
/// Startup changes into the working directory before it builds the
/// listeners, so a relative `cert-file` is read from there. A check that
/// runs earlier, or in `zentinel test`, has to look in the same place.
struct WorkingDirectory {
    previous: Option<std::path::PathBuf>,
}

impl WorkingDirectory {
    fn enter(dir: Option<&std::path::Path>) -> Result<Self> {
        let Some(dir) = dir else {
            return Ok(Self { previous: None });
        };
        let previous = std::env::current_dir().context("Failed to read the current directory")?;
        std::env::set_current_dir(dir).with_context(|| {
            format!("Failed to change working directory to '{}'", dir.display())
        })?;
        Ok(Self {
            previous: Some(previous),
        })
    }
}

impl Drop for WorkingDirectory {
    fn drop(&mut self) {
        if let Some(previous) = self.previous.take() {
            let _ = std::env::set_current_dir(previous);
        }
    }
}

/// Check every TLS listener the way startup builds it.
///
/// Reports all listeners that cannot be built, not only the first. A listener
/// whose default certificate ACME issues while the proxy starts is not built,
/// since the files need not exist yet; the rest of its `tls` block (`sni`
/// certificates, the client CA) is still loaded.
///
/// # Errors
///
/// Returns an error listing each TLS listener that cannot be built.
fn check_tls_listeners(config: &Config) -> Result<()> {
    // Startup builds the listeners of the configuration with namespace and
    // service resources moved to the top level.
    let (config, _) = config.lower_scopes_reporting();
    let tls_listeners: Vec<_> = config
        .listeners
        .iter()
        .filter(|listener| serves_tls(listener.protocol))
        .collect();
    if tls_listeners.is_empty() {
        return Ok(());
    }

    let _cwd = WorkingDirectory::enter(config.server.working_directory.as_deref())?;
    let mut problems = Vec::new();
    for listener in tls_listeners {
        let checked = if default_cert_issued_by_acme(listener) {
            info!(
                listener_id = %listener.id,
                "Default certificate is issued by ACME at startup; not checked here"
            );
            listener
                .tls
                .as_ref()
                .map_or(Ok(()), tls::check_extra_tls_files)
                .with_context(|| {
                    format!("{}: failed to load TLS files", describe_listener(listener))
                })
        } else {
            build_tls_listener(listener).map(|_| ())
        };
        if let Err(e) = checked {
            problems.push(format!("{e:#}"));
        }
    }

    if problems.is_empty() {
        return Ok(());
    }
    anyhow::bail!(
        "{} TLS listener(s) cannot be built:\n  {}",
        problems.len(),
        problems.join("\n  ")
    );
}

/// Refuse to start when a TLS listener cannot be built, before anything else
/// is started.
///
/// Runs before the process forks, so that `--daemon` reports the failure to
/// the shell that started it, and before ACME initialization, so that a
/// certificate file that is missing does not cost a round trip to the CA on
/// every restart. The listeners are built again, for real, once the proxy is
/// set up.
///
/// A configuration that does not load is left to the steps that follow, which
/// report it better.
fn check_tls_before_start(config_path: Option<&str>) -> Result<()> {
    let loaded = match config_path {
        Some(path) => Config::from_file(path),
        None => Config::default_embedded(),
    };
    let Ok(config) = loaded else {
        return Ok(());
    };
    check_tls_listeners(&config).map_err(|e| {
        error!(error = %format!("{e:#}"), "TLS listener could not be built; refusing to start");
        e.context("Refusing to start")
    })
}

/// Run the proxy server
fn run_server(
    config_path: Option<String>,
    verbose: bool,
    daemon: bool,
    upgrade: bool,
) -> Result<()> {
    // Logging is started further down, once the configuration has been read:
    // `logging { timestamps }` has to be known before the subscriber is built,
    // and a subscriber can only be installed once.
    //
    // Config discovery happens before that point and is exactly the diagnostic
    // you want when the proxy loads a file you did not expect, so those messages
    // are buffered here and emitted as soon as the subscriber exists rather than
    // being lost.
    let mut startup_log = StartupLog::default();

    // Take over SIGHUP, SIGUSR1 and SIGUSR2 before anything slow. Their
    // default disposition terminates the process, and the handler proper is only installed once
    // the configuration is loaded, the proxy built and its listeners set up --
    // so a reload sent by a deploy script or config-management run right
    // after start used to kill the proxy instead.
    //
    // Registering it here queues the signal instead: the iterator holds it
    // until the signal thread starts, and the reload channel holds that until
    // the reload task runs, so an early SIGHUP is applied once the proxy is
    // ready. SIGUSR1 (reopen logs) and SIGUSR2 (ignored) are queued the same
    // way, so a logrotate run that overlaps startup does not kill the proxy
    // either. SIGTERM and SIGINT keep their default disposition until then:
    // stopping a proxy that has not started yet should stay immediate.
    let signals = signal_hook::iterator::Signals::new([
        signal_hook::consts::signal::SIGHUP,
        signal_hook::consts::signal::SIGUSR1,
        signal_hook::consts::signal::SIGUSR2,
    ])
    .context("Failed to register the signal handlers")?;

    // Get config path with priority: CLI arg > env var > None (embedded default)
    let effective_config_path = config_path.or_else(|| std::env::var("ZENTINEL_CONFIG").ok());

    // A path that was given names a configuration the operator wrote. When
    // nothing can be found there, stop: starting on a default the operator
    // never wrote, or writing one to that path, hides a mistyped path. The
    // check comes before logging is set up and before the daemon forks, so the
    // error stops the process in the foreground and reaches whoever started it.
    let effective_config_path = match effective_config_path {
        Some(path) => {
            std::fs::metadata(&path).with_context(|| {
                format!(
                    "Cannot load configuration file '{path}', given with --config or \
                     ZENTINEL_CONFIG"
                )
            })?;
            startup_log.info(format!("Loading configuration from: {path}"));
            Some(path)
        }
        None => {
            startup_log.info(
                "No configuration specified, using embedded default configuration".to_string(),
            );
            None
        }
    };

    // The subscriber can be built now that the configuration is known.
    let logging = resolve_logging_config(effective_config_path.as_deref(), &mut startup_log);
    init_logging(verbose, logging.timestamps);
    startup_log.emit();

    // Daemonize now, while this is the only thread (#573). Everything started
    // below -- the runtime, the signal thread, background tasks -- has to be
    // started in the daemon: a fork keeps only the thread that called it.
    // A configuration that does not load fails here, in the foreground.
    let daemon_plan =
        zentinel_proxy::daemon::DaemonPlan::prepare(effective_config_path.as_deref(), daemon)?;
    // Also in the foreground, before ACME initialization; see the function.
    check_tls_before_start(effective_config_path.as_deref())?;
    if let Some(ref plan) = daemon_plan {
        plan.daemonize()?;
        info!(
            from_cli = plan.from_cli,
            pid = std::process::id(),
            pid_file = %plan.pid_file.display(),
            "Running as a daemon"
        );
    }

    // Create signal manager for cross-thread communication
    let signal_manager = Arc::new(SignalManager::new());

    // The one record of "a shutdown was requested". The signal thread sets it,
    // Pingora's shutdown watcher and the drain read it.
    let shutdown_request = zentinel_proxy::shutdown::ShutdownRequest::new();

    // Create runtime for async initialization and signal handling
    let runtime = tokio::runtime::Runtime::new()?;

    // Create proxy with configuration
    let mut proxy =
        runtime.block_on(async { ZentinelProxy::new(effective_config_path.as_deref()).await })?;

    // Get config manager for reload operations
    let config_manager = proxy.config_manager.clone();

    // For the metrics recorded on the accept path and the periodic gauges
    let request_metrics = proxy.request_metrics();

    // The log writers SIGUSR1 reopens
    let log_manager = proxy.log_manager();

    // Get initial config for server setup
    let config = proxy.config_manager.current();

    // Start the standalone Prometheus metrics server if enabled.
    // `observability.metrics.address` is a dedicated listener, separate from the
    // data-plane listeners, so the scrape endpoint is never exposed to client
    // traffic by accident.
    {
        let metrics_cfg = config.observability.metrics.clone();
        if metrics_cfg.enabled {
            let cache_stats = Some(proxy.http_cache_stats());
            runtime.spawn(async move {
                zentinel_proxy::metrics_server::run_metrics_server(
                    metrics_cfg.address,
                    metrics_cfg.path,
                    cache_stats,
                )
                .await;
            });
        } else {
            info!("Metrics server disabled (observability.metrics.enabled = false)");
        }
    }

    // Setup signal handlers (runs in separate thread, needs config for shutdown timeout)
    setup_signal_handlers(
        signals,
        signal_manager.sender(),
        shutdown_request.clone(),
        config.server.graceful_shutdown_timeout_secs,
    );

    // Tracks the certificate resolver of every TLS listener, so SIGHUP can
    // refresh certificates from disk without restarting the process, and so
    // an ACME renewal can apply its new certificate to the listeners serving
    // it. It exists before ACME is initialized because the renewal schedulers
    // are created there, while the listeners' resolvers are only built (and
    // registered here) afterwards.
    //
    // It is the configuration manager's: a reload re-reads the listeners'
    // certificates and gives a bound listener its new ones through it. A
    // registry of its own here left the manager's empty, so a reload changed
    // no certificate (#968).
    let cert_reloader = config_manager.cert_reloader();

    // Initialize ACME if any listener has it configured
    let acme_state = runtime
        .block_on(async { initialize_acme(&config, &cert_reloader).await })
        .context("ACME initialization failed")?;

    // Wire ACME components into the proxy
    if let Some(ref state) = acme_state {
        proxy.acme_challenges = Some(Arc::clone(&state.challenge_manager));
        proxy.acme_clients = state
            .schedulers
            .iter()
            .map(|s| Arc::clone(s.client()))
            .collect();
    }

    // Initialize OpenTelemetry tracer if configured and enabled.
    //
    // The block's presence used to be the only switch, so `enabled #false` was
    // read by nothing and tracing started anyway. It is honoured here, and the
    // skip is logged: an operator who turned tracing off should be able to see
    // that it took effect.
    if let Some(ref tracing_config) = config.observability.tracing {
        if !tracing_config.enabled {
            info!("Distributed tracing disabled by configuration (tracing.enabled)");
        } else {
            match zentinel_proxy::otel::init_tracer(tracing_config) {
                Ok(()) => {
                    info!(
                        backend = ?tracing_config.backend,
                        sampling_rate = tracing_config.sampling_rate,
                        service_name = %tracing_config.service_name,
                        "OpenTelemetry tracing enabled"
                    );
                }
                Err(e) => {
                    warn!("Failed to initialize OpenTelemetry tracer: {}", e);
                    warn!("Distributed tracing will be disabled");
                }
            }
        }
    }

    // Configure Pingora ServerConf with our settings
    let worker_threads = if config.server.worker_threads > 0 {
        config.server.worker_threads
    } else {
        num_cpus::get() // Default to CPU count
    };

    // Create Pingora ServerConf with performance settings
    let mut pingora_conf = pingora::server::configuration::ServerConf::default();
    pingora_conf.threads = worker_threads;
    pingora_conf.work_stealing = true;
    pingora_conf.upstream_keepalive_pool_size = 256; // Increase from default 128

    // Wire server config → Pingora ServerConf
    zentinel_proxy::shutdown::configure_pingora_shutdown(
        &mut pingora_conf,
        config.server.graceful_shutdown_timeout_secs,
    );
    if let Some(ref pid_path) = config.server.pid_file {
        pingora_conf.pid_file = pid_path.to_string_lossy().to_string();
    }
    if let Some(ref user) = config.server.user {
        pingora_conf.user = Some(user.clone());
    }
    if let Some(ref group) = config.server.group {
        pingora_conf.group = Some(group.clone());
    }

    info!(
        worker_threads = worker_threads,
        upstream_pool_size = pingora_conf.upstream_keepalive_pool_size,
        graceful_shutdown_timeout_secs = config.server.graceful_shutdown_timeout_secs,
        pid_file = ?config.server.pid_file,
        user = ?config.server.user,
        group = ?config.server.group,
        "Configuring Pingora server"
    );

    // Change working directory if configured (before bootstrap)
    if let Some(ref work_dir) = config.server.working_directory {
        std::env::set_current_dir(work_dir).with_context(|| {
            format!(
                "Failed to change working directory to '{}'",
                work_dir.display()
            )
        })?;
        info!(path = %work_dir.display(), "Changed working directory");
    }

    // Pingora's `add_tcp`/`add_tls*` take a string and panic at bind time if it
    // is not a socket address (#520). Config validation already rejects such
    // listeners; this check keeps any config that reaches here by another path
    // from turning into a panic instead of an error.
    for listener in &config.listeners {
        if let Err(message) = zentinel_config::validation::check_listen_address(&listener.address) {
            anyhow::bail!("Listener '{}': {}", listener.id, message);
        }
    }

    // Create Pingora server with our configuration
    let pingora_opt = pingora_options(upgrade);
    let mut server = Server::new_with_opt_and_conf(Some(pingora_opt), pingora_conf);
    server.bootstrap();

    // Told when the listeners stop accepting on SIGTERM/SIGINT (see `run_signal_handler`)
    let shutdown_phases = server.watch_execution_phase();

    // Determine keepalive request limit from listeners (use the most restrictive)
    let keepalive_request_limit = config
        .listeners
        .iter()
        .filter_map(|l| l.keepalive_max_requests)
        .min();

    // Create proxy service with server options
    let mut server_options = pingora_core::apps::HttpServerOptions::default();
    server_options.keepalive_request_limit = keepalive_request_limit;
    // Pingora takes these per service, not per listener: the smallest non-zero
    // value across the listeners applies to all of them (0 = no limit).
    let smallest_secs = |value: fn(&zentinel_config::ListenerConfig) -> u64| {
        config
            .listeners
            .iter()
            .map(value)
            .filter(|secs| *secs > 0)
            .min()
            .map(std::time::Duration::from_secs)
    };
    let header_timeout = smallest_secs(|l| l.header_timeout_secs);
    server_options.h1_header_read_timeout = header_timeout;
    server_options.h2_handshake_timeout = header_timeout;
    server_options.h2_idle_timeout = smallest_secs(|l| l.h2_idle_timeout_secs);
    //
    // Built by hand rather than with `ProxyServiceBuilder`, which does the
    // same three steps, so the app can be wrapped: `ConnectionLimitedApp`
    // counts each connection for as long as the proxy is serving it, which is
    // how `max-total-connections` and `max-connections-per-client` are
    // enforced (see `connection_limit`). The limits are read from the current
    // config for every new connection, so a reload applies to the next one.
    let has_h2c_listener = config
        .listeners
        .iter()
        .any(|l| l.protocol == zentinel_config::ListenerProtocol::H2c);
    let h2c_parts = has_h2c_listener.then(|| (proxy.clone(), server_options.clone()));
    let mut http_proxy = pingora_proxy::HttpProxy::new(proxy, server.configuration.clone());
    http_proxy.server_options = Some(server_options);
    http_proxy.handle_init_modules();
    let limits_config = config_manager.clone();
    let connections = zentinel_common::limits::ConnectionLimiter::new();
    let handshakes = zentinel_proxy::connection_limit::HandshakeTracker::with_metrics(Arc::clone(
        &request_metrics,
    ));
    // The listeners with `proxy-protocol` set read the header before anything
    // else: TLS ones in Pingora's pre-TLS step (below), cleartext ones as the
    // connection app's first step.
    let proxy_protocol =
        zentinel_proxy::proxy_protocol::ProxyProtocolListeners::new(&config.listeners);
    for listener in &config.listeners {
        if listener.proxy_protocol != zentinel_config::ProxyProtocolMode::Off {
            info!(
                listener_id = %listener.id,
                address = %listener.address,
                mode = ?listener.proxy_protocol,
                "Listener reads a PROXY protocol header on each connection; its source \
                 address is the client"
            );
        }
    }
    let connection_app = zentinel_proxy::connection_limit::ConnectionLimitedApp::new(
        http_proxy,
        Arc::clone(&connections),
        move |peer, local| {
            zentinel_proxy::connection_limit::ConnectionLimits::for_connection(
                &limits_config.current(),
                peer,
                local,
            )
        },
    )
    .with_handshakes(Arc::clone(&handshakes))
    .with_client_ipv6_prefix(config.server.client_ipv6_prefix_length)
    .with_proxy_protocol(proxy_protocol.clone());
    // h2c listeners get a service of their own. Pingora's h2c switch is per
    // app, and once on it makes every cleartext connection of that app peek
    // for the HTTP/2 preface and fall back to HTTP/1.1 without it: plain
    // `http` listeners would start accepting HTTP/2, and h2c ones HTTP/1.1.
    // Apart, `http` listeners are unchanged and h2c ones refuse HTTP/1.1. The
    // sibling app counts connections against the same limits.
    // The preface is the start of the request: a shorter header timeout
    // applies to it as well.
    let h2c_preface_timeout =
        header_timeout.map_or(H2C_PREFACE_TIMEOUT, |t| t.min(H2C_PREFACE_TIMEOUT));
    let mut h2c_service = h2c_parts.map(|(proxy, mut options)| {
        options.h2c = true;
        let mut http_proxy = pingora_proxy::HttpProxy::new(proxy, server.configuration.clone());
        http_proxy.server_options = Some(options);
        http_proxy.handle_init_modules();
        pingora_core::services::listening::Service::new(
            "Zentinel Proxy (h2c)".to_string(),
            connection_app
                .sibling(http_proxy)
                .requiring_h2_preface(h2c_preface_timeout),
        )
    });
    // `zentinel_open_connections` and the process memory and CPU gauges
    runtime.spawn(zentinel_proxy::process_metrics::run(
        Arc::clone(&request_metrics),
        Arc::clone(&connections),
        zentinel_proxy::process_metrics::SAMPLE_INTERVAL,
    ));
    {
        let (connections, handshakes) = (Arc::clone(&connections), Arc::clone(&handshakes));
        shutdown_request.count_open_with(move || {
            (
                connections.total(),
                handshakes.in_progress(std::time::Duration::MAX),
            )
        });
    }
    for note in zentinel_proxy::connection_limit::per_client_limit_notes(&config) {
        info!("{}", note);
    }
    // Counts TLS handshakes in progress for the drain: Pingora calls this on
    // each accepted TLS connection before the handshake. With a listener
    // that has `proxy-protocol`, a connection is tracked from before its
    // header is read, then under the socket digest that names the client.
    let mut listeners = pingora_core::listeners::Listeners::new();
    let pre_tls: pingora_core::listeners::PreTlsCallback = match &proxy_protocol {
        Some(proxy_protocol) => zentinel_proxy::proxy_protocol::ReadProxyHeaderBeforeTls::new(
            Arc::clone(proxy_protocol),
            handshakes.clone(),
        ),
        None => handshakes.clone(),
    };
    listeners.set_pre_tls_callback(pre_tls);
    let mut proxy_service = pingora_core::services::listening::Service::with_listeners(
        "Zentinel Proxy".to_string(),
        listeners,
        connection_app,
    );

    // Build every TLS listener before registering any of them, so that a
    // listener that cannot be built stops startup before an earlier one has
    // started its background tasks. A listener that cannot be built stops
    // startup: skipping it would leave the process running without listening
    // on its port, which is what an operator would least expect from a unit
    // that reports `active (running)`.
    let mut tls_listeners = std::collections::HashMap::new();
    for listener in &config.listeners {
        if !serves_tls(listener.protocol) {
            continue;
        }
        match build_tls_listener(listener) {
            Ok(built) => {
                tls_listeners.insert(listener.id.as_str(), built);
            }
            Err(e) => {
                error!(
                    listener_id = %listener.id,
                    address = %listener.address,
                    error = %format!("{e:#}"),
                    "TLS listener could not be built; refusing to start"
                );
                return Err(e);
            }
        }
    }

    // Configure listening addresses from config
    for listener in &config.listeners {
        match listener.protocol {
            zentinel_config::ListenerProtocol::Http => {
                proxy_service.add_tcp(&listener.address);
                info!("HTTP listening on: {}", listener.address);
            }
            zentinel_config::ListenerProtocol::H2c => {
                // `has_h2c_listener` saw this listener, so the service exists.
                let service = h2c_service
                    .as_mut()
                    .expect("h2c service created for h2c listeners");
                service.add_tcp(&listener.address);
                info!(
                    listener_id = %listener.id,
                    "h2c (HTTP/2 cleartext, prior knowledge only) listening on: {}",
                    listener.address
                );
            }
            // `h2` is served by the HTTPS path: that listener already
            // advertises h2 through ALPN, so the two are the same socket setup.
            // They used to differ only in that `h2` fell through to a catch-all
            // and bound nothing at all (#377).
            zentinel_config::ListenerProtocol::Https | zentinel_config::ListenerProtocol::Http2 => {
                // The protocols of this arm are the ones `serves_tls` accepts,
                // and those are the listeners built above.
                debug_assert!(serves_tls(listener.protocol));
                let Some(built) = tls_listeners.remove(listener.id.as_str()) else {
                    anyhow::bail!("TLS listener '{}' was not built", listener.id);
                };
                let tls_config = built.tls_config;
                let sni_resolver = built.resolver;

                cert_reloader.register(&listener.id, sni_resolver.clone());

                // OCSP stapling (#590): fetch and refresh responses in
                // the background. The first handshakes may go out
                // unstapled until the first fetch lands; a responder
                // problem never blocks startup or a handshake.
                if tls_config.ocsp_stapling {
                    runtime.spawn(tls::run_ocsp_refresher(
                        sni_resolver.clone(),
                        tls::OCSP_REFRESH_TICK,
                    ));
                }

                // Folders configured to reload on their own get a
                // watcher or a timer. Without this the `reload-mode`
                // setting would parse and do nothing, which is the
                // failure mode this listener was just fixed for.
                spawn_cert_folder_reloaders(&runtime, &listener.id, tls_config, sni_resolver);

                proxy_service.add_tls_with_settings(&listener.address, None, built.settings);
                info!(
                    listener_id = %listener.id,
                    address = %listener.address,
                    cert_file = %built.cert_path.display(),
                    acme_enabled = tls_config.acme.is_some(),
                    sni_cert_count = tls_config.additional_certs.len(),
                    client_auth = tls_config.client_auth,
                    "HTTPS (h2+http/1.1) listening on: {}", listener.address
                );
            }
            // Config validation rejects h3 before startup, so this is
            // unreachable for a parsed config. Erroring rather than warning
            // means a Config built in code cannot silently produce a listener
            // that binds nothing — which is what the old catch-all did.
            zentinel_config::ListenerProtocol::Http3 => {
                error!(
                    listener_id = %listener.id,
                    address = %listener.address,
                    "HTTP/3 is not implemented; refusing to start rather than \
                     binding nothing. Use protocol \"https\" (which negotiates \
                     HTTP/2 via ALPN) until QUIC support lands."
                );
                return Err(anyhow::anyhow!(
                    "Listener '{}' requests HTTP/3, which is not implemented",
                    listener.id
                ));
            }
        }
    }

    // Add proxy service to server
    server.add_service(proxy_service);
    if let Some(service) = h2c_service {
        server.add_service(service);
    }

    // Enable auto-reload file watching if configured
    let auto_reload_enabled = config.server.auto_reload;
    let has_config_file = effective_config_path.is_some();

    if auto_reload_enabled && has_config_file {
        let config_manager_watch = config_manager.clone();
        runtime.spawn(async move {
            if let Err(e) = config_manager_watch.start_watching().await {
                error!("Failed to start config file watcher: {}", e);
                error!("Auto-reload disabled, use SIGHUP for manual reload");
            }
        });
    } else if auto_reload_enabled && !has_config_file {
        warn!("auto-reload enabled but no config file specified (using embedded config)");
        warn!("Auto-reload requires a config file path");
    }

    // Spawn ACME renewal schedulers as background tasks
    if let Some(state) = acme_state {
        let scheduler_count = state.schedulers.len();
        for scheduler in state.schedulers {
            runtime.spawn(async move {
                scheduler.run().await;
            });
        }
        info!(
            count = scheduler_count,
            "ACME certificate renewal schedulers started"
        );
    }

    // Spawn signal handler task in the runtime
    let shutdown_timeout =
        std::time::Duration::from_secs(config.server.graceful_shutdown_timeout_secs);
    let signal_manager_clone = signal_manager.clone();
    let cert_reloader_clone = cert_reloader.clone();
    runtime.spawn(async move {
        run_signal_handler(
            signal_manager_clone,
            config_manager,
            cert_reloader_clone,
            connections,
            handshakes,
            shutdown_phases,
            shutdown_timeout,
            log_manager,
        )
        .await;
    });

    info!("Zentinel proxy started successfully");
    info!("Configuration hot reload enabled (SIGHUP)");
    info!("Log files are reopened on SIGUSR1");
    if auto_reload_enabled && has_config_file {
        info!("Auto-reload enabled (watching config file)");
    }
    info!("Graceful shutdown enabled (SIGTERM/SIGINT)");

    // A daemon switches to `system { user group }` here, where Pingora did it
    // when it daemonized: after the configuration, keys and logs are read,
    // before the listeners are bound.
    if let Some(ref plan) = daemon_plan {
        plan.drop_privileges()?;
    }

    // Run server forever. `run` returns once Pingora has shut the services
    // down, which `run_signal_handler` normally gets to first.
    //
    // From here a shutdown request goes through Pingora (the listeners stop,
    // then `run_signal_handler` drains); before it the signal thread has
    // already ended the process. A request that lands in between is held by
    // `shutdown_request`, and Pingora's watcher sees it as soon as it starts.
    shutdown_request.mark_serving();
    server.run(pingora::server::RunArgs {
        shutdown_signal: Box::new(zentinel_proxy::shutdown::ZentinelShutdownSignals {
            request: shutdown_request,
        }),
    });
    std::process::exit(0);
}

/// Setup OS signal handlers
///
/// Adds SIGTERM and SIGINT to `signals` (registered for SIGHUP, SIGUSR1 and
/// SIGUSR2 at the start of `run_server`) and forwards them to the async
/// runtime via the signal manager. What each one does:
///
/// - SIGTERM, SIGINT: graceful shutdown (see `zentinel_proxy::shutdown`); a
///   second one while draining ends the process at once.
/// - SIGHUP: reload the configuration.
/// - SIGUSR1: reopen the access, error and audit log files, for logrotate's
///   `postrotate`.
/// - SIGUSR2: ignored. It is registered only so that it does not terminate the
///   process, which is its default disposition.
///
/// A SIGHUP or SIGUSR1 that arrived during startup is delivered now.
fn setup_signal_handlers(
    mut signals: signal_hook::iterator::Signals,
    signal_tx: std::sync::mpsc::Sender<SignalType>,
    shutdown_request: Arc<zentinel_proxy::shutdown::ShutdownRequest>,
    graceful_shutdown_timeout_secs: u64,
) {
    use signal_hook::consts::signal::*;
    use std::thread;
    use zentinel_proxy::shutdown::Requested;

    for sig in [SIGTERM, SIGINT] {
        signals
            .add_signal(sig)
            .expect("Failed to register signal handlers");
    }

    thread::spawn(move || {
        for sig in signals.forever() {
            let signal_type = match sig {
                SIGTERM | SIGINT => {
                    let name = if sig == SIGTERM { "SIGTERM" } else { "SIGINT" };
                    match shutdown_request.request() {
                        Requested::Drain => {
                            info!(
                                "Received shutdown signal ({}), initiating graceful shutdown",
                                name
                            );
                            if !shutdown_request.is_serving() {
                                // Still starting: no listener is bound, so
                                // there is nothing to drain and nothing to
                                // wait for.
                                info!("Shutdown requested during startup, exiting");
                                std::process::exit(0);
                            }
                            spawn_shutdown_watchdog(graceful_shutdown_timeout_secs);
                            SignalType::Shutdown
                        }
                        Requested::Force => {
                            let (open_connections, handshakes_in_progress) =
                                shutdown_request.open();
                            warn!(
                                open_connections,
                                handshakes_in_progress,
                                "Received {} while draining, exiting at once",
                                name
                            );
                            std::process::exit(1);
                        }
                    }
                }
                SIGHUP => {
                    info!("Received SIGHUP, triggering configuration reload");
                    SignalType::Reload
                }
                SIGUSR1 => {
                    info!("Received SIGUSR1, reopening log files");
                    SignalType::ReopenLogs
                }
                SIGUSR2 => {
                    // Registered so that it does not terminate the process (the
                    // default disposition); Zentinel has nothing to do on it.
                    info!("Received SIGUSR2, ignoring it");
                    continue;
                }
                _ => continue,
            };

            if signal_tx.send(signal_type).is_err() {
                // Channel closed, runtime is shutting down
                break;
            }
        }
    });
}

/// Force the process out if the graceful shutdown has not finished in the
/// configured timeout plus a small buffer. Its own thread, so the signal
/// thread keeps listening for a second signal.
fn spawn_shutdown_watchdog(graceful_shutdown_timeout_secs: u64) {
    std::thread::spawn(move || {
        let force_exit_secs = graceful_shutdown_timeout_secs
            .saturating_add(zentinel_proxy::shutdown::FORCE_EXIT_MARGIN_SECS);
        std::thread::sleep(std::time::Duration::from_secs(force_exit_secs));
        error!(
            timeout_secs = force_exit_secs,
            "Graceful shutdown timeout exceeded, forcing exit"
        );
        std::process::exit(1);
    });
}

/// Start a reload task for each certificate folder that asks for one.
///
/// `off` folders are left alone: they still rescan on SIGHUP, because the
/// resolver rebuilds from configuration and the scan is part of that.
fn spawn_cert_folder_reloaders(
    runtime: &tokio::runtime::Runtime,
    listener_id: &str,
    tls_config: &zentinel_config::TlsConfig,
    resolver: Arc<HotReloadableSniResolver>,
) {
    use zentinel_config::CertFolderReloadMode;

    for folder in &tls_config.cert_folders {
        match folder.reload_mode {
            CertFolderReloadMode::Off => continue,
            CertFolderReloadMode::Interval => {
                info!(
                    listener_id = %listener_id,
                    cert_folder = %folder.cert_folder.display(),
                    interval_secs = folder.reload_interval.as_secs(),
                    "Certificate folder will be rescanned on a timer"
                );
                let resolver = resolver.clone();
                let listener_id = listener_id.to_string();
                let path = folder.cert_folder.clone();
                let interval = folder.reload_interval;
                runtime.spawn(async move {
                    let mut ticker = tokio::time::interval(interval);
                    // The first tick fires immediately; the folder was just
                    // scanned, so skip it.
                    ticker.tick().await;
                    loop {
                        ticker.tick().await;
                        reload_folder(&resolver, &listener_id, &path, "interval");
                    }
                });
            }
            CertFolderReloadMode::Watch => {
                info!(
                    listener_id = %listener_id,
                    cert_folder = %folder.cert_folder.display(),
                    "Certificate folder will be rescanned when it changes"
                );
                let resolver = resolver.clone();
                let listener_id = listener_id.to_string();
                let path = folder.cert_folder.clone();
                let interval = folder.reload_interval;
                runtime.spawn(async move {
                    watch_cert_folder(resolver, listener_id, path, interval).await;
                });
            }
        }
    }
}

/// Rescan one listener's certificates, logging the outcome.
fn reload_folder(
    resolver: &HotReloadableSniResolver,
    listener_id: &str,
    path: &std::path::Path,
    trigger: &str,
) {
    match resolver.reload() {
        Ok(()) => {
            debug!(
                listener_id = %listener_id,
                cert_folder = %path.display(),
                trigger = trigger,
                "Certificates reloaded"
            );
        }
        Err(e) => {
            // The previous certificates stay in use. Reporting matters more
            // than retrying: a folder that has gone bad will keep failing, and
            // silence would look identical to a folder that never changes.
            error!(
                listener_id = %listener_id,
                cert_folder = %path.display(),
                trigger = trigger,
                error = %e,
                "Certificate reload failed; continuing with the previous certificates"
            );
        }
    }
}

/// Watch a folder and rescan when it changes, falling back to a timer.
///
/// Filesystem watching is not available everywhere, and a network filesystem
/// may report nothing at all. Rather than leave the operator with a folder
/// that silently never reloads, a failed watcher degrades to the configured
/// interval and says so.
async fn watch_cert_folder(
    resolver: Arc<HotReloadableSniResolver>,
    listener_id: String,
    path: std::path::PathBuf,
    fallback_interval: std::time::Duration,
) {
    use notify::{RecursiveMode, Watcher};

    let (tx, mut rx) = tokio::sync::mpsc::channel::<()>(1);
    let watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
        if res.is_ok() {
            // A full rescan follows, so one signal is enough however many
            // events arrived; a full channel already means one is pending.
            let _ = tx.try_send(());
        }
    });

    let mut watcher = match watcher {
        Ok(w) => w,
        Err(e) => {
            warn!(
                listener_id = %listener_id,
                cert_folder = %path.display(),
                error = %e,
                interval_secs = fallback_interval.as_secs(),
                "Could not create a filesystem watcher; falling back to interval rescans"
            );
            return interval_fallback(resolver, listener_id, path, fallback_interval).await;
        }
    };

    if let Err(e) = watcher.watch(&path, RecursiveMode::NonRecursive) {
        warn!(
            listener_id = %listener_id,
            cert_folder = %path.display(),
            error = %e,
            interval_secs = fallback_interval.as_secs(),
            "Could not watch the certificate folder; falling back to interval rescans"
        );
        return interval_fallback(resolver, listener_id, path, fallback_interval).await;
    }

    // Certificates are often written as several files in quick succession —
    // a key then a certificate. Waiting briefly after the first event avoids
    // rescanning midway through and reading a pair that is not yet complete.
    const SETTLE: std::time::Duration = std::time::Duration::from_millis(500);

    while rx.recv().await.is_some() {
        tokio::time::sleep(SETTLE).await;
        while rx.try_recv().is_ok() {}
        reload_folder(&resolver, &listener_id, &path, "watch");
    }

    // The watcher is dropped when this task ends; keep it alive until then.
    drop(watcher);
}

/// Timer-driven rescans, used directly and as the watch fallback.
async fn interval_fallback(
    resolver: Arc<HotReloadableSniResolver>,
    listener_id: String,
    path: std::path::PathBuf,
    interval: std::time::Duration,
) {
    let mut ticker = tokio::time::interval(interval);
    ticker.tick().await;
    loop {
        ticker.tick().await;
        reload_folder(&resolver, &listener_id, &path, "interval-fallback");
    }
}

/// Async signal handler task
///
/// Receives signals from the signal manager and performs the appropriate action.
#[allow(clippy::too_many_arguments)]
async fn run_signal_handler(
    signal_manager: Arc<SignalManager>,
    config_manager: Arc<zentinel_proxy::ConfigManager>,
    cert_reloader: Arc<CertificateReloader>,
    connections: Arc<zentinel_common::limits::ConnectionLimiter>,
    handshakes: Arc<zentinel_proxy::connection_limit::HandshakeTracker>,
    mut shutdown_phases: tokio::sync::broadcast::Receiver<pingora::server::ExecutionPhase>,
    shutdown_timeout: std::time::Duration,
    log_manager: zentinel_proxy::SharedLogManager,
) {
    loop {
        // Use spawn_blocking to wait for signals without blocking the async runtime
        let signal_manager_clone = signal_manager.clone();
        let signal =
            tokio::task::spawn_blocking(move || signal_manager_clone.recv_blocking()).await;

        match signal {
            Ok(Some(SignalType::Reload)) => {
                info!("Processing configuration reload request");
                match config_manager.reload(ReloadTrigger::Signal).await {
                    Ok(()) => {
                        info!("Configuration reloaded successfully");
                    }
                    Err(e) => {
                        error!("Configuration reload failed: {}", e);
                        error!("Continuing with previous configuration");
                    }
                }

                // Certificates are reloaded independently of the configuration:
                // a renewed certificate changes the file on disk without
                // changing a byte of config, so a config reload alone would
                // never pick it up. A listener whose reload fails keeps serving
                // its previous certificate.
                let (reloaded, failures) = cert_reloader.reload_all();
                for (listener_id, e) in &failures {
                    error!(
                        listener_id = %listener_id,
                        error = %e,
                        "TLS certificate reload failed, keeping previous certificates"
                    );
                }
                if reloaded > 0 || !failures.is_empty() {
                    info!(
                        reloaded = reloaded,
                        failed = failures.len(),
                        "TLS certificates reloaded"
                    );
                }
            }
            Ok(Some(SignalType::ReopenLogs)) => {
                let reopened = log_manager.reopen();
                info!(reopened = reopened, "Log files reopened");
            }
            Ok(Some(SignalType::Shutdown)) => {
                info!("Processing graceful shutdown request");
                // Pingora has been told too (its watcher waits on the same shutdown request):
                // the listeners stop accepting and open connections close after
                // their current request. Exiting here, rather than in the signal
                // thread, is what lets those requests finish.
                info!(
                    timeout_secs = shutdown_timeout.as_secs(),
                    "Shutdown initiated, draining connections..."
                );
                match zentinel_proxy::shutdown::drain(
                    &connections,
                    &handshakes,
                    &mut shutdown_phases,
                    shutdown_timeout,
                )
                .await
                {
                    zentinel_proxy::shutdown::Drained::Complete(took) => {
                        info!(
                            elapsed_ms = took.as_millis() as u64,
                            "All connections drained, exiting"
                        );
                    }
                    zentinel_proxy::shutdown::Drained::TimedOut { open } => {
                        warn!(
                            open_connections = open,
                            timeout_secs = shutdown_timeout.as_secs(),
                            "Graceful shutdown timeout reached, closing remaining connections"
                        );
                    }
                    zentinel_proxy::shutdown::Drained::ListenersNotStopped { open } => {
                        warn!(
                            open_connections = open,
                            timeout_secs = shutdown_timeout.as_secs(),
                            "Graceful shutdown timeout reached before the listeners were \
                             confirmed stopped, exiting"
                        );
                    }
                }
                // `exit` does not run destructors, so the access, error and
                // audit lines still held in the writers' buffers (up to
                // `buffer-size` bytes each) would be lost. This is the
                // graceful path only: a second signal and the watchdog end
                // the process at once, without waiting on a log lock.
                log_manager.flush();
                // Shutdown OpenTelemetry tracer to flush pending spans
                zentinel_proxy::otel::shutdown_tracer();
                std::process::exit(0);
            }
            Ok(None) => {
                // Channel closed
                info!("Signal channel closed, stopping signal handler");
                break;
            }
            Err(e) => {
                error!("Signal handler task panicked: {}", e);
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `zentinel test` reports what `lint` reports as ignored (#523).
    #[test]
    fn ignored_settings_reads_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("typo.kdl");
        std::fs::write(
            &path,
            "listeners { listener \"l\" { adress \"127.0.0.1:1\"; } }\n",
        )
        .unwrap();
        let ignored = ignored_settings(path.to_str());
        assert_eq!(ignored.len(), 1, "{ignored:?}");
        assert!(ignored[0].contains("'adress'") && ignored[0].contains("is being ignored"));

        assert!(ignored_settings(None).is_empty());
    }

    #[test]
    fn tls_is_served_by_https_and_h2_listeners_only() {
        use zentinel_config::ListenerProtocol;

        assert!(serves_tls(ListenerProtocol::Https));
        assert!(serves_tls(ListenerProtocol::Http2));
        assert!(!serves_tls(ListenerProtocol::Http));
        assert!(!serves_tls(ListenerProtocol::H2c));
        // Rejected by validation and by startup: no TLS listener is built.
        assert!(!serves_tls(ListenerProtocol::Http3));
    }

    /// What a listener's `tls` block names besides its `acme` block.
    #[derive(Clone, Copy, Debug)]
    enum CertFiles {
        /// No `cert-file` and `key-file`: ACME issues the default certificate.
        None,
        /// A `cert-file` and `key-file`: they are the default certificate.
        Named,
    }

    fn listener_with_acme(
        protocol: zentinel_config::ListenerProtocol,
        cert_files: CertFiles,
    ) -> zentinel_config::ListenerConfig {
        let kdl = format!(
            r#"
            system {{
                worker-threads 1
            }}
            listeners {{
                listener "edge" {{
                    address "127.0.0.1:8443"
                    protocol "{}"
                    tls {{
                        {}
                        acme {{
                            email "admin@example.com"
                            domains "a.example"
                            storage "/var/lib/zentinel/acme"
                        }}
                    }}
                }}
            }}
            "#,
            match protocol {
                zentinel_config::ListenerProtocol::Https => "https",
                zentinel_config::ListenerProtocol::Http2 => "h2",
                other => panic!("no TLS listener for {other:?}"),
            },
            match cert_files {
                CertFiles::Named => {
                    "cert-file \"/etc/zentinel/a.crt\"\nkey-file \"/etc/zentinel/a.key\""
                }
                CertFiles::None => "",
            },
        );
        let config = Config::from_kdl(&kdl).unwrap();
        config.listeners.into_iter().next().unwrap()
    }

    #[test]
    fn acme_issues_the_default_certificate_of_https_and_h2_listeners() {
        use zentinel_config::ListenerProtocol;

        for protocol in [ListenerProtocol::Https, ListenerProtocol::Http2] {
            assert!(
                default_cert_issued_by_acme(&listener_with_acme(protocol, CertFiles::None)),
                "{protocol:?}"
            );
            // A certificate named in the `tls` block is the default one.
            assert!(
                !default_cert_issued_by_acme(&listener_with_acme(protocol, CertFiles::Named)),
                "{protocol:?} with cert-file and key-file"
            );
        }
    }
}
