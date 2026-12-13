use std::{net::IpAddr, time::Duration};

use anyhow::{Context, Result};
use keymeld_core::managed_socket::config::{RetryConfig, TimeoutConfig, MIN_MESSAGE_SIZE_BYTES};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum Environment {
    #[default]
    Development,
    Production,
}

impl Environment {
    pub fn from_env() -> Self {
        match std::env::var("KEYMELD_ENVIRONMENT")
            .unwrap_or_default()
            .to_lowercase()
            .as_str()
        {
            "production" | "prod" => Environment::Production,
            _ => Environment::Development,
        }
    }

    pub fn is_production(&self) -> bool {
        matches!(self, Environment::Production)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub environment: Environment,
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    pub kms: KmsConfig,
    pub enclaves: EnclaveConfig,
    pub coordinator: CoordinatorConfig,
    pub logging: LoggingConfig,
    pub security: SecurityConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub development: Option<DevelopmentConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub enable_cors: bool,
    /// Exact browser origins permitted by CORS. An empty list permits no cross-origin access.
    #[serde(default)]
    pub cors_allowed_origins: Vec<String>,
    pub enable_compression: bool,
    #[serde(default)]
    pub rate_limit: RateLimitConfig,
    /// File containing a 32-byte hex bearer credential. Without it the admin UI is disabled.
    #[serde(default)]
    pub operator_token_file: Option<String>,
}

/// Process-local admission limits for API mutations and enclave attestation requests.
/// Client IPs are network identities, not authenticated users or account quotas.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RateLimitConfig {
    pub per_ip_burst: u32,
    pub per_ip_requests_per_second: u32,
    pub global_burst: u32,
    pub global_requests_per_second: u32,
    pub max_tracked_ips: usize,
    /// Only these direct peers may supply the configured client IP header.
    pub trusted_proxy_ips: Vec<IpAddr>,
    /// A proxy must overwrite this header with one IP address, never append a chain.
    pub client_ip_header: Option<String>,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            per_ip_burst: 512,
            per_ip_requests_per_second: 30,
            global_burst: 2048,
            global_requests_per_second: 120,
            max_tracked_ips: 8192,
            trusted_proxy_ips: Vec::new(),
            client_ip_header: None,
        }
    }
}

impl RateLimitConfig {
    pub fn validate(&self) -> Result<()> {
        if self.per_ip_burst == 0
            || self.per_ip_requests_per_second == 0
            || self.global_burst == 0
            || self.global_requests_per_second == 0
            || self.max_tracked_ips == 0
        {
            anyhow::bail!("Rate limit bursts, refill rates, and max_tracked_ips must be positive");
        }
        if self.trusted_proxy_ips.is_empty() != self.client_ip_header.is_none() {
            anyhow::bail!(
                "Configure both rate_limit.trusted_proxy_ips and client_ip_header, or neither"
            );
        }
        if let Some(header) = &self.client_ip_header {
            axum::http::HeaderName::from_bytes(header.as_bytes())
                .context("Invalid rate_limit.client_ip_header")?;
        }
        Ok(())
    }
}

impl ServerConfig {
    pub(crate) fn cors_origins(&self) -> Result<Vec<axum::http::HeaderValue>> {
        self.cors_allowed_origins
            .iter()
            .map(|origin| {
                let uri: axum::http::Uri = origin.parse().context("Invalid CORS origin")?;
                if !matches!(uri.scheme_str(), Some("https" | "http"))
                    || uri.authority().is_none()
                    || uri.host().is_none_or(|host| host.is_empty() || host.contains('*'))
                    || uri.authority().is_some_and(|authority| authority.as_str().contains('@'))
                    || uri.path_and_query().is_some_and(|path| path.as_str() != "/")
                    || origin.ends_with('/')
                    || origin.contains('#')
                {
                    anyhow::bail!("CORS origins must be exact http(s) origins without paths, credentials, or wildcards");
                }
                origin.parse().context("Invalid CORS origin header")
            })
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatabaseConfig {
    pub path: String,
    /// Read-only pool size; mutations use one separately owned connection.
    pub max_connections: u32,
    /// Timeout bound for queued writes and waiting-write retries.
    pub connection_timeout_secs: u64,
    /// Retained for configuration backwards compatibility; `sole-writer` manages
    /// read-only pool connection lifetimes directly.
    pub idle_timeout_secs: Option<u64>,
    /// Retained for configuration backwards compatibility; `sole-writer` always
    /// opens SQLite in WAL mode.
    pub enable_wal_mode: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct KmsConfig {
    pub enabled: bool,
    pub endpoint_url: Option<String>,
    pub key_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayLimits {
    /// Default maximum number of signing sessions per keygen session
    pub default_max_signing_sessions: u32,
    /// Maximum request body size in bytes
    pub max_request_size_bytes: usize,
    /// Request timeout in seconds
    pub request_timeout_secs: u64,
}

impl Default for GatewayLimits {
    fn default() -> Self {
        Self {
            default_max_signing_sessions: 100,
            max_request_size_bytes: 1024 * 1024, // 1MB
            request_timeout_secs: 120,           // 2 minutes for crypto operations
        }
    }
}

impl GatewayLimits {
    pub fn request_timeout(&self) -> Duration {
        Duration::from_secs(self.request_timeout_secs)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.default_max_signing_sessions == 0 {
            return Err("Default max signing sessions must be greater than 0".to_string());
        }
        if self.max_request_size_bytes == 0 {
            return Err("Max request size must be greater than 0".to_string());
        }
        if self.request_timeout_secs == 0 {
            return Err("Request timeout must be greater than 0".to_string());
        }
        Ok(())
    }
}

impl KmsConfig {
    pub fn is_local_kms(&self) -> bool {
        self.endpoint_url
            .as_ref()
            .map(|url| url.contains("localhost") || url.contains("127.0.0.1"))
            .unwrap_or(false)
    }

    pub fn validate(&self) -> Result<()> {
        if self.enabled && self.key_id.is_empty() {
            anyhow::bail!("KMS key_id is required when KMS is enabled");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnclaveConfig {
    pub enclaves: Vec<EnclaveInfo>,
    pub vsock_timeout_secs: Option<u64>,
    pub nonce_generation_timeout_secs: Option<u64>,
    pub session_init_timeout_secs: Option<u64>,
    pub signing_timeout_secs: Option<u64>,
    pub network_write_timeout_secs: Option<u64>,
    pub network_read_timeout_secs: Option<u64>,
    pub pool_acquire_timeout_secs: Option<u64>,
    pub max_message_size_bytes: Option<usize>,
    pub max_retry_attempts: Option<u32>,
    pub initial_retry_delay_ms: Option<u64>,
    pub max_retry_delay_ms: Option<u64>,
    pub retry_backoff_multiplier: Option<f64>,
    pub connection_retry_delay_ms: Option<u64>,
    pub max_channel_size: Option<usize>,
    /// Maximum concurrent requests per VSock connection before creating a new one.
    /// See config/development.yaml for detailed tuning guidance.
    pub connection_load_threshold: Option<u32>,
}

impl From<&EnclaveConfig> for TimeoutConfig {
    fn from(config: &EnclaveConfig) -> Self {
        let defaults = TimeoutConfig::default();
        TimeoutConfig {
            vsock_timeout_secs: config
                .vsock_timeout_secs
                .unwrap_or(defaults.vsock_timeout_secs),
            nonce_generation_timeout_secs: config
                .nonce_generation_timeout_secs
                .unwrap_or(defaults.nonce_generation_timeout_secs),
            session_init_timeout_secs: config
                .session_init_timeout_secs
                .unwrap_or(defaults.session_init_timeout_secs),
            signing_timeout_secs: config
                .signing_timeout_secs
                .unwrap_or(defaults.signing_timeout_secs),
            network_write_timeout_secs: config
                .network_write_timeout_secs
                .unwrap_or(defaults.network_write_timeout_secs),
            network_read_timeout_secs: config
                .network_read_timeout_secs
                .unwrap_or(defaults.network_read_timeout_secs),
            pool_acquire_timeout_secs: config
                .pool_acquire_timeout_secs
                .unwrap_or(defaults.pool_acquire_timeout_secs),
            connection_retry_delay_ms: config
                .connection_retry_delay_ms
                .unwrap_or(defaults.connection_retry_delay_ms),
            // Enclaves frame at the default size; a smaller relay limit would drop full
            // confidential envelopes and the batches that need them.
            max_message_size_bytes: config
                .max_message_size_bytes
                .unwrap_or(defaults.max_message_size_bytes)
                .max(MIN_MESSAGE_SIZE_BYTES),
            max_channel_size: config.max_channel_size.unwrap_or(defaults.max_channel_size),
            connection_load_threshold: config
                .connection_load_threshold
                .unwrap_or(defaults.connection_load_threshold),
        }
    }
}

impl From<&EnclaveConfig> for RetryConfig {
    fn from(config: &EnclaveConfig) -> Self {
        let defaults = RetryConfig::default();
        RetryConfig {
            max_attempts: config.max_retry_attempts.unwrap_or(defaults.max_attempts),
            initial_delay_ms: config
                .initial_retry_delay_ms
                .unwrap_or(defaults.initial_delay_ms),
            max_delay_ms: config.max_retry_delay_ms.unwrap_or(defaults.max_delay_ms),
            backoff_multiplier: config
                .retry_backoff_multiplier
                .unwrap_or(defaults.backoff_multiplier),
        }
    }
}

/// Transport mode for enclave connections
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "lowercase")]
pub enum TransportMode {
    /// Direct vsock connection (AWS Nitro Enclaves)
    #[default]
    Vsock,
    /// TCP connection via vsock-proxy/socat bridge (K8s simulation)
    Tcp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnclaveInfo {
    pub id: u32,
    /// CID for vsock mode (ignored in TCP mode)
    pub cid: u32,
    /// Port for both vsock and TCP modes
    pub port: u32,
    /// Transport mode (vsock or tcp), defaults to vsock
    #[serde(default)]
    pub transport: TransportMode,
    /// TCP host for TCP mode (e.g., K8s service name like "keymeld-enclave-0")
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_host: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoordinatorConfig {
    pub processing_interval_ms: Option<u64>,
    pub cleanup_interval_secs: Option<u64>,
    pub batch_size: Option<u32>,
    pub max_retries: Option<u32>,
    pub processing_timeout_mins: Option<u64>,
    pub delete_sessions_older_than_secs: Option<u64>,
    pub metric_record_interval_secs: Option<u64>,
    // New fields for improved monitoring and processing
    pub max_concurrent_sessions: Option<u32>,
    pub db_operation_timeout_secs: Option<u64>,
    pub health_check_interval_secs: Option<u64>,
    pub circuit_breaker_failure_threshold: Option<u32>,
    pub circuit_breaker_reset_timeout_secs: Option<u64>,
    pub individual_session_timeout_secs: Option<u64>,
    pub stuck_session_detection_threshold_secs: Option<u64>,
}

impl Default for CoordinatorConfig {
    fn default() -> Self {
        Self {
            processing_interval_ms: Some(100), // Fast processing with proper message size limits
            cleanup_interval_secs: Some(300),
            batch_size: Some(20), // Moderate batches - message size was the real issue
            max_retries: Some(3),
            processing_timeout_mins: Some(5),
            // 86400 = 24 * 60 * 60; 24 hours
            delete_sessions_older_than_secs: Some(86400),
            metric_record_interval_secs: Some(30),
            // New defaults for improved monitoring and processing
            max_concurrent_sessions: Some(20),
            db_operation_timeout_secs: Some(15),
            health_check_interval_secs: Some(10),
            circuit_breaker_failure_threshold: Some(10),
            circuit_breaker_reset_timeout_secs: Some(60),
            individual_session_timeout_secs: Some(60),
            stuck_session_detection_threshold_secs: Some(300),
        }
    }
}

pub use keymeld_core::logging::LoggingConfig;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    /// Must match the enclave channel credential's actual attestation verification mode.
    pub enable_attestation: bool,
    pub strict_validation: bool,
    pub allow_insecure_connections: bool,
    pub require_tls: bool,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            enable_attestation: true,
            strict_validation: true,
            allow_insecure_connections: false,
            require_tls: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DevelopmentConfig {
    pub enable_test_endpoints: bool,
    pub disable_enclave_verification: bool,
    pub extended_logging: bool,
}

impl Config {
    pub fn escrow_capabilities(
        &self,
    ) -> Result<keymeld_core::escrow_capabilities::EscrowCapabilities> {
        Ok(
            keymeld_core::escrow_capabilities::EscrowCapabilities::for_service(cfg!(
                feature = "escrow"
            )),
        )
    }

    pub async fn load(config_path: &str) -> Result<Self> {
        let config_str = tokio::fs::read_to_string(config_path)
            .await
            .with_context(|| format!("Failed to read config file: {config_path}"))?;

        let config = if config_path.ends_with(".toml") {
            toml::from_str(&config_str)
                .with_context(|| format!("Failed to parse TOML config: {config_path}"))?
        } else if config_path.ends_with(".yaml") || config_path.ends_with(".yml") {
            serde_yaml::from_str(&config_str)
                .with_context(|| format!("Failed to parse YAML config: {config_path}"))?
        } else if config_path.ends_with(".json") {
            serde_json::from_str(&config_str)
                .with_context(|| format!("Failed to parse JSON config: {config_path}"))?
        } else {
            toml::from_str(&config_str)
                .with_context(|| format!("Failed to parse config as TOML: {config_path}"))?
        };

        Ok(config)
    }

    pub async fn load_with_env_override(config_path: Option<&str>) -> Result<Self> {
        let environment = Environment::from_env();

        let mut config = match config_path {
            Some(path) => Self::load(path).await?,
            None => match Self::find_environment_config(environment).await {
                Ok(config) => config,
                Err(_) => Self::default_for_environment(environment),
            },
        };

        config.environment = environment;
        config.override_from_env();
        config.validate()?;

        Ok(config)
    }

    async fn find_environment_config(environment: Environment) -> Result<Self> {
        let env_name = match environment {
            Environment::Development => "development",
            Environment::Production => "production",
        };

        let possible_paths = vec![
            format!("config/{}.yaml", env_name),
            format!("config/{}.yml", env_name),
            format!("config/keymeld-{}.yaml", env_name),
            format!("config/keymeld-{}.yml", env_name),
            format!("./{}.yaml", env_name),
            format!("./{}.yml", env_name),
            format!("./config.{}.yaml", env_name),
            format!("./config.{}.yml", env_name),
        ];

        for path in possible_paths {
            if tokio::fs::metadata(&path).await.is_ok() {
                return Self::load(&path)
                    .await
                    .with_context(|| format!("Found config file {path} but failed to load it"));
            }
        }

        anyhow::bail!("No environment-specific config file found for environment: {environment:?}")
    }

    pub fn default_for_environment(env: Environment) -> Self {
        let mut config = Self {
            environment: env,
            ..Default::default()
        };

        match env {
            Environment::Development => {
                config.security.enable_attestation = false;
                config.security.strict_validation = false;
                config.security.allow_insecure_connections = true;
                config.security.require_tls = false;
                config.development = Some(DevelopmentConfig {
                    enable_test_endpoints: true,
                    disable_enclave_verification: true,
                    extended_logging: true,
                });
                config.database.path = "./data/keymeld-dev.db".to_string();
                config.server.port = 8090;
            }
            Environment::Production => {
                config.security.enable_attestation = true;
                config.security.strict_validation = true;
                config.security.allow_insecure_connections = false;
                config.security.require_tls = true;
                config.development = None;

                config.database.path = "/var/lib/keymeld/keymeld.db".to_string();
                config.server.host = "0.0.0.0".to_string();
                config.server.port = 443;
                config.server.enable_cors = false;
                config.database.max_connections = 50;
            }
        }

        config
    }

    pub fn override_from_env(&mut self) {
        if let Ok(host) = std::env::var("KEYMELD_HOST") {
            self.server.host = host;
        }
        if let Ok(port) = std::env::var("KEYMELD_PORT") {
            if let Ok(port) = port.parse() {
                self.server.port = port;
            }
        }
        if let Ok(cors) = std::env::var("KEYMELD_ENABLE_CORS") {
            self.server.enable_cors = cors.parse().unwrap_or(true);
        }
        if let Ok(origins) = std::env::var("KEYMELD_CORS_ALLOWED_ORIGINS") {
            self.server.cors_allowed_origins = origins
                .split(',')
                .map(str::trim)
                .filter(|origin| !origin.is_empty())
                .map(str::to_owned)
                .collect();
        }
        if let Ok(path) = std::env::var("KEYMELD_OPERATOR_TOKEN_FILE") {
            self.server.operator_token_file = Some(path);
        }

        if let Ok(db_path) = std::env::var("KEYMELD_DATABASE_PATH") {
            self.database.path = db_path;
        }
        if let Ok(max_conn) = std::env::var("KEYMELD_MAX_CONNECTIONS") {
            if let Ok(max_conn) = max_conn.parse() {
                self.database.max_connections = max_conn;
            }
        }

        if let Ok(log_level) = std::env::var("RUST_LOG") {
            self.logging.level = log_level;
        }

        // Dynamic enclave configuration from environment
        // In AWS Nitro Enclaves, CIDs are assigned dynamically by AWS
        // Use environment variables to override static configuration:
        // KEYMELD_ENCLAVE_0_CID, KEYMELD_ENCLAVE_1_CID, etc.
        // For K8s/simulation mode, use:
        // KEYMELD_ENCLAVE_0_TRANSPORT=tcp
        // KEYMELD_ENCLAVE_0_TCP_HOST=keymeld-enclave-0
        for enclave in &mut self.enclaves.enclaves {
            let env_var_name = format!("KEYMELD_ENCLAVE_{}_CID", enclave.id);
            if let Ok(cid_str) = std::env::var(&env_var_name) {
                if let Ok(cid) = cid_str.parse::<u32>() {
                    enclave.cid = cid;
                }
            }

            // Port override
            let port_env_var_name = format!("KEYMELD_ENCLAVE_{}_PORT", enclave.id);
            if let Ok(port_str) = std::env::var(&port_env_var_name) {
                if let Ok(port) = port_str.parse::<u32>() {
                    enclave.port = port;
                }
            }

            // Transport mode override (vsock or tcp)
            let transport_env_var_name = format!("KEYMELD_ENCLAVE_{}_TRANSPORT", enclave.id);
            if let Ok(transport_str) = std::env::var(&transport_env_var_name) {
                match transport_str.to_lowercase().as_str() {
                    "tcp" => enclave.transport = TransportMode::Tcp,
                    "vsock" => enclave.transport = TransportMode::Vsock,
                    _ => {} // Ignore invalid values
                }
            }

            // TCP host override (for TCP mode, e.g., K8s service name)
            let tcp_host_env_var_name = format!("KEYMELD_ENCLAVE_{}_TCP_HOST", enclave.id);
            if let Ok(tcp_host) = std::env::var(&tcp_host_env_var_name) {
                enclave.tcp_host = Some(tcp_host);
            }
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.server.cors_origins()?;
        self.server.rate_limit.validate()?;
        if self.server.port == 0 {
            anyhow::bail!("Server port cannot be 0");
        }

        if self.database.path.is_empty() {
            anyhow::bail!("Database path cannot be empty");
        }
        if self.database.max_connections == 0 {
            anyhow::bail!("Database read pool size must be positive");
        }
        if self.database.connection_timeout_secs == 0
            || std::time::Instant::now()
                .checked_add(Duration::from_secs(self.database.connection_timeout_secs))
                .is_none()
        {
            anyhow::bail!(
                "Database connection timeout must be positive and fit the monotonic clock"
            );
        }

        if self.enclaves.enclaves.is_empty() {
            anyhow::bail!("Must have at least one user enclave");
        }

        // Validate KMS configuration
        self.kms.validate()?;

        match self.environment {
            Environment::Production => {
                if !self.security.enable_attestation {
                    anyhow::bail!("Attestation must be enabled in production");
                }
                if !self.security.strict_validation {
                    anyhow::bail!("Strict validation must be enabled in production");
                }
                if self.security.allow_insecure_connections {
                    anyhow::bail!("Insecure connections are not allowed in production");
                }
                if self.development.is_some() {
                    anyhow::bail!("Development configuration is not allowed in production");
                }
                if self.server.port == 8090 || self.server.port == 3000 {
                    anyhow::bail!("Default development ports are not allowed in production");
                }
            }
            Environment::Development => {
                // No special validation needed for development
            }
        }

        // Validate enclave CIDs - allow duplicates in development mode for local VSock simulation
        match self.environment {
            Environment::Production => {
                let mut cids: Vec<u32> = self.enclaves.enclaves.iter().map(|e| e.cid).collect();
                cids.sort();
                let original_len = cids.len();
                cids.dedup();
                if cids.len() != original_len {
                    anyhow::bail!("Duplicate enclave CIDs detected in production environment");
                }
            }
            Environment::Development => {
                // In development mode, allow duplicate CIDs for local VSock simulation
                // where all enclaves run on the same host and share the host CID (2)
                // This is necessary because in local simulation, we can't assign arbitrary
                // guest VM CIDs like in real AWS Nitro Enclave environments
            }
        }

        self.validate_security_configuration()?;

        Ok(())
    }

    fn validate_security_configuration(&self) -> Result<()> {
        if self.security.require_tls && self.security.allow_insecure_connections {
            anyhow::bail!(
                "Configuration conflict: TLS is required but insecure connections are allowed"
            );
        }

        if self.environment.is_production() && !self.security.enable_attestation {
            anyhow::bail!("Attestation is required in production environment for security");
        }

        Ok(())
    }

    pub(crate) fn validate_channel_attestation(&self, verification_enabled: bool) -> Result<()> {
        if self.security.enable_attestation != verification_enabled {
            anyhow::bail!(
                "security.enable_attestation must match the enclave channel verification policy; \
                 enable verification with pinned KEYMELD_ENCLAVE_PCR0 or PCR8, or explicitly set \
                 both enable_attestation=false and KEYMELD_DANGEROUS_TRUST_UNATTESTED_ENCLAVES=true for development"
            );
        }
        if self.environment.is_production() && !verification_enabled {
            anyhow::bail!("Enclave channel attestation verification is required in production");
        }
        Ok(())
    }

    pub fn is_safe_for_environment(&self) -> bool {
        match self.environment {
            Environment::Production => {
                self.security.enable_attestation
                    && self.security.strict_validation
                    && !self.security.allow_insecure_connections
                    && self.security.require_tls
                    && self.development.is_none()
            }
            Environment::Development => true, // Development is always considered "safe" for its purpose
        }
    }

    pub fn security_summary(&self) -> SecuritySummary {
        SecuritySummary {
            environment: self.environment,
            attestation_enabled: self.security.enable_attestation,
            strict_validation: self.security.strict_validation,
            tls_required: self.security.require_tls,
            insecure_connections_allowed: self.security.allow_insecure_connections,
            development_features_enabled: self.development.is_some(),
            mock_services_enabled: false,
        }
    }

    pub fn validate_production_readiness(&self) -> Result<()> {
        if !matches!(self.environment, Environment::Production) {
            anyhow::bail!("Configuration is not set for production environment");
        }

        if !self.is_safe_for_environment() {
            anyhow::bail!("Configuration does not meet production security requirements");
        }

        if self.database.path.starts_with("./") || self.database.path.starts_with("../") {
            anyhow::bail!("Production database path should be absolute, not relative");
        }

        if self.server.port == 8090 || self.server.port == 3000 {
            anyhow::bail!("Production should not use default development ports");
        }

        if self.server.enable_cors {
            eprintln!("WARNING: CORS is enabled in production. This may not be intended.");
        }

        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct SecuritySummary {
    pub environment: Environment,
    pub attestation_enabled: bool,
    pub strict_validation: bool,
    pub tls_required: bool,
    pub insecure_connections_allowed: bool,
    pub development_features_enabled: bool,
    pub mock_services_enabled: bool,
}

impl std::fmt::Display for SecuritySummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Environment: {:?}, Attestation: {}, Strict: {}, TLS: {}, Insecure: {}, DevFeatures: {}, MockServices: {}",
            self.environment,
            self.attestation_enabled,
            self.strict_validation,
            self.tls_required,
            self.insecure_connections_allowed,
            self.development_features_enabled,
            self.mock_services_enabled
        )
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            environment: Environment::Development,
            server: ServerConfig::default(),
            database: DatabaseConfig::default(),
            kms: KmsConfig::default(),
            enclaves: EnclaveConfig::default(),
            coordinator: CoordinatorConfig::default(),
            logging: LoggingConfig::gateway_default(),
            security: SecurityConfig::default(),
            development: Some(DevelopmentConfig::default()),
        }
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: "0.0.0.0".to_string(),
            port: 8090,
            enable_cors: true,
            cors_allowed_origins: Vec::new(),
            enable_compression: true,
            rate_limit: RateLimitConfig::default(),
            operator_token_file: None,
        }
    }
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            path: "./data/keymeld.db".to_string(),
            max_connections: 50,
            connection_timeout_secs: 30,
            idle_timeout_secs: Some(300), // 5 minutes
            enable_wal_mode: Some(true),
        }
    }
}

impl Default for EnclaveConfig {
    fn default() -> Self {
        Self {
            enclaves: vec![
                EnclaveInfo {
                    id: 0,
                    cid: 3,
                    port: 8000,
                    transport: TransportMode::default(),
                    tcp_host: None,
                },
                EnclaveInfo {
                    id: 1,
                    cid: 4,
                    port: 8000,
                    transport: TransportMode::default(),
                    tcp_host: None,
                },
                EnclaveInfo {
                    id: 2,
                    cid: 5,
                    port: 8000,
                    transport: TransportMode::default(),
                    tcp_host: None,
                },
            ],

            vsock_timeout_secs: Some(30),
            nonce_generation_timeout_secs: Some(10),
            session_init_timeout_secs: Some(15),
            signing_timeout_secs: Some(20),
            network_write_timeout_secs: Some(5),
            network_read_timeout_secs: Some(300),
            pool_acquire_timeout_secs: Some(30),
            max_message_size_bytes: Some(1024 * 1024),
            max_retry_attempts: Some(3),
            initial_retry_delay_ms: Some(100),
            max_retry_delay_ms: Some(5000),
            retry_backoff_multiplier: Some(2.0),
            connection_retry_delay_ms: Some(100),
            max_channel_size: Some(1000),
            connection_load_threshold: Some(50),
        }
    }
}

#[cfg(test)]
pub(crate) static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    struct EnvGuard {
        saved: Vec<(String, Option<String>)>,
    }

    impl EnvGuard {
        fn new(keys: &[&str]) -> Self {
            let saved = keys
                .iter()
                .map(|k| ((*k).to_string(), std::env::var(k).ok()))
                .collect();
            Self { saved }
        }

        fn set(&self, key: &str, value: &str) {
            std::env::set_var(key, value);
        }

        fn remove(&self, key: &str) {
            std::env::remove_var(key);
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (k, v) in &self.saved {
                match v {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    #[tokio::test]
    async fn test_load_toml_config() {
        let config_content = r#"
environment = "development"

[server]
host = "127.0.0.1"
port = 9090
enable_cors = true
enable_compression = true

[database]
path = "./test.db"
max_connections = 5
connection_timeout_secs = 60

[kms]
enabled = true
key_id = "test-key-id"

[enclaves]
kms_key_arn = "arn:aws:kms:us-west-2:123456789012:key/test-key-id"

[[enclaves.enclaves]]
id = 0
cid = 10
port = 5000

[[enclaves.enclaves]]
id = 1
cid = 11
port = 5001

[[enclaves.enclaves]]
id = 2
cid = 12
port = 5002

[coordinator]
processing_interval_ms = 1000
cleanup_interval_secs = 3600
batch_size = 10

[logging]
level = "info"
format = "compact"
enable_json = false
component = "keymeld_gateway"

[security]
enable_attestation = false
strict_validation = false
allow_insecure_connections = true
max_session_duration_secs = 3600
require_tls = false
"#;

        let mut temp_file = NamedTempFile::new().expect("Failed to create temp file");
        write!(temp_file, "{config_content}").expect("Failed to write to temp file");
        let config_path = temp_file
            .path()
            .to_str()
            .expect("Failed to get temp file path");

        let config = Config::load(config_path)
            .await
            .expect("Failed to load config");

        assert_eq!(config.server.host, "127.0.0.1");
        assert_eq!(config.server.port, 9090);
        assert!(config.server.enable_cors);
        assert_eq!(config.database.path, "./test.db");
        assert_eq!(config.database.max_connections, 5);
        assert_eq!(config.enclaves.enclaves.len(), 3);
        assert_eq!(config.enclaves.enclaves[0].cid, 10);
        assert_eq!(config.enclaves.enclaves[0].port, 5000);
        assert_eq!(config.enclaves.enclaves[1].cid, 11);
        assert_eq!(config.enclaves.enclaves[1].port, 5001);
        assert_eq!(config.enclaves.enclaves[2].cid, 12);
        assert_eq!(config.enclaves.enclaves[2].port, 5002);
    }

    #[tokio::test]
    async fn test_config_validation() {
        let mut config = Config::default();

        assert!(config.validate().is_ok());

        config.server.port = 0;
        assert!(config.validate().is_err());
        config.server.port = 8090;

        config.database.max_connections = 0;
        assert!(config.validate().is_err());
        config.database.max_connections = 5;

        config.database.connection_timeout_secs = 0;
        assert!(config.validate().is_err());
        config.database.connection_timeout_secs = u64::MAX;
        assert!(config.validate().is_err());
        config.database.connection_timeout_secs = 30;

        assert!(config.validate().is_ok());
    }

    #[test]
    fn a_smaller_configured_frame_still_carries_a_full_confidential_envelope() {
        let mut enclaves = EnclaveConfig {
            max_message_size_bytes: Some(16 * 1024 * 1024),
            ..EnclaveConfig::default()
        };
        assert_eq!(
            TimeoutConfig::from(&enclaves).max_message_size_bytes,
            MIN_MESSAGE_SIZE_BYTES
        );
        enclaves.max_message_size_bytes = Some(2 * MIN_MESSAGE_SIZE_BYTES);
        assert_eq!(
            TimeoutConfig::from(&enclaves).max_message_size_bytes,
            2 * MIN_MESSAGE_SIZE_BYTES
        );
    }

    #[test]
    fn cors_requires_exact_origins_and_rate_limits_require_valid_proxy_configuration() {
        let mut config = Config::default();
        for invalid in [
            "*",
            "null",
            "https://*.example",
            "https://wallet.example/",
            "https://wallet.example/path",
            "https://user@wallet.example",
            "https://wallet.example?query",
            "https://wallet.example#fragment",
        ] {
            config.server.cors_allowed_origins = vec![invalid.into()];
            assert!(config.validate().is_err(), "{invalid}");
        }
        config.server.cors_allowed_origins = vec![
            "https://wallet.example".into(),
            "http://localhost:8090".into(),
        ];
        assert!(config.validate().is_ok());
        config.server.rate_limit.client_ip_header = Some("x-real-ip".into());
        assert!(config.validate().is_err());
        config.server.rate_limit.trusted_proxy_ips = vec!["127.0.0.1".parse().unwrap()];
        assert!(config.validate().is_ok());
        config.server.rate_limit.per_ip_burst = 0;
        assert!(config.validate().is_err());
    }

    #[test]
    fn attestation_setting_must_match_channel_verification_and_production_cannot_bypass_it() {
        let credentials =
            crate::enclave::channel::ChannelCredentials::dangerous_trust_unattested_enclaves(
                [42; 32],
            )
            .unwrap();
        let mut config = Config::default();
        assert!(config
            .validate_channel_attestation(credentials.verifies_attestation())
            .is_err());
        config.security.enable_attestation = false;
        assert!(config
            .validate_channel_attestation(credentials.verifies_attestation())
            .is_ok());
        assert!(config.validate_channel_attestation(true).is_err());

        let mut production = Config::default_for_environment(Environment::Production);
        assert!(production.validate().is_ok());
        assert!(production.validate_channel_attestation(true).is_ok());
        assert!(production.validate_channel_attestation(false).is_err());
        production.security.enable_attestation = false;
        assert!(production.validate_channel_attestation(false).is_err());
    }

    #[tokio::test]
    async fn test_env_override() {
        let _lock = ENV_LOCK.lock().await;
        let guard = EnvGuard::new(&[
            "KEYMELD_HOST",
            "KEYMELD_PORT",
            "KEYMELD_DATABASE_PATH",
            "KEYMELD_CORS_ALLOWED_ORIGINS",
        ]);
        guard.set("KEYMELD_HOST", "192.168.1.100");
        guard.set("KEYMELD_PORT", "3000");
        guard.set("KEYMELD_DATABASE_PATH", "/custom/db.sqlite");
        guard.set(
            "KEYMELD_CORS_ALLOWED_ORIGINS",
            "https://a.example, ,https://b.example,",
        );

        let mut config = Config::default();
        config.override_from_env();

        assert_eq!(config.server.host, "192.168.1.100");
        assert_eq!(config.server.port, 3000);
        assert_eq!(config.database.path, "/custom/db.sqlite");
        assert_eq!(
            config.server.cors_allowed_origins,
            vec!["https://a.example", "https://b.example"]
        );
    }

    #[tokio::test]
    async fn test_dynamic_enclave_cid_override() {
        let _lock = ENV_LOCK.lock().await;
        let guard = EnvGuard::new(&[
            "KEYMELD_ENCLAVE_0_CID",
            "KEYMELD_ENCLAVE_1_CID",
            "KEYMELD_ENCLAVE_2_CID",
            "KEYMELD_ENCLAVE_1_PORT",
            "KEYMELD_ENCLAVE_0_TRANSPORT",
            "KEYMELD_ENCLAVE_1_TRANSPORT",
        ]);
        guard.set("KEYMELD_ENCLAVE_0_CID", "16");
        guard.set("KEYMELD_ENCLAVE_1_CID", "17");
        guard.set("KEYMELD_ENCLAVE_2_CID", "18");
        guard.set("KEYMELD_ENCLAVE_1_PORT", "9000");
        guard.set("KEYMELD_ENCLAVE_0_TRANSPORT", "tcp");
        guard.set("KEYMELD_ENCLAVE_1_TRANSPORT", "vsock");

        let mut config = Config::default();
        config.enclaves.enclaves[0].transport = TransportMode::Vsock;
        config.enclaves.enclaves[1].transport = TransportMode::Tcp;
        assert_eq!(config.enclaves.enclaves[0].cid, 3);
        assert_eq!(config.enclaves.enclaves[1].cid, 4);
        assert_eq!(config.enclaves.enclaves[2].cid, 5);
        assert_eq!(config.enclaves.enclaves[1].port, 8000);

        config.override_from_env();

        assert_eq!(config.enclaves.enclaves[0].cid, 16);
        assert_eq!(config.enclaves.enclaves[1].cid, 17);
        assert_eq!(config.enclaves.enclaves[2].cid, 18);
        assert_eq!(config.enclaves.enclaves[1].port, 9000);
        assert_eq!(config.enclaves.enclaves[0].port, 8000);
        assert_eq!(config.enclaves.enclaves[2].port, 8000);
        assert_eq!(config.enclaves.enclaves[0].transport, TransportMode::Tcp);
        assert_eq!(config.enclaves.enclaves[1].transport, TransportMode::Vsock);
    }

    #[tokio::test]
    async fn environment_from_env_and_load_with_env_override() {
        let _lock = ENV_LOCK.lock().await;
        let guard = EnvGuard::new(&["KEYMELD_ENVIRONMENT", "KEYMELD_HOST", "KEYMELD_PORT"]);

        guard.set("KEYMELD_ENVIRONMENT", "production");
        assert_eq!(Environment::from_env(), Environment::Production);
        guard.set("KEYMELD_ENVIRONMENT", "PROD");
        assert_eq!(Environment::from_env(), Environment::Production);
        guard.set("KEYMELD_ENVIRONMENT", "development");
        assert_eq!(Environment::from_env(), Environment::Development);
        guard.remove("KEYMELD_ENVIRONMENT");
        assert_eq!(Environment::from_env(), Environment::Development);

        // Config::load handles both .yaml and .yml extensions
        let dir = tempfile::tempdir().unwrap();
        let mut custom = Config::default();
        custom.server.port = 9123;
        let yaml_str = serde_yaml::to_string(&custom).unwrap();
        let yaml_path = dir.path().join("cfg.yaml");
        let yml_path = dir.path().join("cfg.yml");
        std::fs::write(&yaml_path, &yaml_str).unwrap();
        std::fs::write(&yml_path, &yaml_str).unwrap();

        let from_yaml = Config::load(yaml_path.to_str().unwrap()).await.unwrap();
        let from_yml = Config::load(yml_path.to_str().unwrap()).await.unwrap();
        assert_eq!(from_yaml.server.port, 9123);
        assert_eq!(from_yml.server.port, 9123);

        // load_with_env_override reads file and applies env overrides
        guard.set("KEYMELD_ENVIRONMENT", "development");
        guard.set("KEYMELD_HOST", "10.0.0.9");
        guard.remove("KEYMELD_PORT");
        let overridden = Config::load_with_env_override(Some(yaml_path.to_str().unwrap()))
            .await
            .unwrap();
        assert_eq!(overridden.server.port, 9123);
        assert_eq!(overridden.server.host, "10.0.0.9");

        // find_environment_config(Production) either loads a production config or returns Err
        // (never returns Default::default() which is Development).
        if let Ok(cfg) = Config::find_environment_config(Environment::Production).await {
            assert_eq!(cfg.environment, Environment::Production);
        }
    }

    #[test]
    fn rate_limit_gateway_limits_kms_retry_and_escrow_capabilities() {
        // RateLimitConfig::validate checks each positive field individually
        assert!(RateLimitConfig {
            per_ip_requests_per_second: 0,
            ..Default::default()
        }
        .validate()
        .is_err());

        assert!(RateLimitConfig {
            global_burst: 0,
            ..Default::default()
        }
        .validate()
        .is_err());

        assert!(RateLimitConfig {
            global_requests_per_second: 0,
            ..Default::default()
        }
        .validate()
        .is_err());

        assert!(RateLimitConfig {
            max_tracked_ips: 0,
            ..Default::default()
        }
        .validate()
        .is_err());

        // GatewayLimits::request_timeout and validate
        let limits = GatewayLimits::default();
        assert_eq!(limits.request_timeout(), Duration::from_secs(120));
        assert!(limits.validate().is_ok());

        let mut bad = limits.clone();
        bad.default_max_signing_sessions = 0;
        assert!(bad.validate().is_err());

        let mut bad = limits.clone();
        bad.max_request_size_bytes = 0;
        assert!(bad.validate().is_err());

        let mut bad = limits;
        bad.request_timeout_secs = 0;
        assert!(bad.validate().is_err());

        // KmsConfig::is_local_kms
        let remote = KmsConfig {
            enabled: true,
            endpoint_url: Some("https://kms.us-east-1.amazonaws.com".into()),
            key_id: "k".into(),
        };
        assert!(!remote.is_local_kms());
        assert!(!KmsConfig::default().is_local_kms());

        let localhost = KmsConfig {
            enabled: true,
            endpoint_url: Some("http://localhost:4566".into()),
            key_id: "k".into(),
        };
        assert!(localhost.is_local_kms());

        let loopback = KmsConfig {
            enabled: true,
            endpoint_url: Some("http://127.0.0.1:4566".into()),
            key_id: "k".into(),
        };
        assert!(loopback.is_local_kms());

        // RetryConfig::from(&EnclaveConfig)
        let enclave_cfg = EnclaveConfig {
            max_retry_attempts: Some(9),
            initial_retry_delay_ms: Some(777),
            max_retry_delay_ms: Some(9999),
            retry_backoff_multiplier: Some(3.5),
            ..EnclaveConfig::default()
        };
        let retry = RetryConfig::from(&enclave_cfg);
        assert_eq!(retry.max_attempts, 9);
        assert_eq!(retry.initial_delay_ms, 777);
        assert_eq!(retry.max_delay_ms, 9999);
        assert!((retry.backoff_multiplier - 3.5).abs() < f64::EPSILON);

        // Config::escrow_capabilities
        assert_eq!(
            Config::default().escrow_capabilities().unwrap().escrow,
            cfg!(feature = "escrow")
        );
    }

    #[test]
    fn production_safety_and_readiness_checks_every_invariant() {
        assert!(Config::default_for_environment(Environment::Development).is_safe_for_environment());

        let prod = Config::default_for_environment(Environment::Production);
        assert!(prod.is_safe_for_environment());
        assert!(prod.validate().is_ok());
        assert!(prod.validate_production_readiness().is_ok());

        // Each security flag in is_safe_for_environment
        let mut c = prod.clone();
        c.security.enable_attestation = false;
        assert!(!c.is_safe_for_environment());
        assert!(c.validate_production_readiness().is_err());

        let mut c = prod.clone();
        c.security.strict_validation = false;
        assert!(!c.is_safe_for_environment());

        let mut c = prod.clone();
        c.security.allow_insecure_connections = true;
        assert!(!c.is_safe_for_environment());

        let mut c = prod.clone();
        c.security.require_tls = false;
        assert!(!c.is_safe_for_environment());

        let mut c = prod.clone();
        c.development = Some(DevelopmentConfig::default());
        assert!(!c.is_safe_for_environment());

        // Non-production environment fails readiness
        assert!(Config::default_for_environment(Environment::Development)
            .validate_production_readiness()
            .is_err());

        // Relative database paths fail readiness
        let mut c = prod.clone();
        c.database.path = "./local.db".into();
        assert!(c.validate_production_readiness().is_err());

        let mut c = prod.clone();
        c.database.path = "../parent.db".into();
        assert!(c.validate_production_readiness().is_err());

        // Default dev ports (8090 and 3000) fail both validate() and validate_production_readiness()
        for dev_port in [8090, 3000] {
            let mut c = prod.clone();
            c.server.port = dev_port;
            assert!(c.validate().is_err());
            assert!(c.validate_production_readiness().is_err());
        }
    }
}
