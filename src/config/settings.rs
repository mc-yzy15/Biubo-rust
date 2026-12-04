use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

use crate::core::models::{ClusterRole, WafApiKey};
use crate::data::storage::StorageDriverType;
use crate::utils::crypto::hash_secret_if_needed;

pub type SharedSettings = Arc<RwLock<Arc<Settings>>>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpHeaderConfig {
    pub state: bool,
    pub order: Vec<String>,
    pub trusted_proxies: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleEngineConfig {
    pub paranoia_level: u8,
    pub rule_paths: Vec<PathBuf>,
    pub crs_auto_update: bool,
    #[serde(default)]
    pub shadow_mode: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    pub waf_port: u16,
    pub dashboard_password: String,
    pub cors_origins: Vec<String>,

    pub host_forward: bool,
    pub proxy_map: HashMap<String, String>,

    /// When true (default), upstream targets from proxy_map are trusted even
    /// if they resolve to private/loopback addresses — the common deployment
    /// where the WAF protects a local or containerized backend. When false,
    /// every target is validated against SSRF (private/loopback/link-local
    /// ranges are blocked) and the outbound client is pinned to the validated
    /// DNS answer set.
    pub trust_private_backends: bool,

    pub api_key: String,
    pub llm_model: String,
    pub llm_base_url: String,

    pub session_timeout: i64,
    pub cache_ttl: i64,
    pub session_gc_interval: i64,
    pub cache_gc_interval: i64,

    pub get_ip_from_headers: IpHeaderConfig,
    pub rate_limit_per_sec: i64,
    pub rate_ban_threshold: i64,
    pub rate_ban_duration_min: i64,
    pub rate_gc_interval: i64,

    // CC attack detection thresholds (see AGENTS.md: 10s window, URL/UA diversity, strikes)
    pub cc_url_threshold: i64,
    pub cc_ua_threshold: i64,
    pub cc_strike_limit: i64,

    // Gray-zone repeated-offender settings (16-29 req/s semantics)
    pub gray_zone_violation_limit: i64,
    pub gray_zone_ban_duration_min: i64,

    #[serde(skip)]
    pub static_extensions: HashSet<String>,

    pub project_root: PathBuf,
    pub db_root: PathBuf,
    pub template_root: PathBuf,
    pub page_root: PathBuf,

    pub challenge_secret: String,
    pub challenge_expire: i64,

    pub upload_max_size: usize,
    #[serde(skip)]
    pub upload_allowed_extensions: HashSet<String>,

    pub dashboard_path: String,

    pub log_auto_delete: bool,
    pub log_retention_days: i64,
    pub log_retain: String,

    pub storage_driver: StorageDriverType,
    pub redis_url: String,
    pub postgres_url: String,

    pub ssl_enabled: bool,
    pub ssl_domains: Vec<String>,
    pub ssl_acme_email: String,
    pub ssl_cert_dir: PathBuf,
    pub ssl_port: u16,

    pub rule_engine: RuleEngineConfig,

    pub ip_reputation_providers: Vec<crate::core::models::ReputationProviderConfig>,
    pub llm_quick_model: String,
    pub llm_quick_base_url: String,
    pub llm_quick_api_key: String,
    pub llm_deep_model: String,
    pub llm_deep_base_url: String,
    pub llm_deep_api_key: String,

    pub cluster_mode: bool,
    pub cluster_role: ClusterRole,
    pub cluster_redis_url: Option<String>,

    pub waf_api_enabled: bool,
    pub waf_api_keys: Vec<WafApiKey>,

    pub auto_patch_enabled: bool,

    pub llm_timeout_secs: u64,
    pub llm_fail_open: bool,

    pub internal_api_key: String,
    pub cluster_shared_secret: String,
    pub init_token: String,
    pub initialized: bool,

    /// Active commercial feature gate (populated at runtime from license verification, never persisted to config.json).
    /// Use this for capability dispatch: `settings.active_features.as_ref().map_or(false, |g| g.has_geoip())`.
    #[cfg(feature = "commercial")]
    #[serde(skip)]
    pub active_features: Option<ee_license::FeatureGate>,
}

fn generate_challenge_secret() -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(uuid::Uuid::new_v4().as_bytes());
    hasher.update(uuid::Uuid::new_v4().as_bytes());
    hex::encode(hasher.finalize())
}

fn generate_random_password() -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(uuid::Uuid::new_v4().as_bytes());
    hasher.update(chrono::Utc::now().timestamp().to_string().as_bytes());
    hex::encode(hasher.finalize())[..16].to_string()
}

fn generate_random_secret() -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(uuid::Uuid::new_v4().as_bytes());
    hasher.update(uuid::Uuid::new_v4().as_bytes());
    hasher.update(chrono::Utc::now().timestamp().to_string().as_bytes());
    hex::encode(hasher.finalize())
}

impl Default for Settings {
    fn default() -> Self {
        let project_root = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

        let default_password = generate_random_password();

        Settings {
            waf_port: 8080,
            dashboard_password: default_password,
            cors_origins: vec!["http://ip.zplb.org.cn:7000".to_string()],

            host_forward: false,
            trust_private_backends: true,
            proxy_map: HashMap::new(),

            api_key: String::new(),
            llm_model: "qwen-plus".to_string(),
            llm_base_url: "https://dashscope.aliyuncs.com/compatible-mode/v1".to_string(),

            session_timeout: 20,
            cache_ttl: 3600,
            session_gc_interval: 5,
            cache_gc_interval: 30,

            get_ip_from_headers: IpHeaderConfig {
                state: true,
                order: vec![
                    "CF-Connecting-IP".to_string(),
                    "X-Real-IP".to_string(),
                    "X-Forwarded-For".to_string(),
                ],
                trusted_proxies: Vec::new(),
            },
            rate_limit_per_sec: 15,
            rate_ban_threshold: 30,
            rate_ban_duration_min: 60,
            rate_gc_interval: 10,

            cc_url_threshold: 50,
            cc_ua_threshold: 10,
            cc_strike_limit: 3,

            gray_zone_violation_limit: 5,
            gray_zone_ban_duration_min: 5,

            static_extensions: DEFAULT_STATIC_EXTENSIONS
                .iter()
                .map(|s| s.to_string())
                .collect(),

            project_root: project_root.clone(),
            db_root: project_root.join("data"),
            template_root: project_root.join("templates"),
            page_root: project_root.join("page"),

            challenge_secret: generate_challenge_secret(),
            challenge_expire: 3600,

            upload_max_size: 10 * 1024 * 1024,
            upload_allowed_extensions: DEFAULT_UPLOAD_EXTENSIONS
                .iter()
                .map(|s| s.to_string())
                .collect(),

            dashboard_path: "/biubo-cgi".to_string(),

            log_auto_delete: false,
            log_retention_days: 30,
            log_retain: "type:hacker".to_string(),

            storage_driver: StorageDriverType::MsgPack,
            redis_url: String::new(),
            postgres_url: String::new(),

            ssl_enabled: false,
            ssl_domains: Vec::new(),
            ssl_acme_email: String::new(),
            ssl_cert_dir: project_root.join("ssl"),
            ssl_port: 443,

            rule_engine: RuleEngineConfig {
                paranoia_level: 1,
                rule_paths: Vec::new(),
                crs_auto_update: false,
                shadow_mode: false,
            },

            ip_reputation_providers: Vec::new(),

            llm_quick_model: "qwen-turbo".to_string(),
            llm_quick_base_url: "https://dashscope.aliyuncs.com/compatible-mode/v1".to_string(),
            llm_quick_api_key: String::new(),
            llm_deep_model: "qwen-plus".to_string(),
            llm_deep_base_url: "https://dashscope.aliyuncs.com/compatible-mode/v1".to_string(),
            llm_deep_api_key: String::new(),

            cluster_mode: false,
            cluster_role: ClusterRole::Worker,
            cluster_redis_url: None,

            waf_api_enabled: false,
            waf_api_keys: Vec::new(),

            auto_patch_enabled: false,

            llm_timeout_secs: 30,
            llm_fail_open: false,

            internal_api_key: generate_random_secret(),
            cluster_shared_secret: generate_random_secret(),
            init_token: generate_random_secret(),
            initialized: false,

            #[cfg(feature = "commercial")]
            active_features: None,
        }
    }
}

const DEFAULT_STATIC_EXTENSIONS: &[&str] = &[
    ".js", ".css", ".png", ".jpg", ".jpeg", ".ico", ".woff", ".woff2", ".svg", ".gif", ".webp",
];

const DEFAULT_UPLOAD_EXTENSIONS: &[&str] = &[
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".ico", ".bmp", ".tiff", ".pdf", ".doc",
    ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".md", ".csv", ".zip", ".tar", ".gz", ".7z",
    ".rar", ".mp3", ".mp4", ".wav", ".avi", ".mov", ".webm",
];

#[derive(Debug, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
struct PersistedConfig {
    waf_port: Option<u16>,
    dashboard_password: Option<String>,
    cors_origins: Option<Vec<String>>,
    proxy_map: Option<HashMap<String, String>>,
    trust_private_backends: Option<bool>,
    dashboard_path: Option<String>,
    api_key: Option<String>,
    llm_model: Option<String>,
    llm_base_url: Option<String>,
    storage_driver: Option<StorageDriverType>,
    redis_url: Option<String>,
    postgres_url: Option<String>,
    ssl_enabled: Option<bool>,
    ssl_domains: Option<Vec<String>>,
    ssl_acme_email: Option<String>,
    ssl_cert_dir: Option<PathBuf>,
    ssl_port: Option<u16>,
    rule_engine: Option<RuleEngineConfig>,
    ip_reputation_providers: Option<Vec<crate::core::models::ReputationProviderConfig>>,
    llm_quick_model: Option<String>,
    llm_quick_base_url: Option<String>,
    llm_quick_api_key: Option<String>,
    llm_deep_model: Option<String>,
    llm_deep_base_url: Option<String>,
    llm_deep_api_key: Option<String>,
    cluster_mode: Option<bool>,
    cluster_role: Option<ClusterRole>,
    cluster_redis_url: Option<String>,
    waf_api_enabled: Option<bool>,
    waf_api_keys: Option<Vec<WafApiKey>>,
    auto_patch_enabled: Option<bool>,
    internal_api_key: Option<String>,
    cluster_shared_secret: Option<String>,
    init_token: Option<String>,
    initialized: Option<bool>,
}

impl Settings {
    pub fn load() -> Self {
        let mut settings = Settings::default();

        settings.load_config_file();
        settings.apply_env_vars();
        settings.normalize_persisted_secrets();

        settings
    }

    pub fn load_and_validate() -> Result<Self, String> {
        let settings = Self::load();
        settings.validate()?;
        Ok(settings)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.waf_port == 0 {
            return Err("WAF_PORT cannot be 0".to_string());
        }

        if self.ssl_enabled && self.ssl_port == 0 {
            return Err("SSL_PORT cannot be 0 when SSL is enabled".to_string());
        }

        if self.session_timeout <= 0 {
            return Err("SESSION_TIMEOUT must be positive".to_string());
        }

        if self.cache_ttl <= 0 {
            return Err("CACHE_TTL must be positive".to_string());
        }

        if self.rate_limit_per_sec <= 0 {
            return Err("RATE_LIMIT_PER_SEC must be positive".to_string());
        }

        if self.upload_max_size == 0 {
            return Err("UPLOAD_MAX_SIZE cannot be 0".to_string());
        }

        if self.challenge_secret.is_empty() {
            return Err("CHALLENGE_SECRET cannot be empty".to_string());
        }

        if self.challenge_expire <= 0 {
            return Err("CHALLENGE_EXPIRE must be positive".to_string());
        }

        for (host, target) in &self.proxy_map {
            if host.is_empty() {
                return Err("PROXY_MAP contains empty host key".to_string());
            }
            if target.is_empty() {
                return Err(format!("PROXY_MAP[{}] has empty target URL", host));
            }
            if !target.starts_with("http://") && !target.starts_with("https://") {
                return Err(format!(
                    "PROXY_MAP[{}] target must start with http:// or https://",
                    host
                ));
            }
        }

        if self.ssl_enabled {
            if self.ssl_domains.is_empty() {
                return Err("SSL_DOMAINS cannot be empty when SSL is enabled".to_string());
            }
            if self.ssl_acme_email.is_empty() {
                return Err("SSL_ACME_EMAIL cannot be empty when SSL is enabled".to_string());
            }
        }

        if self.llm_timeout_secs == 0 {
            return Err("LLM_TIMEOUT_SECS must be positive".to_string());
        }

        Ok(())
    }

    pub fn is_initialized(&self) -> bool {
        self.initialized
    }

    pub fn has_llm_api_key(&self) -> bool {
        !self.llm_quick_api_key.is_empty()
            || !self.llm_deep_api_key.is_empty()
            || !self.api_key.is_empty()
    }

    /// Resolve the config.json location (env override first, project root
    /// fallback) so container deployments can persist it on a volume.
    fn config_path(&self) -> PathBuf {
        env::var("WAF_CONFIG_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|_| self.project_root.join("config.json"))
    }

    pub fn save_config(&self) {
        if let Err(e) = self.try_save_config() {
            tracing::error!("Failed to save config.json: {}", e);
        }
    }

    /// Persist the current settings and report failures to callers that must not
    /// publish an in-memory configuration unless persistence succeeded.
    pub fn try_save_config(&self) -> Result<(), String> {
        let config_path = self.config_path();
        let config_data = serde_json::json!({
            "WAF_PORT": self.waf_port,
            "DASHBOARD_PASSWORD": Self::hash_secret_for_storage(&self.dashboard_password),
            "CORS_ORIGINS": self.cors_origins,
            "PROXY_MAP": self.proxy_map,
            "TRUST_PRIVATE_BACKENDS": self.trust_private_backends,
            "DASHBOARD_PATH": self.dashboard_path,
            "LLM_MODEL": self.llm_model,
            "LLM_BASE_URL": self.llm_base_url,
            "LLM_QUICK_MODEL": self.llm_quick_model,
            "LLM_QUICK_BASE_URL": self.llm_quick_base_url,
            "LLM_DEEP_MODEL": self.llm_deep_model,
            "LLM_DEEP_BASE_URL": self.llm_deep_base_url,
            "STORAGE_DRIVER": match self.storage_driver {
                StorageDriverType::MsgPack => "msgpack",
                #[cfg(feature = "redis-support")]
                StorageDriverType::Redis => "redis",
                #[cfg(feature = "postgres-support")]
                StorageDriverType::PostgreSQL => "postgresql",
            },
            "STORAGE_REDIS_URL": self.redis_url,
            "STORAGE_POSTGRES_URL": self.postgres_url,
            "SSL_ENABLED": self.ssl_enabled,
            "SSL_DOMAINS": self.ssl_domains,
            "SSL_ACME_EMAIL": self.ssl_acme_email,
            "SSL_CERT_DIR": self.ssl_cert_dir.to_string_lossy(),
            "SSL_PORT": self.ssl_port,
            "RULE_ENGINE": self.rule_engine,
            "INTERNAL_API_KEY": Self::hash_secret_for_storage(&self.internal_api_key),
            "CLUSTER_SHARED_SECRET": Self::hash_secret_for_storage(&self.cluster_shared_secret),
            "INIT_TOKEN": Self::hash_secret_for_storage(&self.init_token),
            "INITIALIZED": self.initialized
        });

        let content = serde_json::to_string_pretty(&config_data)
            .map_err(|e| format!("Failed to serialize config.json: {}", e))?;
        // Atomic write: persist to a temp file, then rename over the target,
        // so a crash mid-write never leaves a truncated config.json behind.
        let tmp_path = config_path.with_extension("json.tmp");
        fs::write(&tmp_path, &content)
            .map_err(|e| format!("Failed to write {}: {}", tmp_path.display(), e))?;
        fs::rename(&tmp_path, &config_path)
            .or_else(|_| {
                // Fall back to an explicit replace for filesystems where
                // rename-over-existing is restricted (rare on Windows).
                fs::copy(&tmp_path, &config_path).and_then(|_| fs::remove_file(&tmp_path))
            })
            .map_err(|e| format!("Failed to replace {}: {}", config_path.display(), e))?;
        tracing::info!("Configuration saved to {:?}", config_path);
        Ok(())
    }

    fn load_config_file(&mut self) {
        let config_path = self.config_path();
        if !config_path.exists() {
            return;
        }

        match fs::read_to_string(&config_path) {
            Ok(content) => match serde_json::from_str::<PersistedConfig>(&content) {
                Ok(cfg) => {
                    if let Some(v) = cfg.waf_port {
                        self.waf_port = v;
                    }
                    if let Some(v) = cfg.dashboard_password {
                        self.dashboard_password = v;
                    }
                    if let Some(v) = cfg.cors_origins {
                        self.cors_origins = v;
                    }
                    if let Some(v) = cfg.proxy_map {
                        self.proxy_map = v;
                    }
                    if let Some(v) = cfg.trust_private_backends {
                        self.trust_private_backends = v;
                    }
                    if let Some(v) = cfg.dashboard_path {
                        self.dashboard_path = v;
                    }
                    if let Some(v) = cfg.api_key {
                        self.api_key = v;
                    }
                    if let Some(v) = cfg.llm_model {
                        self.llm_model = v;
                    }
                    if let Some(v) = cfg.llm_base_url {
                        self.llm_base_url = v;
                    }
                    if let Some(v) = cfg.storage_driver {
                        self.storage_driver = v;
                    }
                    if let Some(v) = cfg.redis_url {
                        self.redis_url = v;
                    }
                    if let Some(v) = cfg.postgres_url {
                        self.postgres_url = v;
                    }
                    if let Some(v) = cfg.ssl_enabled {
                        self.ssl_enabled = v;
                    }
                    if let Some(v) = cfg.ssl_domains {
                        self.ssl_domains = v;
                    }
                    if let Some(v) = cfg.ssl_acme_email {
                        self.ssl_acme_email = v;
                    }
                    if let Some(v) = cfg.ssl_cert_dir {
                        self.ssl_cert_dir = v;
                    }
                    if let Some(v) = cfg.ssl_port {
                        self.ssl_port = v;
                    }
                    if let Some(v) = cfg.rule_engine {
                        self.rule_engine = v;
                    }
                    if let Some(v) = cfg.ip_reputation_providers {
                        self.ip_reputation_providers = v;
                    }
                    if let Some(v) = cfg.llm_quick_model {
                        self.llm_quick_model = v;
                    }
                    if let Some(v) = cfg.llm_quick_base_url {
                        self.llm_quick_base_url = v;
                    }
                    if let Some(v) = cfg.llm_quick_api_key {
                        self.llm_quick_api_key = v;
                    }
                    if let Some(v) = cfg.llm_deep_model {
                        self.llm_deep_model = v;
                    }
                    if let Some(v) = cfg.llm_deep_base_url {
                        self.llm_deep_base_url = v;
                    }
                    if let Some(v) = cfg.llm_deep_api_key {
                        self.llm_deep_api_key = v;
                    }
                    if let Some(v) = cfg.cluster_mode {
                        self.cluster_mode = v;
                    }
                    if let Some(v) = cfg.cluster_role {
                        self.cluster_role = v;
                    }
                    if let Some(v) = cfg.cluster_redis_url {
                        self.cluster_redis_url = Some(v);
                    }
                    if let Some(v) = cfg.waf_api_enabled {
                        self.waf_api_enabled = v;
                    }
                    if let Some(v) = cfg.waf_api_keys {
                        self.waf_api_keys = v;
                    }
                    if let Some(v) = cfg.auto_patch_enabled {
                        self.auto_patch_enabled = v;
                    }
                    if let Some(v) = cfg.internal_api_key {
                        self.internal_api_key = v;
                    }
                    if let Some(v) = cfg.cluster_shared_secret {
                        self.cluster_shared_secret = v;
                    }
                    if let Some(v) = cfg.init_token {
                        self.init_token = v;
                    }
                    if let Some(v) = cfg.initialized {
                        self.initialized = v;
                    }
                }
                Err(e) => tracing::error!("Failed to parse config.json: {}", e),
            },
            Err(e) => tracing::error!("Failed to load config.json: {}", e),
        }
    }

    fn apply_env_vars(&mut self) {
        if let Ok(v) = env::var("WAF_PORT") {
            if let Ok(port) = v.parse() {
                self.waf_port = port;
            }
        }
        if let Ok(v) = env::var("WAF_DASHBOARD_PASSWORD") {
            self.dashboard_password = v;
        }
        if let Ok(v) = env::var("WAF_CORS_ORIGINS") {
            if let Ok(origins) = serde_json::from_str(&v) {
                self.cors_origins = origins;
            }
        }
        if let Ok(v) = env::var("WAF_API_KEY") {
            self.api_key = v;
        }
        if let Ok(v) = env::var("WAF_TRUST_PRIVATE_BACKENDS") {
            self.trust_private_backends = v.to_lowercase() == "true";
        }
        if let Ok(v) = env::var("WAF_LLM_MODEL") {
            self.llm_model = v;
        }
        if let Ok(v) = env::var("WAF_LLM_BASE_URL") {
            self.llm_base_url = v;
        }
        if let Ok(v) = env::var("WAF_LLM_QUICK_MODEL") {
            self.llm_quick_model = v;
        }
        if let Ok(v) = env::var("WAF_LLM_QUICK_BASE_URL") {
            self.llm_quick_base_url = v;
        }
        if let Ok(v) = env::var("WAF_LLM_QUICK_API_KEY") {
            self.llm_quick_api_key = v;
        }
        if let Ok(v) = env::var("WAF_LLM_DEEP_MODEL") {
            self.llm_deep_model = v;
        }
        if let Ok(v) = env::var("WAF_LLM_DEEP_BASE_URL") {
            self.llm_deep_base_url = v;
        }
        if let Ok(v) = env::var("WAF_LLM_DEEP_API_KEY") {
            self.llm_deep_api_key = v;
        }
        if let Ok(v) = env::var("WAF_SESSION_TIMEOUT") {
            if let Ok(val) = v.parse() {
                self.session_timeout = val;
            }
        }
        if let Ok(v) = env::var("WAF_CACHE_TTL") {
            if let Ok(val) = v.parse() {
                self.cache_ttl = val;
            }
        }
        if let Ok(v) = env::var("WAF_SESSION_GC_INTERVAL") {
            if let Ok(val) = v.parse() {
                self.session_gc_interval = val;
            }
        }
        if let Ok(v) = env::var("WAF_CACHE_GC_INTERVAL") {
            if let Ok(val) = v.parse() {
                self.cache_gc_interval = val;
            }
        }
        if let Ok(v) = env::var("WAF_TRUST_HEADERS") {
            self.get_ip_from_headers.state = v.to_lowercase() == "true";
        }
        if let Ok(v) = env::var("WAF_IP_HEADER_ORDER") {
            if let Ok(order) = serde_json::from_str(&v) {
                self.get_ip_from_headers.order = order;
            }
        }
        if let Ok(v) = env::var("WAF_RATE_LIMIT") {
            if let Ok(val) = v.parse() {
                self.rate_limit_per_sec = val;
            }
        }
        if let Ok(v) = env::var("WAF_BAN_THRESHOLD") {
            if let Ok(val) = v.parse() {
                self.rate_ban_threshold = val;
            }
        }
        if let Ok(v) = env::var("WAF_BAN_DURATION") {
            if let Ok(val) = v.parse() {
                self.rate_ban_duration_min = val;
            }
        }
        if let Ok(v) = env::var("WAF_RATE_GC_INTERVAL") {
            if let Ok(val) = v.parse() {
                self.rate_gc_interval = val;
            }
        }
        if let Ok(v) = env::var("WAF_CC_URL_THRESHOLD") {
            if let Ok(val) = v.parse() {
                self.cc_url_threshold = val;
            }
        }
        if let Ok(v) = env::var("WAF_CC_UA_THRESHOLD") {
            if let Ok(val) = v.parse() {
                self.cc_ua_threshold = val;
            }
        }
        if let Ok(v) = env::var("WAF_CC_STRIKE_LIMIT") {
            if let Ok(val) = v.parse() {
                self.cc_strike_limit = val;
            }
        }
        if let Ok(v) = env::var("WAF_GRAY_ZONE_LIMIT") {
            if let Ok(val) = v.parse() {
                self.gray_zone_violation_limit = val;
            }
        }
        if let Ok(v) = env::var("WAF_GRAY_ZONE_BAN_DURATION") {
            if let Ok(val) = v.parse() {
                self.gray_zone_ban_duration_min = val;
            }
        }
        if let Ok(v) = env::var("WAF_CHALLENGE_SECRET") {
            self.challenge_secret = v;
        }
        if let Ok(v) = env::var("WAF_CHALLENGE_EXPIRE") {
            if let Ok(val) = v.parse() {
                self.challenge_expire = val;
            }
        }
        if let Ok(v) = env::var("WAF_MAX_UPLOAD_SIZE") {
            if let Ok(val) = v.parse() {
                self.upload_max_size = val;
            }
        }
        if let Ok(v) = env::var("WAF_DASHBOARD_PATH") {
            self.dashboard_path = v;
        }
        if let Ok(v) = env::var("WAF_LOG_AUTO_DELETE") {
            self.log_auto_delete = v.to_lowercase() == "true";
        }
        if let Ok(v) = env::var("WAF_LOG_RETENTION_DAYS") {
            if let Ok(val) = v.parse() {
                self.log_retention_days = val;
            }
        }
        if let Ok(v) = env::var("WAF_LOG_RETAIN_LIST") {
            self.log_retain = v;
        }
        if let Ok(v) = env::var("STORAGE_DRIVER") {
            match v.to_lowercase().as_str() {
                "msgpack" => self.storage_driver = StorageDriverType::MsgPack,
                #[cfg(feature = "redis-support")]
                "redis" => self.storage_driver = StorageDriverType::Redis,
                #[cfg(feature = "postgres-support")]
                "postgresql" => self.storage_driver = StorageDriverType::PostgreSQL,
                _ => tracing::warn!("Invalid STORAGE_DRIVER value: {}, using default", v),
            }
        }
        if let Ok(v) = env::var("STORAGE_REDIS_URL") {
            self.redis_url = v;
        }
        if let Ok(v) = env::var("STORAGE_POSTGRES_URL") {
            self.postgres_url = v;
        }
        if let Ok(v) = env::var("SSL_ENABLED") {
            self.ssl_enabled = v.to_lowercase() == "true";
        }
        if let Ok(v) = env::var("SSL_DOMAINS") {
            self.ssl_domains = v
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Ok(v) = env::var("SSL_ACME_EMAIL") {
            self.ssl_acme_email = v;
        }
        if let Ok(v) = env::var("SSL_CERT_DIR") {
            self.ssl_cert_dir = PathBuf::from(v);
        }
        if let Ok(v) = env::var("SSL_PORT") {
            if let Ok(port) = v.parse() {
                self.ssl_port = port;
            }
        }
        if let Ok(v) = env::var("WAF_INTERNAL_API_KEY") {
            self.internal_api_key = v;
        }
        if let Ok(v) = env::var("WAF_CLUSTER_SHARED_SECRET") {
            self.cluster_shared_secret = v;
        }
        if let Ok(v) = env::var("WAF_INIT_TOKEN") {
            self.init_token = v;
        }
    }

    fn hash_secret_for_storage(secret: &str) -> String {
        match hash_secret_if_needed(secret) {
            Ok(hashed) => hashed,
            Err(e) => {
                tracing::error!("Failed to hash secret before saving config: {}", e);
                secret.to_string()
            }
        }
    }

    fn normalize_persisted_secrets(&mut self) {
        self.dashboard_password =
            Self::normalize_secret_field("dashboard password", &self.dashboard_password);
    }

    fn normalize_secret_field(label: &str, value: &str) -> String {
        match hash_secret_if_needed(value) {
            Ok(hashed) => {
                if hashed != value {
                    tracing::info!("{} auto-hashed from plaintext to bcrypt", label);
                }
                hashed
            }
            Err(e) => {
                tracing::error!("Failed to auto-hash {}: {}", label, e);
                value.to_string()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time should be after UNIX_EPOCH")
            .as_nanos();
        std::env::temp_dir().join(format!("biubo-settings-test-{}", nanos))
    }

    #[test]
    fn test_has_llm_api_key_checks_all_supported_sources() {
        let mut settings = Settings::default();
        assert!(!settings.has_llm_api_key());

        settings.api_key = "legacy".to_string();
        assert!(settings.has_llm_api_key());

        settings.api_key.clear();
        settings.llm_quick_api_key = "quick".to_string();
        assert!(settings.has_llm_api_key());

        settings.llm_quick_api_key.clear();
        settings.llm_deep_api_key = "deep".to_string();
        assert!(settings.has_llm_api_key());
    }

    #[test]
    fn test_save_config_hashes_and_scrubs_sensitive_fields() {
        let temp_dir = unique_temp_dir();
        std::fs::create_dir_all(&temp_dir).unwrap();

        let mut settings = Settings::default();
        settings.project_root = temp_dir.clone();
        settings.dashboard_password = "dashboard-pass".to_string();
        settings.internal_api_key = "internal-secret".to_string();
        settings.cluster_shared_secret = "cluster-secret".to_string();
        settings.init_token = "init-secret".to_string();
        settings.api_key = "legacy-llm-key".to_string();
        settings.llm_quick_api_key = "quick-key".to_string();
        settings.llm_deep_api_key = "deep-key".to_string();

        settings.save_config();

        let content = std::fs::read_to_string(temp_dir.join("config.json")).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&content).unwrap();

        let dashboard_password = parsed["DASHBOARD_PASSWORD"].as_str().unwrap();
        let internal_api_key = parsed["INTERNAL_API_KEY"].as_str().unwrap();
        let cluster_secret = parsed["CLUSTER_SHARED_SECRET"].as_str().unwrap();
        let init_token = parsed["INIT_TOKEN"].as_str().unwrap();

        assert!(dashboard_password.starts_with("$2"));
        assert!(internal_api_key.starts_with("$2"));
        assert!(cluster_secret.starts_with("$2"));
        assert!(init_token.starts_with("$2"));
        assert!(parsed.get("API_KEY").is_none());
        assert!(parsed.get("LLM_QUICK_API_KEY").is_none());
        assert!(parsed.get("LLM_DEEP_API_KEY").is_none());

        let _ = std::fs::remove_dir_all(temp_dir);
    }
}
