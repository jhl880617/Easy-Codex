use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub compact: CompactConfig,
    #[serde(default)]
    pub pool: PoolConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_upstream_base_url")]
    pub upstream_base_url: String,
    #[serde(default = "default_upstream_proxy")]
    pub upstream_proxy: String,
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
    #[serde(default = "default_request_timeout_secs")]
    pub request_timeout_secs: u64,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            upstream_base_url: default_upstream_base_url(),
            upstream_proxy: default_upstream_proxy(),
            connect_timeout_secs: default_connect_timeout_secs(),
            request_timeout_secs: default_request_timeout_secs(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompactMode {
    Native,
    Plaintext,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompactFallback {
    Plaintext,
    OriginalModel,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_compact_model")]
    pub model: String,
    #[serde(default)]
    pub reasoning_effort: String,
    #[serde(default = "default_compact_mode")]
    pub mode: CompactMode,
    #[serde(default = "default_compact_fallback")]
    pub fallback: CompactFallback,
    #[serde(default = "default_compact_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default = "default_circuit_breaker_failures")]
    pub circuit_breaker_failures: u32,
    #[serde(default = "default_circuit_breaker_cooldown_secs")]
    pub circuit_breaker_cooldown_secs: u64,
}

impl CompactConfig {
    /// Whether the in-memory session history mirror is needed for plaintext compaction or fallback.
    pub fn needs_history_cache(&self) -> bool {
        self.enabled
            && (self.mode == CompactMode::Plaintext || self.fallback == CompactFallback::Plaintext)
    }
}

impl Default for CompactConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            model: default_compact_model(),
            reasoning_effort: String::new(),
            mode: default_compact_mode(),
            fallback: default_compact_fallback(),
            timeout_secs: default_compact_timeout_secs(),
            circuit_breaker_failures: default_circuit_breaker_failures(),
            circuit_breaker_cooldown_secs: default_circuit_breaker_cooldown_secs(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoolMode {
    PassthroughIfEmpty,
    PoolOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolConfig {
    #[serde(default = "default_pool_mode")]
    pub mode: PoolMode,
    #[serde(default = "default_true")]
    pub include_client_passthrough: bool,
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    #[serde(default)]
    pub allow_mid_session_failover: bool,
    #[serde(default = "default_cooldown_429_secs")]
    pub cooldown_429_secs: u64,
    #[serde(default = "default_sticky_session_ttl_secs")]
    pub sticky_session_ttl_secs: u64,
    #[serde(default = "default_refresh_leeway_secs")]
    pub refresh_leeway_secs: u64,
    #[serde(default = "default_oauth_client_id")]
    pub oauth_client_id: String,
    #[serde(default = "default_oauth_authorize_endpoint")]
    pub oauth_authorize_endpoint: String,
    #[serde(default = "default_oauth_token_endpoint")]
    pub oauth_token_endpoint: String,
    #[serde(default = "default_oauth_redirect_port")]
    pub oauth_redirect_port: u16,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            mode: default_pool_mode(),
            include_client_passthrough: true,
            data_dir: default_data_dir(),
            allow_mid_session_failover: false,
            cooldown_429_secs: default_cooldown_429_secs(),
            sticky_session_ttl_secs: default_sticky_session_ttl_secs(),
            refresh_leeway_secs: default_refresh_leeway_secs(),
            oauth_client_id: default_oauth_client_id(),
            oauth_authorize_endpoint: default_oauth_authorize_endpoint(),
            oauth_token_endpoint: default_oauth_token_endpoint(),
            oauth_redirect_port: default_oauth_redirect_port(),
        }
    }
}

pub fn home_dir() -> PathBuf {
    std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."))
}

pub fn expand_tilde(path: &Path) -> PathBuf {
    if let Some(s) = path.to_str() {
        if s == "~" {
            return home_dir();
        }
        if let Some(rest) = s.strip_prefix("~/") {
            return home_dir().join(rest);
        }
    }
    path.to_path_buf()
}

pub fn standard_config_path() -> PathBuf {
    home_dir()
        .join(".config")
        .join("easy-codex")
        .join("config.toml")
}

pub fn standard_data_dir() -> PathBuf {
    home_dir()
        .join(".local")
        .join("share")
        .join("easy-codex")
}

impl AppConfig {
    /// Resolve which config file path should be read (or edited by CLI config helpers).
    pub fn resolve_existing_config_path(explicit: Option<&Path>) -> Option<PathBuf> {
        if let Some(p) = explicit {
            return Some(expand_tilde(p));
        }
        let local = PathBuf::from("config.toml");
        if local.exists() {
            return Some(local);
        }
        let std_path = standard_config_path();
        if std_path.exists() {
            return Some(std_path);
        }
        None
    }

    pub fn load(path: Option<&Path>) -> Result<Self> {
        let mut cfg = match path {
            Some(p) => {
                let expanded = expand_tilde(p);
                let raw = std::fs::read_to_string(&expanded)
                    .with_context(|| format!("failed to read config file {}", expanded.display()))?;
                toml::from_str(&raw)
                    .with_context(|| format!("failed to parse TOML config {}", expanded.display()))?
            }
            None => {
                if let Some(found) = Self::resolve_existing_config_path(None) {
                    let raw = std::fs::read_to_string(&found)
                        .with_context(|| format!("failed to read {}", found.display()))?;
                    toml::from_str(&raw)
                        .with_context(|| format!("failed to parse {}", found.display()))?
                } else {
                    Self::default()
                }
            }
        };
        cfg.pool.data_dir = expand_tilde(&cfg.pool.data_dir);
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        let addr: SocketAddr = self
            .server
            .listen
            .parse()
            .with_context(|| format!("invalid server.listen address: {}", self.server.listen))?;
        if !addr.ip().is_loopback() {
            bail!(
                "refusing to bind non-loopback address {}: easy-codex must only listen on 127.0.0.1 or [::1]",
                addr
            );
        }
        let upstream = self.server.upstream_base_url.trim();
        if !(upstream.starts_with("https://") || upstream.starts_with("http://127.0.0.1")) {
            bail!(
                "server.upstream_base_url must use https:// (or http://127.0.0.1 for local tests): {upstream}"
            );
        }
        if self.compact.enabled && self.compact.model.trim().is_empty() {
            bail!("compact.model cannot be empty when compact.enabled = true");
        }
        Ok(())
    }

    pub fn upstream_base(&self) -> &str {
        self.server.upstream_base_url.trim_end_matches('/')
    }

    pub fn listen_addr(&self) -> Result<SocketAddr> {
        Ok(self.server.listen.parse()?)
    }
}

fn default_listen() -> String {
    "127.0.0.1:18080".to_string()
}

fn default_upstream_base_url() -> String {
    "https://chatgpt.com/backend-api/codex".to_string()
}

fn default_upstream_proxy() -> String {
    "auto".to_string()
}

fn default_connect_timeout_secs() -> u64 {
    30
}

fn default_request_timeout_secs() -> u64 {
    300
}

fn default_true() -> bool {
    true
}

fn default_compact_model() -> String {
    "gpt-6-luna".to_string()
}

fn default_compact_mode() -> CompactMode {
    CompactMode::Native
}

fn default_compact_fallback() -> CompactFallback {
    CompactFallback::Plaintext
}

fn default_compact_timeout_secs() -> u64 {
    240
}

fn default_circuit_breaker_failures() -> u32 {
    3
}

fn default_circuit_breaker_cooldown_secs() -> u64 {
    180
}

fn default_pool_mode() -> PoolMode {
    PoolMode::PassthroughIfEmpty
}

fn default_data_dir() -> PathBuf {
    standard_data_dir()
}

fn default_cooldown_429_secs() -> u64 {
    300
}

fn default_sticky_session_ttl_secs() -> u64 {
    86400
}

fn default_refresh_leeway_secs() -> u64 {
    300
}

fn default_oauth_client_id() -> String {
    "app_EMoamEEZ73f0CkXaXp7hrann".to_string()
}

fn default_oauth_authorize_endpoint() -> String {
    "https://auth.openai.com/oauth/authorize".to_string()
}

fn default_oauth_token_endpoint() -> String {
    "https://auth.openai.com/oauth/token".to_string()
}

fn default_oauth_redirect_port() -> u16 {
    1455
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_loopback_bind() {
        let mut cfg = AppConfig::default();
        cfg.server.listen = "0.0.0.0:18080".to_string();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn accepts_default_config() {
        let cfg = AppConfig::default();
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.compact.model, "gpt-6-luna");
        assert_eq!(cfg.compact.mode, CompactMode::Native);
        assert_eq!(cfg.compact.fallback, CompactFallback::Plaintext);
        assert!(!cfg.pool.allow_mid_session_failover);
    }
}
