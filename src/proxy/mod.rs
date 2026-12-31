pub mod http;
pub mod ws;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use anyhow::Result;
use axum::Router;
use axum::extract::State;
use axum::response::IntoResponse;
use axum::routing::{any, get, post};
use reqwest::Client;
use serde_json::json;

use crate::compact::CompactCircuitBreaker;
use crate::compact::memory::SessionHistoryCache;
use crate::config::AppConfig;
use crate::net;
use crate::pool::AccountPool;
use crate::safety::{redact_proxy_setting, redact_url};

#[derive(Debug)]
pub struct ProxyMetrics {
    pub started_at: Instant,
    pub total_requests: AtomicU64,
    pub ws_tunnels: AtomicU64,
    pub compact_native_ok: AtomicU64,
    pub compact_plaintext_ok: AtomicU64,
    pub compact_fallback_original: AtomicU64,
    pub compact_errors: AtomicU64,
}

impl Default for ProxyMetrics {
    fn default() -> Self {
        Self {
            started_at: Instant::now(),
            total_requests: AtomicU64::new(0),
            ws_tunnels: AtomicU64::new(0),
            compact_native_ok: AtomicU64::new(0),
            compact_plaintext_ok: AtomicU64::new(0),
            compact_fallback_original: AtomicU64::new(0),
            compact_errors: AtomicU64::new(0),
        }
    }
}

pub struct AppState {
    pub config: AppConfig,
    pub http_client: Client,
    pub pool: AccountPool,
    pub history_cache: SessionHistoryCache,
    pub circuit_breaker: CompactCircuitBreaker,
    pub metrics: ProxyMetrics,
}

impl AppState {
    pub fn build(config: AppConfig) -> Result<Arc<Self>> {
        let http_client = net::build_http_client(&config.server)?;
        let pool = AccountPool::open(config.pool.clone())?;
        let history_cache = SessionHistoryCache::new();
        let circuit_breaker = CompactCircuitBreaker::new(
            config.compact.circuit_breaker_failures,
            config.compact.circuit_breaker_cooldown_secs,
        );

        Ok(Arc::new(Self {
            config,
            http_client,
            pool,
            history_cache,
            circuit_breaker,
            metrics: ProxyMetrics::default(),
        }))
    }

    pub fn upstream_http_url(&self, sub_path: &str, query: Option<&str>) -> String {
        let base = self.config.upstream_base();
        let normalized = if sub_path.starts_with('/') {
            sub_path.to_string()
        } else {
            format!("/{sub_path}")
        };
        match query {
            Some(q) if !q.is_empty() => format!("{base}{normalized}?{q}"),
            _ => format!("{base}{normalized}"),
        }
    }

    pub fn upstream_ws_url(&self, sub_path: &str, query: Option<&str>) -> String {
        let http_url = self.upstream_http_url(sub_path, query);
        if let Some(rest) = http_url.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = http_url.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            http_url
        }
    }
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route(
            "/backend-api/codex/responses",
            get(ws::handle_responses_ws).post(http::handle_responses_http),
        )
        .route(
            "/backend-api/codex/responses/compact",
            post(http::handle_responses_compact_unary),
        )
        .route("/backend-api/codex/{*rest}", any(http::proxy_subpath))
        .route(
            "/v1/responses",
            get(ws::handle_responses_ws).post(http::handle_responses_http),
        )
        .route(
            "/v1/responses/compact",
            post(http::handle_responses_compact_unary),
        )
        .route("/v1/{*rest}", any(http::proxy_subpath))
        .route(
            "/responses",
            get(ws::handle_responses_ws).post(http::handle_responses_http),
        )
        .route(
            "/responses/compact",
            post(http::handle_responses_compact_unary),
        )
        .with_state(state)
}

async fn healthz(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let (account_count, active_count) = state.pool.store().count_accounts().unwrap_or((0, 0));
    let detected_proxy = net::resolve_upstream_proxy(
        &state.config.server.upstream_proxy,
        "chatgpt.com",
    )
    .map(|u| redact_url(&u));
    let cache_stats = state.history_cache.stats();

    axum::Json(json!({
        "status": "ok",
        "service": "easy-codex",
        "version": env!("CARGO_PKG_VERSION"),
        "pid": std::process::id(),
        "uptime_secs": state.metrics.started_at.elapsed().as_secs(),
        "listen": state.config.server.listen,
        "upstream_proxy": redact_proxy_setting(&state.config.server.upstream_proxy),
        "detected_proxy": detected_proxy,
        "compact_enabled": state.config.compact.enabled,
        "compact_model": state.config.compact.model,
        "compact_mode": state.config.compact.mode,
        "compact_fallback": state.config.compact.fallback,
        "pool_mode": state.config.pool.mode,
        "pool_include_client_passthrough": state.config.pool.include_client_passthrough,
        "pool_accounts": account_count,
        "pool_active_accounts": active_count,
        "metrics": {
            "total_requests": state.metrics.total_requests.load(Ordering::Relaxed),
            "ws_tunnels": state.metrics.ws_tunnels.load(Ordering::Relaxed),
            "compact_native_ok": state.metrics.compact_native_ok.load(Ordering::Relaxed),
            "compact_plaintext_ok": state.metrics.compact_plaintext_ok.load(Ordering::Relaxed),
            "compact_fallback_original": state.metrics.compact_fallback_original.load(Ordering::Relaxed),
            "compact_errors": state.metrics.compact_errors.load(Ordering::Relaxed),
            "history_cache_sessions": cache_stats.sessions,
            "history_cache_bytes": cache_stats.total_bytes,
        }
    }))
}
