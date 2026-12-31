use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use axum::Router;
use axum::extract::{Query, State};
use axum::response::Html;
use axum::routing::get;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use rand::Rng;
use reqwest::Client;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex as AsyncMutex, oneshot};
use url::Url;

use crate::config::PoolConfig;
use crate::pool::store::{AccountStatus, AccountStore, NewAccountInput, StoredAccount};

#[derive(Debug, Default)]
pub struct JwtClaimsSummary {
    pub exp: Option<i64>,
    pub email: Option<String>,
    pub chatgpt_account_id: Option<String>,
}

/// Decode unverified JWT payload claims strictly to read `exp`, `email`, and `chatgpt_account_id`.
pub fn parse_jwt_claims(jwt: &str) -> JwtClaimsSummary {
    let mut parts = jwt.split('.');
    let _header = parts.next();
    let Some(payload_b64) = parts.next() else {
        return JwtClaimsSummary::default();
    };
    let Ok(bytes) = URL_SAFE_NO_PAD.decode(payload_b64) else {
        return JwtClaimsSummary::default();
    };
    let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
        return JwtClaimsSummary::default();
    };

    let exp = v.get("exp").and_then(Value::as_i64);
    let email = v
        .get("email")
        .or_else(|| v.pointer("/https:~1~1api.openai.com~1profile/email"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let chatgpt_account_id = v
        .pointer("/https:~1~1api.openai.com~1auth/chatgpt_account_id")
        .or_else(|| v.get("chatgpt_account_id"))
        .and_then(Value::as_str)
        .map(str::to_owned);

    JwtClaimsSummary {
        exp,
        email,
        chatgpt_account_id,
    }
}

/// Parse a Codex CLI `auth.json` file into a `NewAccountInput`.
/// Supports both nested `{"tokens": {"access_token": ...}}` and flat top-level fields.
pub fn parse_codex_auth_file(path: &Path, label: String) -> Result<NewAccountInput> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read auth file {}", path.display()))?;
    let v: Value = serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse JSON from {}", path.display()))?;

    let token_obj = v.get("tokens").unwrap_or(&v);
    let access_token = token_obj
        .get("access_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("missing tokens.access_token in {}", path.display()))?
        .to_string();

    let refresh_token = token_obj
        .get("refresh_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let id_token = token_obj
        .get("id_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let access_claims = parse_jwt_claims(&access_token);
    let id_claims = id_token
        .as_deref()
        .map(parse_jwt_claims)
        .unwrap_or_default();

    let chatgpt_account_id = token_obj
        .get("account_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(access_claims.chatgpt_account_id)
        .or(id_claims.chatgpt_account_id);

    let email = id_claims.email.or(access_claims.email);
    let expires_at = access_claims.exp;

    Ok(NewAccountInput {
        label,
        email,
        chatgpt_account_id,
        access_token,
        refresh_token,
        id_token,
        expires_at,
    })
}

/// Build the official Codex CLI compatible OAuth 2.0 PKCE authorization URL.
pub fn build_oauth_authorize_url(
    cfg: &PoolConfig,
    redirect_uri: &str,
    code_challenge: &str,
    state: &str,
) -> Result<String> {
    let mut url = Url::parse(&cfg.oauth_authorize_endpoint)
        .with_context(|| format!("invalid oauth_authorize_endpoint: {}", cfg.oauth_authorize_endpoint))?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &cfg.oauth_client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", "openid profile email offline_access")
        .append_pair("code_challenge", code_challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("id_token_add_organizations", "true")
        .append_pair("codex_cli_simplified_flow", "true")
        .append_pair("originator", "codex_cli_rs")
        .append_pair("state", state);
    Ok(url.to_string())
}

fn generate_pkce_pair() -> (String, String) {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill(&mut bytes);
    let verifier = URL_SAFE_NO_PAD.encode(bytes);
    let digest = Sha256::digest(verifier.as_bytes());
    let challenge = URL_SAFE_NO_PAD.encode(digest);
    (verifier, challenge)
}

fn generate_oauth_state() -> String {
    let mut bytes = [0u8; 24];
    rand::thread_rng().fill(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

#[derive(Debug, Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

struct CallbackShared {
    expected_state: String,
    tx: Mutex<Option<oneshot::Sender<Result<String>>>>,
}

/// Interactive browser OAuth 2.0 PKCE login matching official Codex CLI protocol.
///
/// Opens a loopback callback listener on `127.0.0.1:<oauth_redirect_port>` (default 1455),
/// prints/opens the authorization URL, exchanges the authorization code for tokens, and
/// returns a `NewAccountInput` ready to be encrypted into Easy-Codex's local SQLite store.
/// Never touches `~/.codex/auth.json`.
pub async fn run_browser_oauth_login(
    cfg: &PoolConfig,
    client: &Client,
    label: String,
    open_browser: bool,
    timeout_secs: u64,
) -> Result<NewAccountInput> {
    let port = cfg.oauth_redirect_port;
    let redirect_uri = format!("http://localhost:{port}/auth/callback");
    let (code_verifier, code_challenge) = generate_pkce_pair();
    let state = generate_oauth_state();
    let auth_url = build_oauth_authorize_url(cfg, &redirect_uri, &code_challenge, &state)?;

    let bind_addr = format!("127.0.0.1:{port}");
    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .with_context(|| {
            format!(
                "failed to bind OAuth callback listener on {bind_addr} (is another Codex login already running on port {port}?)"
            )
        })?;

    let (tx, rx) = oneshot::channel::<Result<String>>();
    let shared = Arc::new(CallbackShared {
        expected_state: state,
        tx: Mutex::new(Some(tx)),
    });

    let app = Router::new()
        .route("/auth/callback", get(oauth_callback_handler))
        .with_state(shared);

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    println!("正在为账号 '{label}' 启动官方 Codex OAuth 2.0 PKCE 浏览器授权...");
    println!("回调监听: {redirect_uri}");
    println!("授权链接:\n  {auth_url}");
    if open_browser {
        println!(
            "\n提示：正在尝试自动打开默认浏览器；如需登录第二个不同账号，可按 Ctrl+C 后改用 `--no-browser` 并粘贴链接到 Chrome 无痕窗口/其他 Profile。"
        );
        let _ = try_open_browser(&auth_url);
    } else {
        println!("\n请将上方授权链接复制到浏览器（建议无痕窗口或独立 Profile，避免与主号串号）完成登录...");
    }
    println!("等待浏览器授权回调（超时 {timeout_secs}s）...");

    let code = match tokio::time::timeout(Duration::from_secs(timeout_secs.max(30)), rx).await {
        Ok(Ok(res)) => res?,
        Ok(Err(_)) => bail!("OAuth callback channel closed unexpectedly"),
        Err(_) => bail!("OAuth login timed out after {timeout_secs}s"),
    };

    let _ = shutdown_tx.send(());
    let _ = server_handle.await;

    exchange_oauth_code_for_account(cfg, client, label, &code, &code_verifier, &redirect_uri).await
}

async fn oauth_callback_handler(
    State(shared): State<Arc<CallbackShared>>,
    Query(q): Query<CallbackQuery>,
) -> Html<&'static str> {
    let result = if let Some(err) = q.error {
        let desc = q.error_description.unwrap_or_default();
        Err(anyhow!("OAuth authorization denied: {err} {desc}"))
    } else if q.state.as_deref() != Some(shared.expected_state.as_str()) {
        Err(anyhow!("OAuth state mismatch (possible CSRF or stale tab)"))
    } else if let Some(code) = q.code.filter(|c| !c.trim().is_empty()) {
        Ok(code)
    } else {
        Err(anyhow!("OAuth callback missing authorization code"))
    };

    let is_ok = result.is_ok();
    if let Ok(mut guard) = shared.tx.lock()
        && let Some(sender) = guard.take()
    {
        let _ = sender.send(result);
    }

    if is_ok {
        Html(
            "<!doctype html><html><head><meta charset='utf-8'><title>Easy-Codex 登录成功</title></head>\
             <body style='font-family:-apple-system,sans-serif;max-width:520px;margin:80px auto;text-align:center'>\
             <h2>Easy-Codex 授权成功</h2>\
             <p>已收到 OAuth 授权码，正在加密写入本地账号池。你现在可以关闭此浏览器标签页并返回终端。</p>\
             </body></html>",
        )
    } else {
        Html(
            "<!doctype html><html><head><meta charset='utf-8'><title>Easy-Codex 授权失败</title></head>\
             <body style='font-family:-apple-system,sans-serif;max-width:520px;margin:80px auto;text-align:center'>\
             <h2>Easy-Codex 授权未完成</h2>\
             <p>请返回终端查看具体错误信息。</p>\
             </body></html>",
        )
    }
}

pub async fn exchange_oauth_code_for_account(
    cfg: &PoolConfig,
    client: &Client,
    label: String,
    code: &str,
    code_verifier: &str,
    redirect_uri: &str,
) -> Result<NewAccountInput> {
    let form = [
        ("grant_type", "authorization_code"),
        ("client_id", cfg.oauth_client_id.as_str()),
        ("code", code),
        ("code_verifier", code_verifier),
        ("redirect_uri", redirect_uri),
    ];

    let resp = client
        .post(&cfg.oauth_token_endpoint)
        .header("originator", "codex_cli_rs")
        .header("user-agent", "codex_cli_rs/0.180.0 (Mac OS; arm64)")
        .form(&form)
        .send()
        .await
        .context("failed to reach OAuth token endpoint (check proxy settings)")?;

    let status = resp.status();
    let body_text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        bail!(
            "OAuth token exchange failed (HTTP {}): {}",
            status.as_u16(),
            extract_safe_oauth_error(&body_text)
        );
    }

    let parsed: OAuthTokenResponse =
        serde_json::from_str(&body_text).context("failed to parse OAuth token exchange JSON")?;
    let access_token = parsed
        .access_token
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow!("OAuth token response missing access_token"))?;
    let refresh_token = parsed.refresh_token.filter(|s| !s.trim().is_empty());
    let id_token = parsed.id_token.filter(|s| !s.trim().is_empty());

    let access_claims = parse_jwt_claims(&access_token);
    let id_claims = id_token
        .as_deref()
        .map(parse_jwt_claims)
        .unwrap_or_default();
    let expires_at = access_claims
        .exp
        .or_else(|| parsed.expires_in.map(|sec| Utc::now().timestamp() + sec));

    Ok(NewAccountInput {
        label,
        email: id_claims.email.or(access_claims.email),
        chatgpt_account_id: access_claims
            .chatgpt_account_id
            .or(id_claims.chatgpt_account_id),
        access_token,
        refresh_token,
        id_token,
        expires_at,
    })
}

fn try_open_browser(url: &str) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("/usr/bin/open")
            .arg(url)
            .spawn()
            .context("failed to launch browser via open")?;
    }
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("xdg-open")
            .arg(url)
            .spawn()
            .context("failed to launch browser via xdg-open")?;
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct OAuthTokenResponse {
    access_token: Option<String>,
    refresh_token: Option<String>,
    id_token: Option<String>,
    expires_in: Option<i64>,
}

/// Per-account serialized OAuth token refresher with exponential backoff + jitter
/// and immediate circuit-breaking on `invalid_grant` / `refresh_token_reused`.
pub struct OAuthRefresher {
    locks: Mutex<HashMap<String, Arc<AsyncMutex<()>>>>,
}

impl Default for OAuthRefresher {
    fn default() -> Self {
        Self::new()
    }
}

impl OAuthRefresher {
    pub fn new() -> Self {
        Self {
            locks: Mutex::new(HashMap::new()),
        }
    }

    fn account_lock(&self, account_id: &str) -> Arc<AsyncMutex<()>> {
        let mut map = self.locks.lock().expect("refresh lock map poisoned");
        map.entry(account_id.to_string())
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    }

    /// Ensure `account` has a fresh access token, refreshing serially under a per-account mutex if needed.
    pub async fn ensure_fresh(
        &self,
        store: &AccountStore,
        cfg: &PoolConfig,
        client: &Client,
        account_id: &str,
    ) -> Result<StoredAccount> {
        let acc = store
            .get_account(account_id)?
            .ok_or_else(|| anyhow!("account not found: {account_id}"))?;

        if !needs_refresh(&acc, cfg.refresh_leeway_secs) {
            return Ok(acc);
        }

        let lock = self.account_lock(&acc.id);
        let _guard = lock.lock().await;

        // Cross-process exclusive file lock so `serve`, `quota`, and `account check`
        // never race on the same single-use OAuth refresh token across processes.
        let lock_dir = store.data_dir().join("locks");
        let lock_account_id = acc.id.clone();
        let _file_lock = tokio::task::spawn_blocking(move || {
            acquire_cross_process_refresh_lock(&lock_dir, &lock_account_id)
        })
        .await
        .context("cross-process OAuth lock task failed")??;

        // Re-check inside BOTH in-process and cross-process locks in case another
        // turn or process already refreshed this account.
        let fresh = store
            .get_account(&acc.id)?
            .ok_or_else(|| anyhow!("account disappeared during refresh: {}", acc.id))?;
        if fresh.status == AccountStatus::NeedsReauth {
            bail!(
                "account '{}' requires re-authentication ({})",
                fresh.label,
                fresh.last_error.as_deref().unwrap_or("refresh rejected")
            );
        }
        if !needs_refresh(&fresh, cfg.refresh_leeway_secs) {
            return Ok(fresh);
        }

        let now = Utc::now().timestamp();
        if let Some(retry_after) = fresh.refresh_retry_after
            && retry_after > now
        {
            // If current access token is not yet expired, keep using it during backoff.
            if fresh.expires_at.is_some_and(|exp| exp > now + 15) {
                return Ok(fresh);
            }
            bail!(
                "account '{}' refresh is in backoff for {}s ({})",
                fresh.label,
                retry_after - now,
                fresh.last_error.as_deref().unwrap_or("transient error")
            );
        }

        let Some(rt) = fresh.refresh_token.as_deref() else {
            // Access-token-only account; cannot refresh.
            if fresh.expires_at.is_some_and(|exp| exp <= now) {
                store.mark_needs_reauth(&fresh.id, "access token expired and no refresh_token")?;
                bail!(
                    "account '{}' access token expired and no refresh_token stored",
                    fresh.label
                );
            }
            return Ok(fresh);
        };

        tracing::info!(
            account = %fresh.label,
            "refreshing OAuth access token serially"
        );

        let payload = serde_json::json!({
            "client_id": cfg.oauth_client_id,
            "grant_type": "refresh_token",
            "refresh_token": rt,
            "scope": "openid profile email"
        });

        let resp_res = client
            .post(&cfg.oauth_token_endpoint)
            .header("originator", "codex_cli_rs")
            .header("user-agent", "codex_cli_rs/0.180.0 (Mac OS; arm64)")
            .json(&payload)
            .send()
            .await;

        let resp = match resp_res {
            Ok(r) => r,
            Err(e) => {
                let reason = format!("refresh network error: {e}");
                apply_transient_backoff(store, &fresh, &reason)?;
                if fresh.expires_at.is_some_and(|exp| exp > now + 15) {
                    return Ok(fresh);
                }
                return Err(anyhow!(reason));
            }
        };

        let status = resp.status();
        let body_text = resp.text().await.unwrap_or_default();

        if status.is_success() {
            let parsed: OAuthTokenResponse = serde_json::from_str(&body_text)
                .context("failed to parse OAuth refresh response JSON")?;
            let new_access = parsed
                .access_token
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| fresh.access_token.clone());
            let claims = parse_jwt_claims(&new_access);
            let new_expires = claims
                .exp
                .or_else(|| parsed.expires_in.map(|sec| Utc::now().timestamp() + sec));

            store.update_tokens(
                &fresh.id,
                &new_access,
                parsed.refresh_token.as_deref(),
                parsed.id_token.as_deref(),
                new_expires,
            )?;
            tracing::info!(account = %fresh.label, "OAuth access token refreshed successfully");
            return store
                .get_account(&fresh.id)?
                .ok_or_else(|| anyhow!("failed to reload refreshed account"));
        }

        let lower = body_text.to_ascii_lowercase();
        let is_permanent = status.as_u16() == 400
            || status.as_u16() == 401
            || status.as_u16() == 403
            || lower.contains("invalid_grant")
            || lower.contains("refresh_token_reused")
            || lower.contains("revoked")
            || lower.contains("banned");

        if is_permanent {
            let safe_reason = format!(
                "permanent OAuth refresh refusal (HTTP {}): {}",
                status.as_u16(),
                extract_safe_oauth_error(&body_text)
            );
            store.mark_needs_reauth(&fresh.id, &safe_reason)?;
            tracing::warn!(account = %fresh.label, status = status.as_u16(), "account marked needs_reauth; stopping refresh retries");
            bail!("account '{}' requires re-login: {safe_reason}", fresh.label);
        }

        let safe_reason = format!(
            "transient OAuth refresh failure (HTTP {}): {}",
            status.as_u16(),
            extract_safe_oauth_error(&body_text)
        );
        apply_transient_backoff(store, &fresh, &safe_reason)?;
        if fresh.expires_at.is_some_and(|exp| exp > now + 15) {
            return Ok(fresh);
        }
        bail!("{safe_reason}")
    }
}

fn needs_refresh(acc: &StoredAccount, leeway_secs: u64) -> bool {
    let Some(exp) = acc.expires_at else {
        return false;
    };
    let now = Utc::now().timestamp();
    exp <= now + leeway_secs as i64
}

struct CrossProcessRefreshLock {
    file: std::fs::File,
}

impl Drop for CrossProcessRefreshLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn acquire_cross_process_refresh_lock(
    lock_dir: &Path,
    account_id: &str,
) -> Result<CrossProcessRefreshLock> {
    crate::crypto::ensure_secure_dir(lock_dir)?;
    let safe_id: String = account_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let lock_path = lock_dir.join(format!("refresh_{safe_id}.lock"));
    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("failed to open OAuth refresh lock {}", lock_path.display()))?;
    let _ = crate::crypto::set_file_mode_0600(&lock_path);
    file.lock()
        .with_context(|| format!("failed to acquire cross-process lock {}", lock_path.display()))?;
    Ok(CrossProcessRefreshLock { file })
}

fn apply_transient_backoff(
    store: &AccountStore,
    acc: &StoredAccount,
    reason: &str,
) -> Result<()> {
    let next_fail = acc.refresh_fail_count.saturating_add(1);
    let exp_secs = 30u64
        .saturating_mul(1u64 << next_fail.saturating_sub(1).min(7))
        .min(3600);
    let jitter_secs: u64 = rand::thread_rng().gen_range(0..15);
    let retry_after = Utc::now().timestamp() + (exp_secs + jitter_secs) as i64;
    store.record_refresh_backoff(&acc.id, next_fail, retry_after, reason)?;
    tracing::warn!(
        account = %acc.label,
        attempt = next_fail,
        backoff_secs = exp_secs + jitter_secs,
        "OAuth refresh deferred with exponential backoff"
    );
    Ok(())
}

fn extract_safe_oauth_error(body: &str) -> String {
    if let Ok(v) = serde_json::from_str::<Value>(body) {
        if let Some(code) = v.get("error").and_then(Value::as_str) {
            return code.to_string();
        }
        if let Some(code) = v.pointer("/error/code").and_then(Value::as_str) {
            return code.to_string();
        }
    }
    "upstream_oauth_error".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_official_codex_pkce_authorize_url() {
        let cfg = PoolConfig::default();
        let (verifier, challenge) = generate_pkce_pair();
        assert!(!verifier.is_empty());
        assert!(!challenge.is_empty());
        let url = build_oauth_authorize_url(
            &cfg,
            "http://localhost:1455/auth/callback",
            &challenge,
            "state123",
        )
        .unwrap();
        assert!(url.starts_with("https://auth.openai.com/oauth/authorize?"));
        assert!(url.contains("client_id=app_EMoamEEZ73f0CkXaXp7hrann"));
        assert!(url.contains("code_challenge_method=S256"));
        assert!(url.contains("codex_cli_simplified_flow=true"));
        assert!(url.contains("id_token_add_organizations=true"));
        assert!(url.contains("state=state123"));
    }

    #[test]
    fn parses_jwt_claims_without_verification() {
        let payload = serde_json::json!({
            "exp": 1900000000i64,
            "email": "test@example.com",
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "acct_xyz"
            }
        });
        let b64 = URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes());
        let jwt = format!("eyJhbGciOiJub25lIn0.{b64}.sig");
        let claims = parse_jwt_claims(&jwt);
        assert_eq!(claims.exp, Some(1900000000));
        assert_eq!(claims.email.as_deref(), Some("test@example.com"));
        assert_eq!(claims.chatgpt_account_id.as_deref(), Some("acct_xyz"));
    }
}
