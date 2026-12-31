use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, Local, Utc};
use reqwest::Client;
use serde::Serialize;
use serde_json::Value;

use crate::config::{AppConfig, home_dir};
use crate::net;
use crate::pool::oauth::{OAuthRefresher, parse_codex_auth_file};
use crate::pool::store::{AccountStatus, AccountStore};

pub const WHAM_USAGE_URL: &str = "https://chatgpt.com/backend-api/wham/usage";

#[derive(Debug, Clone, Serialize)]
pub struct QuotaWindow {
    pub label: String,
    pub used_percent: f64,
    pub remaining_percent: f64,
    pub window_seconds: Option<u64>,
    pub reset_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AccountQuotaReport {
    pub label: String,
    pub source: String,
    pub email: Option<String>,
    pub plan_type: Option<String>,
    pub windows: Vec<QuotaWindow>,
    pub error: Option<String>,
}

pub async fn run_quota_command(cfg: &AppConfig, as_json: bool) -> Result<()> {
    let client = net::build_http_client(&cfg.server)?;
    let store = AccountStore::open(&cfg.pool.data_dir)?;
    let accounts = store.list_account_metas()?;
    let refresher = OAuthRefresher::new();

    let mut reports: Vec<AccountQuotaReport> = Vec::new();
    let mut seen_account_ids: Vec<String> = Vec::new();

    // 1. Check local Codex CLI account (~/.codex/auth.json, read-only, NEVER refreshes or writes).
    if cfg.pool.include_client_passthrough || accounts.is_empty() {
        let auth_path = home_dir().join(".codex").join("auth.json");
        if auth_path.exists() {
            match parse_codex_auth_file(&auth_path, "local-codex".to_string()) {
                Ok(local) => {
                    if let Some(ref aid) = local.chatgpt_account_id {
                        seen_account_ids.push(aid.clone());
                    }
                    let rep = fetch_single_quota(
                        &client,
                        WHAM_USAGE_URL,
                        "local-codex",
                        "local_codex",
                        local.email.as_deref(),
                        &local.access_token,
                        local.chatgpt_account_id.as_deref(),
                        None,
                    )
                    .await;
                    reports.push(rep);
                }
                Err(e) => {
                    reports.push(AccountQuotaReport {
                        label: "local-codex".to_string(),
                        source: "local_codex".to_string(),
                        email: None,
                        plan_type: None,
                        windows: Vec::new(),
                        error: Some(format!("读取本机 ~/.codex/auth.json 失败: {e}")),
                    });
                }
            }
        }
    }

    // 2. Check all enabled accounts in Easy-Codex encrypted pool.
    for acc in accounts {
        if acc.status == AccountStatus::Disabled {
            continue;
        }
        if let Some(ref aid) = acc.chatgpt_account_id
            && seen_account_ids.iter().any(|x| x == aid)
        {
            continue;
        }

        match refresher
            .ensure_fresh(&store, &cfg.pool, &client, &acc.id)
            .await
        {
            Ok(fresh) => {
                let rep = fetch_single_quota(
                    &client,
                    WHAM_USAGE_URL,
                    &fresh.label,
                    "pool",
                    fresh.email.as_deref(),
                    &fresh.access_token,
                    fresh.chatgpt_account_id.as_deref(),
                    Some(&fresh.installation_id),
                )
                .await;
                reports.push(rep);
            }
            Err(e) => {
                reports.push(AccountQuotaReport {
                    label: acc.label,
                    source: "pool".to_string(),
                    email: acc.email,
                    plan_type: None,
                    windows: Vec::new(),
                    error: Some(format!("刷新凭证失败: {e}")),
                });
            }
        }
    }

    if as_json {
        println!("{}", serde_json::to_string_pretty(&reports)?);
        return Ok(());
    }

    print_quota_reports(&reports);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn fetch_single_quota(
    client: &Client,
    url: &str,
    label: &str,
    source: &str,
    email: Option<&str>,
    access_token: &str,
    chatgpt_account_id: Option<&str>,
    installation_id: Option<&str>,
) -> AccountQuotaReport {
    let mut req = client
        .get(url)
        .header("authorization", format!("Bearer {access_token}"))
        .header("originator", "codex_cli_rs")
        .header("user-agent", "codex_cli_rs/0.180.0 (Mac OS; arm64)")
        .header("accept", "application/json");

    if let Some(aid) = chatgpt_account_id
        && !aid.trim().is_empty()
    {
        req = req.header("chatgpt-account-id", aid.trim());
    }
    if let Some(iid) = installation_id
        && !iid.trim().is_empty()
    {
        req = req.header("x-codex-installation-id", iid.trim());
    }

    match req.send().await {
        Ok(resp) => {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            if !status.is_success() {
                return AccountQuotaReport {
                    label: label.to_string(),
                    source: source.to_string(),
                    email: email.map(str::to_owned),
                    plan_type: None,
                    windows: Vec::new(),
                    error: Some(format!(
                        "查询失败 (HTTP {}){}",
                        status.as_u16(),
                        if status.as_u16() == 401 {
                            "：本地 token 可能已过期，请在 Codex 中发一句消息触发官方刷新后再查"
                        } else {
                            ""
                        }
                    )),
                };
            }
            match parse_wham_usage_json(&text) {
                Ok((plan_type, windows)) => AccountQuotaReport {
                    label: label.to_string(),
                    source: source.to_string(),
                    email: email.map(str::to_owned),
                    plan_type,
                    windows,
                    error: None,
                },
                Err(e) => AccountQuotaReport {
                    label: label.to_string(),
                    source: source.to_string(),
                    email: email.map(str::to_owned),
                    plan_type: None,
                    windows: Vec::new(),
                    error: Some(format!("解析额度响应失败: {e}")),
                },
            }
        }
        Err(e) => AccountQuotaReport {
            label: label.to_string(),
            source: source.to_string(),
            email: email.map(str::to_owned),
            plan_type: None,
            windows: Vec::new(),
            error: Some(format!("网络请求失败（请检查代理）: {e}")),
        },
    }
}

pub fn parse_wham_usage_json(raw: &str) -> Result<(Option<String>, Vec<QuotaWindow>)> {
    let v: Value = serde_json::from_str(raw).context("invalid JSON from wham/usage")?;
    let plan_type = v
        .get("plan_type")
        .and_then(Value::as_str)
        .map(str::to_owned);

    let rl = v.get("rate_limit").unwrap_or(&v);
    let mut windows = Vec::new();

    if let Some(pw) = rl.get("primary_window")
        && let Some(w) = parse_window(pw, "5小时窗口")
    {
        windows.push(w);
    }
    if let Some(sw) = rl.get("secondary_window")
        && let Some(w) = parse_window(sw, "7天窗口")
    {
        windows.push(w);
    }

    if let Some(extras) = v.get("additional_rate_limits").and_then(Value::as_array) {
        for item in extras {
            let name = item
                .get("limit_name")
                .or_else(|| item.get("metered_feature"))
                .and_then(Value::as_str)
                .unwrap_or("附加额度");
            let inner = item.get("rate_limit").unwrap_or(item);
            if let Some(pw) = inner.get("primary_window")
                && let Some(mut w) = parse_window(pw, name)
            {
                w.label = format!("{name} ({})", w.label);
                windows.push(w);
            }
        }
    }

    if windows.is_empty() {
        return Err(anyhow!("未在 wham/usage 响应中找到额度窗口字段"));
    }

    Ok((plan_type, windows))
}

fn parse_window(v: &Value, fallback_label: &str) -> Option<QuotaWindow> {
    let used = v.get("used_percent").and_then(Value::as_f64)?;
    let remaining = (100.0 - used).clamp(0.0, 100.0);
    let secs = v.get("limit_window_seconds").and_then(Value::as_u64);
    let reset_at = v
        .get("reset_at")
        .and_then(Value::as_i64)
        .or_else(|| {
            v.get("reset_after_seconds")
                .and_then(Value::as_i64)
                .map(|s| Utc::now().timestamp() + s)
        });
    let label = match secs {
        Some(18000) => "5小时窗口".to_string(),
        Some(604800) => "7天窗口".to_string(),
        Some(s) if s >= 86400 && s % 86400 == 0 => format!("{}天窗口", s / 86400),
        Some(s) if s >= 3600 && s % 3600 == 0 => format!("{}小时窗口", s / 3600),
        _ => fallback_label.to_string(),
    };
    Some(QuotaWindow {
        label,
        used_percent: used,
        remaining_percent: remaining,
        window_seconds: secs,
        reset_at,
    })
}

fn print_quota_reports(reports: &[AccountQuotaReport]) {
    println!("=== Codex 实时额度 ===");
    if reports.is_empty() {
        println!("未检测到本机 ~/.codex/auth.json 或账号池账号。");
        return;
    }

    let now = Utc::now().timestamp();
    for rep in reports {
        let email_disp = rep
            .email
            .as_deref()
            .map(mask_email)
            .unwrap_or_else(|| "-".to_string());
        let plan_disp = rep.plan_type.as_deref().unwrap_or("-");
        println!("[{}] {} ({})", rep.label, email_disp, plan_disp);

        if let Some(ref err) = rep.error {
            println!("  错误: {err}");
            continue;
        }
        for w in &rep.windows {
            let bar = render_bar(w.remaining_percent, 20);
            let reset_str = format_reset_time(w.reset_at, now);
            println!(
                "  {:<8} : 剩余 {:>3.0}%  [{}]  已用 {:>3.0}% | {}",
                w.label, w.remaining_percent, bar, w.used_percent, reset_str
            );
        }
    }
}

fn render_bar(remaining_percent: f64, width: usize) -> String {
    let filled = ((remaining_percent / 100.0) * width as f64).round() as usize;
    let filled = filled.min(width);
    format!("{}{}", "█".repeat(filled), "░".repeat(width - filled))
}

fn format_reset_time(reset_at: Option<i64>, now_ts: i64) -> String {
    let Some(ts) = reset_at else {
        return "重置时间未知".to_string();
    };
    let diff = (ts - now_ts).max(0);
    let countdown = if diff >= 86400 {
        let days = diff / 86400;
        let hours = (diff % 86400) / 3600;
        format!("{days}天{hours}小时后重置")
    } else if diff >= 3600 {
        let hours = diff / 3600;
        let mins = (diff % 3600) / 60;
        format!("{hours}小时{mins}分后重置")
    } else {
        let mins = (diff / 60).max(1);
        format!("{mins}分钟后重置")
    };

    let local_str = DateTime::<Utc>::from_timestamp(ts, 0)
        .map(|dt| {
            let local: DateTime<Local> = dt.with_timezone(&Local);
            if diff >= 86400 {
                local.format("%m-%d %H:%M").to_string()
            } else {
                local.format("%H:%M").to_string()
            }
        })
        .unwrap_or_default();

    if local_str.is_empty() {
        countdown
    } else {
        format!("{countdown} ({local_str})")
    }
}

fn mask_email(email: &str) -> String {
    let Some((user, domain)) = email.split_once('@') else {
        return email.to_string();
    };
    let visible: String = user.chars().take(3).collect();
    format!("{visible}***@{domain}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_wham_usage_payload() {
        let sample = r#"{
            "plan_type": "plus",
            "rate_limit": {
                "primary_window": {
                    "used_percent": 69,
                    "limit_window_seconds": 18000,
                    "reset_at": 1798697304
                },
                "secondary_window": {
                    "used_percent": 42,
                    "limit_window_seconds": 604800,
                    "reset_at": 1799200238
                }
            }
        }"#;
        let (plan, windows) = parse_wham_usage_json(sample).unwrap();
        assert_eq!(plan.as_deref(), Some("plus"));
        assert_eq!(windows.len(), 2);
        assert_eq!(windows[0].label, "5小时窗口");
        assert_eq!(windows[0].remaining_percent, 31.0);
        assert_eq!(windows[1].label, "7天窗口");
        assert_eq!(windows[1].remaining_percent, 58.0);
        assert_eq!(render_bar(50.0, 10), "█████░░░░░");
        assert_eq!(mask_email("alice@example.com"), "ali***@example.com");
    }
}
