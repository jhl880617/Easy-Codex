use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::Result;
use reqwest::{Client, Proxy};
use url::Url;

use crate::config::ServerConfig;

#[derive(Debug, Clone)]
struct CachedSystemProxy {
    fetched_at: Instant,
    proxy: Option<Url>,
}

static SYSTEM_PROXY_CACHE: OnceLock<Mutex<Option<CachedSystemProxy>>> = OnceLock::new();
const SYSTEM_PROXY_TTL: Duration = Duration::from_secs(30);

/// Build the shared reqwest HTTP client configured with timeouts and automatic upstream proxy resolution.
pub fn build_http_client(cfg: &ServerConfig) -> Result<Client> {
    let proxy_setting = cfg.upstream_proxy.clone();
    let proxy = Proxy::custom(move |url| {
        let host = url.host_str()?;
        resolve_upstream_proxy(&proxy_setting, host)
    });

    let client = Client::builder()
        .connect_timeout(Duration::from_secs(cfg.connect_timeout_secs))
        .timeout(Duration::from_secs(cfg.request_timeout_secs))
        .pool_idle_timeout(Duration::from_secs(60))
        .proxy(proxy)
        .build()?;
    Ok(client)
}

/// Resolve the HTTP/HTTPS proxy URL for a given target host.
///
/// Precedence:
/// 1. Loopback targets (`127.0.0.1`, `localhost`, `::1`) and `NO_PROXY` entries always bypass proxy.
/// 2. Explicit `server.upstream_proxy`:
///    - `"direct"` / `"none"` -> never use proxy
///    - explicit `http://...` or `https://...` URL -> always use that URL
///    - `"auto"` (or empty) -> check `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` env vars first;
///      if unset on macOS, auto-detect active system proxy via `scutil --proxy` (cached 30s).
pub fn resolve_upstream_proxy(configured: &str, target_host: &str) -> Option<Url> {
    if is_loopback_host(target_host) || matches_no_proxy(target_host) {
        return None;
    }

    let trimmed = configured.trim();
    if trimmed.eq_ignore_ascii_case("direct") || trimmed.eq_ignore_ascii_case("none") {
        return None;
    }
    if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("auto") {
        if let Ok(url) = Url::parse(trimmed)
            && matches!(url.scheme(), "http" | "https")
        {
            return Some(url);
        }
        return None;
    }

    if let Some(env_url) = resolve_env_proxy() {
        return Some(env_url);
    }

    resolve_macos_system_proxy()
}

pub fn is_loopback_host(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    lower == "127.0.0.1" || lower == "localhost" || lower == "::1" || lower == "[::1]"
}

fn matches_no_proxy(target_host: &str) -> bool {
    let Ok(no_proxy) = std::env::var("NO_PROXY").or_else(|_| std::env::var("no_proxy")) else {
        return false;
    };
    for entry in no_proxy.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if entry == "*" || target_host.eq_ignore_ascii_case(entry) {
            return true;
        }
        let suffix = entry.trim_start_matches('.');
        if !suffix.is_empty()
            && target_host
                .to_ascii_lowercase()
                .ends_with(&suffix.to_ascii_lowercase())
        {
            return true;
        }
    }
    false
}

fn resolve_env_proxy() -> Option<Url> {
    for var in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(url) = Url::parse(trimmed)
                && matches!(url.scheme(), "http" | "https")
            {
                return Some(url);
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn resolve_macos_system_proxy() -> Option<Url> {
    let cache = SYSTEM_PROXY_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock()
        && let Some(entry) = guard.as_ref()
        && entry.fetched_at.elapsed() < SYSTEM_PROXY_TTL
    {
        return entry.proxy.clone();
    }

    let detected = query_scutil_proxy();
    if let Ok(mut guard) = cache.lock() {
        *guard = Some(CachedSystemProxy {
            fetched_at: Instant::now(),
            proxy: detected.clone(),
        });
    }
    detected
}

#[cfg(not(target_os = "macos"))]
fn resolve_macos_system_proxy() -> Option<Url> {
    None
}

#[cfg(target_os = "macos")]
fn query_scutil_proxy() -> Option<Url> {
    let output = std::process::Command::new("/usr/sbin/scutil")
        .arg("--proxy")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_scutil_proxy_output(&text)
}

pub fn parse_scutil_proxy_output(text: &str) -> Option<Url> {
    let mut https_enable = false;
    let mut https_host: Option<String> = None;
    let mut https_port: Option<u16> = None;

    let mut http_enable = false;
    let mut http_host: Option<String> = None;
    let mut http_port: Option<u16> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "HTTPSEnable" => https_enable = val == "1",
            "HTTPSProxy" => https_host = Some(val.to_string()),
            "HTTPSPort" => https_port = val.parse().ok(),
            "HTTPEnable" => http_enable = val == "1",
            "HTTPProxy" => http_host = Some(val.to_string()),
            "HTTPPort" => http_port = val.parse().ok(),
            _ => {}
        }
    }

    if https_enable
        && let (Some(host), Some(port)) = (https_host, https_port)
        && !host.is_empty()
        && port > 0
        && let Ok(url) = Url::parse(&format!("http://{host}:{port}"))
    {
        return Some(url);
    }

    if http_enable
        && let (Some(host), Some(port)) = (http_host, http_port)
        && !host.is_empty()
        && port > 0
        && let Ok(url) = Url::parse(&format!("http://{host}:{port}"))
    {
        return Some(url);
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_macos_scutil_https_proxy() {
        let sample = r#"
<dictionary> {
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7890
  HTTPSProxy : 127.0.0.1
}
"#;
        let url = parse_scutil_proxy_output(sample).expect("should parse proxy");
        assert_eq!(url.as_str(), "http://127.0.0.1:7890/");
    }

    #[test]
    fn bypasses_loopback_and_honors_direct() {
        assert!(resolve_upstream_proxy("http://127.0.0.1:7890", "127.0.0.1").is_none());
        assert!(resolve_upstream_proxy("direct", "chatgpt.com").is_none());
        let explicit = resolve_upstream_proxy("http://127.0.0.1:7890", "chatgpt.com");
        assert_eq!(
            explicit.as_ref().map(|u| u.as_str()),
            Some("http://127.0.0.1:7890/")
        );
    }
}
