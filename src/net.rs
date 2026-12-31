#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "macos")]
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
#[cfg(target_os = "macos")]
use std::time::Instant;

use anyhow::Result;
use reqwest::{Client, Proxy};
use url::Url;

use crate::config::ServerConfig;

#[cfg(target_os = "macos")]
#[derive(Debug, Clone)]
struct CachedSystemProxy {
    fetched_at: Instant,
    proxy: Option<Url>,
}

#[cfg(target_os = "macos")]
static SYSTEM_PROXY_CACHE: OnceLock<Mutex<Option<CachedSystemProxy>>> = OnceLock::new();
#[cfg(target_os = "macos")]
static SYSTEM_PROXY_REFRESHING: AtomicBool = AtomicBool::new(false);
#[cfg(target_os = "macos")]
const SYSTEM_PROXY_TTL: Duration = Duration::from_secs(30);

/// Build the shared reqwest HTTP client configured with timeouts and automatic upstream proxy resolution.
pub fn build_http_client(cfg: &ServerConfig) -> Result<Client> {
    let proxy_setting = cfg.upstream_proxy.clone();
    #[cfg(target_os = "macos")]
    warm_macos_system_proxy_cache(&proxy_setting);

    let proxy = Proxy::custom(move |url| {
        let host = url.host_str()?;
        resolve_upstream_proxy(&proxy_setting, host)
    });

    // Use `read_timeout` (per-chunk idle timeout) instead of total `.timeout(...)` so long
    // streaming SSE responses (e.g. high-reasoning turns > 5 min) are never cut off mid-stream.
    // Buffered requests like compaction apply their own total `.timeout(...)` per request.
    let client = Client::builder()
        .connect_timeout(Duration::from_secs(cfg.connect_timeout_secs))
        .read_timeout(Duration::from_secs(cfg.request_timeout_secs))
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
    host_matches_no_proxy_list(target_host, &no_proxy)
}

fn host_matches_no_proxy_list(target_host: &str, no_proxy_list: &str) -> bool {
    let target = target_host
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if target.is_empty() {
        return false;
    }
    for entry in no_proxy_list
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if entry == "*" {
            return true;
        }
        let entry_host = if entry.starts_with('[') {
            entry
                .split(']')
                .next()
                .map(|s| s.trim_start_matches('['))
                .unwrap_or(entry)
        } else if entry.matches(':').count() == 1 {
            entry.split(':').next().unwrap_or(entry)
        } else {
            entry
        };
        let suffix = entry_host
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if suffix.is_empty() {
            continue;
        }
        if target == suffix {
            return true;
        }
        if target.len() > suffix.len()
            && target.ends_with(&suffix)
            && target.as_bytes()[target.len() - suffix.len() - 1] == b'.'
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
fn warm_macos_system_proxy_cache(configured: &str) {
    let trimmed = configured.trim();
    if (!trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("auto")) || resolve_env_proxy().is_some()
    {
        return;
    }
    let cache = SYSTEM_PROXY_CACHE.get_or_init(|| Mutex::new(None));
    let needs_warm = cache
        .lock()
        .ok()
        .is_none_or(|g| g.as_ref().is_none_or(|e| e.fetched_at.elapsed() >= SYSTEM_PROXY_TTL));
    if !needs_warm {
        return;
    }
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        spawn_macos_proxy_refresh(handle);
    } else {
        refresh_macos_system_proxy_cache();
    }
}

#[cfg(target_os = "macos")]
fn spawn_macos_proxy_refresh(handle: tokio::runtime::Handle) {
    if SYSTEM_PROXY_REFRESHING
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    handle.spawn_blocking(|| {
        refresh_macos_system_proxy_cache();
        SYSTEM_PROXY_REFRESHING.store(false, Ordering::Release);
    });
}

#[cfg(target_os = "macos")]
fn refresh_macos_system_proxy_cache() -> Option<Url> {
    let detected = query_scutil_proxy();
    let cache = SYSTEM_PROXY_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = cache.lock() {
        *guard = Some(CachedSystemProxy {
            fetched_at: Instant::now(),
            proxy: detected.clone(),
        });
    }
    detected
}

#[cfg(target_os = "macos")]
fn resolve_macos_system_proxy() -> Option<Url> {
    let cache = SYSTEM_PROXY_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock()
        && let Some(entry) = guard.as_ref()
    {
        if entry.fetched_at.elapsed() < SYSTEM_PROXY_TTL {
            return entry.proxy.clone();
        }
        // Stale-while-revalidate when invoked from inside a Tokio worker thread so
        // `scutil --proxy` never blocks async runtime workers.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let stale = entry.proxy.clone();
            drop(guard);
            spawn_macos_proxy_refresh(handle);
            return stale;
        }
    }

    refresh_macos_system_proxy_cache()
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

    #[test]
    fn no_proxy_respects_domain_boundaries() {
        assert!(host_matches_no_proxy_list("example.com", "example.com"));
        assert!(host_matches_no_proxy_list("api.example.com", "example.com"));
        assert!(host_matches_no_proxy_list("api.example.com", ".example.com"));
        assert!(host_matches_no_proxy_list("example.com", ".example.com"));
        assert!(host_matches_no_proxy_list("anything.io", "*"));
        assert!(host_matches_no_proxy_list("api.example.com", "example.com:443"));
        assert!(
            !host_matches_no_proxy_list("badexample.com", "example.com"),
            "must not match partial label suffix"
        );
        assert!(
            !host_matches_no_proxy_list("sub.badexample.com", ".example.com"),
            "must not match partial label suffix with leading dot"
        );
    }
}
