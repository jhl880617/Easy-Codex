use http::header::{HeaderName, HeaderValue};
use http::HeaderMap;
use serde_json::Value;

pub const CODEX_ROUTING_HINT_HEADER: &str = "x-codex-routing-hint";
pub const CODEX_TURN_METADATA_HEADER: &str = "x-codex-turn-metadata";
pub const CODEX_INSTALLATION_ID_HEADER: &str = "x-codex-installation-id";
pub const CODEX_GUARDIAN_HEADER: &str = "x-codex-guardian";
pub const CHATGPT_ACCOUNT_ID_HEADER: &str = "chatgpt-account-id";
pub const OPENAI_BETA_HEADER: &str = "openai-beta";

/// Hop-by-hop headers that must never be forwarded verbatim between client and upstream.
const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
];

/// Auth & attestation headers stripped when Easy-Codex injects credentials from the account pool.
const POOL_MANAGED_AUTH_HEADERS: &[&str] = &[
    "authorization",
    "chatgpt-account-id",
    "x-oai-attestation",
    "cookie",
    "x-codex-installation-id",
];

/// WebSocket handshake headers owned by the WS library rather than copied blindly.
const WS_INTERNAL_HEADERS: &[&str] = &[
    "sec-websocket-key",
    "sec-websocket-version",
    "sec-websocket-extensions",
    "sec-websocket-accept",
];

#[derive(Debug, Clone)]
pub struct PoolCredentialInjection {
    pub access_token: String,
    pub chatgpt_account_id: Option<String>,
    pub installation_id: String,
}

/// Build safe upstream HTTP headers from incoming Codex CLI headers.
///
/// Safety guarantees:
/// - Preserves real Codex CLI `User-Agent`, `originator`, `version`, `session_id`, `turn_id`, etc.
/// - Never sends WebSocket-only `OpenAI-Beta` over plain HTTP (matches `magpie` `codex_request.go`).
/// - In pool mode, strips client auth/attestation/cookies and injects per-account token + dedicated installation id.
/// - In passthrough mode, forwards client auth untouched (zero refresh token contention).
pub fn build_upstream_http_headers(
    incoming: &HeaderMap,
    pool_cred: Option<&PoolCredentialInjection>,
) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (name, value) in incoming.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if HOP_BY_HOP_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        // Codex CLI only sends OpenAI-Beta on WebSocket handshakes, never on HTTP.
        if lower == OPENAI_BETA_HEADER {
            continue;
        }
        if pool_cred.is_some() && POOL_MANAGED_AUTH_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        out.append(name.clone(), value.clone());
    }

    if let Some(cred) = pool_cred {
        inject_pool_headers(&mut out, cred);
    }

    out
}

/// Build safe upstream WebSocket handshake headers from incoming Codex CLI WS headers.
///
/// Preserves `OpenAI-Beta` (e.g., `responses_websockets=2026-02-06`) and real Codex client headers.
pub fn build_upstream_ws_headers(
    incoming: &HeaderMap,
    pool_cred: Option<&PoolCredentialInjection>,
) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (name, value) in incoming.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if HOP_BY_HOP_HEADERS.contains(&lower.as_str())
            || WS_INTERNAL_HEADERS.contains(&lower.as_str())
        {
            continue;
        }
        if pool_cred.is_some() && POOL_MANAGED_AUTH_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        out.append(name.clone(), value.clone());
    }

    if let Some(cred) = pool_cred {
        inject_pool_headers(&mut out, cred);
    }

    out
}

fn inject_pool_headers(out: &mut HeaderMap, cred: &PoolCredentialInjection) {
    if let Ok(val) = HeaderValue::from_str(&format!("Bearer {}", cred.access_token)) {
        out.insert(http::header::AUTHORIZATION, val);
    }
    if let Some(acc_id) = cred.chatgpt_account_id.as_deref()
        && !acc_id.trim().is_empty()
        && let Ok(val) = HeaderValue::from_str(acc_id.trim())
    {
        out.insert(HeaderName::from_static(CHATGPT_ACCOUNT_ID_HEADER), val);
    }
    if !cred.installation_id.trim().is_empty()
        && let Ok(val) = HeaderValue::from_str(cred.installation_id.trim())
    {
        out.insert(HeaderName::from_static(CODEX_INSTALLATION_ID_HEADER), val);
    }
}

/// Synchronize `X-Codex-Routing-Hint`, `X-Codex-Turn-Metadata`, and `body.client_metadata.x-codex-turn-metadata`
/// with the outgoing JSON body's `model` and `service_tier`.
///
/// Mirrors `magpie` `CodexRoutingHint` + `CodexTurnModelHeader` to avoid header/body model mismatch (529 / risk flag).
pub fn sync_model_headers_and_metadata(headers: &mut HeaderMap, body: &mut Value) {
    let Some(model) = body
        .get("model")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(str::to_owned)
    else {
        return;
    };

    let service_tier = body
        .get("service_tier")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_owned);

    sync_routing_hint_header(headers, &model, service_tier.as_deref());
    sync_turn_metadata_header(headers, &model);
    sync_body_client_metadata(body, &model);
}

pub fn sync_routing_hint_header(headers: &mut HeaderMap, model: &str, service_tier: Option<&str>) {
    let key = HeaderName::from_static(CODEX_ROUTING_HINT_HEADER);
    headers.remove(&key);

    if headers
        .get(CODEX_GUARDIAN_HEADER)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("reviewer"))
    {
        return;
    }

    let hint = match service_tier {
        Some(tier) if !tier.is_empty() => format!("model={model};tier={tier}"),
        _ => format!("model={model}"),
    };
    if hint.bytes().all(|b| (0x20..=0x7e).contains(&b))
        && let Ok(val) = HeaderValue::from_str(&hint)
    {
        headers.insert(key, val);
    }
}

pub fn sync_turn_metadata_header(headers: &mut HeaderMap, model: &str) {
    let key = HeaderName::from_static(CODEX_TURN_METADATA_HEADER);
    let Some(existing) = headers.get(&key).and_then(|v| v.to_str().ok()) else {
        return;
    };
    if let Some(updated) = rewrite_turn_metadata_json(existing, model)
        && let Ok(val) = HeaderValue::from_str(&updated)
    {
        headers.insert(key, val);
    }
}

pub fn sync_body_client_metadata(body: &mut Value, model: &str) {
    let Some(cm) = body.get_mut("client_metadata").and_then(Value::as_object_mut) else {
        return;
    };
    if let Some(meta_val) = cm.get_mut("x-codex-turn-metadata")
        && let Some(meta_str) = meta_val.as_str()
        && let Some(updated) = rewrite_turn_metadata_json(meta_str, model)
    {
        *meta_val = Value::String(updated);
    }
}

fn rewrite_turn_metadata_json(raw: &str, new_model: &str) -> Option<String> {
    let mut parsed: Value = serde_json::from_str(raw).ok()?;
    let obj = parsed.as_object_mut()?;
    let current = obj.get("model").and_then(Value::as_str)?;
    if current == new_model {
        return None;
    }
    obj.insert("model".to_string(), Value::String(new_model.to_string()));
    serde_json::to_string(&parsed).ok()
}

/// Extract a stable session identifier from headers or request body for sticky account affinity
/// and in-memory compaction history caching.
pub fn extract_session_key(headers: &HeaderMap, body: Option<&Value>) -> Option<String> {
    if let Some(meta) = headers
        .get(CODEX_TURN_METADATA_HEADER)
        .and_then(|v| v.to_str().ok())
        && let Ok(Value::Object(map)) = serde_json::from_str::<Value>(meta)
    {
        for field in ["session_id", "conversation_id", "thread_id"] {
            if let Some(s) = map
                .get(field)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(s.to_string());
            }
        }
    }

    for hdr in ["session_id", "session-id", "conversation_id", "thread-id"] {
        if let Some(s) = headers
            .get(hdr)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(s.to_string());
        }
    }

    if let Some(b) = body {
        if let Some(s) = b
            .get("prompt_cache_key")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(s.to_string());
        }
        if let Some(cm) = b.get("client_metadata").and_then(Value::as_object) {
            if let Some(meta) = cm.get("x-codex-turn-metadata").and_then(Value::as_str)
                && let Ok(Value::Object(map)) = serde_json::from_str::<Value>(meta)
            {
                for field in ["session_id", "conversation_id", "thread_id"] {
                    if let Some(s) = map
                        .get(field)
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        return Some(s.to_string());
                    }
                }
            }
        }
    }

    None
}

/// Filter upstream response headers before handing back to Codex CLI.
pub fn filter_downstream_response_headers(upstream: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (name, value) in upstream.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if HOP_BY_HOP_HEADERS.contains(&lower.as_str()) || lower == "content-encoding" {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    out
}

/// Redact any bearer/secret-like string for safe logging.
pub fn redact_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() <= 8 {
        return "***".to_string();
    }
    format!("{}…{}", &trimmed[..4], &trimmed[trimmed.len() - 4..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn http_headers_strip_openai_beta_and_inject_pool_identity() {
        let mut incoming = HeaderMap::new();
        incoming.insert("user-agent", HeaderValue::from_static("codex_cli_rs/0.180.0"));
        incoming.insert("originator", HeaderValue::from_static("codex_cli_rs"));
        incoming.insert("openai-beta", HeaderValue::from_static("responses_websockets=2026-02-06"));
        incoming.insert("authorization", HeaderValue::from_static("Bearer client-old"));
        incoming.insert("x-codex-installation-id", HeaderValue::from_static("client-install"));
        incoming.insert("x-codex-turn-state", HeaderValue::from_static("ts_abc"));

        let cred = PoolCredentialInjection {
            access_token: "pool-token".to_string(),
            chatgpt_account_id: Some("acct_123".to_string()),
            installation_id: "inst_dedicated_1".to_string(),
        };

        let out = build_upstream_http_headers(&incoming, Some(&cred));
        assert!(out.get("openai-beta").is_none());
        assert_eq!(out.get("authorization").unwrap(), "Bearer pool-token");
        assert_eq!(out.get("chatgpt-account-id").unwrap(), "acct_123");
        assert_eq!(out.get("x-codex-installation-id").unwrap(), "inst_dedicated_1");
        assert_eq!(out.get("user-agent").unwrap(), "codex_cli_rs/0.180.0");
        assert_eq!(out.get("x-codex-turn-state").unwrap(), "ts_abc");
    }

    #[test]
    fn syncs_routing_hint_and_turn_metadata_on_model_rewrite() {
        let mut headers = HeaderMap::new();
        headers.insert(
            CODEX_ROUTING_HINT_HEADER,
            HeaderValue::from_static("model=gpt-6.3-astra;tier=priority"),
        );
        headers.insert(
            CODEX_TURN_METADATA_HEADER,
            HeaderValue::from_static(r#"{"session_id":"s1","model":"gpt-6.3-astra"}"#),
        );
        let mut body = json!({
            "model": "gpt-6-luna",
            "service_tier": "priority",
            "client_metadata": {
                "x-codex-turn-metadata": r#"{"session_id":"s1","model":"gpt-6.3-astra"}"#
            }
        });

        sync_model_headers_and_metadata(&mut headers, &mut body);

        assert_eq!(
            headers.get(CODEX_ROUTING_HINT_HEADER).unwrap(),
            "model=gpt-6-luna;tier=priority"
        );
        let meta: Value = serde_json::from_str(
            headers.get(CODEX_TURN_METADATA_HEADER).unwrap().to_str().unwrap(),
        )
        .unwrap();
        assert_eq!(meta["model"], "gpt-6-luna");
        assert_eq!(meta["session_id"], "s1");

        let cm_meta: Value = serde_json::from_str(
            body["client_metadata"]["x-codex-turn-metadata"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(cm_meta["model"], "gpt-6-luna");
    }
}
