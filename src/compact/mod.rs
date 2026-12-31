pub mod memory;
pub mod summary;

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{Map, Value};

use crate::config::{CompactConfig, CompactMode};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompactionKind {
    /// Codex remote compaction v2 (`input` contains `{"type": "compaction_trigger"}`).
    RemoteV2,
    /// Inline plain-text compaction prompt sent in the last user message.
    Inline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompactionPlan {
    /// Not a compaction request or compaction rewriting disabled.
    Passthrough,
    /// Rewrite model in-place and send native `compaction_trigger` to `compact.model`.
    NativeRewrite,
    /// Convert to plain-text summarization on `compact.model` and synthesize compaction SSE/WS events.
    PlaintextSummary,
}

/// Detect whether a `/responses` JSON body is a Codex compaction request.
pub fn detect_compaction_kind(body: &Value) -> Option<CompactionKind> {
    let items = body.get("input")?.as_array()?;
    if items
        .iter()
        .any(|it| it.get("type").and_then(Value::as_str) == Some("compaction_trigger"))
    {
        return Some(CompactionKind::RemoteV2);
    }
    if let Some(last_user) = items
        .iter()
        .rev()
        .find(|it| it.get("role").and_then(Value::as_str) == Some("user"))
        && summary::item_contains_compact_prompt(last_user)
    {
        return Some(CompactionKind::Inline);
    }
    None
}

pub fn has_previous_response_id(body: &Value) -> bool {
    body.get("previous_response_id")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
}

/// True if `body.input` already carries an OpenAI-sealed native `encrypted_content` compaction block
/// (i.e., NOT one produced by Easy-Codex's `easycodex1:` marker).
pub fn has_native_sealed_compaction(body: &Value) -> bool {
    let Some(items) = body.get("input").and_then(Value::as_array) else {
        return false;
    };
    items.iter().any(|it| {
        let t = it.get("type").and_then(Value::as_str).unwrap_or("");
        if t != "compaction" && t != "compaction_summary" {
            return false;
        }
        match it.get("encrypted_content").and_then(Value::as_str) {
            Some(enc) if !enc.is_empty() => !enc.starts_with(summary::SUMMARY_MARK),
            _ => false,
        }
    })
}

/// Decide the initial compaction routing strategy for a `/responses` request.
pub fn plan_compaction(cfg: &CompactConfig, body: &Value) -> Option<(CompactionKind, CompactionPlan)> {
    if !cfg.enabled {
        return None;
    }
    let kind = detect_compaction_kind(body)?;
    let requested_model = body
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let target = cfg.model.trim();
    if target.is_empty() || requested_model.eq_ignore_ascii_case(target) {
        return Some((kind, CompactionPlan::Passthrough));
    }

    match kind {
        CompactionKind::Inline => Some((kind, CompactionPlan::NativeRewrite)),
        CompactionKind::RemoteV2 => match cfg.mode {
            CompactMode::Native => Some((kind, CompactionPlan::NativeRewrite)),
            CompactMode::Plaintext => Some((kind, CompactionPlan::PlaintextSummary)),
        },
    }
}

/// Clone `original` and rewrite `model` (and optional `reasoning.effort`) for native remote compaction.
pub fn build_native_rewrite_body(
    original: &Value,
    target_model: &str,
    reasoning_effort: &str,
) -> Value {
    let mut rewritten = original.clone();
    if let Some(obj) = rewritten.as_object_mut() {
        obj.insert("model".to_string(), Value::String(target_model.to_string()));
        if !reasoning_effort.trim().is_empty() {
            let reasoning = obj
                .entry("reasoning".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            if !reasoning.is_object() {
                *reasoning = Value::Object(Map::new());
            }
            if let Some(r_obj) = reasoning.as_object_mut() {
                r_obj.insert(
                    "effort".to_string(),
                    Value::String(reasoning_effort.trim().to_string()),
                );
            }
        }
    }
    rewritten
}

/// Per-conversation failure circuit breaker (inspired by `magpie` `compactFails`)
/// to prevent repeated compaction loops from burning quota or spamming upstream.
#[derive(Debug)]
struct FailRecord {
    count: u32,
    last_failed: Instant,
    last_reason: String,
}

#[derive(Debug)]
pub struct CompactCircuitBreaker {
    max_failures: u32,
    cooldown: Duration,
    records: Mutex<HashMap<String, FailRecord>>,
}

impl CompactCircuitBreaker {
    pub fn new(max_failures: u32, cooldown_secs: u64) -> Self {
        Self {
            max_failures: max_failures.max(1),
            cooldown: Duration::from_secs(cooldown_secs.max(10)),
            records: Mutex::new(HashMap::new()),
        }
    }

    pub fn check_blocked(&self, key: &str) -> Option<String> {
        if key.is_empty() {
            return None;
        }
        let Ok(map) = self.records.lock() else {
            return None;
        };
        let rec = map.get(key)?;
        let elapsed = rec.last_failed.elapsed();
        if rec.count >= self.max_failures && elapsed < self.cooldown {
            let left = (self.cooldown - elapsed).as_secs().max(1);
            return Some(format!(
                "compaction temporarily paused after {} consecutive failures (last: {}); retry in {}s",
                rec.count, rec.last_reason, left
            ));
        }
        None
    }

    pub fn record_failure(&self, key: &str, reason: &str) {
        if key.is_empty() {
            return;
        }
        let Ok(mut map) = self.records.lock() else {
            return;
        };
        let now = Instant::now();
        map.retain(|_, v| now.duration_since(v.last_failed) < self.cooldown);
        let entry = map.entry(key.to_string()).or_insert_with(|| FailRecord {
            count: 0,
            last_failed: now,
            last_reason: String::new(),
        });
        if now.duration_since(entry.last_failed) >= self.cooldown {
            entry.count = 0;
        }
        entry.count += 1;
        entry.last_failed = now;
        entry.last_reason = reason.chars().take(240).collect();
    }

    pub fn record_success(&self, key: &str) {
        if key.is_empty() {
            return;
        }
        if let Ok(mut map) = self.records.lock() {
            map.remove(key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn detects_remote_v2_and_inline_compactions() {
        let remote = json!({
            "model": "gpt-6.3-astra",
            "input": [
                {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "hi"}]},
                {"type": "compaction_trigger"}
            ]
        });
        assert_eq!(detect_compaction_kind(&remote), Some(CompactionKind::RemoteV2));

        let inline = json!({
            "model": "gpt-6.3-astra",
            "input": [
                {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "You are performing a CONTEXT CHECKPOINT COMPACTION. Create a summary."}]}
            ]
        });
        assert_eq!(detect_compaction_kind(&inline), Some(CompactionKind::Inline));

        let normal = json!({
            "model": "gpt-6.3-astra",
            "input": [
                {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "hello"}]}
            ]
        });
        assert_eq!(detect_compaction_kind(&normal), None);
    }

    #[test]
    fn native_sealed_compaction_ignores_our_marker() {
        let ours = json!({
            "input": [{"type": "compaction", "encrypted_content": "easycodex1:abc"}]
        });
        assert!(!has_native_sealed_compaction(&ours));

        let native = json!({
            "input": [{"type": "compaction", "encrypted_content": "gAAAAAB_openai"}]
        });
        assert!(has_native_sealed_compaction(&native));
    }
}
