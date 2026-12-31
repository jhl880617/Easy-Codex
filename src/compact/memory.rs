use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const MAX_SESSIONS: usize = 64;
const MAX_ITEMS_PER_SESSION: usize = 160;
const SESSION_IDLE_TTL: Duration = Duration::from_secs(6 * 3600);

#[derive(Debug, Clone)]
struct SessionEntry {
    items: Vec<Value>,
    last_seen: Instant,
}

/// Strictly in-memory mirror of active session messages (never persisted to disk).
/// Used exclusively to reconstruct full history if a WebSocket delta compaction frame
/// (which carries only `previous_response_id`) falls back to `gpt-6-luna` plaintext summarization.
#[derive(Debug, Default)]
pub struct SessionHistoryCache {
    inner: Mutex<HashMap<String, SessionEntry>>,
}

impl SessionHistoryCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record input items from a non-compaction turn.
    /// If `is_delta` is false, replaces the cached history with the full input items.
    /// If `is_delta` is true, appends only the incremental items.
    pub fn record_input(&self, session_key: &str, body: &Value, is_delta: bool) {
        let Some(input) = body.get("input") else {
            return;
        };
        let sanitized = sanitize_items_for_cache(input);
        if sanitized.is_empty() {
            return;
        }

        let Ok(mut map) = self.inner.lock() else {
            return;
        };
        let now = Instant::now();
        evict_stale(&mut map, now);

        let entry = map
            .entry(session_key.to_string())
            .or_insert_with(|| SessionEntry {
                items: Vec::new(),
                last_seen: now,
            });
        entry.last_seen = now;

        if is_delta {
            entry.items.extend(sanitized);
        } else {
            entry.items = sanitized;
        }
        trim_items(&mut entry.items);
    }

    /// Append assistant output text observed on a completed turn.
    pub fn record_assistant_text(&self, session_key: &str, text: &str) {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return;
        }
        let Ok(mut map) = self.inner.lock() else {
            return;
        };
        let now = Instant::now();
        let entry = map
            .entry(session_key.to_string())
            .or_insert_with(|| SessionEntry {
                items: Vec::new(),
                last_seen: now,
            });
        entry.last_seen = now;
        entry.items.push(json!({
            "type": "message",
            "role": "assistant",
            "content": [{"type": "output_text", "text": trimmed}]
        }));
        trim_items(&mut entry.items);
    }

    /// Replace cached history with the newly produced summary after compaction succeeds.
    pub fn record_compaction_summary(&self, session_key: &str, summary_text: &str) {
        let Ok(mut map) = self.inner.lock() else {
            return;
        };
        let now = Instant::now();
        map.insert(
            session_key.to_string(),
            SessionEntry {
                items: vec![super::summary::make_user_message(&format!(
                    "{}\n{}",
                    super::summary::CODEX_SUMMARY_PREFIX,
                    summary_text
                ))],
                last_seen: now,
            },
        );
    }

    pub fn snapshot(&self, session_key: &str) -> Option<Vec<Value>> {
        let Ok(map) = self.inner.lock() else {
            return None;
        };
        map.get(session_key).map(|e| e.items.clone())
    }
}

fn sanitize_items_for_cache(input: &Value) -> Vec<Value> {
    let raw = match input {
        Value::Array(arr) => arr.clone(),
        Value::String(s) => vec![super::summary::make_user_message(s)],
        _ => return Vec::new(),
    };
    raw.into_iter()
        .filter(|it| {
            let t = it.get("type").and_then(Value::as_str).unwrap_or("");
            !matches!(t, "compaction_trigger" | "reasoning" | "additional_tools")
        })
        .collect()
}

fn trim_items(items: &mut Vec<Value>) {
    if items.len() > MAX_ITEMS_PER_SESSION {
        let drop_count = items.len() - MAX_ITEMS_PER_SESSION;
        items.drain(0..drop_count);
    }
}

fn evict_stale(map: &mut HashMap<String, SessionEntry>, now: Instant) {
    map.retain(|_, v| now.duration_since(v.last_seen) < SESSION_IDLE_TTL);
    while map.len() >= MAX_SESSIONS {
        if let Some(oldest_key) = map
            .iter()
            .min_by_key(|(_, v)| v.last_seen)
            .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_key);
        } else {
            break;
        }
    }
}
