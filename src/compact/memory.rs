use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const DEFAULT_MAX_SESSIONS: usize = 64;
const DEFAULT_MAX_ITEMS_PER_SESSION: usize = 160;
const DEFAULT_MAX_ITEM_BYTES: usize = 256 * 1024; // 256 KiB per item
const DEFAULT_MAX_SESSION_BYTES: usize = 2 * 1024 * 1024; // 2 MiB per session
const DEFAULT_MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024; // 16 MiB global cap
const SESSION_IDLE_TTL: Duration = Duration::from_secs(6 * 3600);

#[derive(Debug, Clone, Copy)]
pub struct MemoryCacheStats {
    pub sessions: usize,
    pub total_bytes: usize,
}

#[derive(Debug, Clone)]
struct CachedItem {
    value: Value,
    approx_bytes: usize,
}

#[derive(Debug, Clone)]
struct SessionEntry {
    items: Vec<CachedItem>,
    total_bytes: usize,
    last_seen: Instant,
}

#[derive(Debug)]
struct CacheInner {
    sessions: HashMap<String, SessionEntry>,
    total_bytes: usize,
}

/// Strictly in-memory mirror of active session messages (never persisted to disk).
/// Used exclusively to reconstruct full history if a WebSocket delta compaction frame
/// (which carries only `previous_response_id`) falls back to `gpt-6-luna` plaintext summarization.
///
/// Enforces per-item, per-session, and global byte budgets in addition to item/session counts.
#[derive(Debug)]
pub struct SessionHistoryCache {
    inner: Mutex<CacheInner>,
    max_sessions: usize,
    max_items_per_session: usize,
    max_item_bytes: usize,
    max_session_bytes: usize,
    max_total_bytes: usize,
}

impl Default for SessionHistoryCache {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionHistoryCache {
    pub fn new() -> Self {
        Self::with_limits(
            DEFAULT_MAX_SESSIONS,
            DEFAULT_MAX_ITEMS_PER_SESSION,
            DEFAULT_MAX_ITEM_BYTES,
            DEFAULT_MAX_SESSION_BYTES,
            DEFAULT_MAX_TOTAL_BYTES,
        )
    }

    pub fn with_limits(
        max_sessions: usize,
        max_items_per_session: usize,
        max_item_bytes: usize,
        max_session_bytes: usize,
        max_total_bytes: usize,
    ) -> Self {
        Self {
            inner: Mutex::new(CacheInner {
                sessions: HashMap::new(),
                total_bytes: 0,
            }),
            max_sessions: max_sessions.max(1),
            max_items_per_session: max_items_per_session.max(1),
            max_item_bytes: max_item_bytes.max(128),
            max_session_bytes: max_session_bytes.max(256),
            max_total_bytes: max_total_bytes.max(256),
        }
    }

    pub fn stats(&self) -> MemoryCacheStats {
        let Ok(inner) = self.inner.lock() else {
            return MemoryCacheStats {
                sessions: 0,
                total_bytes: 0,
            };
        };
        MemoryCacheStats {
            sessions: inner.sessions.len(),
            total_bytes: inner.total_bytes,
        }
    }

    /// Record input items from a non-compaction turn.
    /// If `is_delta` is false, replaces the cached history with the full input items.
    /// If `is_delta` is true, appends only the incremental items.
    pub fn record_input(&self, session_key: &str, body: &Value, is_delta: bool) {
        let Some(input) = body.get("input") else {
            return;
        };
        let sanitized = sanitize_items_for_cache(input, self.max_item_bytes);
        if sanitized.is_empty() {
            return;
        }

        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        let now = Instant::now();
        evict_stale(&mut inner, now);

        let existing_bytes = inner
            .sessions
            .get(session_key)
            .map(|e| e.total_bytes)
            .unwrap_or(0);
        inner.total_bytes = inner.total_bytes.saturating_sub(existing_bytes);

        let entry = inner
            .sessions
            .entry(session_key.to_string())
            .or_insert_with(|| SessionEntry {
                items: Vec::new(),
                total_bytes: 0,
                last_seen: now,
            });
        entry.last_seen = now;

        if is_delta {
            for item in sanitized {
                entry.total_bytes = entry.total_bytes.saturating_add(item.approx_bytes);
                entry.items.push(item);
            }
        } else {
            entry.total_bytes = sanitized.iter().map(|i| i.approx_bytes).sum();
            entry.items = sanitized;
        }
        trim_session(entry, self.max_items_per_session, self.max_session_bytes);
        let new_session_bytes = entry.total_bytes;
        inner.total_bytes = inner.total_bytes.saturating_add(new_session_bytes);

        enforce_global_budget(
            &mut inner,
            session_key,
            self.max_sessions,
            self.max_total_bytes,
        );
    }

    /// Append assistant output text observed on a completed turn.
    pub fn record_assistant_text(&self, session_key: &str, text: &str) {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return;
        }
        let item = build_capped_item(
            json!({
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": trimmed}]
            }),
            self.max_item_bytes,
        );

        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        let now = Instant::now();
        evict_stale(&mut inner, now);

        let existing_bytes = inner
            .sessions
            .get(session_key)
            .map(|e| e.total_bytes)
            .unwrap_or(0);
        inner.total_bytes = inner.total_bytes.saturating_sub(existing_bytes);

        let entry = inner
            .sessions
            .entry(session_key.to_string())
            .or_insert_with(|| SessionEntry {
                items: Vec::new(),
                total_bytes: 0,
                last_seen: now,
            });
        entry.last_seen = now;
        entry.total_bytes = entry.total_bytes.saturating_add(item.approx_bytes);
        entry.items.push(item);
        trim_session(entry, self.max_items_per_session, self.max_session_bytes);
        let new_session_bytes = entry.total_bytes;
        inner.total_bytes = inner.total_bytes.saturating_add(new_session_bytes);

        enforce_global_budget(
            &mut inner,
            session_key,
            self.max_sessions,
            self.max_total_bytes,
        );
    }

    /// Replace cached history with the newly produced summary after compaction succeeds.
    pub fn record_compaction_summary(&self, session_key: &str, summary_text: &str) {
        let summary_item = build_capped_item(
            super::summary::make_user_message(&format!(
                "{}\n{}",
                super::summary::CODEX_SUMMARY_PREFIX,
                summary_text
            )),
            self.max_item_bytes,
        );

        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        let now = Instant::now();
        evict_stale(&mut inner, now);

        if let Some(old) = inner.sessions.remove(session_key) {
            inner.total_bytes = inner.total_bytes.saturating_sub(old.total_bytes);
        }
        let item_bytes = summary_item.approx_bytes;
        inner.sessions.insert(
            session_key.to_string(),
            SessionEntry {
                items: vec![summary_item],
                total_bytes: item_bytes,
                last_seen: now,
            },
        );
        inner.total_bytes = inner.total_bytes.saturating_add(item_bytes);

        enforce_global_budget(
            &mut inner,
            session_key,
            self.max_sessions,
            self.max_total_bytes,
        );
    }

    pub fn snapshot(&self, session_key: &str) -> Option<Vec<Value>> {
        let Ok(inner) = self.inner.lock() else {
            return None;
        };
        inner
            .sessions
            .get(session_key)
            .map(|e| e.items.iter().map(|i| i.value.clone()).collect())
    }
}

fn sanitize_items_for_cache(input: &Value, max_item_bytes: usize) -> Vec<CachedItem> {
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
        .map(|it| build_capped_item(it, max_item_bytes))
        .collect()
}

fn build_capped_item(mut value: Value, max_item_bytes: usize) -> CachedItem {
    let mut size = estimate_json_bytes(&value);
    if size > max_item_bytes {
        let string_cap = (max_item_bytes / 2).max(64);
        truncate_strings_in_value(&mut value, string_cap);
        size = estimate_json_bytes(&value);
    }
    if size > max_item_bytes {
        let preview: String = value
            .to_string()
            .chars()
            .take(max_item_bytes.saturating_sub(64).max(32))
            .collect();
        value = super::summary::make_user_message(&format!("{preview}...[truncated]"));
        size = estimate_json_bytes(&value);
    }
    CachedItem {
        value,
        approx_bytes: size,
    }
}

fn truncate_strings_in_value(val: &mut Value, max_str_bytes: usize) {
    match val {
        Value::String(s) => {
            if s.len() > max_str_bytes {
                let mut cut = max_str_bytes;
                while cut > 0 && !s.is_char_boundary(cut) {
                    cut -= 1;
                }
                s.truncate(cut);
                s.push_str("...[truncated]");
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                truncate_strings_in_value(item, max_str_bytes);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                truncate_strings_in_value(v, max_str_bytes);
            }
        }
        _ => {}
    }
}

fn estimate_json_bytes(val: &Value) -> usize {
    match val {
        Value::Null => 4,
        Value::Bool(b) => {
            if *b {
                4
            } else {
                5
            }
        }
        Value::Number(_) => 16,
        Value::String(s) => s.len() + 2,
        Value::Array(arr) => 2 + arr.iter().map(|v| estimate_json_bytes(v) + 1).sum::<usize>(),
        Value::Object(map) => {
            2 + map
                .iter()
                .map(|(k, v)| k.len() + 4 + estimate_json_bytes(v))
                .sum::<usize>()
        }
    }
}

fn trim_session(entry: &mut SessionEntry, max_items: usize, max_bytes: usize) {
    while entry.items.len() > max_items || (entry.total_bytes > max_bytes && entry.items.len() > 1)
    {
        let removed = entry.items.remove(0);
        entry.total_bytes = entry.total_bytes.saturating_sub(removed.approx_bytes);
    }
}

fn evict_stale(inner: &mut CacheInner, now: Instant) {
    let stale_keys: Vec<String> = inner
        .sessions
        .iter()
        .filter(|(_, v)| now.duration_since(v.last_seen) >= SESSION_IDLE_TTL)
        .map(|(k, _)| k.clone())
        .collect();
    for k in stale_keys {
        if let Some(removed) = inner.sessions.remove(&k) {
            inner.total_bytes = inner.total_bytes.saturating_sub(removed.total_bytes);
        }
    }
}

fn enforce_global_budget(
    inner: &mut CacheInner,
    protected_key: &str,
    max_sessions: usize,
    max_total_bytes: usize,
) {
    while inner.sessions.len() > max_sessions || inner.total_bytes > max_total_bytes {
        let oldest_other = inner
            .sessions
            .iter()
            .filter(|(k, _)| k.as_str() != protected_key)
            .min_by_key(|(_, v)| v.last_seen)
            .map(|(k, _)| k.clone());

        if let Some(key) = oldest_other {
            if let Some(removed) = inner.sessions.remove(&key) {
                inner.total_bytes = inner.total_bytes.saturating_sub(removed.total_bytes);
            }
            continue;
        }

        // Only the protected session remains; drop its oldest items until within global budget.
        let Some(entry) = inner.sessions.get_mut(protected_key) else {
            break;
        };
        if entry.items.len() <= 1 {
            break;
        }
        let removed = entry.items.remove(0);
        entry.total_bytes = entry.total_bytes.saturating_sub(removed.approx_bytes);
        inner.total_bytes = inner.total_bytes.saturating_sub(removed.approx_bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_per_session_and_global_byte_budgets() {
        let cache = SessionHistoryCache::with_limits(8, 100, 1024, 2048, 3072);
        let big_text = "x".repeat(800);
        for i in 0..6 {
            cache.record_input(
                "sess-a",
                &json!({"input": [{"type": "message", "role": "user", "content": format!("{i}:{big_text}")}]}),
                true,
            );
        }
        let stats_a = cache.stats();
        assert!(
            stats_a.total_bytes <= 2048,
            "single session exceeded 2048B budget: {}",
            stats_a.total_bytes
        );

        // Add another session that pushes total past 3072B -> evicts oldest session.
        for i in 0..3 {
            cache.record_input(
                "sess-b",
                &json!({"input": [{"type": "message", "role": "user", "content": format!("b{i}:{big_text}")}]}),
                true,
            );
        }
        let stats_final = cache.stats();
        assert!(
            stats_final.total_bytes <= 3072,
            "global cache exceeded 3072B budget: {}",
            stats_final.total_bytes
        );
        assert!(cache.snapshot("sess-b").is_some());
        assert!(cache.snapshot("sess-a").is_none());
    }
}
