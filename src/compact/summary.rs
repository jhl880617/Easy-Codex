use anyhow::{Result, anyhow};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Map, Value, json};

/// Prefix marking a plain-text compaction summary produced by Easy-Codex.
/// Must ALWAYS be expanded back to a user message before forwarding to OpenAI upstream.
pub const SUMMARY_MARK: &str = "easycodex1:";

/// Codex's own compaction handoff prompt (Apache-2.0, openai/codex).
pub const CODEX_COMPACT_PROMPT: &str = "You are performing a CONTEXT CHECKPOINT COMPACTION. Create a handoff summary for another LLM that will resume the task.\n\nInclude:\n- Current progress and key decisions made\n- Important context, constraints, or user preferences\n- What remains to be done (clear next steps)\n- Any critical data, examples, or references needed to continue\n\nBe concise, structured, and focused on helping the next LLM seamlessly continue the work.";

/// Codex's own summary prefix (Apache-2.0, openai/codex).
pub const CODEX_SUMMARY_PREFIX: &str = "Another language model started to solve this problem and produced a summary of its thinking process. You also have access to the state of the tools that were used by that language model. Use this to build on the work that has already been done and avoid duplicating work. Here is the summary produced by the other language model, use the information in this summary to assist with your own analysis:";

pub fn encode_summary_encrypted_content(summary: &str) -> String {
    format!("{SUMMARY_MARK}{}", B64.encode(summary.as_bytes()))
}

pub fn decode_our_summary(encrypted: &str) -> Option<Result<String>> {
    let b64 = encrypted.strip_prefix(SUMMARY_MARK)?;
    let decoded = B64
        .decode(b64)
        .map_err(|e| anyhow!("invalid base64 in easycodex1 summary: {e}"))
        .and_then(|bytes| {
            String::from_utf8(bytes)
                .map_err(|e| anyhow!("invalid utf-8 in easycodex1 summary: {e}"))
        });
    Some(decoded)
}

pub fn make_user_message(text: &str) -> Value {
    json!({
        "type": "message",
        "role": "user",
        "content": [
            {
                "type": "input_text",
                "text": text
            }
        ]
    })
}

/// Expand any `easycodex1:` compaction items in `body.input` back into Codex-style user summary messages.
/// Returns `true` if `body` was modified.
pub fn expand_our_summaries(body: &mut Value) -> bool {
    let Some(items) = body.get_mut("input").and_then(Value::as_array_mut) else {
        return false;
    };

    let mut changed = false;
    let mut new_items = Vec::with_capacity(items.len());
    for item in items.drain(..) {
        let item_type = item.get("type").and_then(Value::as_str).unwrap_or("");
        if item_type == "compaction" || item_type == "compaction_summary" {
            if let Some(enc) = item.get("encrypted_content").and_then(Value::as_str)
                && let Some(decoded) = decode_our_summary(enc)
            {
                changed = true;
                if let Ok(summary) = decoded {
                    new_items.push(make_user_message(&format!(
                        "{CODEX_SUMMARY_PREFIX}\n{summary}"
                    )));
                }
                continue;
            }
        }
        new_items.push(item);
    }

    *items = new_items;
    changed
}

/// Build a plain-text compaction request targeting `target_model` (e.g. `gpt-6-luna`).
///
/// Follows `magpie` `codexInputAs` conventions:
/// - Expands any prior `easycodex1:` summaries into plain user messages.
/// - Drops opaque native encrypted compaction/reasoning blocks that cannot be safely replayed.
/// - Replaces `compaction_trigger` with `CODEX_COMPACT_PROMPT` user message (or ensures prompt is present).
/// - Removes `additional_tools` items and sets `"tools": []` so the model writes a summary instead of calling tools.
/// - If the incoming request was a WS delta (`previous_response_id`), reconstructs full input from `fallback_history`.
pub fn build_plaintext_compact_request(
    original: &Value,
    target_model: &str,
    reasoning_effort: &str,
    fallback_history: Option<&[Value]>,
) -> Result<Value> {
    let mut req = original.clone();
    let Some(obj) = req.as_object_mut() else {
        return Err(anyhow!("request body must be a JSON object"));
    };

    // Plaintext summary is standalone; remove continuation pointer if present.
    let had_prev_id = obj
        .get("previous_response_id")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    obj.remove("previous_response_id");

    // Extract current input items (normalized to Vec<Value>).
    let mut raw_items: Vec<Value> = match obj.get("input") {
        Some(Value::Array(arr)) => arr.clone(),
        Some(Value::String(s)) => vec![make_user_message(s)],
        _ => Vec::new(),
    };

    // If this was a WS delta with previous_response_id, prepend cached session history.
    if had_prev_id {
        if let Some(hist) = fallback_history
            && !hist.is_empty()
        {
            let mut combined = Vec::with_capacity(hist.len() + raw_items.len());
            combined.extend_from_slice(hist);
            combined.extend(raw_items);
            raw_items = combined;
        }
    }

    let mut out_items = Vec::with_capacity(raw_items.len() + 1);
    let mut saw_trigger = false;
    let mut has_inline_prompt = false;

    for item in raw_items {
        let item_type = item.get("type").and_then(Value::as_str).unwrap_or("");
        match item_type {
            "compaction_trigger" => {
                saw_trigger = true;
            }
            "additional_tools" => {
                // Drop additional tools so the summarizer does not attempt tool calls.
            }
            "reasoning" => {
                // Strip opaque reasoning blocks that may carry encrypted content tied to another model/account.
            }
            "compaction" | "compaction_summary" => {
                if let Some(enc) = item.get("encrypted_content").and_then(Value::as_str)
                    && let Some(Ok(summary)) = decode_our_summary(enc)
                {
                    out_items.push(make_user_message(&format!(
                        "{CODEX_SUMMARY_PREFIX}\n{summary}"
                    )));
                }
                // Drop unreadable native sealed compaction blocks in plaintext fallback mode.
            }
            _ => {
                if item_contains_compact_prompt(&item) {
                    has_inline_prompt = true;
                }
                out_items.push(item);
            }
        }
    }

    if saw_trigger || !has_inline_prompt {
        out_items.push(make_user_message(CODEX_COMPACT_PROMPT));
    }

    obj.insert("input".to_string(), Value::Array(out_items));
    obj.insert("model".to_string(), Value::String(target_model.to_string()));
    obj.insert("tools".to_string(), Value::Array(Vec::new()));
    obj.insert("stream".to_string(), Value::Bool(true));
    obj.insert("store".to_string(), Value::Bool(false));
    obj.remove("tool_choice");
    obj.remove("parallel_tool_calls");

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

    Ok(req)
}

pub fn item_contains_compact_prompt(item: &Value) -> bool {
    let role = item.get("role").and_then(Value::as_str).unwrap_or("");
    if role != "user" {
        return false;
    }
    let marker = "You are performing a CONTEXT CHECKPOINT COMPACTION.";
    match item.get("content") {
        Some(Value::String(s)) => s.find(marker).is_some_and(|i| i <= 2048),
        Some(Value::Array(parts)) => parts.iter().any(|p| {
            p.get("text")
                .and_then(Value::as_str)
                .and_then(|t| t.find(marker))
                .is_some_and(|i| i <= 2048)
        }),
        _ => false,
    }
}

#[derive(Debug, Clone)]
pub struct PlaintextSummaryOutput {
    pub response_id: String,
    pub summary_text: String,
    pub usage: Option<Value>,
}

/// Parse an upstream Responses SSE stream (or plain JSON response) and extract the generated summary text.
pub fn extract_summary_from_response_bytes(raw: &[u8]) -> Result<PlaintextSummaryOutput> {
    let text = std::str::from_utf8(raw).map_err(|e| anyhow!("non-utf8 upstream reply: {e}"))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("empty upstream summary response"));
    }

    // Handle direct non-SSE JSON response if upstream returned JSON.
    if trimmed.starts_with('{') {
        let v: Value = serde_json::from_str(trimmed)?;
        return extract_from_completed_response(&v, None);
    }

    let mut response_id = String::new();
    let mut delta_buf = String::new();
    let mut completed_resp: Option<Value> = None;

    for line in text.lines() {
        let Some(data) = line.strip_prefix("data:") else {
            continue;
        };
        let payload = data.trim();
        if payload.is_empty() || payload == "[DONE]" {
            continue;
        }
        let Ok(ev) = serde_json::from_str::<Value>(payload) else {
            continue;
        };
        let ev_type = ev.get("type").and_then(Value::as_str).unwrap_or("");
        match ev_type {
            "response.created" => {
                if let Some(id) = ev
                    .pointer("/response/id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    response_id = id.to_string();
                }
            }
            "response.output_text.delta" => {
                if let Some(delta) = ev.get("delta").and_then(Value::as_str) {
                    delta_buf.push_str(delta);
                }
            }
            "response.completed" | "response.incomplete" => {
                if let Some(resp) = ev.get("response") {
                    completed_resp = Some(resp.clone());
                }
            }
            "response.failed" | "error" => {
                let msg = ev
                    .pointer("/response/error/message")
                    .or_else(|| ev.pointer("/error/message"))
                    .and_then(Value::as_str)
                    .unwrap_or("upstream stream returned error event");
                return Err(anyhow!("{msg}"));
            }
            _ => {}
        }
    }

    if let Some(resp) = completed_resp {
        extract_from_completed_response(&resp, Some((&response_id, &delta_buf)))
    } else if !delta_buf.trim().is_empty() {
        Err(anyhow!(
            "upstream summary stream ended before response.completed"
        ))
    } else {
        Err(anyhow!("no completed response found in SSE stream"))
    }
}

fn extract_from_completed_response(
    resp: &Value,
    fallback: Option<(&str, &str)>,
) -> Result<PlaintextSummaryOutput> {
    let status = resp.get("status").and_then(Value::as_str).unwrap_or("");
    if status == "incomplete" {
        let reason = resp
            .pointer("/incomplete_details/reason")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        return Err(anyhow!("summary response incomplete ({reason})"));
    }
    if status == "failed" {
        let msg = resp
            .pointer("/error/message")
            .and_then(Value::as_str)
            .unwrap_or("failed");
        return Err(anyhow!("summary response failed: {msg}"));
    }

    let id = resp
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| fallback.map(|(id, _)| id).filter(|s| !s.is_empty()))
        .map(str::to_owned)
        .unwrap_or_else(|| format!("resp_easycodex_{}", uuid::Uuid::new_v4().simple()));

    let mut summary = String::new();
    if let Some(output) = resp.get("output").and_then(Value::as_array) {
        for item in output {
            if item.get("type").and_then(Value::as_str) == Some("message")
                && let Some(content) = item.get("content").and_then(Value::as_array)
            {
                for part in content {
                    let pt = part.get("type").and_then(Value::as_str).unwrap_or("");
                    if (pt == "output_text" || pt == "text")
                        && let Some(t) = part.get("text").and_then(Value::as_str)
                    {
                        if !summary.is_empty() {
                            summary.push('\n');
                        }
                        summary.push_str(t);
                    }
                }
            }
        }
    }

    if summary.trim().is_empty()
        && let Some((_, deltas)) = fallback
    {
        summary = deltas.to_string();
    }

    if summary.trim().is_empty() {
        return Err(anyhow!("compaction model returned empty summary"));
    }

    Ok(PlaintextSummaryOutput {
        response_id: id,
        summary_text: summary,
        usage: resp.get("usage").cloned(),
    })
}

/// Build the 4 canonical Responses API compaction events expected by Codex CLI.
pub fn build_compaction_events(
    response_id: &str,
    summary_text: &str,
    usage: Option<&Value>,
) -> Vec<Value> {
    let cmp_id = format!("cmp_{}", response_id.trim_start_matches("resp_"));
    let item = json!({
        "type": "compaction",
        "id": cmp_id,
        "encrypted_content": encode_summary_encrypted_content(summary_text),
    });

    let mut done_resp = json!({
        "id": response_id,
        "object": "response",
        "status": "completed",
        "output": [item.clone()],
    });
    if let Some(u) = usage
        && let Some(obj) = done_resp.as_object_mut()
    {
        obj.insert("usage".to_string(), u.clone());
    }

    vec![
        json!({
            "type": "response.created",
            "response": {
                "id": response_id,
                "object": "response",
                "status": "in_progress",
                "output": []
            }
        }),
        json!({
            "type": "response.output_item.added",
            "output_index": 0,
            "item": item.clone()
        }),
        json!({
            "type": "response.output_item.done",
            "output_index": 0,
            "item": item
        }),
        json!({
            "type": "response.completed",
            "response": done_resp
        }),
    ]
}

/// Serialize compaction events into an HTTP `text/event-stream` body.
pub fn build_compaction_sse_bytes(
    response_id: &str,
    summary_text: &str,
    usage: Option<&Value>,
) -> Vec<u8> {
    let mut buf = Vec::new();
    for ev in build_compaction_events(response_id, summary_text, usage) {
        let ev_type = ev.get("type").and_then(Value::as_str).unwrap_or("message");
        if let Ok(line) = serde_json::to_string(&ev) {
            buf.extend_from_slice(format!("event: {ev_type}\ndata: {line}\n\n").as_bytes());
        }
    }
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_summary_expansion() {
        let enc = encode_summary_encrypted_content("Key decision: use Rust.");
        let mut body = json!({
            "model": "gpt-6.3-astra",
            "input": [
                {"type": "compaction", "id": "cmp_1", "encrypted_content": enc},
                {"type": "compaction", "id": "cmp_native", "encrypted_content": "gAAAAAB_native_sealed"},
                {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "continue"}]}
            ]
        });

        let changed = expand_our_summaries(&mut body);
        assert!(changed);
        let items = body["input"].as_array().unwrap();
        assert_eq!(items.len(), 3);
        assert_eq!(items[0]["type"], "message");
        assert_eq!(items[0]["role"], "user");
        let text = items[0]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains(CODEX_SUMMARY_PREFIX));
        assert!(text.contains("Key decision: use Rust."));
        // Native sealed compaction untouched.
        assert_eq!(items[1]["type"], "compaction");
        assert_eq!(items[1]["encrypted_content"], "gAAAAAB_native_sealed");
    }

    #[test]
    fn builds_plaintext_compact_request_from_trigger_and_history() {
        let original = json!({
            "model": "gpt-6.3-astra",
            "previous_response_id": "resp_prev",
            "tools": [{"type": "function", "name": "shell"}],
            "input": [
                {"type": "additional_tools", "tools": []},
                {"type": "compaction_trigger"}
            ]
        });
        let history = vec![make_user_message("Remember secret code ALPHA-42")];

        let req =
            build_plaintext_compact_request(&original, "gpt-6-luna", "low", Some(&history))
                .unwrap();
        assert_eq!(req["model"], "gpt-6-luna");
        assert_eq!(req["reasoning"]["effort"], "low");
        assert_eq!(req["tools"], json!([]));
        assert!(req.get("previous_response_id").is_none());
        let input = req["input"].as_array().unwrap();
        assert_eq!(input.len(), 2);
        assert_eq!(
            input[0]["content"][0]["text"],
            "Remember secret code ALPHA-42"
        );
        assert!(
            input[1]["content"][0]["text"]
                .as_str()
                .unwrap()
                .starts_with("You are performing a CONTEXT CHECKPOINT COMPACTION.")
        );
    }

    #[test]
    fn parses_sse_and_emits_compaction_sse() {
        let sse = concat!(
            "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_123\"}}\n\n",
            "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"Summary line 1\"}\n\n",
            "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_123\",\"status\":\"completed\",\"output\":[{\"type\":\"message\",\"content\":[{\"type\":\"output_text\",\"text\":\"Summary line 1\"}]}]}}\n\n"
        );
        let parsed = extract_summary_from_response_bytes(sse.as_bytes()).unwrap();
        assert_eq!(parsed.response_id, "resp_123");
        assert_eq!(parsed.summary_text, "Summary line 1");

        let out = build_compaction_sse_bytes(&parsed.response_id, &parsed.summary_text, None);
        let out_str = String::from_utf8(out).unwrap();
        assert!(out_str.contains("event: response.output_item.done"));
        assert!(out_str.contains("easycodex1:"));
        assert!(out_str.contains("event: response.completed"));
    }
}
