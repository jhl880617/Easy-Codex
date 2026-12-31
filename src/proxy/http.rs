use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::{Bytes, BytesMut};
use futures_util::StreamExt;
use serde_json::{Value, json};

use crate::compact::{
    self, CompactionKind, CompactionPlan,
    summary::{
        build_compaction_events, build_compaction_sse_bytes, build_plaintext_compact_request,
        expand_our_summaries, extract_summary_from_response_bytes,
    },
};
use crate::config::CompactFallback;
use crate::pool::SelectedAccount;
use crate::proxy::AppState;
use crate::safety::{
    build_upstream_http_headers, extract_session_key, filter_downstream_response_headers,
    redact_id, sanitize_error_for_log, sync_model_headers_and_metadata,
};

const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024 * 1024;
const MAX_COMPACT_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug)]
pub struct ExecutedCompaction {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub sse_bytes: Bytes,
    pub ws_events: Vec<Value>,
    pub wrote_native_checkpoint: bool,
    pub used_model: String,
    pub strategy: &'static str,
}

/// Generic passthrough for non-`/responses` Codex backend subpaths (e.g., `GET /models`,
/// `POST /responses/compact`, images, search, etc.).
pub async fn proxy_subpath(
    State(state): State<Arc<AppState>>,
    Path(rest): Path<String>,
    req: Request,
) -> Response {
    let method = req.method().clone();
    let query = req.uri().query().map(str::to_owned);
    let incoming_headers = req.headers().clone();

    let body_bytes = match to_bytes(req.into_body(), MAX_REQUEST_BODY_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                &format!("failed to read request body: {e}"),
            );
        }
    };

    let mut parsed_body = serde_json::from_slice::<Value>(&body_bytes).ok();
    let mut final_body_bytes = body_bytes;
    if let Some(ref mut v) = parsed_body
        && expand_our_summaries(v)
        && let Ok(serialized) = serde_json::to_vec(v)
    {
        final_body_bytes = Bytes::from(serialized);
    }

    let session_key = extract_session_key(&incoming_headers, parsed_body.as_ref());
    let has_native_cp = parsed_body
        .as_ref()
        .is_some_and(compact::has_native_sealed_compaction);
    let client_has_auth = incoming_headers.contains_key(axum::http::header::AUTHORIZATION);
    state.metrics.total_requests.fetch_add(1, Ordering::Relaxed);

    let selected = match state
        .pool
        .select_for_request(
            &state.http_client,
            session_key.as_deref(),
            has_native_cp,
            client_has_auth,
        )
        .await
    {
        Ok(s) => s,
        Err(e) => return json_error(StatusCode::SERVICE_UNAVAILABLE, &e.to_string()),
    };

    let upstream_headers = build_upstream_http_headers(
        &incoming_headers,
        selected.as_ref().and_then(|s| s.injection.as_ref()),
    );
    let target_url = state.upstream_http_url(&rest, query.as_deref());

    let req_method = match reqwest::Method::from_bytes(method.as_str().as_bytes()) {
        Ok(m) => m,
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "unsupported HTTP method"),
    };

    let mut req_builder = state
        .http_client
        .request(req_method, &target_url)
        .headers(upstream_headers);
    if !final_body_bytes.is_empty() {
        req_builder = req_builder.body(final_body_bytes);
    }

    let resp = match req_builder.send().await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(path = %rest, error = %e, "upstream subpath request failed");
            return json_error(
                StatusCode::BAD_GATEWAY,
                &format!("upstream request failed: {e}"),
            );
        }
    };

    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    if status == StatusCode::TOO_MANY_REQUESTS
        && let Some(ref sel) = selected
    {
        let retry_after = parse_retry_after(resp.headers());
        let is_compact_path = rest.contains("compact");
        state
            .pool
            .report_rate_limited(&sel.account_id, retry_after, is_compact_path);
    }

    stream_reqwest_response(status, resp)
}

/// Handler for unary `POST /backend-api/codex/responses/compact` (non-streaming JSON compaction).
///
/// Rewrites `model` to `compact.model` (default `gpt-6-luna`) with synchronized headers/metadata,
/// and honors `compact.fallback` (`plaintext` | `original_model` | `error`) if upstream rejects.
pub async fn handle_responses_compact_unary(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let query = req.uri().query().map(str::to_owned);
    let incoming_headers = req.headers().clone();
    let client_has_auth = incoming_headers.contains_key(axum::http::header::AUTHORIZATION);
    state.metrics.total_requests.fetch_add(1, Ordering::Relaxed);

    let body_bytes = match to_bytes(req.into_body(), MAX_REQUEST_BODY_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                &format!("failed to read /responses/compact body: {e}"),
            );
        }
    };

    let Ok(mut body_json) = serde_json::from_slice::<Value>(&body_bytes) else {
        return passthrough_raw_path(
            &state,
            axum::http::Method::POST,
            "/responses/compact",
            query.as_deref(),
            &incoming_headers,
            body_bytes,
            None,
            true,
        )
        .await;
    };

    let expanded = expand_our_summaries(&mut body_json);
    let session_key = extract_session_key(&incoming_headers, Some(&body_json));
    let has_native_cp = compact::has_native_sealed_compaction(&body_json);

    let selected = match state
        .pool
        .select_for_request(
            &state.http_client,
            session_key.as_deref(),
            has_native_cp,
            client_has_auth,
        )
        .await
    {
        Ok(s) => s,
        Err(e) => return json_error(StatusCode::SERVICE_UNAVAILABLE, &e.to_string()),
    };

    let orig_model = body_json
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    let target_model = state.config.compact.model.trim().to_string();
    let effort = state.config.compact.reasoning_effort.trim().to_string();

    if !state.config.compact.enabled
        || target_model.is_empty()
        || orig_model.eq_ignore_ascii_case(&target_model)
    {
        let out_bytes = if expanded {
            serde_json::to_vec(&body_json)
                .map(Bytes::from)
                .unwrap_or(body_bytes)
        } else {
            body_bytes
        };
        return passthrough_raw_path(
            &state,
            axum::http::Method::POST,
            "/responses/compact",
            query.as_deref(),
            &incoming_headers,
            out_bytes,
            selected.as_ref(),
            true,
        )
        .await;
    }

    let sid_log = session_key.as_deref().map(redact_id).unwrap_or_else(|| "-".into());
    let cb_key = session_key
        .as_deref()
        .map(|s| format!("{orig_model}:{s}"))
        .unwrap_or_default();
    if let Some(blocked_msg) = state.circuit_breaker.check_blocked(&cb_key) {
        return json_error(StatusCode::TOO_MANY_REQUESTS, &blocked_msg);
    }

    tracing::info!(
        session = %sid_log,
        orig_model = %orig_model,
        target_model = %target_model,
        mode = ?state.config.compact.mode,
        fallback = ?state.config.compact.fallback,
        "intercepted unary /responses/compact request"
    );

    if state.config.compact.mode == crate::config::CompactMode::Plaintext {
        return run_unary_plaintext_compaction(
            &state,
            &incoming_headers,
            &body_json,
            &target_model,
            &effort,
            selected.as_ref(),
            session_key.as_deref(),
            &cb_key,
            query.as_deref(),
        )
        .await;
    }

    // Native unary rewrite: rewrite model + sync headers/metadata.
    let mut native_body = compact::build_native_rewrite_body(&body_json, &target_model, &effort);
    let mut native_headers = build_upstream_http_headers(
        &incoming_headers,
        selected.as_ref().and_then(|s| s.injection.as_ref()),
    );
    sync_model_headers_and_metadata(&mut native_headers, &mut native_body);

    let url = state.upstream_http_url("/responses/compact", query.as_deref());
    let attempt = send_buffered_post(&state, &url, &native_headers, &native_body).await;
    match attempt {
        Ok(resp) if resp.status.is_success() => {
            if validate_native_unary_compaction_json(&resp.bytes) {
                state.circuit_breaker.record_success(&cb_key);
                state
                    .metrics
                    .compact_native_ok
                    .fetch_add(1, Ordering::Relaxed);
                if let Some(ref sel) = selected {
                    state
                        .pool
                        .mark_session_native_checkpoint(session_key.as_deref(), &sel.account_id);
                }
                tracing::info!(
                    session = %sid_log,
                    model = %target_model,
                    "native unary /responses/compact succeeded on compact.model"
                );
                return build_buffered_response(resp);
            }
            let reason =
                "unary compact HTTP 200 returned empty or incomplete compaction payload".to_string();
            tracing::warn!(session = %sid_log, reason = %reason, "native unary compact returned invalid 200 payload; invoking fallback");
            handle_unary_native_failure(
                &state,
                &url,
                &incoming_headers,
                &body_json,
                &target_model,
                &effort,
                selected.as_ref(),
                session_key.as_deref(),
                &cb_key,
                query.as_deref(),
                reason,
                None,
            )
            .await
        }
        Ok(resp) => {
            let reason = format!(
                "unary compact HTTP {}: {}",
                resp.status.as_u16(),
                sanitize_error_for_log(&resp.bytes)
            );
            tracing::warn!(session = %sid_log, reason = %reason, "native unary compact rejected; invoking fallback");
            handle_unary_native_failure(
                &state,
                &url,
                &incoming_headers,
                &body_json,
                &target_model,
                &effort,
                selected.as_ref(),
                session_key.as_deref(),
                &cb_key,
                query.as_deref(),
                reason,
                Some(resp),
            )
            .await
        }
        Err(e) => {
            let reason = format!("unary compact transport error: {e}");
            tracing::warn!(session = %sid_log, reason = %reason, "native unary compact failed; invoking fallback");
            handle_unary_native_failure(
                &state,
                &url,
                &incoming_headers,
                &body_json,
                &target_model,
                &effort,
                selected.as_ref(),
                session_key.as_deref(),
                &cb_key,
                query.as_deref(),
                reason,
                None,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_unary_native_failure(
    state: &Arc<AppState>,
    url: &str,
    incoming_headers: &HeaderMap,
    body_json: &Value,
    target_model: &str,
    effort: &str,
    selected: Option<&SelectedAccount>,
    session_key: Option<&str>,
    cb_key: &str,
    query: Option<&str>,
    reason: String,
    upstream_err_resp: Option<BufferedResponse>,
) -> Response {
    match state.config.compact.fallback {
        CompactFallback::Plaintext => {
            run_unary_plaintext_compaction(
                state,
                incoming_headers,
                body_json,
                target_model,
                effort,
                selected,
                session_key,
                cb_key,
                query,
            )
            .await
        }
        CompactFallback::OriginalModel => {
            let mut orig_body = body_json.clone();
            let mut orig_headers = build_upstream_http_headers(
                incoming_headers,
                selected.and_then(|s| s.injection.as_ref()),
            );
            sync_model_headers_and_metadata(&mut orig_headers, &mut orig_body);
            match send_buffered_post(state, url, &orig_headers, &orig_body).await {
                Ok(orig_resp) => {
                    if orig_resp.status.is_success()
                        && validate_native_unary_compaction_json(&orig_resp.bytes)
                    {
                        state.circuit_breaker.record_success(cb_key);
                        state
                            .metrics
                            .compact_fallback_original
                            .fetch_add(1, Ordering::Relaxed);
                        if let Some(sel) = selected {
                            state
                                .pool
                                .mark_session_native_checkpoint(session_key, &sel.account_id);
                        }
                        build_buffered_response(orig_resp)
                    } else {
                        state.circuit_breaker.record_failure(cb_key, &reason);
                        state
                            .metrics
                            .compact_errors
                            .fetch_add(1, Ordering::Relaxed);
                        if orig_resp.status.is_success() {
                            json_error(
                                StatusCode::BAD_GATEWAY,
                                "original model unary compact returned empty/incomplete payload",
                            )
                        } else {
                            build_buffered_response(orig_resp)
                        }
                    }
                }
                Err(e) => {
                    state.circuit_breaker.record_failure(cb_key, &e.to_string());
                    state
                        .metrics
                        .compact_errors
                        .fetch_add(1, Ordering::Relaxed);
                    json_error(StatusCode::BAD_GATEWAY, &e.to_string())
                }
            }
        }
        CompactFallback::Error => {
            state.circuit_breaker.record_failure(cb_key, &reason);
            state
                .metrics
                .compact_errors
                .fetch_add(1, Ordering::Relaxed);
            match upstream_err_resp {
                Some(resp) => build_buffered_response(resp),
                None => json_error(StatusCode::BAD_GATEWAY, &reason),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_unary_plaintext_compaction(
    state: &Arc<AppState>,
    incoming_headers: &HeaderMap,
    original_body: &Value,
    target_model: &str,
    effort: &str,
    selected: Option<&SelectedAccount>,
    session_key: Option<&str>,
    cb_key: &str,
    query: Option<&str>,
) -> Response {
    let cached_history = session_key.and_then(|sk| state.history_cache.snapshot(sk));
    let mut pt_body = match build_plaintext_compact_request(
        original_body,
        target_model,
        effort,
        cached_history.as_deref(),
    ) {
        Ok(b) => b,
        Err(e) => {
            state
                .metrics
                .compact_errors
                .fetch_add(1, Ordering::Relaxed);
            return json_error(StatusCode::BAD_GATEWAY, &e.to_string());
        }
    };

    let mut pt_headers = build_upstream_http_headers(
        incoming_headers,
        selected.as_ref().and_then(|s| s.injection.as_ref()),
    );
    sync_model_headers_and_metadata(&mut pt_headers, &mut pt_body);

    let resp = match send_buffered_responses(state, &pt_headers, &pt_body, query).await {
        Ok(r) => r,
        Err(e) => {
            let reason = format!("unary plaintext compaction transport error: {e}");
            state.circuit_breaker.record_failure(cb_key, &reason);
            state
                .metrics
                .compact_errors
                .fetch_add(1, Ordering::Relaxed);
            return json_error(StatusCode::BAD_GATEWAY, &reason);
        }
    };
    if !resp.status.is_success() {
        let reason = format!(
            "unary plaintext compaction HTTP {}: {}",
            resp.status.as_u16(),
            sanitize_error_for_log(&resp.bytes)
        );
        state.circuit_breaker.record_failure(cb_key, &reason);
        state
            .metrics
            .compact_errors
            .fetch_add(1, Ordering::Relaxed);
        return json_error(StatusCode::BAD_GATEWAY, &reason);
    }

    let extracted = match extract_summary_from_response_bytes(&resp.bytes) {
        Ok(out) => out,
        Err(e) => {
            state
                .circuit_breaker
                .record_failure(cb_key, &e.to_string());
            state
                .metrics
                .compact_errors
                .fetch_add(1, Ordering::Relaxed);
            return json_error(StatusCode::BAD_GATEWAY, &e.to_string());
        }
    };

    state.circuit_breaker.record_success(cb_key);
    state
        .metrics
        .compact_plaintext_ok
        .fetch_add(1, Ordering::Relaxed);
    if let Some(sk) = session_key {
        state
            .history_cache
            .record_compaction_summary(sk, &extracted.summary_text);
    }

    let encoded = crate::compact::summary::encode_summary_encrypted_content(&extracted.summary_text);
    let mut payload = json!({
        "id": extracted.response_id,
        "object": "response.compaction",
        "output": [
            {
                "id": format!("cmp_{}", uuid::Uuid::new_v4().simple()),
                "type": "compaction",
                "encrypted_content": encoded
            }
        ]
    });
    if let Some(usage) = extracted.usage
        && let Some(obj) = payload.as_object_mut()
    {
        obj.insert("usage".to_string(), usage);
    }

    tracing::info!(
        model = %target_model,
        summary_chars = extracted.summary_text.chars().count(),
        "unary plaintext compaction succeeded on compact.model"
    );
    (StatusCode::OK, axum::Json(payload)).into_response()
}

fn build_buffered_response(resp: BufferedResponse) -> Response {
    let mut builder = Response::builder().status(resp.status);
    if let Some(h) = builder.headers_mut() {
        *h = resp.headers;
    }
    builder
        .body(Body::from(resp.bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// Primary handler for HTTP `POST /backend-api/codex/responses`.
pub async fn handle_responses_http(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let method = req.method().clone();
    let query = req.uri().query().map(str::to_owned);
    let incoming_headers = req.headers().clone();
    let client_has_auth = incoming_headers.contains_key(axum::http::header::AUTHORIZATION);
    state.metrics.total_requests.fetch_add(1, Ordering::Relaxed);

    let body_bytes = match to_bytes(req.into_body(), MAX_REQUEST_BODY_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                &format!("failed to read /responses body: {e}"),
            );
        }
    };

    let Ok(mut body_json) = serde_json::from_slice::<Value>(&body_bytes) else {
        // Non-JSON payload: pass straight through untouched.
        return passthrough_raw_responses(
            &state,
            method,
            query.as_deref(),
            &incoming_headers,
            body_bytes,
            None,
        )
        .await;
    };

    let expanded_ours = expand_our_summaries(&mut body_json);
    let session_key = extract_session_key(&incoming_headers, Some(&body_json));
    let has_native_cp = compact::has_native_sealed_compaction(&body_json);

    let selected = match state
        .pool
        .select_for_request(
            &state.http_client,
            session_key.as_deref(),
            has_native_cp,
            client_has_auth,
        )
        .await
    {
        Ok(s) => s,
        Err(e) => return json_error(StatusCode::SERVICE_UNAVAILABLE, &e.to_string()),
    };

    if let Some((kind, plan)) = compact::plan_compaction(&state.config.compact, &body_json)
        && plan != CompactionPlan::Passthrough
    {
        match execute_compaction_over_http(
            &state,
            &incoming_headers,
            &body_json,
            kind,
            plan,
            selected.as_ref(),
            session_key.as_deref(),
            query.as_deref(),
        )
        .await
        {
            Ok(exec) => {
                if exec.wrote_native_checkpoint
                    && let Some(ref sel) = selected
                {
                    state
                        .pool
                        .mark_session_native_checkpoint(session_key.as_deref(), &sel.account_id);
                }
                let mut builder = Response::builder().status(exec.status);
                if let Some(h) = builder.headers_mut() {
                    *h = exec.headers;
                }
                return builder
                    .body(Body::from(exec.sse_bytes))
                    .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
            }
            Err(e) => {
                tracing::warn!(error = %e, "compaction execution failed");
                return json_error(StatusCode::BAD_GATEWAY, &e.to_string());
            }
        }
    }

    // Normal conversation turn: record lightweight in-memory history mirror when plaintext mode/fallback is enabled.
    if state.config.compact.needs_history_cache()
        && let Some(ref sk) = session_key
    {
        let is_delta = compact::has_previous_response_id(&body_json);
        state.history_cache.record_input(sk, &body_json, is_delta);
    }

    let outgoing_bytes = if expanded_ours {
        serde_json::to_vec(&body_json)
            .map(Bytes::from)
            .unwrap_or(body_bytes)
    } else {
        // Zero-modification byte-identical forwarding to maximize Prompt Cache hit rate.
        body_bytes
    };

    passthrough_raw_responses(
        &state,
        method,
        query.as_deref(),
        &incoming_headers,
        outgoing_bytes,
        selected.as_ref(),
    )
    .await
}

/// Execute a compaction request (native rewrite with configured fallback switch, or direct plaintext)
/// over an isolated HTTP POST `/responses` call so headers and body are 100% consistent.
///
/// Reused by both HTTP `/responses` and WebSocket `/responses`!
#[allow(clippy::too_many_arguments)]
pub async fn execute_compaction_over_http(
    state: &Arc<AppState>,
    incoming_headers: &HeaderMap,
    original_body: &Value,
    kind: CompactionKind,
    plan: CompactionPlan,
    selected: Option<&SelectedAccount>,
    session_key: Option<&str>,
    query: Option<&str>,
) -> anyhow::Result<ExecutedCompaction> {
    let orig_model = original_body
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    let target_model = state.config.compact.model.trim().to_string();
    let effort = state.config.compact.reasoning_effort.trim().to_string();
    let cb_key = session_key
        .map(|s| format!("{orig_model}:{s}"))
        .unwrap_or_default();

    if let Some(blocked_msg) = state.circuit_breaker.check_blocked(&cb_key) {
        anyhow::bail!("{blocked_msg}");
    }

    let sid_log = session_key.map(redact_id).unwrap_or_else(|| "-".into());
    tracing::info!(
        session = %sid_log,
        orig_model = %orig_model,
        target_model = %target_model,
        kind = ?kind,
        plan = ?plan,
        fallback = ?state.config.compact.fallback,
        "intercepted Codex compaction request"
    );

    if plan == CompactionPlan::PlaintextSummary {
        return run_plaintext_compaction(
            state,
            incoming_headers,
            original_body,
            &target_model,
            &effort,
            selected,
            session_key,
            &cb_key,
            query,
        )
        .await;
    }

    // Plan is NativeRewrite: rewrite model + sync headers/metadata, then try upstream.
    let mut native_body = compact::build_native_rewrite_body(original_body, &target_model, &effort);
    let mut native_headers = build_upstream_http_headers(
        incoming_headers,
        selected.as_ref().and_then(|s| s.injection.as_ref()),
    );
    sync_model_headers_and_metadata(&mut native_headers, &mut native_body);

    let native_attempt =
        send_buffered_responses(state, &native_headers, &native_body, query).await;

    match native_attempt {
        Ok(resp) if resp.status.is_success() => {
            if let Some(events) = validate_native_compaction_sse(&resp.bytes, kind) {
                state.circuit_breaker.record_success(&cb_key);
                state
                    .metrics
                    .compact_native_ok
                    .fetch_add(1, Ordering::Relaxed);
                tracing::info!(
                    session = %sid_log,
                    model = %target_model,
                    "native compaction succeeded on compact.model"
                );
                return Ok(ExecutedCompaction {
                    status: resp.status,
                    headers: resp.headers,
                    sse_bytes: resp.bytes,
                    ws_events: events,
                    wrote_native_checkpoint: kind == CompactionKind::RemoteV2,
                    used_model: target_model,
                    strategy: "native_rewrite",
                });
            }
            tracing::warn!(
                session = %sid_log,
                model = %target_model,
                "native compaction returned 200 but lacked valid compaction output; invoking fallback"
            );
            handle_native_failure(
                state,
                incoming_headers,
                original_body,
                &orig_model,
                &target_model,
                &effort,
                selected,
                session_key,
                &cb_key,
                query,
                StatusCode::BAD_GATEWAY,
                "upstream 200 SSE contained no valid compaction output item".to_string(),
                resp.bytes,
                resp.headers,
            )
            .await
        }
        Ok(resp) => {
            let reason = format!(
                "upstream HTTP {} on native compaction ({})",
                resp.status.as_u16(),
                sanitize_error_for_log(&resp.bytes)
            );
            tracing::warn!(session = %sid_log, reason = %reason, "native compaction rejected; invoking fallback");
            handle_native_failure(
                state,
                incoming_headers,
                original_body,
                &orig_model,
                &target_model,
                &effort,
                selected,
                session_key,
                &cb_key,
                query,
                resp.status,
                reason,
                resp.bytes,
                resp.headers,
            )
            .await
        }
        Err(e) => {
            let reason = format!("native compaction transport error: {e}");
            tracing::warn!(session = %sid_log, reason = %reason, "native compaction failed; invoking fallback");
            handle_native_failure(
                state,
                incoming_headers,
                original_body,
                &orig_model,
                &target_model,
                &effort,
                selected,
                session_key,
                &cb_key,
                query,
                StatusCode::BAD_GATEWAY,
                reason.clone(),
                Bytes::from(
                    serde_json::to_vec(&json!({"error": {"message": reason}})).unwrap_or_default(),
                ),
                HeaderMap::new(),
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_native_failure(
    state: &Arc<AppState>,
    incoming_headers: &HeaderMap,
    original_body: &Value,
    orig_model: &str,
    target_model: &str,
    effort: &str,
    selected: Option<&SelectedAccount>,
    session_key: Option<&str>,
    cb_key: &str,
    query: Option<&str>,
    upstream_status: StatusCode,
    reason: String,
    upstream_err_bytes: Bytes,
    upstream_err_headers: HeaderMap,
) -> anyhow::Result<ExecutedCompaction> {
    match state.config.compact.fallback {
        CompactFallback::Plaintext => {
            tracing::info!(
                target_model = %target_model,
                "fallback=plaintext: running plain-text summarization on compact.model (zero main-model spend)"
            );
            run_plaintext_compaction(
                state,
                incoming_headers,
                original_body,
                target_model,
                effort,
                selected,
                session_key,
                cb_key,
                query,
            )
            .await
        }
        CompactFallback::OriginalModel => {
            tracing::info!(
                orig_model = %orig_model,
                "fallback=original_model: retrying native compaction on original model"
            );
            let mut orig_body = original_body.clone();
            let mut orig_headers = build_upstream_http_headers(
                incoming_headers,
                selected.and_then(|s| s.injection.as_ref()),
            );
            sync_model_headers_and_metadata(&mut orig_headers, &mut orig_body);
            let resp = send_buffered_responses(state, &orig_headers, &orig_body, query).await?;
            if resp.status.is_success() {
                state.circuit_breaker.record_success(cb_key);
                state
                    .metrics
                    .compact_fallback_original
                    .fetch_add(1, Ordering::Relaxed);
                let ws_events = parse_sse_events(&resp.bytes);
                Ok(ExecutedCompaction {
                    status: resp.status,
                    headers: resp.headers,
                    sse_bytes: resp.bytes,
                    ws_events,
                    wrote_native_checkpoint: true,
                    used_model: orig_model.to_string(),
                    strategy: "fallback_original_model",
                })
            } else {
                state.circuit_breaker.record_failure(cb_key, &reason);
                state
                    .metrics
                    .compact_errors
                    .fetch_add(1, Ordering::Relaxed);
                Ok(ExecutedCompaction {
                    status: resp.status,
                    headers: resp.headers,
                    sse_bytes: resp.bytes,
                    ws_events: Vec::new(),
                    wrote_native_checkpoint: false,
                    used_model: orig_model.to_string(),
                    strategy: "fallback_original_model_failed",
                })
            }
        }
        CompactFallback::Error => {
            state.circuit_breaker.record_failure(cb_key, &reason);
            state
                .metrics
                .compact_errors
                .fetch_add(1, Ordering::Relaxed);
            Ok(ExecutedCompaction {
                status: upstream_status,
                headers: upstream_err_headers,
                sse_bytes: upstream_err_bytes,
                ws_events: Vec::new(),
                wrote_native_checkpoint: false,
                used_model: target_model.to_string(),
                strategy: "fallback_error",
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_plaintext_compaction(
    state: &Arc<AppState>,
    incoming_headers: &HeaderMap,
    original_body: &Value,
    target_model: &str,
    effort: &str,
    selected: Option<&SelectedAccount>,
    session_key: Option<&str>,
    cb_key: &str,
    query: Option<&str>,
) -> anyhow::Result<ExecutedCompaction> {
    let cached_history = session_key.and_then(|sk| state.history_cache.snapshot(sk));
    let mut pt_body = build_plaintext_compact_request(
        original_body,
        target_model,
        effort,
        cached_history.as_deref(),
    )?;

    let mut pt_headers = build_upstream_http_headers(
        incoming_headers,
        selected.and_then(|s| s.injection.as_ref()),
    );
    sync_model_headers_and_metadata(&mut pt_headers, &mut pt_body);

    let resp = send_buffered_responses(state, &pt_headers, &pt_body, query).await?;
    if !resp.status.is_success() {
        let reason = format!(
            "plaintext compaction HTTP {}: {}",
            resp.status.as_u16(),
            sanitize_error_for_log(&resp.bytes)
        );
        state.circuit_breaker.record_failure(cb_key, &reason);
        state
            .metrics
            .compact_errors
            .fetch_add(1, Ordering::Relaxed);
        anyhow::bail!("{reason}");
    }

    let extracted = match extract_summary_from_response_bytes(&resp.bytes) {
        Ok(out) => out,
        Err(e) => {
            state
                .circuit_breaker
                .record_failure(cb_key, &e.to_string());
            state
                .metrics
                .compact_errors
                .fetch_add(1, Ordering::Relaxed);
            return Err(e);
        }
    };

    state.circuit_breaker.record_success(cb_key);
    state
        .metrics
        .compact_plaintext_ok
        .fetch_add(1, Ordering::Relaxed);
    if let Some(sk) = session_key {
        state
            .history_cache
            .record_compaction_summary(sk, &extracted.summary_text);
    }

    let sse_bytes = build_compaction_sse_bytes(
        &extracted.response_id,
        &extracted.summary_text,
        extracted.usage.as_ref(),
    );
    let ws_events = build_compaction_events(
        &extracted.response_id,
        &extracted.summary_text,
        extracted.usage.as_ref(),
    );

    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    headers.insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache"),
    );

    tracing::info!(
        model = %target_model,
        summary_chars = extracted.summary_text.chars().count(),
        "plaintext compaction succeeded on compact.model"
    );

    Ok(ExecutedCompaction {
        status: StatusCode::OK,
        headers,
        sse_bytes: Bytes::from(sse_bytes),
        ws_events,
        wrote_native_checkpoint: false,
        used_model: target_model.to_string(),
        strategy: "plaintext_summary",
    })
}

struct BufferedResponse {
    status: StatusCode,
    headers: HeaderMap,
    bytes: Bytes,
}

async fn send_buffered_responses(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    body: &Value,
    query: Option<&str>,
) -> anyhow::Result<BufferedResponse> {
    let url = state.upstream_http_url("/responses", query);
    send_buffered_post(state, &url, headers, body).await
}

async fn send_buffered_post(
    state: &Arc<AppState>,
    url: &str,
    headers: &HeaderMap,
    body: &Value,
) -> anyhow::Result<BufferedResponse> {
    let payload = serde_json::to_vec(body)?;
    let resp = state
        .http_client
        .post(url)
        .timeout(Duration::from_secs(state.config.compact.timeout_secs))
        .headers(headers.clone())
        .body(payload)
        .send()
        .await?;

    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let out_headers = filter_downstream_response_headers(resp.headers());
    if let Some(cl) = resp.content_length()
        && cl as usize > MAX_COMPACT_RESPONSE_BYTES
    {
        anyhow::bail!(
            "upstream compaction response too large ({cl} bytes > limit {} bytes)",
            MAX_COMPACT_RESPONSE_BYTES
        );
    }

    let initial_cap = resp
        .content_length()
        .map(|n| (n as usize).min(256 * 1024))
        .unwrap_or(8 * 1024);
    let mut buf = BytesMut::with_capacity(initial_cap);
    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res?;
        if buf.len().saturating_add(chunk.len()) > MAX_COMPACT_RESPONSE_BYTES {
            anyhow::bail!(
                "upstream compaction response exceeded max buffer limit ({} bytes)",
                MAX_COMPACT_RESPONSE_BYTES
            );
        }
        buf.extend_from_slice(&chunk);
    }

    Ok(BufferedResponse {
        status,
        headers: out_headers,
        bytes: buf.freeze(),
    })
}

async fn passthrough_raw_responses(
    state: &Arc<AppState>,
    method: axum::http::Method,
    query: Option<&str>,
    incoming_headers: &HeaderMap,
    body_bytes: Bytes,
    selected: Option<&SelectedAccount>,
) -> Response {
    passthrough_raw_path(
        state,
        method,
        "/responses",
        query,
        incoming_headers,
        body_bytes,
        selected,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn passthrough_raw_path(
    state: &Arc<AppState>,
    method: axum::http::Method,
    subpath: &str,
    query: Option<&str>,
    incoming_headers: &HeaderMap,
    body_bytes: Bytes,
    selected: Option<&SelectedAccount>,
    is_compaction: bool,
) -> Response {
    let upstream_headers = build_upstream_http_headers(
        incoming_headers,
        selected.and_then(|s| s.injection.as_ref()),
    );
    let url = state.upstream_http_url(subpath, query);
    let req_method = match reqwest::Method::from_bytes(method.as_str().as_bytes()) {
        Ok(m) => m,
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "unsupported HTTP method"),
    };

    let resp = match state
        .http_client
        .request(req_method, &url)
        .headers(upstream_headers)
        .body(body_bytes)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(path = %subpath, error = %e, "upstream request failed");
            return json_error(
                StatusCode::BAD_GATEWAY,
                &format!("upstream {subpath} failed: {e}"),
            );
        }
    };

    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    if status == StatusCode::TOO_MANY_REQUESTS
        && let Some(sel) = selected
    {
        let retry_after = parse_retry_after(resp.headers());
        state
            .pool
            .report_rate_limited(&sel.account_id, retry_after, is_compaction);
    }

    stream_reqwest_response(status, resp)
}

fn stream_reqwest_response(status: StatusCode, resp: reqwest::Response) -> Response {
    let headers = filter_downstream_response_headers(resp.headers());
    let stream = resp
        .bytes_stream()
        .map(|chunk| chunk.map_err(std::io::Error::other));

    let mut builder = Response::builder().status(status);
    if let Some(h) = builder.headers_mut() {
        *h = headers;
    }
    builder
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// Validate that a 200 native compaction SSE reply completed without error events
/// and (for RemoteV2) produced a compaction output item.
fn validate_native_compaction_sse(raw: &[u8], kind: CompactionKind) -> Option<Vec<Value>> {
    let events = parse_sse_events(raw);
    if events.is_empty() {
        return None;
    }
    let mut completed = false;
    let mut has_compaction_item = false;
    for ev in &events {
        let ev_type = ev.get("type").and_then(Value::as_str).unwrap_or("");
        if ev_type == "error" || ev_type == "response.failed" || ev_type == "response.incomplete" {
            return None;
        }
        if ev_type == "response.output_item.done"
            && matches!(
                ev.pointer("/item/type").and_then(Value::as_str),
                Some("compaction" | "compaction_summary")
            )
        {
            has_compaction_item = true;
        }
        if ev_type == "response.completed" {
            completed = true;
            if let Some(arr) = ev.pointer("/response/output").and_then(Value::as_array)
                && arr.iter().any(|it| {
                    matches!(
                        it.get("type").and_then(Value::as_str),
                        Some("compaction" | "compaction_summary")
                    )
                })
            {
                has_compaction_item = true;
            }
        }
    }
    if !completed {
        return None;
    }
    if kind == CompactionKind::RemoteV2 && !has_compaction_item {
        return None;
    }
    Some(events)
}

pub fn parse_sse_events(raw: &[u8]) -> Vec<Value> {
    let Ok(text) = std::str::from_utf8(raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in text.lines() {
        let Some(data) = line.strip_prefix("data:") else {
            continue;
        };
        let trimmed = data.trim();
        if trimmed.is_empty() || trimmed == "[DONE]" {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
            out.push(v);
        }
    }
    out
}

fn parse_retry_after(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(axum::http::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

/// Validate that a 200 unary `/responses/compact` JSON reply is non-empty,
/// has no error/failed/incomplete status, and contains at least one usable output item.
fn validate_native_unary_compaction_json(raw: &[u8]) -> bool {
    if raw.is_empty() {
        return false;
    }
    let Ok(v) = serde_json::from_slice::<Value>(raw) else {
        return false;
    };
    let Some(obj) = v.as_object() else {
        return false;
    };
    if obj.get("error").is_some_and(|e| !e.is_null()) {
        return false;
    }
    if matches!(
        obj.get("status").and_then(Value::as_str),
        Some("failed" | "incomplete" | "cancelled")
    ) {
        return false;
    }
    if let Some(output) = obj.get("output").and_then(Value::as_array) {
        return !output.is_empty()
            && output.iter().any(|it| {
                let has_enc = it
                    .get("encrypted_content")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty());
                let is_msg = it.get("type").and_then(Value::as_str) == Some("message")
                    && it
                        .get("content")
                        .and_then(Value::as_array)
                        .is_some_and(|c| !c.is_empty());
                has_enc || is_msg
            });
    }
    obj.get("encrypted_content")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
}

pub fn json_error(status: StatusCode, message: &str) -> Response {
    let body = json!({
        "error": {
            "message": message,
            "type": "easy_codex_proxy_error"
        }
    });
    (status, axum::Json(body)).into_response()
}
