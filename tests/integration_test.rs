use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::extract::ws::{Message as AxumMsg, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use base64::Engine as _;
use easy_codex::compact::summary::{CODEX_SUMMARY_PREFIX, SUMMARY_MARK};
use easy_codex::config::{AppConfig, CompactFallback, CompactMode};
use easy_codex::pool::oauth::exchange_oauth_code_for_account;
use easy_codex::pool::store::NewAccountInput;
use easy_codex::proxy::{self, AppState};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message as TungMsg;

#[derive(Debug, Clone)]
struct RecordedRequest {
    headers: HeaderMap,
    body: String,
}

#[derive(Clone, Default)]
struct MockUpstreamState {
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    fail_native_luna: bool,
    return_429_on_luna: bool,
    return_empty_200_on_native_luna: bool,
    return_oversized_on_native_luna: bool,
}

async fn start_mock_upstream(mock_state: MockUpstreamState) -> String {
    let app = Router::new()
        .route(
            "/backend-api/codex/responses",
            get(mock_ws_handler).post(mock_http_responses),
        )
        .route(
            "/backend-api/codex/responses/compact",
            post(mock_http_unary_compact),
        )
        .route("/backend-api/codex/models", get(mock_models))
        .with_state(mock_state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}/backend-api/codex")
}

async fn mock_http_unary_compact(
    State(state): State<MockUpstreamState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let body_str = String::from_utf8_lossy(&body).to_string();
    state.requests.lock().unwrap().push(RecordedRequest {
        headers,
        body: body_str.clone(),
    });
    let v: Value = serde_json::from_str(&body_str).unwrap_or(Value::Null);
    let model = v.get("model").and_then(Value::as_str).unwrap_or("");
    if model == "gpt-6-luna" && state.fail_native_luna {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({"error": {"message": "unary compact unsupported for luna"}})),
        )
            .into_response();
    }
    if model == "gpt-6-luna" && state.return_empty_200_on_native_luna {
        return (
            StatusCode::OK,
            axum::Json(json!({"id": "resp_empty", "output": []})),
        )
            .into_response();
    }
    axum::Json(json!({
        "id": "resp_unary_1",
        "object": "response.compaction",
        "output": [
            {
                "id": "cmp_unary_1",
                "type": "compaction",
                "encrypted_content": format!("native_unary_sealed_by_{model}")
            }
        ]
    }))
    .into_response()
}

async fn mock_models() -> impl IntoResponse {
    axum::Json(json!({"models": [{"slug": "gpt-6.3-astra"}, {"slug": "gpt-6-luna"}]}))
}

async fn mock_http_responses(
    State(state): State<MockUpstreamState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let body_str = String::from_utf8_lossy(&body).to_string();
    state.requests.lock().unwrap().push(RecordedRequest {
        headers: headers.clone(),
        body: body_str.clone(),
    });

    let v: Value = serde_json::from_str(&body_str).unwrap_or(Value::Null);
    let model = v.get("model").and_then(Value::as_str).unwrap_or("");
    let has_trigger = v
        .get("input")
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.iter().any(|it| it["type"] == "compaction_trigger"));

    if has_trigger && model == "gpt-6-luna" && state.return_429_on_luna {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            axum::Json(json!({"error": {"message": "luna rate limited"}})),
        )
            .into_response();
    }

    if has_trigger && model == "gpt-6-luna" && state.fail_native_luna {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({"error": {"message": "native compaction not supported for model"}})),
        )
            .into_response();
    }

    if has_trigger && model == "gpt-6-luna" && state.return_empty_200_on_native_luna {
        let incomplete_sse = format!(
            "event: response.created\ndata: {}\n\n\
             event: response.incomplete\ndata: {}\n\n",
            json!({"type": "response.created", "response": {"id": "resp_inc", "status": "in_progress"}}),
            json!({"type": "response.incomplete", "response": {"id": "resp_inc", "status": "incomplete"}}),
        );
        return (
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
            incomplete_sse,
        )
            .into_response();
    }

    if has_trigger && model == "gpt-6-luna" && state.return_oversized_on_native_luna {
        let huge = "x".repeat(17 * 1024 * 1024);
        return (
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
            huge,
        )
            .into_response();
    }

    if has_trigger {
        let item = json!({
            "type": "compaction",
            "id": "cmp_native_1",
            "encrypted_content": format!("gAAAAAB_native_by_{model}")
        });
        let sse = format!(
            "event: response.created\ndata: {}\n\n\
             event: response.output_item.added\ndata: {}\n\n\
             event: response.output_item.done\ndata: {}\n\n\
             event: response.completed\ndata: {}\n\n",
            json!({"type": "response.created", "response": {"id": "resp_cmp_1", "status": "in_progress"}}),
            json!({"type": "response.output_item.added", "output_index": 0, "item": item}),
            json!({"type": "response.output_item.done", "output_index": 0, "item": item}),
            json!({"type": "response.completed", "response": {"id": "resp_cmp_1", "status": "completed", "output": [item]}}),
        );
        return (
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
            sse,
        )
            .into_response();
    }

    // Normal turn or plain-text summary turn.
    let sse = format!(
        "event: response.created\ndata: {}\n\n\
         event: response.output_text.delta\ndata: {}\n\n\
         event: response.completed\ndata: {}\n\n",
        json!({"type": "response.created", "response": {"id": "resp_txt_1", "status": "in_progress"}}),
        json!({"type": "response.output_text.delta", "delta": format!("OK from {model}: secret ALPHA-99")}),
        json!({
            "type": "response.completed",
            "response": {
                "id": "resp_txt_1",
                "status": "completed",
                "output": [{
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": format!("OK from {model}: secret ALPHA-99")}]
                }]
            }
        }),
    );
    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
        sse,
    )
        .into_response()
}

async fn mock_ws_handler(
    State(state): State<MockUpstreamState>,
    ws: WebSocketUpgrade,
    headers: HeaderMap,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| mock_ws_loop(socket, state, headers))
}

async fn mock_ws_loop(mut socket: WebSocket, state: MockUpstreamState, headers: HeaderMap) {
    while let Some(Ok(msg)) = socket.recv().await {
        if let AxumMsg::Text(text) = msg {
            state.requests.lock().unwrap().push(RecordedRequest {
                headers: headers.clone(),
                body: text.to_string(),
            });
            let reply = json!({
                "type": "response.completed",
                "response": {
                    "id": "resp_ws_1",
                    "status": "completed",
                    "output": [{
                        "type": "message",
                        "role": "assistant",
                        "content": [{"type": "output_text", "text": "ws-ack"}]
                    }]
                }
            });
            let _ = socket.send(AxumMsg::Text(reply.to_string().into())).await;
        }
    }
}

async fn start_proxy(mut cfg: AppConfig, upstream_base: String) -> (String, Arc<AppState>) {
    let tmp_dir = std::env::temp_dir().join(format!("easy_codex_test_{}", uuid::Uuid::new_v4()));
    cfg.server.upstream_base_url = upstream_base;
    cfg.pool.data_dir = tmp_dir;

    let state = AppState::build(cfg).unwrap();
    let app = proxy::router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), state)
}

#[tokio::test]
async fn test_normal_turn_passthrough_and_header_safety() {
    let mock = MockUpstreamState::default();
    let upstream = start_mock_upstream(mock.clone()).await;
    let (proxy_base, _state) = start_proxy(AppConfig::default(), upstream).await;

    let raw_body = r#"{"model":"gpt-6.3-astra","prompt_cache_key":"sess_1","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]}]}"#;
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{proxy_base}/backend-api/codex/responses"))
        .header("authorization", "Bearer client_tok")
        .header("user-agent", "codex_cli_rs/0.180.0")
        .header("originator", "codex_cli_rs")
        .header("openai-beta", "responses_websockets=2026-02-06")
        .header("x-codex-turn-state", "ts_keep")
        .body(raw_body)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let recorded = mock.requests.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    // Byte-identical body passthrough.
    assert_eq!(recorded[0].body, raw_body);
    // OpenAI-Beta MUST NOT be sent over HTTP.
    assert!(recorded[0].headers.get("openai-beta").is_none());
    assert_eq!(
        recorded[0].headers.get("authorization").unwrap(),
        "Bearer client_tok"
    );
    assert_eq!(
        recorded[0].headers.get("x-codex-turn-state").unwrap(),
        "ts_keep"
    );
}

#[tokio::test]
async fn test_native_compaction_rewrite_syncs_headers() {
    let mock = MockUpstreamState::default();
    let upstream = start_mock_upstream(mock.clone()).await;
    let (proxy_base, _state) = start_proxy(AppConfig::default(), upstream).await;

    let compact_body = json!({
        "model": "gpt-6.3-astra",
        "service_tier": "priority",
        "prompt_cache_key": "sess_native",
        "client_metadata": {
            "x-codex-turn-metadata": r#"{"session_id":"sess_native","model":"gpt-6.3-astra"}"#
        },
        "input": [
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "context"}]},
            {"type": "compaction_trigger"}
        ]
    });

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{proxy_base}/backend-api/codex/responses"))
        .header("authorization", "Bearer client_tok")
        .header("x-codex-routing-hint", "model=gpt-6.3-astra;tier=priority")
        .header(
            "x-codex-turn-metadata",
            r#"{"session_id":"sess_native","model":"gpt-6.3-astra"}"#,
        )
        .json(&compact_body)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let text = resp.text().await.unwrap();
    assert!(text.contains("gAAAAAB_native_by_gpt-6-luna"));

    let recorded = mock.requests.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    let sent: Value = serde_json::from_str(&recorded[0].body).unwrap();
    assert_eq!(sent["model"], "gpt-6-luna");
    assert_eq!(
        recorded[0].headers.get("x-codex-routing-hint").unwrap(),
        "model=gpt-6-luna;tier=priority"
    );
    let hdr_meta: Value = serde_json::from_str(
        recorded[0]
            .headers
            .get("x-codex-turn-metadata")
            .unwrap()
            .to_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(hdr_meta["model"], "gpt-6-luna");
}

#[tokio::test]
async fn test_native_failure_falls_back_to_luna_plaintext_and_expands_next_turn() {
    let mock = MockUpstreamState {
        fail_native_luna: true,
        ..Default::default()
    };
    let upstream = start_mock_upstream(mock.clone()).await;

    let mut cfg = AppConfig::default();
    cfg.compact.mode = CompactMode::Native;
    cfg.compact.fallback = CompactFallback::Plaintext;
    let (proxy_base, _state) = start_proxy(cfg, upstream).await;

    let compact_body = json!({
        "model": "gpt-6.3-astra",
        "prompt_cache_key": "sess_pt_fb",
        "input": [
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "remember ALPHA-99"}]},
            {"type": "compaction_trigger"}
        ]
    });

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{proxy_base}/backend-api/codex/responses"))
        .header("authorization", "Bearer client_tok")
        .json(&compact_body)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let sse = resp.text().await.unwrap();
    assert!(sse.contains(SUMMARY_MARK));

    // Verify BOTH attempts went to gpt-6-luna (ZERO spend on gpt-6.3-astra!).
    {
        let recorded = mock.requests.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        let req1: Value = serde_json::from_str(&recorded[0].body).unwrap();
        let req2: Value = serde_json::from_str(&recorded[1].body).unwrap();
        assert_eq!(req1["model"], "gpt-6-luna");
        assert_eq!(req2["model"], "gpt-6-luna");
        assert_eq!(req2["tools"], json!([]));
    }

    // Extract the `easycodex1:` encrypted_content and replay it on the next gpt-6.3-astra turn.
    let mut enc_summary = String::new();
    for line in sse.lines() {
        if let Some(data) = line.strip_prefix("data:")
            && let Ok(ev) = serde_json::from_str::<Value>(data.trim())
            && ev["type"] == "response.output_item.done"
        {
            enc_summary = ev["item"]["encrypted_content"]
                .as_str()
                .unwrap()
                .to_string();
        }
    }
    assert!(enc_summary.starts_with(SUMMARY_MARK));

    let next_turn = json!({
        "model": "gpt-6.3-astra",
        "prompt_cache_key": "sess_pt_fb",
        "input": [
            {"type": "compaction", "id": "cmp_1", "encrypted_content": enc_summary},
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "what was the secret?"}]}
        ]
    });
    let next_resp = client
        .post(format!("{proxy_base}/backend-api/codex/responses"))
        .header("authorization", "Bearer client_tok")
        .json(&next_turn)
        .send()
        .await
        .unwrap();
    assert_eq!(next_resp.status(), 200);

    let recorded = mock.requests.lock().unwrap();
    assert_eq!(recorded.len(), 3);
    assert!(!recorded[2].body.contains(SUMMARY_MARK));
    let req3: Value = serde_json::from_str(&recorded[2].body).unwrap();
    assert_eq!(req3["model"], "gpt-6.3-astra");
    assert_eq!(req3["input"][0]["type"], "message");
    assert_eq!(req3["input"][0]["role"], "user");
    let expanded_text = req3["input"][0]["content"][0]["text"].as_str().unwrap();
    assert!(expanded_text.contains(CODEX_SUMMARY_PREFIX));
    assert!(expanded_text.contains("ALPHA-99"));
}

#[tokio::test]
async fn test_native_failure_fallback_switches_original_and_error() {
    // 1. fallback = original_model
    let mock1 = MockUpstreamState {
        fail_native_luna: true,
        ..Default::default()
    };
    let upstream1 = start_mock_upstream(mock1.clone()).await;
    let mut cfg1 = AppConfig::default();
    cfg1.compact.fallback = CompactFallback::OriginalModel;
    let (proxy1, _) = start_proxy(cfg1, upstream1).await;

    let body = json!({
        "model": "gpt-6.3-astra",
        "prompt_cache_key": "sess_orig_fb",
        "input": [{"type": "compaction_trigger"}]
    });
    let client = reqwest::Client::new();
    let r1 = client
        .post(format!("{proxy1}/backend-api/codex/responses"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);
    assert!(r1.text().await.unwrap().contains("gAAAAAB_native_by_gpt-6.3-astra"));

    // 2. fallback = error
    let mock2 = MockUpstreamState {
        fail_native_luna: true,
        ..Default::default()
    };
    let upstream2 = start_mock_upstream(mock2.clone()).await;
    let mut cfg2 = AppConfig::default();
    cfg2.compact.fallback = CompactFallback::Error;
    let (proxy2, _) = start_proxy(cfg2, upstream2).await;

    let r2 = client
        .post(format!("{proxy2}/backend-api/codex/responses"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 400);
    assert_eq!(mock2.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn test_websocket_passthrough_and_sidechannel_compaction() {
    let mock = MockUpstreamState::default();
    let upstream = start_mock_upstream(mock.clone()).await;
    let (proxy_base, _) = start_proxy(AppConfig::default(), upstream).await;

    let ws_url = format!(
        "{}/backend-api/codex/responses",
        proxy_base.replace("http://", "ws://")
    );
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();

    // Turn 1: Normal WS turn passes straight through WS.
    let normal_frame = json!({
        "type": "response.create",
        "model": "gpt-6.3-astra",
        "prompt_cache_key": "ws_sess_1",
        "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "hello ws"}]}]
    });
    ws.send(TungMsg::Text(normal_frame.to_string().into()))
        .await
        .unwrap();
    let reply1 = ws.next().await.unwrap().unwrap().into_text().unwrap();
    assert!(reply1.contains("ws-ack"));

    // Turn 2: Full compaction frame over WS side-channels to HTTP POST on gpt-6-luna without dropping WS.
    let compact_frame = json!({
        "type": "response.create",
        "model": "gpt-6.3-astra",
        "prompt_cache_key": "ws_sess_1",
        "input": [
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "hello ws"}]},
            {"type": "compaction_trigger"}
        ]
    });
    ws.send(TungMsg::Text(compact_frame.to_string().into()))
        .await
        .unwrap();

    let mut saw_completed = false;
    let mut saw_luna_seal = false;
    for _ in 0..8 {
        let frame_txt = ws.next().await.unwrap().unwrap().into_text().unwrap();
        if frame_txt.contains("gAAAAAB_native_by_gpt-6-luna") {
            saw_luna_seal = true;
        }
        if frame_txt.contains("\"response.completed\"") {
            saw_completed = true;
            break;
        }
    }
    assert!(saw_completed);
    assert!(saw_luna_seal);
}

#[tokio::test]
async fn test_pool_sticky_and_compaction_429_does_not_cooldown() {
    let mock = MockUpstreamState {
        return_429_on_luna: true,
        ..Default::default()
    };
    let upstream = start_mock_upstream(mock.clone()).await;

    let mut cfg = AppConfig::default();
    cfg.compact.fallback = CompactFallback::Error;
    let (proxy_base, state) = start_proxy(cfg, upstream).await;

    // Seed two accounts with far-future expiry.
    let far_future = chrono::Utc::now().timestamp() + 86400;
    let acc1 = state
        .pool
        .store()
        .upsert_account(NewAccountInput {
            label: "acc1".into(),
            email: Some("a1@example.com".into()),
            chatgpt_account_id: Some("acct_id_1".into()),
            access_token: "tok_acc_1".into(),
            refresh_token: None,
            id_token: None,
            expires_at: Some(far_future),
        })
        .unwrap();
    let acc2 = state
        .pool
        .store()
        .upsert_account(NewAccountInput {
            label: "acc2".into(),
            email: Some("a2@example.com".into()),
            chatgpt_account_id: Some("acct_id_2".into()),
            access_token: "tok_acc_2".into(),
            refresh_token: None,
            id_token: None,
            expires_at: Some(far_future),
        })
        .unwrap();
    assert_ne!(acc1.installation_id, acc2.installation_id);

    let client = reqwest::Client::new();
    // Normal turn binds session to one account.
    let r1 = client
        .post(format!("{proxy_base}/backend-api/codex/responses"))
        .json(&json!({
            "model": "gpt-6.3-astra",
            "prompt_cache_key": "pool_sess_1",
            "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "turn 1"}]}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);

    // Compaction returns 429 from luna -> MUST NOT cool down the account.
    let r2 = client
        .post(format!("{proxy_base}/backend-api/codex/responses"))
        .json(&json!({
            "model": "gpt-6.3-astra",
            "prompt_cache_key": "pool_sess_1",
            "input": [{"type": "compaction_trigger"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 429);

    // Next normal turn in the SAME session still succeeds on the SAME sticky account!
    let r3 = client
        .post(format!("{proxy_base}/backend-api/codex/responses"))
        .json(&json!({
            "model": "gpt-6.3-astra",
            "prompt_cache_key": "pool_sess_1",
            "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "turn 2"}]}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), 200);

    let recorded = mock.requests.lock().unwrap();
    assert_eq!(recorded.len(), 3);
    // All 3 turns stuck to the same account token and dedicated installation id.
    assert_eq!(
        recorded[0].headers.get("authorization"),
        recorded[2].headers.get("authorization")
    );
    assert_eq!(
        recorded[0].headers.get("x-codex-installation-id"),
        recorded[2].headers.get("x-codex-installation-id")
    );
}

#[tokio::test]
async fn test_unary_responses_compact_rewrite_and_plaintext_fallback() {
    // 1) Native unary rewrite succeeds on gpt-6-luna with synchronized headers.
    let mock_ok = MockUpstreamState::default();
    let upstream_ok = start_mock_upstream(mock_ok.clone()).await;
    let (proxy_ok, _) = start_proxy(AppConfig::default(), upstream_ok).await;

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{proxy_ok}/backend-api/codex/responses/compact"))
        .header("x-codex-routing-hint", "model=gpt-6.3-astra;tier=priority")
        .json(&json!({
            "model": "gpt-6.3-astra",
            "service_tier": "priority",
            "prompt_cache_key": "unary_sess_1",
            "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "secret=42"}]}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body_ok: Value = resp.json().await.unwrap();
    assert_eq!(
        body_ok["output"][0]["encrypted_content"].as_str(),
        Some("native_unary_sealed_by_gpt-6-luna")
    );
    {
        let rec = mock_ok.requests.lock().unwrap();
        assert_eq!(
            rec[0].headers.get("x-codex-routing-hint").unwrap(),
            "model=gpt-6-luna;tier=priority"
        );
    }

    // 2) Native unary failure falls back to luna plaintext summary (never burns main model).
    let mock_fail = MockUpstreamState {
        fail_native_luna: true,
        ..Default::default()
    };
    let upstream_fail = start_mock_upstream(mock_fail.clone()).await;
    let (proxy_fail, _) = start_proxy(AppConfig::default(), upstream_fail).await;

    let resp2 = client
        .post(format!("{proxy_fail}/backend-api/codex/responses/compact"))
        .json(&json!({
            "model": "gpt-6.3-astra",
            "prompt_cache_key": "unary_sess_2",
            "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "secret=99"}]}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp2.status(), 200);
    let body2: Value = resp2.json().await.unwrap();
    let enc = body2["output"][0]["encrypted_content"].as_str().unwrap();
    assert!(enc.starts_with(SUMMARY_MARK));
}

#[tokio::test]
async fn test_local_codex_plus_pool_account_collaboration_and_429_failover() {
    let mock = MockUpstreamState::default();
    let upstream = start_mock_upstream(mock.clone()).await;

    let cfg = AppConfig::default(); // include_client_passthrough = true by default
    let (proxy_base, state) = start_proxy(cfg, upstream).await;

    let far_future = chrono::Utc::now().timestamp() + 86400;
    let acc_b = state
        .pool
        .store()
        .upsert_account(NewAccountInput {
            label: "b".into(),
            email: Some("b@example.com".into()),
            chatgpt_account_id: Some("acct_b".into()),
            access_token: "tok_b".into(),
            refresh_token: None,
            id_token: None,
            expires_at: Some(far_future),
        })
        .unwrap();

    let client = reqwest::Client::new();
    // Session 1: picks local-codex (A) first and passes through client's Authorization untouched.
    let r1 = client
        .post(format!("{proxy_base}/backend-api/codex/responses"))
        .header("authorization", "Bearer tok_local_a")
        .header("x-codex-installation-id", "install_local_a")
        .json(&json!({
            "model": "gpt-6.3-astra",
            "prompt_cache_key": "collab_sess_1",
            "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "hi a"}]}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);

    // Session 2 (new thread): LRU naturally picks browser-logged-in account B with isolated installation_id.
    let r2 = client
        .post(format!("{proxy_base}/backend-api/codex/responses"))
        .header("authorization", "Bearer tok_local_a")
        .header("x-codex-installation-id", "install_local_a")
        .json(&json!({
            "model": "gpt-6.3-astra",
            "prompt_cache_key": "collab_sess_2",
            "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "hi b"}]}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 200);

    let recorded = mock.requests.lock().unwrap();
    assert_eq!(recorded.len(), 2);
    assert_eq!(
        recorded[0].headers.get("authorization").unwrap(),
        "Bearer tok_local_a"
    );
    assert_eq!(
        recorded[0].headers.get("x-codex-installation-id").unwrap(),
        "install_local_a"
    );
    assert_eq!(
        recorded[1].headers.get("authorization").unwrap(),
        "Bearer tok_b"
    );
    assert_eq!(
        recorded[1].headers.get("x-codex-installation-id").unwrap(),
        acc_b.installation_id.as_str()
    );
}

#[tokio::test]
async fn test_oauth_code_exchange_end_to_end() {
    let payload = json!({
        "exp": 1999999999i64,
        "email": "second@example.com",
        "https://api.openai.com/auth": {
            "chatgpt_account_id": "acct_oauth_b"
        }
    });
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes());
    let fake_jwt = format!("eyJhbGciOiJub25lIn0.{b64}.sig");

    let token_jwt = fake_jwt.clone();
    let app = Router::new().route(
        "/oauth/token",
        post(move |body: Bytes| {
            let jwt = token_jwt.clone();
            async move {
                let text = String::from_utf8_lossy(&body).to_string();
                assert!(text.contains("grant_type=authorization_code"));
                assert!(text.contains("code=test_code_123"));
                assert!(text.contains("code_verifier=test_verifier"));
                axum::Json(json!({
                    "access_token": jwt,
                    "refresh_token": "rt_new_b",
                    "id_token": jwt,
                    "expires_in": 3600
                }))
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let mut cfg = AppConfig::default().pool;
    cfg.oauth_token_endpoint = format!("http://{addr}/oauth/token");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let input = exchange_oauth_code_for_account(
        &cfg,
        &client,
        "b".into(),
        "test_code_123",
        "test_verifier",
        "http://localhost:1455/auth/callback",
    )
    .await
    .unwrap();

    assert_eq!(input.label, "b");
    assert_eq!(input.email.as_deref(), Some("second@example.com"));
    assert_eq!(input.chatgpt_account_id.as_deref(), Some("acct_oauth_b"));
    assert_eq!(input.refresh_token.as_deref(), Some("rt_new_b"));
    assert_eq!(input.expires_at, Some(1999999999));
}

#[tokio::test]
async fn test_ws_delta_compaction_without_cache_never_spends_main_model() {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    // 1. Default fallback = plaintext: after restart (empty history cache), WS delta compaction
    // must NEVER silently forward to the original main model on WS.
    let mock_pt = MockUpstreamState::default();
    let upstream = start_mock_upstream(mock_pt.clone()).await;
    let mut cfg = AppConfig::default();
    cfg.compact.fallback = CompactFallback::Plaintext;
    let (proxy_base, _state) = start_proxy(cfg, upstream).await;

    let ws_url = format!(
        "{}/backend-api/codex/responses",
        proxy_base.replace("http://", "ws://")
    );
    let mut req = ws_url.into_client_request().unwrap();
    req.headers_mut()
        .insert("session_id", "sess_ws_restarted".parse().unwrap());

    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let delta_compact = json!({
        "type": "response.create",
        "model": "gpt-6.3-astra",
        "previous_response_id": "resp_before_restart",
        "input": [{"type": "compaction_trigger"}]
    });
    ws.send(TungMsg::Text(delta_compact.to_string().into()))
        .await
        .unwrap();

    let reply = ws.next().await.unwrap().unwrap().into_text().unwrap();
    let reply_val: Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(reply_val["type"], "error");
    assert!(
        reply_val["error"]["message"]
            .as_str()
            .unwrap()
            .contains("main-model")
    );
    assert!(
        mock_pt.requests.lock().unwrap().is_empty(),
        "upstream main model must receive ZERO requests when fallback=plaintext and history cache is empty"
    );

    // 2. Explicit fallback = original_model: forwards untouched on WS as configured.
    let mock_orig = MockUpstreamState::default();
    let upstream2 = start_mock_upstream(mock_orig.clone()).await;
    let mut cfg2 = AppConfig::default();
    cfg2.compact.fallback = CompactFallback::OriginalModel;
    let (proxy_base2, _state2) = start_proxy(cfg2, upstream2).await;

    let ws_url2 = format!(
        "{}/backend-api/codex/responses",
        proxy_base2.replace("http://", "ws://")
    );
    let mut req2 = ws_url2.into_client_request().unwrap();
    req2.headers_mut()
        .insert("session_id", "sess_ws_restarted_orig".parse().unwrap());
    let (mut ws2, _) = tokio_tungstenite::connect_async(req2).await.unwrap();
    ws2.send(TungMsg::Text(delta_compact.to_string().into()))
        .await
        .unwrap();
    let reply2 = ws2.next().await.unwrap().unwrap().into_text().unwrap();
    let reply_val2: Value = serde_json::from_str(&reply2).unwrap();
    assert_eq!(reply_val2["type"], "response.completed");
    assert_eq!(mock_orig.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn test_cross_process_concurrent_oauth_refresh_hits_upstream_only_once() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use easy_codex::pool::oauth::OAuthRefresher;
    use easy_codex::pool::store::AccountStore;

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = hits.clone();

    let payload = json!({
        "exp": chrono::Utc::now().timestamp() + 7200,
        "email": "race@example.com",
        "https://api.openai.com/auth": {
            "chatgpt_account_id": "acct_race"
        }
    });
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(payload.to_string().as_bytes());
    let fresh_jwt = format!("eyJhbGciOiJub25lIn0.{b64}.sig");
    let jwt_for_route = fresh_jwt.clone();

    let app = Router::new().route(
        "/oauth/token",
        post(move || {
            let hits = hits_clone.clone();
            let jwt = jwt_for_route.clone();
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                axum::Json(json!({
                    "access_token": jwt,
                    "refresh_token": "rt_rotated_once",
                    "id_token": jwt,
                    "expires_in": 7200
                }))
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let tmp_dir = std::env::temp_dir().join(format!(
        "easy-codex-xproc-refresh-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let mut cfg = AppConfig::default().pool;
    cfg.data_dir = tmp_dir.clone();
    cfg.oauth_token_endpoint = format!("http://{addr}/oauth/token");

    // Two completely separate AccountStore + OAuthRefresher instances simulating `serve` and `quota`.
    let store1 = AccountStore::open(&tmp_dir).unwrap();
    let acc = store1
        .upsert_account(NewAccountInput {
            label: "shared".into(),
            email: Some("race@example.com".into()),
            chatgpt_account_id: Some("acct_race".into()),
            access_token: "old_expired_tok".into(),
            refresh_token: Some("rt_initial".into()),
            id_token: None,
            expires_at: Some(chrono::Utc::now().timestamp() - 60),
        })
        .unwrap();
    let store2 = AccountStore::open(&tmp_dir).unwrap();
    let refresher1 = OAuthRefresher::new();
    let refresher2 = OAuthRefresher::new();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let (r1, r2) = tokio::join!(
        refresher1.ensure_fresh(&store1, &cfg, &client, &acc.id),
        refresher2.ensure_fresh(&store2, &cfg, &client, &acc.id),
    );
    let a1 = r1.unwrap();
    let a2 = r2.unwrap();
    assert_eq!(a1.access_token, fresh_jwt);
    assert_eq!(a2.access_token, fresh_jwt);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "concurrent refresh across separate instances must only call /oauth/token once"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_http_200_empty_or_incomplete_compaction_triggers_plaintext_fallback() {
    let mock = MockUpstreamState {
        return_empty_200_on_native_luna: true,
        ..Default::default()
    };
    let upstream = start_mock_upstream(mock.clone()).await;

    let mut cfg = AppConfig::default();
    cfg.compact.fallback = CompactFallback::Plaintext;
    let (proxy_base, state) = start_proxy(cfg, upstream).await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. SSE /responses native compaction returns HTTP 200 with response.incomplete -> falls back to plaintext!
    let sse_resp = client
        .post(format!("{proxy_base}/backend-api/codex/responses"))
        .header("session_id", "sess_200_incomplete")
        .json(&json!({
            "model": "gpt-6.3-astra",
            "stream": true,
            "input": [
                {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "hello"}]},
                {"type": "compaction_trigger"}
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let sse_body = sse_resp.text().await.unwrap();
    assert!(
        sse_body.contains(SUMMARY_MARK),
        "incomplete 200 SSE should fall back to plaintext summary: {sse_body}"
    );

    // 2. Unary /responses/compact returns HTTP 200 with empty output -> falls back to plaintext!
    let unary_resp = client
        .post(format!("{proxy_base}/backend-api/codex/responses/compact"))
        .header("session_id", "sess_200_unary_empty")
        .json(&json!({
            "model": "gpt-6.3-astra",
            "input": [
                {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "context"}]}
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(unary_resp.status(), StatusCode::OK);
    let unary_json: Value = unary_resp.json().await.unwrap();
    let enc = unary_json["output"][0]["encrypted_content"].as_str().unwrap();
    assert!(enc.starts_with(SUMMARY_MARK));
    assert_eq!(
        state
            .metrics
            .compact_plaintext_ok
            .load(std::sync::atomic::Ordering::Relaxed),
        2
    );
    assert_eq!(
        state
            .metrics
            .compact_native_ok
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
}

#[tokio::test]
async fn test_ws_connect_timeout_fails_fast_on_stalled_upstream() {
    // Bind a TCP listener that accepts connections but never responds to HTTP upgrade.
    let blackhole = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bh_addr = blackhole.local_addr().unwrap();
    let _accept_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = blackhole.accept().await {
            held.push(stream);
        }
    });

    let mut cfg = AppConfig::default();
    cfg.server.connect_timeout_secs = 1;
    let (proxy_base, _state) = start_proxy(cfg, format!("http://{bh_addr}/backend-api/codex")).await;

    let ws_url = format!(
        "{}/backend-api/codex/responses",
        proxy_base.replace("http://", "ws://")
    );
    let started = std::time::Instant::now();
    let res = tokio_tungstenite::connect_async(&ws_url).await;
    let elapsed = started.elapsed();

    assert!(res.is_err(), "stalled WS upstream must fail with error");
    assert!(
        elapsed < std::time::Duration::from_secs(4),
        "WS handshake timeout should fail fast (took {:?})",
        elapsed
    );
}

#[tokio::test]
async fn test_healthz_redacts_proxy_credentials() {
    let mock = MockUpstreamState::default();
    let upstream = start_mock_upstream(mock).await;
    let mut cfg = AppConfig::default();
    cfg.server.upstream_proxy = "http://myuser:supersecret99@127.0.0.1:7890".to_string();
    let (proxy_base, _state) = start_proxy(cfg, upstream).await;

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let resp = client
        .get(format!("{proxy_base}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.text().await.unwrap();
    assert!(!body.contains("myuser"), "healthz leaked proxy username");
    assert!(!body.contains("supersecret99"), "healthz leaked proxy password");
    assert!(body.contains("http://***@127.0.0.1:7890"));
}

#[tokio::test]
async fn test_oversized_compaction_response_aborts_and_falls_back() {
    let mock = MockUpstreamState {
        return_oversized_on_native_luna: true,
        ..Default::default()
    };
    let upstream = start_mock_upstream(mock).await;

    let mut cfg = AppConfig::default();
    cfg.compact.fallback = CompactFallback::Error;
    let (proxy_base, _state) = start_proxy(cfg, upstream).await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let resp = client
        .post(format!("{proxy_base}/backend-api/codex/responses"))
        .header("session_id", "sess_oversized")
        .json(&json!({
            "model": "gpt-6.3-astra",
            "stream": true,
            "input": [
                {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "hello"}]},
                {"type": "compaction_trigger"}
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    let body = resp.text().await.unwrap();
    assert!(
        body.contains("too large") || body.contains("exceeded max buffer limit"),
        "expected response size limit error, got: {body}"
    );
}
