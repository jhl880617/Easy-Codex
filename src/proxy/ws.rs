use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use axum::extract::State;
use axum::extract::ws::{Message as AxumMsg, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::Response;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_tungstenite::tungstenite::Message as TungMsg;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, client_async};
use url::Url;

use crate::compact::{self, CompactionKind, CompactionPlan, summary::expand_our_summaries};
use crate::config::{CompactConfig, CompactFallback};
use crate::net;
use crate::pool::SelectedAccount;
use crate::proxy::AppState;
use crate::proxy::http::{ExecutedCompaction, execute_compaction_over_http, json_error};
use crate::safety::{build_upstream_ws_headers, extract_session_key, redact_id, redact_url};

type UpstreamStream = tokio_rustls::client::TlsStream<TcpStream>;

enum ProxyTransport {
    Plain(TcpStream),
    Tls(Box<UpstreamStream>),
}

impl tokio::io::AsyncRead for ProxyTransport {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            ProxyTransport::Plain(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            ProxyTransport::Tls(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl tokio::io::AsyncWrite for ProxyTransport {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match &mut *self {
            ProxyTransport::Plain(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            ProxyTransport::Tls(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            ProxyTransport::Plain(s) => std::pin::Pin::new(s).poll_flush(cx),
            ProxyTransport::Tls(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            ProxyTransport::Plain(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            ProxyTransport::Tls(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Handle `GET /backend-api/codex/responses` WebSocket upgrade from Codex CLI / T3 Code.
pub async fn handle_responses_ws(
    State(state): State<Arc<AppState>>,
    ws_upgrade: WebSocketUpgrade,
    incoming_headers: HeaderMap,
    uri: Uri,
) -> Response {
    let query = uri.query().map(str::to_owned);
    let session_key = extract_session_key(&incoming_headers, None);
    let client_has_auth = incoming_headers.contains_key(axum::http::header::AUTHORIZATION);
    state.metrics.total_requests.fetch_add(1, Ordering::Relaxed);

    let selected = match state
        .pool
        .select_for_request(
            &state.http_client,
            session_key.as_deref(),
            false,
            client_has_auth,
        )
        .await
    {
        Ok(s) => s,
        Err(e) => return json_error(StatusCode::SERVICE_UNAVAILABLE, &e.to_string()),
    };

    let upstream_ws_url = state.upstream_ws_url("/responses", query.as_deref());
    let upstream_headers = build_upstream_ws_headers(
        &incoming_headers,
        selected.as_ref().and_then(|s| s.injection.as_ref()),
    );

    let upstream_ws = match connect_upstream_ws(
        &upstream_ws_url,
        &upstream_headers,
        &state.config.server.upstream_proxy,
        state.config.server.connect_timeout_secs,
    )
    .await
    {
        Ok(ws) => ws,
        Err(e) => {
            tracing::warn!(error = %e, "upstream WebSocket connection failed");
            return json_error(
                StatusCode::BAD_GATEWAY,
                &format!("upstream WebSocket connect failed: {e}"),
            );
        }
    };

    state.metrics.ws_tunnels.fetch_add(1, Ordering::Relaxed);

    tracing::info!(
        session = %session_key.as_deref().map(redact_id).unwrap_or_else(|| "-".into()),
        account = %selected.as_ref().map(|s| s.label.as_str()).unwrap_or("passthrough"),
        "WebSocket /responses tunnel established"
    );

    ws_upgrade.on_upgrade(move |client_ws| async move {
        if let Err(e) = bridge_ws(
            state,
            client_ws,
            upstream_ws,
            incoming_headers,
            selected,
            session_key,
            query,
        )
        .await
        {
            tracing::debug!(error = %e, "WebSocket session closed");
        }
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum WsCompactionDecision {
    SideChannel {
        kind: CompactionKind,
        plan: CompactionPlan,
    },
    FallbackToOriginalWs,
    Reject {
        message: &'static str,
        warn_log: Option<&'static str>,
    },
}

fn decide_ws_compaction(
    cfg: &CompactConfig,
    kind: CompactionKind,
    plan: CompactionPlan,
    is_delta: bool,
    has_cached_history: bool,
) -> WsCompactionDecision {
    if !is_delta {
        return WsCompactionDecision::SideChannel { kind, plan };
    }

    // Per CodexPlusPlus #3142: WS delta frames with `previous_response_id`
    // only carry incremental items and cannot be rewritten natively on a new HTTP turn.
    match plan {
        CompactionPlan::NativeRewrite => match cfg.fallback {
            CompactFallback::Plaintext => {
                if has_cached_history {
                    WsCompactionDecision::SideChannel {
                        kind,
                        plan: CompactionPlan::PlaintextSummary,
                    }
                } else {
                    WsCompactionDecision::Reject {
                        message: "WS delta compaction with previous_response_id has no cached session history (e.g. after service restart); blocked instead of spending main-model quota (compact.fallback = plaintext). Send a normal turn first or switch fallback to original_model.",
                        warn_log: Some(
                            "blocked WS delta compaction without cached history to prevent unintended main-model spend (fallback=plaintext)",
                        ),
                    }
                }
            }
            CompactFallback::OriginalModel => WsCompactionDecision::FallbackToOriginalWs,
            CompactFallback::Error => WsCompactionDecision::Reject {
                message: "WS delta compaction with previous_response_id cannot rewrite model natively (compact.fallback = error)",
                warn_log: None,
            },
        },
        CompactionPlan::PlaintextSummary => {
            if has_cached_history {
                WsCompactionDecision::SideChannel { kind, plan }
            } else {
                WsCompactionDecision::Reject {
                    message: "WS delta plaintext compaction requires cached session history (e.g. after service restart); blocked to avoid summarizing missing context.",
                    warn_log: Some(
                        "blocked WS delta plaintext compaction without cached session history",
                    ),
                }
            }
        }
        CompactionPlan::Passthrough => WsCompactionDecision::FallbackToOriginalWs,
    }
}

struct WsCompactionResult {
    session_key: Option<String>,
    selected_account_id: Option<String>,
    outcome: anyhow::Result<ExecutedCompaction>,
}

async fn bridge_ws(
    state: Arc<AppState>,
    client_ws: WebSocket,
    upstream_ws: WebSocketStream<ProxyTransport>,
    incoming_headers: HeaderMap,
    selected: Option<SelectedAccount>,
    mut session_key: Option<String>,
    query: Option<String>,
) -> Result<()> {
    let (mut client_tx, mut client_rx) = client_ws.split();
    let (mut up_tx, mut up_rx) = upstream_ws.split();
    let (compact_tx, mut compact_rx) = tokio::sync::mpsc::channel::<WsCompactionResult>(4);
    // Dropping JoinSet on connection teardown automatically aborts any in-flight compaction tasks.
    let mut compact_tasks: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();

    loop {
        tokio::select! {
            Some(res) = compact_rx.recv() => {
                while compact_tasks.try_join_next().is_some() {}
                match res.outcome {
                    Ok(exec) if exec.status.is_success() && !exec.ws_events.is_empty() => {
                        if exec.wrote_native_checkpoint
                            && let Some(ref acc_id) = res.selected_account_id
                        {
                            state.pool.mark_session_native_checkpoint(
                                res.session_key.as_deref(),
                                acc_id,
                            );
                        }
                        for ev in exec.ws_events {
                            client_tx
                                .send(AxumMsg::Text(ev.to_string().into()))
                                .await?;
                        }
                    }
                    Ok(exec) => {
                        let msg = format!(
                            "compaction failed (HTTP {}, strategy={})",
                            exec.status.as_u16(),
                            exec.strategy
                        );
                        let err_ev = json!({
                            "type": "error",
                            "error": {"message": msg}
                        });
                        client_tx
                            .send(AxumMsg::Text(err_ev.to_string().into()))
                            .await?;
                    }
                    Err(e) => {
                        let err_ev = json!({
                            "type": "error",
                            "error": {"message": e.to_string()}
                        });
                        client_tx
                            .send(AxumMsg::Text(err_ev.to_string().into()))
                            .await?;
                    }
                }
            }
            client_msg = client_rx.next() => {
                let Some(msg_res) = client_msg else {
                    let _ = up_tx.send(TungMsg::Close(None)).await;
                    break;
                };
                let msg = msg_res?;
                match msg {
                    AxumMsg::Text(text) => {
                        let raw_str = text.as_str();
                        if let Ok(mut frame) = serde_json::from_str::<Value>(raw_str) {
                            let frame_type = frame.get("type").and_then(Value::as_str).unwrap_or("");
                            if frame_type == "response.create" {
                                if session_key.is_none() {
                                    session_key = extract_session_key(&incoming_headers, Some(&frame));
                                }
                                let expanded = expand_our_summaries(&mut frame);

                                // Intercept compaction frames cleanly via side-channel HTTP POST
                                // so `X-Codex-Routing-Hint` & `X-Codex-Turn-Metadata` always match `model`!
                                if let Some((kind, plan)) = compact::plan_compaction(&state.config.compact, &frame)
                                    && plan != CompactionPlan::Passthrough
                                {
                                    let is_delta = compact::has_previous_response_id(&frame);
                                    let has_cached_history = is_delta
                                        && session_key
                                            .as_deref()
                                            .and_then(|sk| state.history_cache.snapshot(sk))
                                            .is_some_and(|h| !h.is_empty());

                                    match decide_ws_compaction(
                                        &state.config.compact,
                                        kind,
                                        plan,
                                        is_delta,
                                        has_cached_history,
                                    ) {
                                        WsCompactionDecision::SideChannel { kind, plan } => {
                                            // Strip WS envelope `"type": "response.create"` for HTTP POST /responses.
                                            let mut http_body = frame.clone();
                                            if let Some(obj) = http_body.as_object_mut() {
                                                obj.remove("type");
                                                obj.insert("stream".to_string(), Value::Bool(true));
                                            }
                                            let task_state = state.clone();
                                            let task_headers = incoming_headers.clone();
                                            let task_selected = selected.clone();
                                            let task_sk = session_key.clone();
                                            let task_query = query.clone();
                                            let task_tx = compact_tx.clone();
                                            compact_tasks.spawn(async move {
                                                let outcome = execute_compaction_over_http(
                                                    &task_state,
                                                    &task_headers,
                                                    &http_body,
                                                    kind,
                                                    plan,
                                                    task_selected.as_ref(),
                                                    task_sk.as_deref(),
                                                    task_query.as_deref(),
                                                )
                                                .await;
                                                let _ = task_tx
                                                    .send(WsCompactionResult {
                                                        session_key: task_sk,
                                                        selected_account_id: task_selected
                                                            .map(|s| s.account_id),
                                                        outcome,
                                                    })
                                                    .await;
                                            });
                                            continue;
                                        }
                                        WsCompactionDecision::FallbackToOriginalWs => {
                                            state
                                                .metrics
                                                .compact_fallback_original
                                                .fetch_add(1, Ordering::Relaxed);
                                        }
                                        WsCompactionDecision::Reject { message, warn_log } => {
                                            state
                                                .metrics
                                                .compact_errors
                                                .fetch_add(1, Ordering::Relaxed);
                                            if let Some(warn_msg) = warn_log {
                                                tracing::warn!(
                                                    session = %session_key.as_deref().map(redact_id).unwrap_or_else(|| "-".into()),
                                                    "{warn_msg}"
                                                );
                                            }
                                            let err_ev = json!({
                                                "type": "error",
                                                "error": { "message": message }
                                            });
                                            client_tx
                                                .send(AxumMsg::Text(err_ev.to_string().into()))
                                                .await?;
                                            continue;
                                        }
                                    }
                                }

                                // Non-compaction turn: cache lightweight in-memory history when plaintext mode/fallback is enabled.
                                if state.config.compact.needs_history_cache()
                                    && let Some(ref sk) = session_key
                                {
                                    let is_delta = compact::has_previous_response_id(&frame);
                                    state.history_cache.record_input(sk, &frame, is_delta);
                                }

                                if expanded {
                                    up_tx.send(TungMsg::Text(frame.to_string().into())).await?;
                                    continue;
                                }
                            }
                        }
                        // Zero-modification passthrough for normal frames.
                        up_tx.send(TungMsg::Text(raw_str.to_owned().into())).await?;
                    }
                    AxumMsg::Binary(b) => {
                        up_tx.send(TungMsg::Binary(b)).await?;
                    }
                    AxumMsg::Ping(p) => {
                        up_tx.send(TungMsg::Ping(p)).await?;
                    }
                    AxumMsg::Pong(p) => {
                        up_tx.send(TungMsg::Pong(p)).await?;
                    }
                    AxumMsg::Close(_) => {
                        let _ = up_tx.send(TungMsg::Close(None)).await;
                        break;
                    }
                }
            }
            upstream_msg = up_rx.next() => {
                let Some(msg_res) = upstream_msg else {
                    let _ = client_tx.send(AxumMsg::Close(None)).await;
                    break;
                };
                let msg = msg_res?;
                match msg {
                    TungMsg::Text(t) => {
                        let s = t.as_str();
                        observe_upstream_ws_event(&state, session_key.as_deref(), selected.as_ref(), s);
                        client_tx.send(AxumMsg::Text(s.to_owned().into())).await?;
                    }
                    TungMsg::Binary(b) => {
                        client_tx.send(AxumMsg::Binary(b)).await?;
                    }
                    TungMsg::Ping(p) => {
                        client_tx.send(AxumMsg::Ping(p)).await?;
                    }
                    TungMsg::Pong(p) => {
                        client_tx.send(AxumMsg::Pong(p)).await?;
                    }
                    TungMsg::Close(_) => {
                        let _ = client_tx.send(AxumMsg::Close(None)).await;
                        break;
                    }
                    TungMsg::Frame(_) => {}
                }
            }
        }
    }

    Ok(())
}

fn observe_upstream_ws_event(
    state: &Arc<AppState>,
    session_key: Option<&str>,
    selected: Option<&SelectedAccount>,
    raw_text: &str,
) {
    let Ok(ev) = serde_json::from_str::<Value>(raw_text) else {
        return;
    };
    let ev_type = ev.get("type").and_then(Value::as_str).unwrap_or("");
    if ev_type == "response.output_item.done"
        && matches!(
            ev.pointer("/item/type").and_then(Value::as_str),
            Some("compaction" | "compaction_summary")
        )
        && let Some(sel) = selected
    {
        state
            .pool
            .mark_session_native_checkpoint(session_key, &sel.account_id);
    }

    if ev_type == "response.completed"
        && state.config.compact.needs_history_cache()
        && let Some(sk) = session_key
        && let Some(output) = ev.pointer("/response/output").and_then(Value::as_array)
    {
        let mut assistant_text = String::new();
        for item in output {
            if item.get("type").and_then(Value::as_str) == Some("message")
                && let Some(parts) = item.get("content").and_then(Value::as_array)
            {
                for part in parts {
                    if let Some(t) = part.get("text").and_then(Value::as_str) {
                        if !assistant_text.is_empty() {
                            assistant_text.push('\n');
                        }
                        assistant_text.push_str(t);
                    }
                }
            }
        }
        if !assistant_text.is_empty() {
            state.history_cache.record_assistant_text(sk, &assistant_text);
        }
    }
}

/// Connect to upstream WebSocket with full support for HTTP CONNECT proxies
/// (`server.upstream_proxy = "auto"` reads env vars or macOS system proxy via `scutil --proxy`).
async fn connect_upstream_ws(
    ws_url: &str,
    headers: &HeaderMap,
    configured_proxy: &str,
    connect_timeout_secs: u64,
) -> Result<WebSocketStream<ProxyTransport>> {
    let timeout = Duration::from_secs(connect_timeout_secs.max(1));
    tokio::time::timeout(
        timeout,
        connect_upstream_ws_inner(ws_url, headers, configured_proxy),
    )
    .await
    .map_err(|_| {
        anyhow!(
            "upstream WebSocket connect/handshake timed out after {}s",
            timeout.as_secs()
        )
    })?
}

async fn connect_upstream_ws_inner(
    ws_url: &str,
    headers: &HeaderMap,
    configured_proxy: &str,
) -> Result<WebSocketStream<ProxyTransport>> {
    let parsed = Url::parse(ws_url).with_context(|| format!("invalid upstream ws url: {ws_url}"))?;
    let scheme = parsed.scheme();
    let is_tls = scheme == "wss";
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("missing host in ws url"))?
        .to_string();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| anyhow!("missing port in ws url"))?;

    let tcp = if let Some(proxy_url) = net::resolve_upstream_proxy(configured_proxy, &host) {
        connect_via_http_proxy(&proxy_url, &host, port).await?
    } else {
        TcpStream::connect((host.as_str(), port))
            .await
            .with_context(|| format!("TCP connect to {host}:{port} failed"))?
    };

    let transport = if is_tls {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
        let tls_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .context("failed to configure TLS protocol versions")?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let server_name = ServerName::try_from(host.clone())
            .map_err(|_| anyhow!("invalid TLS SNI hostname: {host}"))?;
        let tls_stream = connector
            .connect(server_name, tcp)
            .await
            .with_context(|| format!("TLS handshake with {host}:{port} failed"))?;
        ProxyTransport::Tls(Box::new(tls_stream))
    } else {
        ProxyTransport::Plain(tcp)
    };

    let mut request = ws_url.into_client_request()?;
    {
        let req_headers = request.headers_mut();
        for (name, value) in headers.iter() {
            req_headers.append(name.clone(), value.clone());
        }
    }

    let (ws_stream, _resp) = client_async(request, transport)
        .await
        .context("WebSocket handshake with upstream failed")?;
    Ok(ws_stream)
}

async fn connect_via_http_proxy(
    proxy_url: &Url,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream> {
    const MAX_PROXY_HEADER_LINES: usize = 64;
    const MAX_PROXY_HEADER_BYTES: usize = 16 * 1024;

    let safe_proxy = redact_url(proxy_url);
    let proxy_host = proxy_url
        .host_str()
        .ok_or_else(|| anyhow!("HTTP proxy URL missing host"))?;
    let proxy_port = proxy_url.port_or_known_default().unwrap_or(8080);

    let mut stream = TcpStream::connect((proxy_host, proxy_port))
        .await
        .with_context(|| format!("failed to connect to HTTP proxy {safe_proxy}"))?;

    let mut connect_req = format!(
        "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if !proxy_url.username().is_empty() || proxy_url.password().is_some() {
        let raw_creds = format!(
            "{}:{}",
            proxy_url.username(),
            proxy_url.password().unwrap_or("")
        );
        let encoded = base64::engine::general_purpose::STANDARD.encode(raw_creds.as_bytes());
        connect_req.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
    }
    connect_req.push_str("\r\n");

    stream.write_all(connect_req.as_bytes()).await?;
    stream.flush().await?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let mut total_bytes = reader.read_line(&mut status_line).await?;
    if total_bytes == 0 || !status_line.contains(" 200 ") {
        bail!(
            "HTTP proxy {safe_proxy} CONNECT tunnel rejected (status_len={})",
            status_line.trim().len()
        );
    }
    for _ in 0..MAX_PROXY_HEADER_LINES {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        total_bytes += n;
        if total_bytes > MAX_PROXY_HEADER_BYTES {
            bail!("HTTP proxy {safe_proxy} CONNECT response headers exceeded limit");
        }
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
    }

    Ok(reader.into_inner())
}

// Unused import guard for MaybeTlsStream if needed in future.
#[allow(dead_code)]
fn _keep_type_marker(_: Option<MaybeTlsStream<TcpStream>>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_compaction_decision_non_delta_uses_sidechannel() {
        let cfg = CompactConfig::default();
        assert_eq!(
            decide_ws_compaction(
                &cfg,
                CompactionKind::RemoteV2,
                CompactionPlan::NativeRewrite,
                false,
                false
            ),
            WsCompactionDecision::SideChannel {
                kind: CompactionKind::RemoteV2,
                plan: CompactionPlan::NativeRewrite,
            }
        );
    }

    #[test]
    fn ws_compaction_decision_delta_native_respects_fallback_and_cache() {
        let mut cfg = CompactConfig {
            fallback: CompactFallback::Plaintext,
            ..Default::default()
        };
        assert_eq!(
            decide_ws_compaction(
                &cfg,
                CompactionKind::RemoteV2,
                CompactionPlan::NativeRewrite,
                true,
                true
            ),
            WsCompactionDecision::SideChannel {
                kind: CompactionKind::RemoteV2,
                plan: CompactionPlan::PlaintextSummary,
            }
        );
        assert!(matches!(
            decide_ws_compaction(
                &cfg,
                CompactionKind::RemoteV2,
                CompactionPlan::NativeRewrite,
                true,
                false
            ),
            WsCompactionDecision::Reject {
                warn_log: Some(_),
                ..
            }
        ));

        cfg.fallback = CompactFallback::OriginalModel;
        assert_eq!(
            decide_ws_compaction(
                &cfg,
                CompactionKind::RemoteV2,
                CompactionPlan::NativeRewrite,
                true,
                false
            ),
            WsCompactionDecision::FallbackToOriginalWs
        );

        cfg.fallback = CompactFallback::Error;
        assert!(matches!(
            decide_ws_compaction(
                &cfg,
                CompactionKind::RemoteV2,
                CompactionPlan::NativeRewrite,
                true,
                true
            ),
            WsCompactionDecision::Reject { warn_log: None, .. }
        ));
    }

    #[test]
    fn ws_compaction_decision_delta_plaintext_requires_cache() {
        let cfg = CompactConfig::default();
        assert_eq!(
            decide_ws_compaction(
                &cfg,
                CompactionKind::Inline,
                CompactionPlan::PlaintextSummary,
                true,
                true
            ),
            WsCompactionDecision::SideChannel {
                kind: CompactionKind::Inline,
                plan: CompactionPlan::PlaintextSummary,
            }
        );
        assert!(matches!(
            decide_ws_compaction(
                &cfg,
                CompactionKind::Inline,
                CompactionPlan::PlaintextSummary,
                true,
                false
            ),
            WsCompactionDecision::Reject {
                warn_log: Some(_),
                ..
            }
        ));
    }
}
