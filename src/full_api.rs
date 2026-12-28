//! Full endpoint surface: responses/messages/search/images/editable files,
//! account-pool management API, file download. Clean-room port of the
//! reference project's observable API behaviour (AGPL; see README).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde_json::{json, Value};
use tokio::sync::{mpsc, Mutex};

use crate::accounts::{AccountFilter, AccountPool, AccountUpdate, FailureKind, NewAccount, Selection};
use crate::api::ChatBackend;
use crate::extra_api;
use crate::media::{self, ImageOutput, ImageRequest, ResponseFormat};
use crate::plugins;
use crate::protocol::{ProtocolBackend, ProtocolConfig, UploadedFile};

#[derive(Clone)]
pub struct FullState {
    pub chat: Arc<dyn ChatBackend>,
    pub api_key: Option<String>,
    /// Admin key for the account console/management API
    /// (`CHAT2API_ADMIN_KEY`); `None` falls back to `api_key`.
    pub admin_key: Option<String>,
    pub mock: bool,
    pub protocol_template: Option<ProtocolConfig>,
    pub pool: Option<Arc<AccountPool>>,
    pub data_dir: PathBuf,
    pub tasks: Arc<Mutex<HashMap<String, Value>>>,
    /// Shared plugin manager (same Arc as `AppState::plugins` in `serve`).
    pub plugins: Arc<plugins::PluginManager>,
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn err(status: StatusCode, msg: impl Into<String>) -> Response {
    err_code(status, msg, "api_error", None)
}
fn err_code(status: StatusCode, msg: impl Into<String>, kind: &str, code: Option<&str>) -> Response {
    (status, Json(json!({"error": {"message": msg.into(), "type": kind, "code": code}}))).into_response()
}
fn conflict_err() -> Response {
    err_code(StatusCode::BAD_REQUEST, crate::api::SEARCH_THINKING_CONFLICT,
             "invalid_request_error", Some("unsupported_combination"))
}
fn body_web_search(body: &Value) -> bool {
    body.get("web_search").and_then(Value::as_bool).unwrap_or(false)
        || extra_api::is_web_search_request(body)
        || body.get("tools").and_then(Value::as_array).is_some_and(|tools| {
            tools.iter().any(|t| t.get("type").and_then(Value::as_str)
                .is_some_and(|t| t.starts_with("web_search"))) })
}
/// 403 is a challenge/forbidden edge response, not proof of a dead
/// credential: cooldown (Other), never permanent auth-failed.
fn failure_kind_msg(s: &str) -> FailureKind {
    if s.contains("403") || s.contains("challengeblocked") || s.contains("forbidden") {
        FailureKind::Other
    } else if s.contains("unauthorized") || s.contains("401") {
        FailureKind::Auth
    } else if s.contains("429") || s.contains("rate") {
        FailureKind::RateLimit
    } else {
        FailureKind::Other
    }
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, t)| t.trim())
}

/// Constant-time equality for key comparison (length still leaks, as usual).
fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() { return false; }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn check_auth(state: &FullState, headers: &HeaderMap) -> Result<(), Response> {
    let Some(expected) = state.api_key.as_deref().filter(|k| !k.is_empty()) else { return Ok(()) };
    match bearer_token(headers) {
        Some(t) if ct_eq(t, expected) => Ok(()),
        _ => Err(err(StatusCode::UNAUTHORIZED, "Invalid API key provided.")),
    }
}

/// Admin auth for `/admin` data APIs (`/api/accounts*`, `/api/account-groups*`).
/// Never anonymous: Bearer must equal `CHAT2API_ADMIN_KEY` or the api_key,
/// and at least one of them must be configured or the API refuses to serve
/// (it can import/delete/export credentials).
fn check_admin(state: &FullState, headers: &HeaderMap) -> Result<(), Response> {
    let admin_key = state.admin_key.clone().filter(|k| !k.is_empty())
        .or_else(|| std::env::var("CHAT2API_ADMIN_KEY").ok()
            .map(|v| v.trim().to_string()).filter(|v| !v.is_empty()));
    let Some(admin_key) = admin_key else {
        // No admin key: fall back to api_key, but never open.
        return match state.api_key.as_deref().filter(|k| !k.is_empty()) {
            Some(_) => check_auth(state, headers),
            None => Err(err(StatusCode::UNAUTHORIZED,
                "account management API requires CHAT2API_ADMIN_KEY or CHAT2API_API_KEY")),
        };
    };
    match bearer_token(headers) {
        Some(t) if ct_eq(t, &admin_key) => Ok(()),
        Some(t) if state.api_key.as_deref().filter(|k| !k.is_empty())
            .is_some_and(|k| ct_eq(t, k)) => Ok(()),
        _ => Err(err(StatusCode::UNAUTHORIZED, "Invalid admin key provided.")),
    }
}

impl FullState {
    /// Pick a protocol backend: account pool rotation first, else template.
    /// Returns (backend, account_id).
    fn pick_protocol(&self, group: Option<&str>) -> Result<(Arc<ProtocolBackend>, Option<String>), Response> {
        let template = self.protocol_template.clone()
            .ok_or_else(|| err(StatusCode::NOT_IMPLEMENTED, "protocol backend not configured for this endpoint"))?;
        if let Some(pool) = &self.pool {
            match pool.pick(group) {
                Ok(Some(account)) => {
                    // Exactly this account's credentials/proxy; template
                    // token/cookie/profile never leak in (incl. refresh-only).
                    let cfg = template.for_account(account.access_token.clone(),
                        account.cookie.clone(), account.proxy.clone());
                    let backend = ProtocolBackend::new(cfg)
                        .map_err(|e| err(StatusCode::BAD_GATEWAY, format!("{e:#}")))?;
                    return Ok((Arc::new(backend), Some(account.id)));
                }
                Ok(None) => {
                    // Per-request pick: runtime imports take effect. Once
                    // accounts exist, all-cooling never falls back to template.
                    if pool.list(None).map(|v| !v.is_empty()).unwrap_or(false) {
                        return Err(err(StatusCode::SERVICE_UNAVAILABLE,
                            "no usable account in pool (all cooling, disabled or auth-failed); template credential not used"));
                    }
                }
                Err(e) => return Err(err(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}"))),
            }
        }
        let backend = ProtocolBackend::new(template)
            .map_err(|e| err(StatusCode::BAD_GATEWAY, format!("{e:#}")))?;
        Ok((Arc::new(backend), None))
    }

    fn mark(&self, account_id: &Option<String>, result: &anyhow::Result<impl Sized>) {
        let (Some(pool), Some(id)) = (&self.pool, account_id) else { return };
        match result {
            Ok(_) => { let _ = pool.mark_success(id); }
            Err(e) => {
                let s = format!("{e:#}").to_lowercase();
                let kind = failure_kind_msg(&s);
                let _ = pool.mark_failure(id, kind);
            }
        }
    }

    async fn chat_text(&self, prompt: String, model: String, web_search: bool, thinking_effort: Option<String>, history: bool) -> Result<String, Response> {
        if web_search && thinking_effort.is_some() { return Err(conflict_err()); }
        if self.mock {
            return Ok(format!("[mock] echo: {}", prompt.lines().last().unwrap_or("")));
        }
        let (tx, mut rx) = mpsc::channel::<String>(64);
        let collect = async move { let mut o = String::new(); while let Some(d) = rx.recv().await { o.push_str(&d); } o };
        let (result, collected) = tokio::join!(self.chat.chat(prompt, model, web_search, thinking_effort, history, None, None, tx), collect);
        match result {
            Ok(full) => Ok(if full.is_empty() { collected } else { full }),
            Err(e) => {
                let msg = format!("{e:#}");
                if msg.to_lowercase().contains("cannot be combined") { Err(conflict_err()) }
                else { Err(err(StatusCode::BAD_GATEWAY, msg)) }
            }
        }
    }
}

pub fn router(state: FullState) -> Router {
    Router::new()
        .route("/v1/responses", post(responses))
        .route("/v1/messages", post(messages))
        .route("/v1/search", post(search))
        .route("/v1/images/generations", post(images_generations))
        .route("/v1/images/edits", post(images_edits))
        .route("/v1/ppt/generations", post(ppt_generations))
        .route("/v1/psd/generations", post(psd_generations))
        .route("/v1/editable-file-tasks", get(list_tasks).post(create_task))
        .route("/v1/editable-file-tasks/{task_id}", delete(delete_task))
        .route("/files/{*path}", get(serve_file))
        .route("/admin", get(admin_console))
        .route("/api/accounts", get(list_accounts).post(add_account))
        .route("/api/accounts/import", post(import_accounts))
        .route("/api/accounts/export", post(export_accounts))
        .route("/api/accounts/selection-preview", post(selection_preview))
        .route("/api/accounts/group", post(assign_group))
        .route("/api/accounts/refresh", post(refresh_accounts))
        .route("/api/accounts/batch-delete", post(batch_delete_accounts))
        .route("/api/accounts/batch-update", post(batch_update_accounts))
        .route("/api/accounts/{id}", get(get_account).patch(patch_account).delete(delete_account))
        .route("/api/accounts/{id}/test", post(test_account))
        .route("/api/accounts/{id}/sync", post(sync_one_account))
        .route("/api/accounts/{id}/refresh-token", post(refresh_token_account))
        .route("/api/account-groups", get(list_account_groups).post(create_account_group))
        .route("/api/account-groups/{id}", patch(patch_account_group).delete(delete_account_group))
        .route("/api/groups", get(list_groups))
        .route("/api/plugins", get(list_plugins))
        .route("/api/plugins/reload", post(reload_plugins))
        .route("/api/plugins/{id}", get(get_plugin))
        .route("/api/plugins/{id}/enable", post(enable_plugin))
        .route("/api/plugins/{id}/disable", post(disable_plugin))
        .route("/api/plugins/{id}/reload", post(reload_plugin))
        .with_state(state)
}

fn sse_events(events: Vec<Value>) -> Response {
    let body: String = events.iter().map(|e| format!("data: {}\n\n", e)).collect::<Vec<_>>().join("")
        + "data: [DONE]\n\n";
    ([(header::CONTENT_TYPE, "text/event-stream")], body).into_response()
}

async fn responses(State(state): State<FullState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_auth(&state, &headers) { return r; }
    let req = extra_api::parse_responses_request(&body);
    let web_search = req.web_search || body_web_search(&body);
    if web_search && extra_api::thinking_effort_from_body(&body).is_some() {
        return conflict_err();
    }
    let id = format!("resp_{}", uuid::Uuid::new_v4().simple());
    let item_id = format!("msg_{}", uuid::Uuid::new_v4().simple());
    let created = now();
    if web_search && !state.mock {
        let query = if req.search_query.is_empty() { req.prompt.clone() } else { req.search_query.clone() };
        let (backend, account_id) = match state.pick_protocol(None) { Ok(v) => v, Err(r) => return r };
        let result = backend.search(&query, &req.model, extra_api::history_from_body(&body)).await;
        state.mark(&account_id, &result);
        let outcome = match result { Ok(o) => o, Err(e) => return err(StatusCode::BAD_GATEWAY, format!("{e:#}")) };
        let sources: Vec<extra_api::Source> = outcome.sources.iter().map(|s| extra_api::Source {
            title: s.title.clone(), url: s.url.clone(), snippet: s.snippet.clone() }).collect();
        let (text, annotations) = extra_api::text_with_citations(&extra_api::clean_search_text(&outcome.answer), &sources);
        let usage = Some(extra_api::TokenUsage { input_tokens: extra_api::estimate_tokens(&req.prompt),
            output_tokens: extra_api::estimate_tokens(&text) });
        let search_id = format!("ws_{}", uuid::Uuid::new_v4().simple());
        if req.stream {
            return sse_events(extra_api::responses_search_stream_events(&id, &search_id, &item_id,
                &req.model, created, &query, &text, &annotations, &sources, usage));
        }
        return Json(extra_api::build_responses_search_response(&id, &search_id, &item_id,
            &req.model, created, &query, &text, &annotations, &sources, usage)).into_response();
    }
    let text = match state.chat_text(req.prompt.clone(), req.model.clone(), web_search, extra_api::thinking_effort_from_body(&body), extra_api::history_from_body(&body)).await {
        Ok(t) => t, Err(r) => return r };
    let usage = Some(extra_api::TokenUsage { input_tokens: extra_api::estimate_tokens(&req.prompt),
        output_tokens: extra_api::estimate_tokens(&text) });
    if req.stream {
        return sse_events(extra_api::responses_stream_events(&id, &item_id, &req.model, created,
            &[text], &[], usage));
    }
    Json(extra_api::build_responses_response(&id, &item_id, &req.model, created, &text, &[], usage)).into_response()
}

async fn messages(State(state): State<FullState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_auth(&state, &headers) { return r; }
    let req = extra_api::parse_anthropic_request(&body);
    let web_search = body_web_search(&body);
    if web_search && extra_api::thinking_effort_from_body(&body).is_some() {
        return conflict_err();
    }
    let text = match state.chat_text(req.prompt.clone(), req.model.clone(), web_search, extra_api::thinking_effort_from_body(&body), extra_api::history_from_body(&body)).await {
        Ok(t) => t, Err(r) => return r };
    let usage = extra_api::TokenUsage { input_tokens: extra_api::estimate_tokens(&req.prompt),
        output_tokens: extra_api::estimate_tokens(&text) };
    let id = format!("msg_{}", uuid::Uuid::new_v4().simple());
    if req.stream {
        return sse_events(extra_api::anthropic_stream_events(&id, &req.model, &[text], usage, req.has_tools));
    }
    Json(extra_api::build_anthropic_response(&id, &req.model, &text, usage, req.has_tools)).into_response()
}

async fn search(State(state): State<FullState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_auth(&state, &headers) { return r; }
    let req = match extra_api::parse_search_request(&body) {
        Ok(r) => r, Err(e) => return err(StatusCode::BAD_REQUEST, e) };
    if extra_api::thinking_effort_from_body(&body).is_some() { return conflict_err(); }
    if state.mock {
        let result = json!({"answer": format!("[mock] search: {}", req.query), "sources": []});
        return Json(extra_api::build_search_response(&req.query, &req.model, &result)).into_response();
    }
    let (backend, account_id) = match state.pick_protocol(None) { Ok(v) => v, Err(r) => return r };
    let result = backend.search(&req.query, &req.model, extra_api::history_from_body(&body)).await;
    state.mark(&account_id, &result);
    match result {
        Ok(o) => {
            let result = json!({"answer": o.answer, "conversation_id": o.conversation_id,
                "sources": o.sources.iter().map(|s| json!({"title": s.title, "url": s.url, "snippet": s.snippet})).collect::<Vec<_>>()});
            Json(extra_api::build_search_response(&req.query, &req.model, &result)).into_response()
        }
        Err(e) => err(StatusCode::BAD_GATEWAY, format!("{e:#}")),
    }
}

const MOCK_PNG_B64: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=";

async fn run_images(state: &FullState, body: &Value, edit: bool) -> Response {
    let req = match ImageRequest::from_value(body) {
        Ok(r) => r, Err(e) => return err(StatusCode::BAD_REQUEST, e.to_string()) };
    if state.mock {
        let outputs: Vec<ImageOutput> = (0..req.n).map(|_| match req.response_format {
            ResponseFormat::Url => ImageOutput::from_url("http://127.0.0.1/mock.png", Some(req.prompt.clone())),
            ResponseFormat::B64Json => ImageOutput::from_b64_json(MOCK_PNG_B64, Some(req.prompt.clone())),
        }).collect();
        return match media::build_images_response(now() as u64, &outputs, req.response_format) {
            Ok(v) => Json(v).into_response(), Err(e) => err(StatusCode::BAD_GATEWAY, e.to_string()) };
    }
    let (backend, account_id) = match state.pick_protocol(None) { Ok(v) => v, Err(r) => return r };
    // Reference images for edits: body.image / body.images as data URLs or b64.
    let mut refs: Vec<UploadedFile> = Vec::new();
    if edit {
        let mut inputs: Vec<String> = Vec::new();
        match body.get("image") {
            Some(Value::String(s)) => inputs.push(s.clone()),
            Some(Value::Array(a)) => inputs.extend(a.iter().filter_map(|v| v.as_str().map(str::to_string))),
            _ => {}
        }
        if let Some(Value::Array(a)) = body.get("images") {
            inputs.extend(a.iter().filter_map(|v| v.as_str().map(str::to_string)));
        }
        for (i, input) in inputs.iter().enumerate() {
            let (mime, bytes) = match media::parse_data_url(input) {
                Ok(d) => (d.mime_type.clone().unwrap_or_else(|| "image/png".into()), d.data.clone()),
                Err(_) => match media::decode_base64_payload(input) {
                    Ok(b) => ("image/png".to_string(), b),
                    Err(e) => return err(StatusCode::BAD_REQUEST, format!("image[{i}]: {e}")),
                },
            };
            match backend.upload_bytes(&format!("image_{i}.png"), &mime, bytes, 0, 0).await {
                Ok(u) => refs.push(u),
                Err(e) => return err(StatusCode::BAD_GATEWAY, format!("upload: {e:#}")),
            }
        }
        if refs.is_empty() {
            return err(StatusCode::BAD_REQUEST, "image edit requires `image` (data URL or base64)");
        }
    }
    let mut outputs: Vec<ImageOutput> = Vec::new();
    for _ in 0..req.n {
        let result = backend.generate_image(&req.prompt, &req.model, &refs).await;
        state.mark(&account_id, &result);
        let outcome = match result { Ok(o) => o, Err(e) => return err(StatusCode::BAD_GATEWAY, format!("{e:#}")) };
        for asset_id in &outcome.asset_ids {
            match req.response_format {
                ResponseFormat::Url => outputs.push(ImageOutput::from_url(
                    format!("/files/assets/{asset_id}"), Some(req.prompt.clone()))),
                ResponseFormat::B64Json => match backend.download_asset(asset_id).await {
                    Ok((bytes, _)) => outputs.push(ImageOutput::from_bytes(&bytes, Some(req.prompt.clone()))),
                    Err(e) => return err(StatusCode::BAD_GATEWAY, format!("download: {e:#}")),
                },
            }
            if outputs.len() >= req.n as usize { break; }
        }
        if outputs.len() >= req.n as usize { break; }
    }
    match media::build_images_response(now() as u64, &outputs, req.response_format) {
        Ok(v) => Json(v).into_response(), Err(e) => err(StatusCode::BAD_GATEWAY, e.to_string()) }
}

async fn images_generations(State(state): State<FullState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_auth(&state, &headers) { return r; }
    run_images(&state, &body, false).await
}

async fn images_edits(State(state): State<FullState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_auth(&state, &headers) { return r; }
    run_images(&state, &body, true).await
}

async fn run_editable(state: &FullState, kind: &str, body: &Value) -> Response {
    let prompt = body.get("prompt").and_then(Value::as_str).unwrap_or_default().to_string();
    let task_id = format!("task_{}", uuid::Uuid::new_v4().simple());
    if state.mock {
        let dir = state.data_dir.join("files").join(kind);
        let _ = tokio::fs::create_dir_all(&dir).await;
        let name = format!("{task_id}.{}", if kind == "ppt" { "pptx" } else { "psd" });
        let _ = tokio::fs::write(dir.join(&name), b"[mock editable file]").await;
        let task = json!({"id": task_id, "kind": kind, "status": "completed",
            "files": [{"name": name, "url": format!("/files/{kind}/{name}")}], "created_at": now()});
        state.tasks.lock().await.insert(task_id, task.clone());
        return Json(task).into_response();
    }
    let (backend, account_id) = match state.pick_protocol(None) { Ok(v) => v, Err(r) => return r };
    let mut refs: Vec<UploadedFile> = Vec::new();
    if let Some(Value::Array(a)) = body.get("images") {
        for (i, v) in a.iter().enumerate() {
            let Some(s) = v.as_str() else { continue };
            let (mime, bytes) = match media::parse_data_url(s) {
                Ok(d) => (d.mime_type.clone().unwrap_or_else(|| "image/png".into()), d.data.clone()),
                Err(_) => match media::decode_base64_payload(s) {
                    Ok(b) => ("image/png".to_string(), b),
                    Err(e) => return err(StatusCode::BAD_REQUEST, format!("images[{i}]: {e}")),
                },
            };
            match backend.upload_bytes(&format!("image_{i}.png"), &mime, bytes, 0, 0).await {
                Ok(u) => refs.push(u),
                Err(e) => return err(StatusCode::BAD_GATEWAY, format!("upload: {e:#}")),
            }
        }
    }
    if kind == "psd" && refs.is_empty() {
        return err(StatusCode::BAD_REQUEST, "psd generation requires `images`");
    }
    let result = backend.editable_file(kind, &prompt, &refs).await;
    state.mark(&account_id, &result);
    let outcome = match result { Ok(o) => o, Err(e) => return err(StatusCode::BAD_GATEWAY, format!("{e:#}")) };
    let dir = state.data_dir.join("files").join(kind);
    let _ = tokio::fs::create_dir_all(&dir).await;
    let mut files = Vec::new();
    for asset_id in &outcome.asset_ids {
        if let Ok((bytes, ctype)) = backend.download_asset(asset_id).await {
            let ext = if ctype.contains("zip") { "zip" }
                else if kind == "ppt" { "pptx" } else { "psd" };
            let name = format!("{task_id}-{}.{ext}", &asset_id[..asset_id.len().min(12)]);
            if tokio::fs::write(dir.join(&name), &bytes).await.is_ok() {
                files.push(json!({"name": name, "url": format!("/files/{kind}/{name}"),
                    "size": bytes.len(), "content_type": ctype}));
            }
        }
    }
    let task = json!({"id": task_id, "kind": kind,
        "status": if files.is_empty() { "failed" } else { "completed" },
        "conversation_id": outcome.conversation_id, "text": outcome.text,
        "files": files, "created_at": now()});
    state.tasks.lock().await.insert(task_id, task.clone());
    Json(task).into_response()
}

async fn ppt_generations(State(state): State<FullState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_auth(&state, &headers) { return r; }
    run_editable(&state, "ppt", &body).await
}

async fn psd_generations(State(state): State<FullState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_auth(&state, &headers) { return r; }
    run_editable(&state, "psd", &body).await
}

async fn list_tasks(State(state): State<FullState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&state, &headers) { return r; }
    let tasks: Vec<Value> = state.tasks.lock().await.values().cloned().collect();
    Json(json!({"object": "list", "data": tasks})).into_response()
}

async fn create_task(State(state): State<FullState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_auth(&state, &headers) { return r; }
    let kind = body.get("kind").and_then(Value::as_str).unwrap_or("ppt");
    if !matches!(kind, "ppt" | "psd") {
        return err(StatusCode::BAD_REQUEST, "kind must be ppt or psd");
    }
    run_editable(&state, kind, &body).await
}

async fn delete_task(State(state): State<FullState>, headers: HeaderMap, Path(task_id): Path<String>) -> Response {
    if let Err(r) = check_auth(&state, &headers) { return r; }
    let removed = state.tasks.lock().await.remove(&task_id).is_some();
    Json(json!({"id": task_id, "deleted": removed})).into_response()
}

async fn serve_file(State(state): State<FullState>, headers: HeaderMap, Path(path): Path<String>) -> Response {
    if let Err(r) = check_auth(&state, &headers) { return r; }
    if path.contains("..") || std::path::Path::new(&path).is_absolute() {
        return err(StatusCode::BAD_REQUEST, "invalid path");
    }
    // /files/assets/{file_id} proxies upstream asset download.
    if let Some(asset_id) = path.strip_prefix("assets/") {
        if state.mock {
            let bytes = BASE64.decode(MOCK_PNG_B64).unwrap_or_default();
            return ([(header::CONTENT_TYPE, "image/png")], bytes).into_response();
        }
        let (backend, _) = match state.pick_protocol(None) { Ok(v) => v, Err(r) => return r };
        return match backend.download_asset(asset_id).await {
            Ok((bytes, ctype)) => ([(header::CONTENT_TYPE, ctype)], bytes).into_response(),
            Err(e) => err(StatusCode::BAD_GATEWAY, format!("{e:#}")),
        };
    }
    let Some(file_path) = resolve_data_file(&state.data_dir, &path) else {
        return err(StatusCode::NOT_FOUND, "file not found");
    };
    match tokio::fs::read(&file_path).await {
        Ok(bytes) => {
            let ctype = if path.ends_with(".pptx") { "application/vnd.openxmlformats-officedocument.presentationml.presentation" }
                else if path.ends_with(".psd") { "image/vnd.adobe.photoshop" }
                else if path.ends_with(".zip") { "application/zip" }
                else if path.ends_with(".png") { "image/png" }
                else { "application/octet-stream" };
            ([(header::CONTENT_TYPE, ctype)], bytes).into_response()
        }
        Err(_) => err(StatusCode::NOT_FOUND, "file not found"),
    }
}


/// Resolve a `/files/...` path strictly inside `<data_dir>/files`.
/// Rejects absolute paths, `..`, and symlinks escaping the root.
fn resolve_data_file(data_dir: &std::path::Path, path: &str) -> Option<std::path::PathBuf> {
    let rel = std::path::Path::new(path);
    if rel.is_absolute()
        || rel.components().any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::RootDir | std::path::Component::Prefix(_)))
    {
        return None;
    }
    let root = data_dir.join("files").canonicalize().ok()?;
    let candidate = root.join(rel).canonicalize().ok()?;
    candidate.starts_with(&root).then_some(candidate)
}

// --- Account management API -------------------------------------------------
//
// All `/api/accounts*`, `/api/account-groups*` and `/api/groups` routes use
// admin auth (`check_admin`): a Bearer token equal to `CHAT2API_ADMIN_KEY`
// or the regular api_key is always required; with neither configured the
// management API refuses to serve. Secrets are never
// echoed: account responses are masked views, and the only responses that
// carry credentials are the explicit POST export download (confirm-gated).

fn pool(state: &FullState) -> Result<Arc<AccountPool>, Response> {
    state.pool.clone().ok_or_else(|| err(StatusCode::NOT_IMPLEMENTED, "account pool not configured"))
}

fn str_field<'a>(body: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| body.get(k).and_then(Value::as_str))
}

fn string_field(body: &Value, keys: &[&str]) -> Option<String> {
    str_field(body, keys).map(str::to_string)
}

fn ids_field(body: &Value, keys: &[&str]) -> Vec<String> {
    for key in keys {
        if let Some(arr) = body.get(key).and_then(Value::as_array) {
            return arr.iter().filter_map(|v| v.as_str().map(str::to_string)).collect();
        }
    }
    Vec::new()
}

fn filter_from(get: impl Fn(&str) -> Option<String>) -> AccountFilter {
    AccountFilter {
        group: get("group").or_else(|| get("group_name")),
        plan_type: get("plan_type"),
        source_type: get("source_type"),
        status: get("status"),
        enabled: get("enabled").and_then(|v| match v.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        }),
        keyword: get("keyword"),
    }
}

async fn list_accounts(State(state): State<FullState>, headers: HeaderMap,
                       Query(q): Query<HashMap<String, String>>) -> Response {
    if let Err(r) = check_admin(&state, &headers) { return r; }
    let pool = match pool(&state) { Ok(p) => p, Err(r) => return r };
    let filter = filter_from(|k| q.get(k).cloned());
    let views = pool.list_filtered(&filter);
    Json(json!({"object": "list", "data": views})).into_response()
}

fn new_account_from(body: &Value) -> NewAccount {
    // Accept access_token, cookie, or a session JSON object/string.
    let mut token = str_field(body, &["access_token", "accessToken"]).map(str::to_string);
    if token.is_none() {
        if let Some(session) = body.get("session") {
            token = str_field(session, &["accessToken", "access_token"]).map(str::to_string);
        }
    }
    NewAccount {
        label: string_field(body, &["label", "name"]).unwrap_or_default(),
        group_name: string_field(body, &["group", "group_name"]).unwrap_or_default(),
        access_token: token,
        cookie: string_field(body, &["cookie"]),
        proxy: string_field(body, &["proxy"]),
        refresh_token: string_field(body, &["refresh_token", "refreshToken"]),
        id_token: string_field(body, &["id_token", "idToken"]),
        ext_account_id: string_field(body, &["ext_account_id", "account_id", "accountId"]),
        email: string_field(body, &["email"]),
        plan_type: string_field(body, &["plan_type", "planType"]),
        source_type: string_field(body, &["source_type", "sourceType"]),
        credential_kind: string_field(body, &["credential_kind", "credentialKind"]),
        extra_json: body.get("extra_json").and_then(|v| match v {
            Value::String(s) => Some(s.clone()),
            Value::Null => None,
            other => Some(other.to_string()),
        }),
    }
}

async fn add_account(State(state): State<FullState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_admin(&state, &headers) { return r; }
    let pool = match pool(&state) { Ok(p) => p, Err(r) => return r };
    match pool.add(new_account_from(&body)) {
        Ok(view) => (StatusCode::CREATED, Json(json!(view))).into_response(),
        Err(e) => err(StatusCode::BAD_REQUEST, format!("{e:#}")),
    }
}

/// Inject `source_type` into account objects that lack one, so an explicit
/// `format: cpa|sub2api` import is recorded with the right source even when
/// the payload itself carries no marker. Non-JSON input is left untouched
/// (the pool importer will reject it for those formats).
fn inject_source_type(raw: &str, source: &str) -> String {
    fn visit(v: &mut Value, source: &str) {
        match v {
            Value::Array(items) => items.iter_mut().for_each(|i| visit(i, source)),
            Value::Object(map) => {
                let is_envelope = ["accounts", "items", "results", "data"]
                    .iter().any(|k| matches!(map.get(*k), Some(Value::Array(_)) | Some(Value::Object(_))));
                if is_envelope {
                    for key in ["accounts", "items", "results", "data"] {
                        if let Some(inner) = map.get_mut(key) { visit(inner, source); }
                    }
                } else if !map.contains_key("source_type") {
                    map.insert("source_type".to_string(), Value::String(source.to_string()));
                }
            }
            _ => {}
        }
    }
    match serde_json::from_str::<Value>(raw) {
        Ok(mut v) => { visit(&mut v, source); v.to_string() }
        Err(_) => raw.to_string(),
    }
}

async fn import_accounts(State(state): State<FullState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_admin(&state, &headers) { return r; }
    let pool = match pool(&state) { Ok(p) => p, Err(r) => return r };
    let label = str_field(&body, &["label"]);
    let group = str_field(&body, &["group", "group_name"]);

    // Remote pull: {remote: {kind: cpa|sub2api, base_url, ...credentials}}.
    if let Some(remote) = body.get("remote").filter(|v| v.is_object()) {
        let raw = match fetch_remote_accounts(&state, remote).await {
            Ok(raw) => raw,
            Err(e) => return err(StatusCode::BAD_GATEWAY, format!("{e:#}")),
        };
        let group = group.or_else(|| str_field(remote, &["group", "group_name"]));
        return match pool.import(&raw, label, group) {
            Ok(outcome) => Json(json!({"added": outcome.added,
                "added_count": outcome.added.len(),
                "skipped_duplicates": outcome.skipped_duplicates,
                "source": "remote"})).into_response(),
            Err(e) => err(StatusCode::BAD_REQUEST, format!("remote import: {e:#}")),
        };
    }

    let format = str_field(&body, &["format"]).unwrap_or("auto").to_ascii_lowercase();
    if !matches!(format.as_str(), "auto" | "cpa" | "sub2api") {
        return err(StatusCode::BAD_REQUEST, "format must be cpa, sub2api or auto");
    }
    // {raw: "..."} | {format, raw|data} | legacy bare payload object.
    let raw = match body.get("raw").or_else(|| body.get("data")) {
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
        None => body.to_string(),
    };
    let raw = match format.as_str() {
        "cpa" => inject_source_type(&raw, "cpa"),
        "sub2api" => inject_source_type(&raw, "sub2api"),
        _ => raw,
    };
    match pool.import(&raw, label, group) {
        Ok(outcome) => Json(json!({"added": outcome.added,
            "added_count": outcome.added.len(),
            "skipped_duplicates": outcome.skipped_duplicates})).into_response(),
        Err(e) => err(StatusCode::BAD_REQUEST, format!("{e:#}")),
    }
}

async fn export_accounts(State(state): State<FullState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_admin(&state, &headers) { return r; }
    let pool = match pool(&state) { Ok(p) => p, Err(r) => return r };
    let format = str_field(&body, &["format"]).unwrap_or("masked").to_ascii_lowercase();
    if !matches!(format.as_str(), "json" | "txt" | "zip" | "masked") {
        return err(StatusCode::BAD_REQUEST, "format must be json, txt, zip or masked");
    }
    // Full-credential formats require an explicit confirmation; the masked
    // format carries no secrets and does not.
    if format != "masked" && body.get("confirm").and_then(Value::as_bool) != Some(true) {
        return err(StatusCode::BAD_REQUEST,
            "exporting credentials requires {\"confirm\": true}");
    }
    let ids = ids_field(&body, &["ids", "account_ids"]);
    let count = if ids.is_empty() {
        pool.list(None).map(|v| v.len()).unwrap_or(0)
    } else {
        ids.len()
    };
    let data = match pool.export_accounts(
        if ids.is_empty() { None } else { Some(ids.as_slice()) }, &format) {
        Ok(d) => d,
        Err(e) => return err(StatusCode::BAD_REQUEST, format!("{e:#}")),
    };
    let filename: String = data.filename.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')).collect();
    let filename = if filename.is_empty() { format!("accounts.{format}") } else { filename };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, data.content_type)
        .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{filename}\""))
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-export-count", count.to_string())
        .body(axum::body::Body::from(data.body))
        .unwrap_or_else(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "build export response"))
}

pub(crate) fn selection_preview_json(preview: &crate::accounts::SelectionPreview) -> Value {
    json!({
        "matching": preview.matching,
        "matching_count": preview.matching,
        "selected": preview.selected,
        "selected_count": preview.selected.len(),
        "excluded": preview.excluded,
        "excluded_ids": preview.excluded,
        "not_found": preview.not_found,
        "reasons": preview.reasons,
    })
}

pub(crate) fn selection_from_body(body: &Value) -> Selection {
    let sel = body.get("selection").filter(|v| v.is_object()).unwrap_or(body);
    let filter_obj = sel.get("filter").filter(|v| v.is_object());
    let filter = filter_from(|k| {
        filter_obj.and_then(|f| f.get(k)).or_else(|| sel.get(k))
            .and_then(|v| match v {
                Value::String(s) => Some(s.clone()),
                Value::Bool(b) => Some(b.to_string()),
                _ => None,
            })
    });
    Selection {
        mode: string_field(sel, &["mode"]).unwrap_or_else(|| "explicit".to_string()),
        ids: ids_field(sel, &["ids", "account_ids"]),
        excluded_ids: ids_field(sel, &["excluded_ids", "excluded_account_ids", "exclude"]),
        filter,
        capability: string_field(sel, &["capability"]),
    }
}

async fn selection_preview(State(state): State<FullState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_admin(&state, &headers) { return r; }
    let pool = match pool(&state) { Ok(p) => p, Err(r) => return r };
    let selection = selection_from_body(&body);
    if !matches!(selection.mode.as_str(), "explicit" | "filter" | "all") {
        return err(StatusCode::BAD_REQUEST, "mode must be explicit, filter or all");
    }
    let preview = pool.selection_preview(&selection);
    Json(selection_preview_json(&preview)).into_response()
}

async fn get_account(State(state): State<FullState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(r) = check_admin(&state, &headers) { return r; }
    let pool = match pool(&state) { Ok(p) => p, Err(r) => return r };
    match pool.get_view(&id) {
        Ok(Some(view)) => Json(json!(view)).into_response(),
        Ok(None) => err(StatusCode::NOT_FOUND, "account not found"),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")),
    }
}

fn account_update_from(body: &Value) -> AccountUpdate {
    AccountUpdate {
        label: string_field(body, &["label"]),
        group_name: string_field(body, &["group", "group_name"]),
        enabled: body.get("enabled").and_then(Value::as_bool),
        proxy: string_field(body, &["proxy"]),
        plan_type: string_field(body, &["plan_type", "planType"]),
        source_type: string_field(body, &["source_type", "sourceType"]),
        email: string_field(body, &["email"]),
    }
}

async fn patch_account(State(state): State<FullState>, headers: HeaderMap,
                       Path(id): Path<String>, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_admin(&state, &headers) { return r; }
    let pool = match pool(&state) { Ok(p) => p, Err(r) => return r };
    // Credential rotation when token/cookie/refresh_token supplied.
    let token = str_field(&body, &["access_token", "accessToken"]);
    let cookie = str_field(&body, &["cookie"]);
    if token.is_some() || cookie.is_some() {
        if let Err(e) = pool.update_credentials(&id, token, cookie) {
            return err(StatusCode::BAD_REQUEST, format!("{e:#}"));
        }
    }
    if let Some(rt) = str_field(&body, &["refresh_token", "refreshToken"]) {
        if let Err(e) = pool.update_refresh_token(&id, Some(rt)) {
            return err(StatusCode::BAD_REQUEST, format!("{e:#}"));
        }
    }
    match pool.update(&id, account_update_from(&body)) {
        Ok(Some(view)) => Json(json!(view)).into_response(),
        Ok(None) => err(StatusCode::NOT_FOUND, "account not found"),
        Err(e) => err(StatusCode::BAD_REQUEST, format!("{e:#}")),
    }
}

async fn delete_account(State(state): State<FullState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(r) = check_admin(&state, &headers) { return r; }
    let pool = match pool(&state) { Ok(p) => p, Err(r) => return r };
    match pool.delete(&id) {
        Ok(deleted) => Json(json!({"id": id, "deleted": deleted})).into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")),
    }
}

// --- Per-account refresh / quota sync (shared with the CLI + scheduler) ----

/// Build a protocol backend scoped to one pool account: only that account's
/// credentials/proxy are used, never the template credential or the Firefox
/// profile cookie (which may belong to a different account).
pub(crate) fn account_backend(
    template: &ProtocolConfig,
    account: &crate::accounts::Account,
) -> anyhow::Result<ProtocolBackend> {
    ProtocolBackend::new(template.for_account(account.access_token.clone(),
        account.cookie.clone(), account.proxy.clone()))
}

fn is_invalid_grant(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    m.contains("invalid_grant") || m.contains("invalid_refresh_token")
        || m.contains("refresh_token_invalidated") || m.contains("refresh_token_reused")
        || m.contains("session has ended")
}

/// Force-refresh one account's access token via its refresh_token, under the
/// DB refresh lease + CAS so concurrent refreshers cannot double-spend a
/// rotating refresh token. `invalid_grant`-class failures mark the refresh
/// token invalid; other failures just release the lease.
pub(crate) async fn refresh_account_token(
    pool: &AccountPool,
    template: &ProtocolConfig,
    id: &str,
) -> anyhow::Result<Value> {
    let account = pool.get(id)?.ok_or_else(|| anyhow::anyhow!("account not found"))?;
    let refresh_token = account.refresh_token.as_deref().map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("account has no refresh_token"))?
        .to_string();
    let owner = format!("refresh-{}", uuid::Uuid::new_v4().simple());
    let version = pool.acquire_refresh_lease(id, &owner, 120)?
        .ok_or_else(|| anyhow::anyhow!("refresh already in progress for this account"))?;
    let backend = match account_backend(template, &account) {
        Ok(b) => b,
        Err(e) => { pool.release_refresh_lease(id, &owner); return Err(e); }
    };
    match backend.refresh_oauth_token(&refresh_token).await {
        Ok(tokens) => {
            let applied = pool.complete_refresh(id, &owner, version,
                &tokens.access_token, tokens.refresh_token.as_deref(),
                tokens.id_token.as_deref(), tokens.expires_at)?;
            if !applied {
                anyhow::bail!("refresh result discarded: credentials changed concurrently");
            }
            // A successful refresh revives an auth_failed (but enabled)
            // account without touching its enabled switch.
            if account.enabled && account.status == crate::accounts::AccountStatus::AuthFailed {
                let _ = pool.update(id, AccountUpdate { enabled: Some(true), ..Default::default() });
            }
            Ok(json!({"id": id, "ok": true, "refreshed": true,
                      "token_expires_at": tokens.expires_at,
                      "account": pool.get_view(id)?}))
        }
        Err(e) => {
            let msg = format!("{e:#}");
            if is_invalid_grant(&msg) {
                let _ = pool.mark_refresh_invalid(id, &owner, version);
            } else {
                pool.release_refresh_lease(id, &owner);
            }
            Err(e)
        }
    }
}

/// Parse a `reset_after`-style value into an absolute Unix time. Accepts a
/// duration in seconds, an epoch, a numeric string, or an RFC3339-ish
/// timestamp (`2026-12-22T10:00:00Z` / with offset).
fn parse_reset_at(value: Option<&Value>, now: i64) -> Option<i64> {
    match value? {
        Value::Number(n) => {
            let v = n.as_i64().or_else(|| n.as_f64().map(|f| f as i64))?;
            if v <= 0 { None }
            else if v > 1_000_000_000 { Some(v) } // already an epoch
            else { Some(now + v) }                // seconds from now
        }
        Value::String(s) => {
            let s = s.trim();
            if let Ok(v) = s.parse::<i64>() {
                return parse_reset_at(Some(&json!(v)), now);
            }
            parse_rfc3339(s)
        }
        _ => None,
    }
}

fn parse_rfc3339(s: &str) -> Option<i64> {
    // Minimal YYYY-MM-DD[T ]HH:MM:SS[.frac][Z|±HH:MM] parser (no chrono dep).
    let bytes = s.as_bytes();
    if bytes.len() < 19 { return None; }
    let num = |a: usize, b: usize| s.get(a..b)?.parse::<i64>().ok();
    let (year, month, day) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (hour, min, sec) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day)
        || hour > 23 || min > 59 || sec > 60 { return None; }
    // Days since epoch (Howard Hinnant's civil-from-days inverse).
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let mut epoch = days * 86_400 + hour * 3600 + min * 60 + sec;
    let rest = &s[19..];
    let rest = rest.strip_prefix(|c: char| c == '.' )
        .map(|r| r.trim_start_matches(|c: char| c.is_ascii_digit()))
        .unwrap_or(rest);
    if let Some(off) = rest.strip_prefix('+').or_else(|| rest.strip_prefix('-')) {
        let sign = if rest.starts_with('+') { 1 } else { -1 };
        let mut parts = off.split(':');
        let oh: i64 = parts.next()?.parse().ok()?;
        let om: i64 = parts.next().unwrap_or("0").parse().ok()?;
        epoch -= sign * (oh * 3600 + om * 60);
    }
    Some(epoch)
}

/// Extract (quota_image, image_reset, quota_text, text_reset, plan, email)
/// from an `account_info()` payload. Image quota comes from the `image_gen`
/// limits feature; text quota from the most constrained remaining feature.
fn parse_account_info(info: &Value, now: i64)
    -> (Option<i64>, Option<i64>, Option<i64>, Option<i64>, Option<String>, Option<String>)
{
    let mut image = (None, None);
    let mut text_candidates: Vec<(i64, Option<i64>, bool)> = Vec::new();
    if let Some(limits) = info.get("conversation_init")
        .and_then(|v| v.get("limits_progress")).and_then(Value::as_array) {
        for item in limits {
            let feature = str_field(item, &["feature_name", "feature", "name", "type"])
                .unwrap_or_default().to_ascii_lowercase();
            let remaining = item.get("remaining")
                .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)));
            let reset = parse_reset_at(
                item.get("reset_after").or_else(|| item.get("reset_at"))
                    .or_else(|| item.get("restore_at")), now);
            let Some(remaining) = remaining else { continue };
            if matches!(feature.as_str(), "image_gen" | "image_generation" | "image" | "images") {
                image = (Some(remaining), reset);
            } else {
                let is_text = ["text", "chat", "message", "default", "gpt", "conversation"]
                    .iter().any(|k| feature.contains(k));
                text_candidates.push((remaining, reset, is_text));
            }
        }
    }
    // Prefer an explicitly text-like feature; otherwise the tightest limit.
    text_candidates.sort_by_key(|(remaining, _, is_text)| (!*is_text, *remaining));
    let text = text_candidates.first()
        .map(|(r, reset, _)| (Some(*r), *reset)).unwrap_or((None, None));

    let check = info.get("accounts_check");
    let default_account = check
        .and_then(|c| c.get("accounts")).and_then(|a| a.get("default"))
        .and_then(|d| d.get("account"));
    let plan = default_account.and_then(|a| str_field(a, &["plan_type", "planType"]))
        .or_else(|| check.and_then(|c| str_field(c, &["plan_type", "planType"])))
        .map(str::to_string);
    let email = info.get("me").and_then(|m| str_field(m, &["email"]))
        .map(str::to_string);
    (image.0, image.1, text.0, text.1, plan, email)
}

/// Sync one account: refresh the access token first when it is missing or
/// expires within 24h and a refresh_token is available, then probe
/// `account_info()` and persist image/text quota + plan. Existing quota
/// values are preserved when the probe returns no limits for them.
pub(crate) async fn sync_account(
    pool: &AccountPool,
    template: &ProtocolConfig,
    id: &str,
) -> anyhow::Result<Value> {
    let mut account = pool.get(id)?.ok_or_else(|| anyhow::anyhow!("account not found"))?;
    let mut refreshed = false;
    let mut refresh_error: Option<String> = None;
    let expires_at = account.token_expires_at
        .or_else(|| account.access_token.as_deref().and_then(crate::protocol::jwt_exp));
    let needs_refresh = account.refresh_token.as_deref().is_some_and(|s| !s.trim().is_empty())
        && account.refresh_invalid_at.is_none()
        && (account.access_token.as_deref().is_none_or(|s| s.trim().is_empty())
            || expires_at.is_some_and(|exp| exp - now() <= 86_400));
    if needs_refresh {
        match refresh_account_token(pool, template, id).await {
            Ok(_) => {
                refreshed = true;
                account = pool.get(id)?.ok_or_else(|| anyhow::anyhow!("account not found"))?;
            }
            Err(e) => {
                // Keep going with the current token if it is still usable;
                // otherwise the refresh failure is the sync failure.
                let usable = account.access_token.as_deref().is_some_and(|s| !s.trim().is_empty())
                    && expires_at.is_none_or(|exp| exp > now());
                if !usable {
                    let _ = pool.mark_failure(id, FailureKind::Auth);
                    return Err(e.context("refresh access token before sync"));
                }
                refresh_error = Some(format!("{e:#}"));
            }
        }
    }
    let backend = account_backend(template, &account)?;
    match backend.account_info().await {
        Ok(info) if info.as_object().is_some_and(|o| !o.is_empty()) => {
            let (quota_image, image_reset, quota_text, text_reset, plan, email) =
                parse_account_info(&info, now());
            let quota_image = quota_image.or(account.quota_image);
            let image_reset = image_reset.or(account.quota_reset_at);
            let quota_text = quota_text.or(account.quota_text);
            let text_reset = text_reset.or(account.quota_text_reset_at);
            let _ = pool.update_quota_full(id, quota_image, image_reset,
                quota_text, text_reset, plan.as_deref());
            if let Some(email) = &email {
                if account.email.as_deref() != Some(email.as_str()) {
                    let _ = pool.update(id, AccountUpdate {
                        email: Some(email.clone()), ..Default::default() });
                }
            }
            let _ = pool.mark_success(id);
            Ok(json!({"id": id, "ok": true, "refreshed": refreshed,
                      "refresh_error": refresh_error,
                      "quota_image": quota_image, "quota_reset_at": image_reset,
                      "quota_text": quota_text, "quota_text_reset_at": text_reset,
                      "plan_type": plan, "email": email, "info": info,
                      "account": pool.get_view(id)?}))
        }
        Ok(_) => {
            let _ = pool.mark_failure(id, FailureKind::Auth);
            anyhow::bail!("account info probe returned no data (credential rejected?)")
        }
        Err(e) => {
            let s = format!("{e:#}").to_lowercase();
            let kind = failure_kind_msg(&s);
            let _ = pool.mark_failure(id, kind);
            Err(e)
        }
    }
}

fn template_or_501(state: &FullState) -> Result<ProtocolConfig, Response> {
    state.protocol_template.clone()
        .ok_or_else(|| err(StatusCode::NOT_IMPLEMENTED, "protocol backend not configured"))
}

async fn refresh_token_account(State(state): State<FullState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(r) = check_admin(&state, &headers) { return r; }
    let pool = match pool(&state) { Ok(p) => p, Err(r) => return r };
    if state.mock {
        return Json(json!({"id": id, "ok": true, "mock": true})).into_response();
    }
    let template = match template_or_501(&state) { Ok(t) => t, Err(r) => return r };
    match refresh_account_token(&pool, &template, &id).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => {
            let msg = format!("{e:#}");
            let status = if msg.contains("account not found") { StatusCode::NOT_FOUND }
                else if msg.contains("already in progress") { StatusCode::CONFLICT }
                else if msg.contains("no refresh_token") { StatusCode::BAD_REQUEST }
                else { StatusCode::BAD_GATEWAY };
            err(status, msg)
        }
    }
}

async fn sync_one_account(State(state): State<FullState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(r) = check_admin(&state, &headers) { return r; }
    let pool = match pool(&state) { Ok(p) => p, Err(r) => return r };
    if state.mock {
        return Json(json!({"id": id, "ok": true, "mock": true})).into_response();
    }
    let template = match template_or_501(&state) { Ok(t) => t, Err(r) => return r };
    match sync_account(&pool, &template, &id).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => {
            let msg = format!("{e:#}");
            let status = if msg.contains("account not found") { StatusCode::NOT_FOUND }
                else { StatusCode::BAD_GATEWAY };
            err(status, msg)
        }
    }
}

async fn test_account(State(state): State<FullState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    // Test == sync (quota + plan refresh), kept under its historical route.
    sync_one_account(State(state), headers, Path(id)).await
}

async fn refresh_accounts(State(state): State<FullState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_admin(&state, &headers) { return r; }
    let pool = match pool(&state) { Ok(p) => p, Err(r) => return r };
    let views = match pool.list(None) { Ok(v) => v, Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")) };
    let mut results = Vec::new();
    for v in views.iter().filter(|v| v.enabled) {
        if state.mock {
            results.push(json!({"id": v.id, "ok": true, "mock": true}));
            continue;
        }
        let template = match template_or_501(&state) { Ok(t) => t, Err(r) => return r };
        match sync_account(&pool, &template, &v.id).await {
            Ok(_) => results.push(json!({"id": v.id, "ok": true})),
            Err(e) => results.push(json!({"id": v.id, "ok": false, "error": format!("{e:#}")})),
        }
    }
    Json(json!({"object": "list", "data": results})).into_response()
}

fn batch_ids(body: &Value) -> Vec<String> {
    ids_field(body, &["ids", "account_ids"])
}

async fn batch_delete_accounts(State(state): State<FullState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_admin(&state, &headers) { return r; }
    let pool = match pool(&state) { Ok(p) => p, Err(r) => return r };
    let mut deleted = 0usize;
    for id in batch_ids(&body) {
        if pool.delete(&id).unwrap_or(false) { deleted += 1; }
    }
    Json(json!({"deleted": deleted})).into_response()
}

async fn batch_update_accounts(State(state): State<FullState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_admin(&state, &headers) { return r; }
    let pool = match pool(&state) { Ok(p) => p, Err(r) => return r };
    let patch = account_update_from(&body);
    let mut updated = 0usize;
    for id in batch_ids(&body) {
        if matches!(pool.update(&id, patch.clone()), Ok(Some(_))) { updated += 1; }
    }
    Json(json!({"updated": updated})).into_response()
}

// --- Account groups ----------------------------------------------------------

fn group_json(g: &crate::accounts::Group) -> Value {
    json!({"id": g.id, "name": g.name, "note": g.note, "proxy": g.proxy,
           "enabled": g.enabled, "created_at": g.created_at, "accounts": g.accounts})
}

async fn list_account_groups(State(state): State<FullState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_admin(&state, &headers) { return r; }
    let pool = match pool(&state) { Ok(p) => p, Err(r) => return r };
    let groups = pool.list_groups_full();
    let data: Vec<Value> = groups.iter().map(group_json).collect();
    Json(json!({"object": "list", "data": data.clone(), "groups": data})).into_response()
}

async fn create_account_group(State(state): State<FullState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_admin(&state, &headers) { return r; }
    let pool = match pool(&state) { Ok(p) => p, Err(r) => return r };
    let Some(name) = str_field(&body, &["name"]).map(str::trim).filter(|s| !s.is_empty()) else {
        return err(StatusCode::BAD_REQUEST, "group name is required");
    };
    let note = str_field(&body, &["note", "notes"]);
    let proxy = str_field(&body, &["proxy"]);
    let group = pool.create_group(name, note, proxy);
    if group.id.is_empty() {
        return err(StatusCode::BAD_REQUEST, "could not create group");
    }
    // create_group has no enabled flag; honour an explicit false afterwards.
    let group = if body.get("enabled").and_then(Value::as_bool) == Some(false) {
        pool.update_group(&group.id, Some(&group.name),
                          group.note.as_deref(), group.proxy.as_deref(), Some(false))
            .unwrap_or(group)
    } else {
        group
    };
    (StatusCode::CREATED, Json(json!({"group": group_json(&group)}))).into_response()
}

async fn patch_account_group(State(state): State<FullState>, headers: HeaderMap,
                             Path(id): Path<String>, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_admin(&state, &headers) { return r; }
    let pool = match pool(&state) { Ok(p) => p, Err(r) => return r };
    let current = pool.list_groups_full().into_iter()
        .find(|g| g.id == id || g.name == id);
    let Some(current) = current else {
        return err(StatusCode::NOT_FOUND, "group not found");
    };
    let name = str_field(&body, &["name"]).unwrap_or(&current.name);
    let note = if body.get("note").is_some() || body.get("notes").is_some() {
        str_field(&body, &["note", "notes"])
    } else {
        current.note.as_deref()
    };
    let proxy = if body.get("proxy").is_some() {
        str_field(&body, &["proxy"])
    } else {
        current.proxy.as_deref()
    };
    let enabled = body.get("enabled").and_then(Value::as_bool);
    match pool.update_group(&current.id, Some(name), note, proxy, enabled) {
        Some(g) => Json(json!({"group": group_json(&g)})).into_response(),
        None => err(StatusCode::BAD_REQUEST, "could not update group (duplicate name?)"),
    }
}

async fn delete_account_group(State(state): State<FullState>, headers: HeaderMap,
                              Path(id): Path<String>, Query(q): Query<HashMap<String, String>>,
                              body: axum::body::Bytes) -> Response {
    if let Err(r) = check_admin(&state, &headers) { return r; }
    let pool = match pool(&state) { Ok(p) => p, Err(r) => return r };
    let body_json: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let move_to = str_field(&body_json, &["move_to", "moveTo"])
        .map(str::to_string)
        .or_else(|| q.get("move_to").cloned());
    // Resolve a move_to given as group id to the group name accounts carry.
    let move_to_name = move_to.as_ref().map(|target| {
        pool.list_groups_full().iter()
            .find(|g| &g.id == target || &g.name == target)
            .map(|g| g.name.clone())
            .unwrap_or_else(|| target.clone())
    });
    // delete_group keys on the group id; resolve a name to its id first.
    let group_id = pool.list_groups_full().iter()
        .find(|g| g.id == id || g.name == id)
        .map(|g| g.id.clone()).unwrap_or_else(|| id.clone());
    let deleted = pool.delete_group(&group_id, move_to_name.as_deref());
    Json(json!({"id": id, "deleted": deleted, "moved_to": move_to_name})).into_response()
}

/// POST /api/accounts/group {ids, group} — bulk-assign accounts to a group
/// (created on first use; empty group ungroups).
async fn assign_group(State(state): State<FullState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = check_admin(&state, &headers) { return r; }
    let pool = match pool(&state) { Ok(p) => p, Err(r) => return r };
    let ids = batch_ids(&body);
    if ids.is_empty() {
        return err(StatusCode::BAD_REQUEST, "ids is required");
    }
    let group = str_field(&body, &["group", "group_name", "group_id"]).unwrap_or_default().trim();
    // Accept a group id as well as a name.
    let group_name = if group.is_empty() {
        String::new()
    } else {
        match pool.list_groups_full().iter().find(|g| g.id == group || g.name == group) {
            Some(g) => g.name.clone(),
            None => {
                let created = pool.create_group(group, None, None);
                if created.id.is_empty() {
                    return err(StatusCode::BAD_REQUEST, "could not create group");
                }
                created.name
            }
        }
    };
    let mut updated = 0usize;
    let mut not_found = Vec::new();
    for id in &ids {
        match pool.update(id, AccountUpdate {
            group_name: Some(group_name.clone()), ..Default::default() }) {
            Ok(Some(_)) => updated += 1,
            _ => not_found.push(id.clone()),
        }
    }
    Json(json!({"updated": updated, "group": group_name, "not_found": not_found})).into_response()
}

async fn list_groups(State(state): State<FullState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_admin(&state, &headers) { return r; }
    let pool = match pool(&state) { Ok(p) => p, Err(r) => return r };
    match pool.groups() {
        Ok(groups) => Json(json!({"object": "list", "data": groups.iter()
            .map(|(name, count)| json!({"name": name, "accounts": count})).collect::<Vec<_>>()})).into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")),
    }
}

async fn list_plugins(State(state): State<FullState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_admin(&state, &headers) { return r; }
    Json(json!({"object": "list", "data": state.plugins.list()})).into_response()
}

async fn get_plugin(State(state): State<FullState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(r) = check_admin(&state, &headers) { return r; }
    match state.plugins.get(&id) {
        Some(info) => Json(json!(info)).into_response(),
        None => err(StatusCode::NOT_FOUND, format!("plugin not found: {id}")),
    }
}

async fn reload_plugins(State(state): State<FullState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_admin(&state, &headers) { return r; }
    match state.plugins.reload() {
        Ok(ids) => Json(json!({
            "reloaded": ids.len(),
            "ids": ids,
            "plugins": state.plugins.list(),
        })).into_response(),
        Err(e) => err(StatusCode::BAD_REQUEST, format!("plugin reload failed: {e}")),
    }
}

async fn enable_plugin(State(state): State<FullState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(r) = check_admin(&state, &headers) { return r; }
    match state.plugins.set_enabled_persisted(&id, true) {
        Ok(()) => Json(json!({"id": id, "enabled": true})).into_response(),
        Err(e) => {
            let status = if state.plugins.get(&id).is_none() {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::BAD_REQUEST
            };
            err(status, format!("{e}"))
        }
    }
}

async fn disable_plugin(State(state): State<FullState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(r) = check_admin(&state, &headers) { return r; }
    match state.plugins.set_enabled_persisted(&id, false) {
        Ok(()) => Json(json!({"id": id, "enabled": false})).into_response(),
        Err(e) => {
            let status = if state.plugins.get(&id).is_none() {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::BAD_REQUEST
            };
            err(status, format!("{e}"))
        }
    }
}

async fn reload_plugin(State(state): State<FullState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(r) = check_admin(&state, &headers) { return r; }
    if state.plugins.get(&id).is_none() {
        return err(StatusCode::NOT_FOUND, format!("plugin not found: {id}"));
    }
    match state.plugins.reload_plugin(&id) {
        Ok(info) => Json(json!(info)).into_response(),
        Err(e) => err(StatusCode::BAD_REQUEST, format!("plugin reload failed: {e}")),
    }
}

// --- Remote CPA / Sub2API pull ------------------------------------------------
//
// Server-side fetch for `POST /api/accounts/import {remote: {...}}`.
// Credentials from the request are used only as request headers/body and are
// never logged or echoed; error messages carry the stage + HTTP status only
// (upstream bodies may echo secrets). The client honours the configured
// global proxy (protocol template) unless `remote.proxy` overrides it
// (empty string = direct), with a 30s timeout and capped response sizes.

const REMOTE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const REMOTE_MAX_BYTES: usize = 16 * 1024 * 1024;
const REMOTE_MAX_ACCOUNTS: usize = 1000;

fn remote_base_url(remote: &Value) -> anyhow::Result<String> {
    let base = str_field(remote, &["base_url", "baseUrl", "url"])
        .map(str::trim).filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("remote.base_url is required"))?;
    let base = base.trim_end_matches('/');
    let rest = base.strip_prefix("https://").or_else(|| base.strip_prefix("http://"))
        .ok_or_else(|| anyhow::anyhow!("remote.base_url must start with http:// or https://"))?;
    if rest.is_empty() || rest.contains('@') || rest.contains(char::is_whitespace) {
        anyhow::bail!("remote.base_url is invalid (no userinfo allowed)");
    }
    Ok(base.to_string())
}

fn remote_client(state: &FullState, remote: &Value) -> anyhow::Result<wreq::Client> {
    let proxy = match remote.get("proxy") {
        Some(Value::String(s)) if s.trim().is_empty() => None,
        Some(Value::String(s)) => Some(s.trim().to_string()),
        _ => state.protocol_template.as_ref().and_then(|t| t.proxy.clone()),
    };
    let mut builder = wreq::Client::builder()
        .redirect(wreq::redirect::Policy::limited(5))
        .connect_timeout(std::time::Duration::from_secs(10))
        .timeout(REMOTE_TIMEOUT)
        .gzip(true)
        .brotli(true);
    match proxy.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
        Some(proxy_url) => {
            if !["http://", "https://", "socks5://", "socks5h://"].iter().any(|p| proxy_url.starts_with(p)) {
                anyhow::bail!("invalid proxy URL scheme (expected http/https/socks5/socks5h)");
            }
            let proxy = wreq::Proxy::all(proxy_url)
                .map_err(|e| anyhow::anyhow!("invalid proxy URL: {e}"))?;
            builder = builder.proxy(proxy);
        }
        None => builder = builder.no_proxy(),
    }
    builder.build().map_err(|e| anyhow::anyhow!("build remote HTTP client: {e}"))
}

async fn remote_read_json(resp: wreq::Response, stage: &str) -> anyhow::Result<Value> {
    use futures_util::StreamExt;
    let status = resp.status();
    let mut stream = resp.bytes_stream();
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| anyhow::anyhow!("{stage}: reading response failed"))?;
        if buf.len() + chunk.len() > REMOTE_MAX_BYTES {
            anyhow::bail!("{stage}: response too large (> {REMOTE_MAX_BYTES} bytes)");
        }
        buf.extend_from_slice(&chunk);
    }
    if !status.is_success() {
        anyhow::bail!("{stage}: upstream returned HTTP {}", status.as_u16());
    }
    serde_json::from_slice(&buf)
        .map_err(|_| anyhow::anyhow!("{stage}: upstream response is not JSON"))
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Fetch account payloads from a remote CPA or Sub2API server and return them
/// as a JSON string ready for `AccountPool::import`.
async fn fetch_remote_accounts(state: &FullState, remote: &Value) -> anyhow::Result<String> {
    let kind = str_field(remote, &["kind", "type"]).unwrap_or_default().to_ascii_lowercase();
    let base = remote_base_url(remote)?;
    let client = remote_client(state, remote)?;
    match kind.as_str() {
        "cpa" => fetch_remote_cpa(&client, &base, remote).await,
        "sub2api" => fetch_remote_sub2api(&client, &base, remote).await,
        _ => anyhow::bail!("remote.kind must be cpa or sub2api"),
    }
}

async fn fetch_remote_cpa(client: &wreq::Client, base: &str, remote: &Value) -> anyhow::Result<String> {
    let secret = str_field(remote, &["secret_key", "secretKey", "api_key"])
        .map(str::trim).filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("remote.secret_key is required for cpa"))?;
    let auth = format!("Bearer {secret}");
    let list = remote_read_json(
        client.get(format!("{base}/v0/management/auth-files"))
            .header("authorization", &auth).header("accept", "application/json")
            .send().await.map_err(|_| anyhow::anyhow!("cpa list auth-files: request failed"))?,
        "cpa list auth-files").await?;
    let wanted: Vec<String> = ids_field(remote, &["names", "files"]);
    let mut names: Vec<String> = Vec::new();
    if let Some(files) = list.get("files").and_then(Value::as_array) {
        for f in files {
            if let Some(name) = f.as_str().or_else(|| str_field(f, &["name"])) {
                if wanted.is_empty() || wanted.iter().any(|w| w == name) {
                    names.push(name.to_string());
                }
            }
        }
    }
    if names.is_empty() {
        anyhow::bail!("cpa: no auth files found on remote server");
    }
    if names.len() > REMOTE_MAX_ACCOUNTS {
        anyhow::bail!("cpa: too many auth files ({}, cap {REMOTE_MAX_ACCOUNTS})", names.len());
    }
    // Download with bounded concurrency (8 at a time).
    let mut accounts: Vec<Value> = Vec::new();
    let mut failures = 0usize;
    for chunk in names.chunks(8) {
        let mut set = tokio::task::JoinSet::new();
        for name in chunk {
            let client = client.clone();
            let url = format!("{base}/v0/management/auth-files/download?name={}",
                              percent_encode(name));
            let auth = auth.clone();
            set.spawn(async move {
                let resp = client.get(url)
                    .header("authorization", auth).header("accept", "application/json")
                    .send().await
                    .map_err(|_| anyhow::anyhow!("cpa download auth file: request failed"))?;
                remote_read_json(resp, "cpa download auth file").await
            });
        }
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok(Ok(mut account)) => {
                    if let Some(map) = account.as_object_mut() {
                        map.entry("source_type".to_string())
                            .or_insert_with(|| json!("remote_cpa"));
                    }
                    accounts.push(account);
                }
                _ => failures += 1,
            }
        }
    }
    if accounts.is_empty() {
        anyhow::bail!("cpa: all {} auth file downloads failed", names.len());
    }
    if failures > 0 {
        tracing::warn!("cpa remote import: {failures} auth file(s) failed to download");
    }
    Ok(Value::Array(accounts).to_string())
}

fn sub2api_items(payload: &Value) -> Vec<Value> {
    // Tolerate the loose envelope shapes Sub2API versions have used.
    let data = payload.get("data").unwrap_or(payload);
    for candidate in [Some(data), payload.get("data").and_then(|d| d.get("items")),
                      data.get("items"), data.get("accounts"), data.get("list"),
                      data.get("records"), data.get("rows")] {
        if let Some(arr) = candidate.and_then(Value::as_array) {
            return arr.clone();
        }
    }
    if let Some(arr) = payload.as_array() {
        return arr.clone();
    }
    Vec::new()
}

async fn fetch_remote_sub2api(client: &wreq::Client, base: &str, remote: &Value) -> anyhow::Result<String> {
    // Auth: x-api-key when given, else email+password login for a JWT.
    let mut auth_headers: Vec<(&str, String)> = Vec::new();
    if let Some(api_key) = str_field(remote, &["api_key", "apiKey"])
        .map(str::trim).filter(|s| !s.is_empty()) {
        auth_headers.push(("x-api-key", api_key.to_string()));
    } else {
        let email = str_field(remote, &["email"]).map(str::trim).filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("remote.api_key or remote.email+password is required for sub2api"))?;
        let password = str_field(remote, &["password"]).filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("remote.password is required for sub2api login"))?;
        let login = remote_read_json(
            client.post(format!("{base}/api/v1/auth/login"))
                .header("accept", "application/json")
                .json(&json!({"email": email, "password": password}))
                .send().await.map_err(|_| anyhow::anyhow!("sub2api login: request failed"))?,
            "sub2api login").await?;
        let token = login.get("data").and_then(|d| str_field(d, &["access_token", "token"]))
            .or_else(|| str_field(&login, &["access_token", "token"]))
            .ok_or_else(|| anyhow::anyhow!("sub2api login: no access_token in response"))?;
        auth_headers.push(("authorization", format!("Bearer {token}")));
    }
    let get_json = |url: String| {
        let client = client.clone();
        let headers = auth_headers.clone();
        async move {
            let mut req = client.get(url).header("accept", "application/json");
            for (name, value) in &headers {
                req = req.header(*name, value);
            }
            let resp = req.send().await
                .map_err(|_| anyhow::anyhow!("sub2api request failed"))?;
            remote_read_json(resp, "sub2api request").await
        }
    };

    // List OpenAI OAuth accounts (paginated, deduped by id).
    let mut ids: Vec<String> = Vec::new();
    for page in 1..=50u32 {
        let url = format!("{base}/api/v1/admin/accounts?platform=openai&type=oauth\
                           &account_type=oauth&page={page}&page_size=200");
        let payload = get_json(url).await
            .map_err(|e| anyhow::anyhow!("sub2api list accounts: {e:#}"))?;
        let items = sub2api_items(&payload);
        if items.is_empty() { break; }
        for item in &items {
            let id = match item.get("id") {
                Some(Value::String(s)) => Some(s.clone()),
                Some(Value::Number(n)) => Some(n.to_string()),
                _ => str_field(item, &["account_id", "accountId"]).map(str::to_string),
            };
            if let Some(id) = id {
                if !ids.contains(&id) { ids.push(id); }
            }
        }
        if items.len() < 200 { break; }
    }
    if ids.is_empty() {
        anyhow::bail!("sub2api: no openai oauth accounts found on remote server");
    }
    if ids.len() > REMOTE_MAX_ACCOUNTS {
        anyhow::bail!("sub2api: too many accounts ({}, cap {REMOTE_MAX_ACCOUNTS})", ids.len());
    }

    // Bulk-export credentials in chunks; fall back to per-account export,
    // then to the single-account endpoint, for anything the bulk call missed.
    let mut accounts: Vec<Value> = Vec::new();
    for chunk in ids.chunks(50) {
        let joined = chunk.iter().map(|id| percent_encode(id)).collect::<Vec<_>>().join(",");
        let bulk = get_json(format!(
            "{base}/api/v1/admin/accounts/data?ids={joined}&include_proxies=false")).await;
        let mut got: Vec<Value> = bulk.as_ref().map(|p| sub2api_items(p)).unwrap_or_default();
        if got.len() < chunk.len() {
            for id in chunk {
                let single = get_json(format!(
                    "{base}/api/v1/admin/accounts/data?ids={}&include_proxies=false",
                    percent_encode(id))).await;
                let mut items = single.as_ref().map(|p| sub2api_items(p)).unwrap_or_default();
                if items.is_empty() {
                    if let Ok(detail) = get_json(format!(
                        "{base}/api/v1/admin/accounts/{}", percent_encode(id))).await {
                        let account = detail.get("data")
                            .and_then(|d| d.get("account").or_else(|| d.get("item"))
                                .or_else(|| d.get("record")).or(Some(d)))
                            .cloned().unwrap_or(detail);
                        items.push(account);
                    }
                }
                got.extend(items);
            }
        }
        accounts.extend(got);
    }
    if accounts.is_empty() {
        anyhow::bail!("sub2api: could not fetch credentials for any account");
    }
    for account in &mut accounts {
        if let Some(map) = account.as_object_mut() {
            map.entry("source_type".to_string()).or_insert_with(|| json!("sub2api"));
        }
    }
    Ok(json!({"accounts": accounts}).to_string())
}

// --- Admin console -----------------------------------------------------------
//
// Lightweight single page, inline JS/CSS, no external resources. The page
// shell itself carries no data; every API call needs the key the operator
// types in (kept in sessionStorage only, never echoed back by the server).

async fn admin_console() -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header("content-security-policy",
            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; \
             connect-src 'self'; img-src 'self' data:; base-uri 'none'; \
             form-action 'none'; frame-ancestors 'none'")
        .header("x-content-type-options", "nosniff")
        .header("referrer-policy", "no-referrer")
        .body(axum::body::Body::from(ADMIN_HTML))
        .unwrap_or_else(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "build admin page"))
}

const ADMIN_HTML: &str = r##"<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>chat2api-rs 账号控制台</title>
<style>
body{font-family:system-ui,sans-serif;margin:16px;background:#111;color:#eee}
h1{font-size:18px} h2{font-size:15px;margin-top:24px}
input,select,textarea,button{background:#222;color:#eee;border:1px solid #444;border-radius:4px;padding:5px 8px;margin:2px}
button{cursor:pointer} button:hover{background:#333}
table{border-collapse:collapse;width:100%;font-size:13px}
td,th{border:1px solid #333;padding:4px 6px;text-align:left;word-break:break-all}
textarea{width:98%;height:90px}
#msg{white-space:pre-wrap;color:#9c9;font-size:13px;margin:8px 0}
.err{color:#f99!important}
.row{display:flex;flex-wrap:wrap;align-items:center;gap:4px}
</style></head><body>
<h1>chat2api-rs 账号控制台</h1>
<div class="row">
  <input id="key" type="password" placeholder="admin key / api key" size="36">
  <button id="login">登录</button><button id="logout">退出</button>
  <span id="authState"></span>
</div>
<div id="msg"></div>

<h2>账号</h2>
<div class="row">
  <input id="fKeyword" placeholder="关键词">
  <input id="fGroup" placeholder="分组">
  <select id="fPlan"><option value="">套餐不限</option><option>free</option><option>plus</option>
  <option>pro</option><option>prolite</option><option>team</option><option>enterprise</option></select>
  <select id="fSource"><option value="">来源不限</option><option>web</option><option>codex</option></select>
  <select id="fStatus"><option value="">状态不限</option><option>active</option>
  <option>cooling</option><option>auth_failed</option></select>
  <select id="fEnabled"><option value="">启停不限</option><option value="true">启用</option>
  <option value="false">禁用</option></select>
  <button id="reload">刷新列表</button>
  <button id="preview">选择预览</button>
</div>
<div class="row">
  <span>选中批量：</span>
  <input id="batchGroup" placeholder="目标分组(空=未分组)">
  <button id="batchAssign">绑组</button>
  <button id="batchEnable">启用</button><button id="batchDisable">禁用</button>
  <button id="batchDelete">删除</button>
</div>
<table><thead><tr><th></th><th>标签/邮箱</th><th>分组</th><th>套餐/来源</th><th>状态</th>
<th>图片额度</th><th>文本额度</th><th>凭据</th><th>操作</th></tr></thead>
<tbody id="accounts"></tbody></table>

<h2>导入</h2>
<div class="row">
  <select id="impFormat"><option value="auto">auto</option><option value="cpa">CPA</option>
  <option value="sub2api">Sub2API</option></select>
  <input id="impGroup" placeholder="目标分组(可选)">
  <button id="doImport">导入下方内容</button>
</div>
<textarea id="impRaw" placeholder="粘贴 token / cookie / session JSON / CPA JSON / Sub2API JSON"></textarea>
<div class="row">
  <select id="remoteKind"><option value="cpa">远程 CPA</option><option value="sub2api">远程 Sub2API</option></select>
  <input id="remoteBase" placeholder="base_url" size="30">
  <input id="remoteSecret" type="password" placeholder="secret_key / api_key" size="24">
  <input id="remoteEmail" placeholder="Sub2API 邮箱(可选)" size="22">
  <input id="remotePassword" type="password" placeholder="Sub2API 密码(可选)" size="20">
  <button id="doRemote">远程拉取导入</button>
</div>

<h2>导出</h2>
<div class="row">
  <span>导出选中(未选=全部)：</span>
  <button data-export="masked">脱敏 JSON</button>
  <button data-export="json">完整 JSON</button>
  <button data-export="txt">Access Token TXT</button>
  <button data-export="zip">CPA ZIP</button>
</div>

<h2>分组</h2>
<div class="row">
  <input id="gName" placeholder="组名"><input id="gNote" placeholder="备注">
  <input id="gProxy" placeholder="组代理(可选)" size="28">
  <button id="gCreate">建组</button><button id="gReload">刷新分组</button>
</div>
<table><thead><tr><th>组名</th><th>账号数</th><th>启用</th><th>备注</th><th>操作</th></tr></thead>
<tbody id="groups"></tbody></table>

<script>
"use strict";
const $ = id => document.getElementById(id);
const msg = (t, isErr) => { const m = $("msg"); m.textContent = t; m.className = isErr ? "err" : ""; };
const key = () => sessionStorage.getItem("chat2api_admin_key") || "";
async function api(path, opts) {
  opts = opts || {};
  const headers = Object.assign({"Content-Type": "application/json"}, opts.headers || {});
  if (key()) headers["Authorization"] = "Bearer " + key();
  const resp = await fetch(path, Object.assign({}, opts, {headers}));
  if (!resp.ok) {
    let detail = resp.status;
    try { const j = await resp.json(); detail = (j.error && j.error.message) || detail; } catch (e) {}
    throw new Error(detail);
  }
  return resp;
}
const apiJson = async (path, opts) => (await api(path, opts)).json();
const post = (path, body) => apiJson(path, {method: "POST", body: JSON.stringify(body || {})});
function td(text) { const c = document.createElement("td"); c.textContent = text == null ? "" : String(text); return c; }
function btn(label, fn) { const b = document.createElement("button"); b.textContent = label;
  b.onclick = () => fn().catch(e => msg(String(e.message || e), true)); return b; }
const selectedIds = () => Array.from(document.querySelectorAll(".sel:checked")).map(c => c.value);
const fmtTime = ts => ts ? new Date(ts * 1000).toLocaleString() : "-";

async function loadAccounts() {
  const q = new URLSearchParams();
  const put = (k, v) => { if (v) q.set(k, v); };
  put("keyword", $("fKeyword").value.trim()); put("group", $("fGroup").value.trim());
  put("plan_type", $("fPlan").value); put("source_type", $("fSource").value);
  put("status", $("fStatus").value); put("enabled", $("fEnabled").value);
  const data = await apiJson("/api/accounts?" + q.toString());
  const tbody = $("accounts"); tbody.textContent = "";
  for (const a of data.data || []) {
    const tr = document.createElement("tr");
    const check = document.createElement("input");
    check.type = "checkbox"; check.className = "sel"; check.value = a.id;
    const c0 = document.createElement("td"); c0.appendChild(check); tr.appendChild(c0);
    tr.appendChild(td((a.label || "") + (a.email ? "\n" + a.email : "") + "\n" + a.id));
    tr.appendChild(td(a.group_name || "(未分组)"));
    tr.appendChild(td((a.plan_type || "?") + " / " + (a.source_type || "?")));
    tr.appendChild(td((a.enabled ? "" : "禁用 ") + a.status));
    tr.appendChild(td((a.quota_image == null ? "?" : a.quota_image) + " @" + fmtTime(a.quota_reset_at)));
    tr.appendChild(td((a.quota_text == null ? "?" : a.quota_text) + " @" + fmtTime(a.quota_text_reset_at)));
    tr.appendChild(td([a.has_access_token ? "AT" : "", a.has_refresh_token ? "RT" : "",
      a.has_cookie ? "cookie" : ""].filter(Boolean).join("+") || "无"));
    const ops = document.createElement("td");
    ops.appendChild(btn(a.enabled ? "禁用" : "启用", async () => {
      await apiJson("/api/accounts/" + a.id, {method: "PATCH",
        body: JSON.stringify({enabled: !a.enabled})}); await loadAccounts(); }));
    ops.appendChild(btn("同步额度", async () => {
      const r = await post("/api/accounts/" + a.id + "/sync");
      msg("同步完成 图片=" + r.quota_image + " 文本=" + r.quota_text + " 套餐=" + (r.plan_type || "?"));
      await loadAccounts(); }));
    ops.appendChild(btn("刷新AT", async () => {
      await post("/api/accounts/" + a.id + "/refresh-token");
      msg("AT 已刷新"); await loadAccounts(); }));
    ops.appendChild(btn("删除", async () => {
      if (!confirm("删除账号 " + (a.label || a.email || a.id) + "？")) return;
      await apiJson("/api/accounts/" + a.id, {method: "DELETE"}); await loadAccounts(); }));
    tr.appendChild(ops);
    tbody.appendChild(tr);
  }
  msg("账号 " + (data.data || []).length + " 个");
}
async function loadGroups() {
  const data = await apiJson("/api/account-groups");
  const tbody = $("groups"); tbody.textContent = "";
  for (const g of data.data || []) {
    const tr = document.createElement("tr");
    tr.appendChild(td(g.name)); tr.appendChild(td(g.accounts));
    tr.appendChild(td(g.enabled ? "是" : "否")); tr.appendChild(td(g.note || ""));
    const ops = document.createElement("td");
    ops.appendChild(btn(g.enabled ? "停用" : "启用", async () => {
      await apiJson("/api/account-groups/" + g.id, {method: "PATCH",
        body: JSON.stringify({enabled: !g.enabled})}); await loadGroups(); }));
    ops.appendChild(btn("删除", async () => {
      const move = prompt("删除组 " + g.name + "，组内账号移到哪组？(留空=未分组)", "");
      if (move === null) return;
      await apiJson("/api/account-groups/" + g.id, {method: "DELETE",
        body: JSON.stringify(move ? {move_to: move} : {})});
      await loadGroups(); await loadAccounts(); }));
    tr.appendChild(ops); tbody.appendChild(tr);
  }
}
async function refreshAll() { await loadAccounts(); await loadGroups(); }

$("login").onclick = () => {
  sessionStorage.setItem("chat2api_admin_key", $("key").value);
  $("key").value = "";
  $("authState").textContent = "已保存 key(sessionStorage)";
  refreshAll().catch(e => msg(String(e.message || e), true));
};
$("logout").onclick = () => { sessionStorage.removeItem("chat2api_admin_key");
  $("authState").textContent = "已退出"; };
$("reload").onclick = () => loadAccounts().catch(e => msg(String(e.message || e), true));
$("preview").onclick = async () => {
  try {
    const ids = selectedIds();
    const body = ids.length ? {mode: "explicit", ids} : {mode: "filter", filter: {
      keyword: $("fKeyword").value.trim() || undefined,
      group: $("fGroup").value.trim() || undefined,
      plan_type: $("fPlan").value || undefined,
      source_type: $("fSource").value || undefined,
      status: $("fStatus").value || undefined}};
    const r = await post("/api/accounts/selection-preview", body);
    msg("预览: 匹配 " + r.matching + " 选中 " + r.selected_count +
        (r.not_found && r.not_found.length ? " 不存在 " + r.not_found.join(",") : ""));
  } catch (e) { msg(String(e.message || e), true); }
};
$("batchAssign").onclick = async () => {
  try { const r = await post("/api/accounts/group",
      {ids: selectedIds(), group: $("batchGroup").value.trim()});
    msg("已绑组 " + r.updated + " 个"); await refreshAll();
  } catch (e) { msg(String(e.message || e), true); }
};
const batchEnabled = enabled => async () => {
  try { const r = await post("/api/accounts/batch-update", {ids: selectedIds(), enabled});
    msg("已更新 " + r.updated + " 个"); await loadAccounts();
  } catch (e) { msg(String(e.message || e), true); }
};
$("batchEnable").onclick = batchEnabled(true);
$("batchDisable").onclick = batchEnabled(false);
$("batchDelete").onclick = async () => {
  const ids = selectedIds();
  if (!ids.length || !confirm("删除选中的 " + ids.length + " 个账号？")) return;
  try { const r = await post("/api/accounts/batch-delete", {ids});
    msg("已删除 " + r.deleted + " 个"); await refreshAll();
  } catch (e) { msg(String(e.message || e), true); }
};
$("doImport").onclick = async () => {
  try { const r = await post("/api/accounts/import", {format: $("impFormat").value,
      raw: $("impRaw").value, group: $("impGroup").value.trim() || undefined});
    $("impRaw").value = "";
    msg("导入新增 " + r.added_count + " 重复跳过 " + r.skipped_duplicates);
    await refreshAll();
  } catch (e) { msg(String(e.message || e), true); }
};
$("doRemote").onclick = async () => {
  const kind = $("remoteKind").value;
  const remote = {kind, base_url: $("remoteBase").value.trim()};
  if (kind === "cpa") remote.secret_key = $("remoteSecret").value;
  else {
    if ($("remoteSecret").value) remote.api_key = $("remoteSecret").value;
    if ($("remoteEmail").value.trim()) {
      remote.email = $("remoteEmail").value.trim();
      remote.password = $("remotePassword").value;
    }
  }
  try { const r = await post("/api/accounts/import",
      {remote, group: $("impGroup").value.trim() || undefined});
    $("remoteSecret").value = ""; $("remotePassword").value = "";
    msg("远程导入新增 " + r.added_count + " 重复跳过 " + r.skipped_duplicates);
    await refreshAll();
  } catch (e) { msg(String(e.message || e), true); }
};
document.querySelectorAll("[data-export]").forEach(b => {
  b.onclick = async () => {
    const format = b.getAttribute("data-export");
    const ids = selectedIds();
    if (format !== "masked" &&
        !confirm("导出含完整凭据(" + format + ")，确认继续？")) return;
    try {
      const resp = await api("/api/accounts/export", {method: "POST",
        body: JSON.stringify({format, ids: ids.length ? ids : undefined, confirm: true})});
      const blob = await resp.blob();
      const cd = resp.headers.get("content-disposition") || "";
      const m = cd.match(/filename="([^"]+)"/);
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = m ? m[1] : "accounts." + format;
      a.click(); URL.revokeObjectURL(a.href);
      msg("导出完成 " + (resp.headers.get("x-export-count") || "?") + " 个");
    } catch (e) { msg(String(e.message || e), true); }
  };
});
$("gCreate").onclick = async () => {
  try { await post("/api/account-groups", {name: $("gName").value.trim(),
      note: $("gNote").value.trim() || undefined,
      proxy: $("gProxy").value.trim() || undefined});
    msg("分组已建"); await loadGroups();
  } catch (e) { msg(String(e.message || e), true); }
};
$("gReload").onclick = () => loadGroups().catch(e => msg(String(e.message || e), true));
if (key()) { $("authState").textContent = "已保存 key(sessionStorage)";
  refreshAll().catch(e => msg(String(e.message || e), true)); }
</script>
</body></html>
"##;

#[cfg(test)]
mod p0_tests {
    use super::*;
    use crate::protocol::default_user_agent;

    struct Dummy;
    impl ChatBackend for Dummy {
        fn chat<'a>(&'a self, _p: String, _m: String, _w: bool, _t: Option<String>, _h: bool,
                    _c: Option<crate::capability::Capability>,
                    _g: Option<String>, _tx: mpsc::Sender<String>)
            -> futures_util::future::BoxFuture<'a, anyhow::Result<String>> {
            Box::pin(async { Ok("ok".into()) })
        }
    }

    fn state(api_key: Option<&str>, admin_key: Option<&str>) -> FullState {
        FullState {
            chat: Arc::new(Dummy),
            api_key: api_key.map(str::to_string),
            admin_key: admin_key.map(str::to_string),
            mock: false,
            protocol_template: Some(ProtocolConfig {
                base_url: "https://chatgpt.com".into(),
                profile_dir: PathBuf::from("/nonexistent"),
                access_token: Some("template-token".into()),
                cookie: Some("template-cookie".into()),
                allow_profile_cookie: true,
                user_agent: default_user_agent(),
                timeout: std::time::Duration::from_secs(5),
                proxy: None,
                emulation: "chrome147".into(),
            }),
            pool: None,
            data_dir: PathBuf::from("/tmp"),
            tasks: Arc::new(Mutex::new(HashMap::new())),
            plugins: Arc::new(plugins::PluginManager::new()),
        }
    }

    fn headers(auth: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(v) = auth {
            h.insert(header::AUTHORIZATION, v.parse().unwrap());
        }
        h
    }

    #[test]
    fn admin_api_never_anonymous() {
        // No key configured at all: refuse (unless env provides one).
        if std::env::var("CHAT2API_ADMIN_KEY").is_err() {
            assert!(check_admin(&state(None, None), &headers(None)).is_err());
            assert!(check_admin(&state(None, None), &headers(Some("Bearer x"))).is_err());
        }
        // api_key alone works; wrong/missing/scheme-less rejected.
        assert!(check_admin(&state(Some("k1"), None), &headers(Some("Bearer k1"))).is_ok());
        assert!(check_admin(&state(Some("k1"), None), &headers(Some("Bearer nope"))).is_err());
        assert!(check_admin(&state(Some("k1"), None), &headers(Some("k1"))).is_err());
        assert!(check_admin(&state(Some("k1"), None), &headers(None)).is_err());
        // admin key works, api_key also accepted.
        assert!(check_admin(&state(Some("k1"), Some("adm")), &headers(Some("Bearer adm"))).is_ok());
        assert!(check_admin(&state(Some("k1"), Some("adm")), &headers(Some("Bearer k1"))).is_ok());
    }

    #[test]
    fn forbidden_403_cools_down_not_auth_failed() {
        assert_eq!(failure_kind_msg("challengeblocked: http 403"), FailureKind::Other);
        assert_eq!(failure_kind_msg("403 forbidden"), FailureKind::Other);
        assert_eq!(failure_kind_msg("unauthorized 401"), FailureKind::Auth);
        assert_eq!(failure_kind_msg("429 rate limit"), FailureKind::RateLimit);
    }

    #[test]
    fn web_search_signals() {
        assert!(body_web_search(&json!({"web_search": true})));
        assert!(body_web_search(&json!({"tools": [{"type": "web_search_20250305"}]})));
        assert!(body_web_search(&json!({"model": "gpt-4o-search-preview"})));
        assert!(!body_web_search(&json!({"model": "gpt-5-5"})));
    }

    #[tokio::test]
    async fn chat_text_conflict_is_400() {
        let resp = state(None, None)
            .chat_text("hi".into(), "gpt-5-5".into(), true, Some("extended".into()), true)
            .await.unwrap_err();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn pool_runtime_import_and_no_template_fallback() {
        let dir = std::env::temp_dir().join(format!("chat2api-p0-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let pool = Arc::new(AccountPool::open(dir.join("accounts.db")).unwrap());
        let mut st = state(Some("k"), None);
        st.pool = Some(pool.clone());
        // Empty pool: template fallback allowed.
        let (_, id) = st.pick_protocol(None).unwrap();
        assert_eq!(id, None);
        // Runtime import of a disabled account: no template fallback.
        let view = pool.add(NewAccount {
            label: "a".into(),
            access_token: Some("acct-token".into()),
            ..Default::default()
        }).unwrap();
        pool.update(&view.id, AccountUpdate { enabled: Some(false), ..Default::default() }).unwrap();
        let resp = match st.pick_protocol(None) {
            Ok(_) => panic!("disabled-only pool must not fall back to template"),
            Err(r) => r,
        };
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        // Enabling (runtime change) is picked immediately.
        pool.update(&view.id, AccountUpdate { enabled: Some(true), ..Default::default() }).unwrap();
        let (_, id) = st.pick_protocol(None).unwrap();
        assert_eq!(id.as_deref(), Some(view.id.as_str()));
        let _ = std::fs::remove_dir_all(&dir);
    }
    async fn resp_json(resp: Response) -> (StatusCode, Value) {
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 10_000_000).await.unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, value)
    }

    #[tokio::test]
    async fn plugin_admin_endpoints_require_admin_and_work() {
        let root = std::env::temp_dir().join(format!("chat2api-plugin-admin-{}", uuid::Uuid::new_v4()));
        let plugin_dir = root.join("guard");
        std::fs::create_dir_all(&plugin_dir).unwrap();
        std::fs::write(
            plugin_dir.join("manifest.json"),
            serde_json::to_string(&json!({
                "id": "com.example.guard",
                "name": "Guard",
                "version": "1.0.0",
                "kind": "rules",
                "api_version": "1.0",
                "hooks": [{"name": "model.resolve", "priority": 10}],
                "permissions": ["request.metadata.read"]
            }))
            .unwrap(),
        )
        .unwrap();
        std::fs::write(plugin_dir.join("rules.json"), "[]").unwrap();
        std::fs::write(
            root.join("grants.json"),
            r#"{"com.example.guard":["request.metadata.read"]}"#,
        )
        .unwrap();
        let manager = Arc::new(plugins::PluginManager::new());
        manager.load_dir(&root).unwrap();
        let mut st = state(Some("k1"), Some("adm"));
        st.plugins = manager;
        let auth = headers(Some("Bearer adm"));

        let (status, _) = resp_json(list_plugins(State(st.clone()), headers(None)).await).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, body) = resp_json(list_plugins(State(st.clone()), auth.clone()).await).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"][0]["id"], json!("com.example.guard"));

        let (status, body) = resp_json(
            get_plugin(State(st.clone()), auth.clone(), Path("com.example.guard".into())).await,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["enabled"], json!(true));
        let (status, _) = resp_json(
            get_plugin(State(st.clone()), auth.clone(), Path("missing".into())).await,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let (status, body) = resp_json(
            disable_plugin(State(st.clone()), auth.clone(), Path("com.example.guard".into())).await,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["enabled"], json!(false));
        let (_, body) = resp_json(
            get_plugin(State(st.clone()), auth.clone(), Path("com.example.guard".into())).await,
        )
        .await;
        assert_eq!(body["enabled"], json!(false));
        let grants: Value =
            serde_json::from_str(&std::fs::read_to_string(root.join("grants.json")).unwrap())
                .unwrap();
        assert_eq!(grants["com.example.guard"]["enabled"], json!(false));

        let (status, body) = resp_json(
            enable_plugin(State(st.clone()), auth.clone(), Path("com.example.guard".into())).await,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["enabled"], json!(true));
        let grants: Value =
            serde_json::from_str(&std::fs::read_to_string(root.join("grants.json")).unwrap())
                .unwrap();
        assert_eq!(grants["com.example.guard"]["enabled"], json!(true));

        let (status, body) = resp_json(reload_plugins(State(st.clone()), auth.clone()).await).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["reloaded"], json!(1));
        assert_eq!(body["ids"][0], json!("com.example.guard"));

        let (status, _) = resp_json(
            reload_plugin(State(st.clone()), auth.clone(), Path("missing".into())).await,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, body) = resp_json(
            reload_plugin(State(st.clone()), auth, Path("com.example.guard".into())).await,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["id"], json!("com.example.guard"));

        let empty = state(Some("k1"), Some("adm"));
        let (status, _) = resp_json(
            reload_plugins(State(empty), headers(Some("Bearer adm"))).await,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let _ = std::fs::remove_dir_all(&root);
    }

}

#[cfg(test)]
mod serve_file_path_tests {
    use super::resolve_data_file;
    #[test]
    fn rejects_absolute_and_traversal() {
        let dir = std::env::temp_dir().join(format!("chat2api-files-test-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("files")).unwrap();
        std::fs::write(dir.join("files/ok.txt"), b"ok").unwrap();
        std::fs::write(dir.join("secret.txt"), b"secret").unwrap();
        assert!(resolve_data_file(&dir, "ok.txt").is_some());
        assert!(resolve_data_file(&dir, "/etc/passwd").is_none());
        assert!(resolve_data_file(&dir, "../secret.txt").is_none());
        assert!(resolve_data_file(&dir, "missing.txt").is_none());
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(dir.join("secret.txt"), dir.join("files/link.txt"));
            assert!(resolve_data_file(&dir, "link.txt").is_none());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
