use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::rejection::JsonRejection;
use axum::extract::State;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use crate::capability::{self, Capability};
use crate::plugins;

// ---------------------------------------------------------------------------
// OpenAI-compatible request / response types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub role: String,
    #[serde(default)]
    pub content: Value,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ChatRequest {
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub messages: Vec<Message>,
    #[serde(default)]
    pub stream: Option<bool>,
    #[serde(default)]
    pub temperature: Option<f64>,
    /// Enable ChatGPT web search (protocol backend).
    #[serde(default)]
    pub web_search: Option<bool>,
    /// OpenAI search-preview style options; presence enables search.
    #[serde(default)]
    pub web_search_options: Option<Value>,
    /// OpenAI tools array; a web_search* tool enables search.
    #[serde(default)]
    pub tools: Option<Vec<Value>>,
    #[serde(default)]
    pub tool_choice: Option<Value>,
    /// ChatGPT extended thinking ("深入思考"): "low"|"medium"|"high"|"extended".
    #[serde(default)]
    pub thinking_effort: Option<String>,
    /// OpenAI-style alias for thinking_effort.
    #[serde(default)]
    pub reasoning_effort: Option<String>,
    /// OpenAI Responses-style reasoning object: {"effort": "..."}.
    #[serde(default)]
    pub reasoning: Option<Value>,
    /// Convenience toggle: true => thinking_effort "extended".
    #[serde(default)]
    pub extended_thinking: Option<bool>,
    /// Formal conversation: true (default) records the turn in ChatGPT
    /// history (history_and_training_disabled=false); false = temporary
    /// chat that leaves no history record.
    #[serde(default)]
    pub history: Option<bool>,
    /// Raw ChatGPT flag alias: true disables history (temporary chat).
    #[serde(default)]
    pub history_and_training_disabled: Option<bool>,
    /// Core @-menu capability intent: deep_research | deep_research_heavy |
    /// study | github.
    #[serde(default)]
    pub capability: Option<String>,
    /// Deep Research convenience form: true/false or `{ "heavy": bool }`.
    #[serde(default)]
    pub deep_research: Option<Value>,
    /// Study mode convenience toggle.
    #[serde(default)]
    pub study_mode: Option<bool>,
    /// GitHub connector selection: `{ repos, all, connector_id }`.
    #[serde(default)]
    pub github: Option<Value>,
}

/// Resolve formal-conversation mode. Default is formal (recorded in
/// ChatGPT history) so research turns are visible/auditable; callers opt
/// into a temporary chat explicitly with `"history": false`.
pub fn resolve_history(req: &ChatRequest) -> bool {
    if let Some(h) = req.history { return h; }
    if let Some(disabled) = req.history_and_training_disabled { return !disabled; }
    true
}

/// Normalize a thinking-effort value; None when unset/invalid.
pub fn normalize_thinking_effort(value: Option<&str>) -> Option<String> {
    match value?.trim().to_ascii_lowercase().as_str() {
        "low" | "medium" | "high" => Some(value.unwrap().trim().to_ascii_lowercase()),
        "extended" | "xhigh" => Some("extended".to_string()),
        _ => None,
    }
}

/// Resolve extended-thinking effort from a chat request.
/// Single user-facing message for the search/thinking conflict, shared by
/// chat completions, responses and messages so all three return HTTP 400
/// with identical semantics (and never fail over across pool accounts).
pub const SEARCH_THINKING_CONFLICT: &str =
    "Unsupported: web_search and thinking_effort/extended_thinking cannot be combined";

pub fn validate_search_thinking(web_search: bool, thinking_effort: Option<&str>) -> Result<(), ApiError> {
    if web_search && thinking_effort.is_some() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            SEARCH_THINKING_CONFLICT,
            "invalid_request_error",
            Some("unsupported_combination"),
        ));
    }
    Ok(())
}

/// Resolve capability intent from the request convenience fields. Model-name
/// aliases (`<model>-deep-research`, `-study`, `-github`) are merged in by the
/// caller alongside the stripped base model.
pub fn resolve_capability_fields(req: &ChatRequest) -> Result<Option<Capability>, ApiError> {
    let invalid = |msg: String| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            msg,
            "invalid_request_error",
            Some("invalid_capability"),
        )
    };
    let mut cap: Option<Capability> = None;
    if let Some(name) = req.capability.as_deref() {
        let parsed = Capability::parse_name(name).map_err(invalid)?;
        parsed.validate().map_err(invalid)?;
        cap = capability::merge_capabilities(cap, Some(parsed)).map_err(invalid)?;
    }
    if let Some(value) = &req.deep_research {
        let parsed = capability::parse_deep_research_value(value).map_err(invalid)?;
        cap = capability::merge_capabilities(cap, parsed).map_err(invalid)?;
    }
    if req.study_mode == Some(true) {
        cap = capability::merge_capabilities(cap, Some(Capability::Study)).map_err(invalid)?;
    }
    if let Some(value) = &req.github {
        let parsed = capability::parse_github_value(value).map_err(invalid)?;
        cap = capability::merge_capabilities(cap, Some(parsed)).map_err(invalid)?;
    }
    Ok(cap)
}

/// Human-readable conflict message when a capability is combined with
/// web_search or thinking_effort. Shared by the API, pool backend and CLI.
pub fn capability_conflict_message(
    capability: &Capability,
    web_search: bool,
    thinking_effort: Option<&str>,
) -> Option<String> {
    let name = capability.canonical_name();
    if web_search {
        return Some(format!(
            "Unsupported: capability `{name}` cannot be combined with web_search"
        ));
    }
    if thinking_effort.is_some() {
        return Some(format!(
            "Unsupported: capability `{name}` cannot be combined with thinking_effort/extended_thinking"
        ));
    }
    None
}

pub fn validate_capability_conflicts(
    capability: Option<&Capability>,
    web_search: bool,
    thinking_effort: Option<&str>,
) -> Result<(), ApiError> {
    let Some(cap) = capability else {
        return Ok(());
    };
    if let Some(msg) = capability_conflict_message(cap, web_search, thinking_effort) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            msg,
            "invalid_request_error",
            Some("unsupported_combination"),
        ));
    }
    Ok(())
}

/// Deep Research and GitHub connectors only work in formal conversations
/// (history_and_training_disabled=false); temporary chats (history=false) hide
/// connectors, so reject explicitly with HTTP 400 instead of silently flipping
/// history or sending a request upstream that will fail.
pub fn capability_history_conflict_message(cap: &Capability, history: bool) -> Option<String> {
    if history {
        return None;
    }
    let name = cap.canonical_name();
    match cap {
        Capability::DeepResearch { .. } | Capability::Github { .. } => Some(format!(
            "Unsupported: capability `{name}` cannot be combined with history=false (temporary chat); connectors require a formal chat (history_and_training_disabled=false)"
        )),
        Capability::Study => None,
    }
}

pub fn validate_capability_history(
    capability: Option<&Capability>,
    history: bool,
) -> Result<(), ApiError> {
    let Some(cap) = capability else {
        return Ok(());
    };
    if let Some(msg) = capability_history_conflict_message(cap, history) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            msg,
            "invalid_request_error",
            Some("unsupported_combination"),
        ));
    }
    Ok(())
}

pub fn resolve_thinking_effort(req: &ChatRequest) -> Option<String> {
    if req.extended_thinking == Some(true) {
        return Some("extended".to_string());
    }
    normalize_thinking_effort(req.thinking_effort.as_deref())
        .or_else(|| normalize_thinking_effort(req.reasoning_effort.as_deref()))
        .or_else(|| normalize_thinking_effort(
            req.reasoning.as_ref().and_then(|r| r.get("effort")).and_then(Value::as_str)))
}

/// Decide whether a request wants web search, and strip search model
/// suffixes/prefixes down to the base model name.
pub fn resolve_web_search(req: &ChatRequest) -> (bool, String) {
    let model = req.model.trim().to_string();
    let mut search = req.web_search.unwrap_or(false)
        || req.web_search_options.is_some();
    let is_search_tool = |v: &Value| {
        matches!(
            v.get("type").and_then(Value::as_str),
            Some("web_search" | "web_search_preview" | "web_search_preview_2025_03_11")
        )
    };
    if let Some(tools) = &req.tools {
        search |= tools.iter().any(is_search_tool);
    }
    if let Some(choice) = &req.tool_choice {
        search |= is_search_tool(choice);
    }
    let mut base = model.clone();
    for prefix in ["gpt-4o-search-preview", "gpt-4o-mini-search-preview", "gpt-5-search-api"] {
        if model == prefix || model.starts_with(&format!("{prefix}-")) {
            search = true;
            base = "chatgpt-web".to_string();
        }
    }
    if let Some(stripped) = model.strip_suffix("-search") {
        if !stripped.is_empty() {
            search = true;
            base = stripped.to_string();
        }
    }
    if model == "chatgpt-web-search" {
        search = true;
        base = "chatgpt-web".to_string();
    }
    (search, base)
}

#[derive(Debug, Clone, Serialize)]
pub struct Usage {
    pub prompt_tokens: u32,
    pub completion_tokens: u32,
    pub total_tokens: u32,
}

// ---------------------------------------------------------------------------
// Backend abstraction
// ---------------------------------------------------------------------------

pub trait ChatBackend: Send + Sync {
    /// Stream assistant deltas through `tx` and return the full text.
    /// The returned text must equal the concatenation of all deltas.
    /// `group`, when set, is an advisory account-pool group chosen by the
    /// `account.select` hook; backends without a pool may ignore it.
    fn chat<'a>(
        &'a self,
        prompt: String,
        model: String,
        web_search: bool,
        thinking_effort: Option<String>,
        history: bool,
        capability: Option<Capability>,
        group: Option<String>,
        tx: mpsc::Sender<String>,
    ) -> BoxFuture<'a, anyhow::Result<String>>;
}

#[derive(Clone)]
pub struct AppState {
    pub backend: Arc<dyn ChatBackend>,
    pub api_key: Option<String>,
    pub plugins: Arc<plugins::PluginManager>,
    /// Account pool used only to build a redacted `account.select` candidate
    /// summary and validate a suggested group name.
    pub pool: Option<Arc<crate::accounts::AccountPool>>,
    pub default_group: Option<String>,
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    message: String,
    kind: String,
    code: Option<String>,
}

impl ApiError {
    fn new(
        status: StatusCode,
        message: impl Into<String>,
        kind: impl Into<String>,
        code: Option<&str>,
    ) -> Self {
        Self {
            status,
            message: message.into(),
            kind: kind.into(),
            code: code.map(str::to_string),
        }
    }

    fn bad_request(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            message,
            "invalid_request_error",
            None,
        )
    }

    fn unauthorized() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "Invalid API key provided.",
            "invalid_request_error",
            Some("invalid_api_key"),
        )
    }

    fn from_backend(err: &anyhow::Error) -> Self {
        let raw = format!("{err:#}");
        let lower = raw.to_lowercase();
        let is_rate_limit = [
            "rate limit",
            "rate_limit",
            "ratelimit",
            "too many requests",
            "429",
            "throttl",
            "quota",
            "usage limit",
            "limit reached",
            "try again later",
            "slow down",
            "限流",
            "频繁",
        ]
        .iter()
        .any(|needle| lower.contains(needle));

        if lower.contains("cannot be combined") {
            Self::new(
                StatusCode::BAD_REQUEST,
                raw,
                "invalid_request_error",
                Some("unsupported_combination"),
            )
        } else if is_rate_limit {
            Self::new(
                StatusCode::TOO_MANY_REQUESTS,
                raw,
                "rate_limit_error",
                Some("rate_limit_exceeded"),
            )
        } else if lower.contains("unauthorized")
            || lower.contains("authentication")
            || lower.contains("not logged in")
            || lower.contains("login required")
        {
            Self::new(
                StatusCode::UNAUTHORIZED,
                raw,
                "authentication_error",
                Some("invalid_api_key"),
            )
        } else {
            Self::new(StatusCode::BAD_GATEWAY, raw, "api_error", None)
        }
    }

    fn body(&self) -> Value {
        json!({
            "error": {
                "message": self.message,
                "type": self.kind,
                "code": self.code,
            }
        })
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(self.body())).into_response()
    }
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/models", get(list_models))
        .route("/v1/chat/completions", post(chat_completions))
        .with_state(state)
}

async fn healthz() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

async fn list_models(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    check_auth(&state, &headers)?;
    let created = now_unix();
    let models = ["gpt-4o", "gpt-4", "gpt-3.5-turbo", "chatgpt-web", "chatgpt-web-search", "gpt-4o-search-preview", "gpt-5-5", "gpt-5-5-thinking"]
        .into_iter()
        .map(|id| {
            json!({
                "id": id,
                "object": "model",
                "created": created,
                "owned_by": "chat2api",
            })
        })
        .collect::<Vec<_>>();
    Ok(Json(json!({
        "object": "list",
        "data": models,
    })))
}

async fn chat_completions(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ChatRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    check_auth(&state, &headers)?;

    let Json(mut req) = payload
        .map_err(|err| ApiError::bad_request(format!("Invalid request body: {err}")))?;

    if req.messages.is_empty() {
        return Err(ApiError::bad_request(
            "`messages` must contain at least one message.",
        ));
    }

    let request_id = format!("req_{}", uuid::Uuid::new_v4());

    // Hook: request.normalized
    let normalized_payload = json!({
        "model": req.model.clone(),
        "stream": req.stream.unwrap_or(false),
        "temperature": req.temperature,
        "messages": req.messages.clone(),
    });
    let normalized = state
        .plugins
        .dispatch(plugins::Hook::RequestNormalized, &request_id, normalized_payload)
        .await;
    if let PluginGate::Respond(response) = plugin_gate(&normalized.output)? {
        return Ok(response);
    }
    let request_patch_sets_capability = normalized.output.patch.get("capability").is_some();
    let request_patch_sets_model = normalized.output.patch.get("model").is_some();
    apply_request_patch(&mut req, &normalized.output.patch);

    let (mut web_search, resolved_model) = resolve_web_search(&req);
    let (suffix_capability, resolved_model) =
        capability::strip_capability_model_suffix(&resolved_model);
    let mut suffix_capability = if request_patch_sets_capability && !request_patch_sets_model {
        None
    } else {
        suffix_capability
    };
    let mut capability = capability::merge_capabilities(
        resolve_capability_fields(&req)?,
        suffix_capability.clone(),
    )
    .map_err(|msg| ApiError::bad_request(msg))?;
    let mut thinking_effort = resolve_thinking_effort(&req);
    let history = resolve_history(&req);
    validate_search_thinking(web_search, thinking_effort.as_deref())?;
    validate_capability_conflicts(capability.as_ref(), web_search, thinking_effort.as_deref())?;
    validate_capability_history(capability.as_ref(), history)?;
    let mut model = if resolved_model.is_empty() {
        "chatgpt-web".to_string()
    } else {
        resolved_model
    };

    // Hook: model.resolve
    let model_payload = json!({
        "model": model.clone(),
        "api": "openai.chat",
        "web_search": web_search,
        "capability": capability.as_ref().map(|c| c.canonical_name()),
    });
    let model_out = state
        .plugins
        .dispatch(plugins::Hook::ModelResolve, &request_id, model_payload)
        .await;
    if let PluginGate::Respond(response) = plugin_gate(&model_out.output)? {
        return Ok(response);
    }
    if let Some(mapped) = model_out
        .output
        .patch
        .get("model")
        .and_then(Value::as_str)
        .map(str::to_string)
    {
        if !mapped.trim().is_empty() && mapped != model {
            // Re-run web-search resolution and the search/thinking conflict
            // check against the model supplied by the plugin. Preserve any
            // capability that came from the original model suffix.
            req.model = mapped;
            let (new_search, new_resolved) = resolve_web_search(&req);
            let (new_suffix, new_resolved) =
                capability::strip_capability_model_suffix(&new_resolved);
            web_search = new_search;
            suffix_capability = capability::merge_capabilities(
                suffix_capability,
                new_suffix,
            )
            .map_err(|msg| ApiError::bad_request(msg))?;
            capability = capability::merge_capabilities(
                resolve_capability_fields(&req)?,
                suffix_capability.clone(),
            )
            .map_err(|msg| ApiError::bad_request(msg))?;
            validate_search_thinking(web_search, thinking_effort.as_deref())?;
            validate_capability_conflicts(
                capability.as_ref(),
                web_search,
                thinking_effort.as_deref(),
            )?;
            validate_capability_history(capability.as_ref(), history)?;
            model = if new_resolved.is_empty() {
                "chatgpt-web".to_string()
            } else {
                new_resolved
            };
        }
    }

    // Hook: prompt.before (client messages only)
    let mut prompt = flatten_messages(&req.messages);
    let prompt_payload = json!({
        "messages": req.messages.clone(),
        "prompt": prompt.clone(),
        "model": model.clone(),
    });
    let prompt_out = state
        .plugins
        .dispatch(plugins::Hook::PromptBefore, &request_id, prompt_payload)
        .await;
    if let PluginGate::Respond(response) = plugin_gate(&prompt_out.output)? {
        return Ok(response);
    }
    if let Some(msgs_value) = prompt_out.output.patch.get("messages") {
        if let Ok(messages) = serde_json::from_value::<Vec<Message>>(msgs_value.clone()) {
            if !messages.is_empty() {
                req.messages = messages;
                prompt = flatten_messages(&req.messages);
            }
        }
    } else if let Some(overridden) = prompt_out.output.patch.get("prompt").and_then(Value::as_str) {
        prompt = overridden.to_string();
    }

    let id = format!("chatcmpl-{}", uuid::Uuid::new_v4());
    let created = now_unix();
    let mut stream = req.stream.unwrap_or(false);
    let _temperature = req.temperature;

    // Hook: account.select (redacted candidate summary; group suggestion is
    // advisory and must point at an existing pool group).
    let summary = account_selection_summary(&state, &model);
    let account_out = state
        .plugins
        .dispatch(plugins::Hook::AccountSelect, &request_id, summary)
        .await;
    if let PluginGate::Respond(response) = plugin_gate(&account_out.output)? {
        return Ok(response);
    }
    let selected_group = resolve_selected_group(
        state.pool.as_deref(),
        state.default_group.as_deref(),
        &account_out.output.patch,
    );

    // Hook: upstream.before (may rewrite prompt/model/search/thinking/capability).
    let upstream_payload = json!({
        "model": model.clone(),
        "prompt": prompt.clone(),
        "messages": req.messages.clone(),
        "web_search": web_search,
        "thinking_effort": thinking_effort.clone(),
        "capability": capability.as_ref().map(|c| c.canonical_name()),
        "github": capability.as_ref().and_then(|c| c.github()).cloned(),
        "stream": stream,
        "temperature": req.temperature,
    });
    let upstream_before = state
        .plugins
        .dispatch(plugins::Hook::UpstreamBefore, &request_id, upstream_payload)
        .await;
    if let PluginGate::Respond(response) = plugin_gate(&upstream_before.output)? {
        return Ok(response);
    }
    {
        let patch = &upstream_before.output.patch;
        let mut capability_fields_touched = false;
        if let Some(patched_capability) = patch.get("capability").and_then(Value::as_str) {
            req.capability = Some(patched_capability.to_string());
            // An explicit capability patch supersedes old convenience fields
            // and any capability implied by the previous model suffix. Model
            // suffix from a same-patch model rewrite is re-applied below.
            req.deep_research = None;
            req.study_mode = None;
            req.github = None;
            suffix_capability = None;
            capability_fields_touched = true;
        }
        if let Some(patched_dr) = patch.get("deep_research") {
            req.deep_research = Some(patched_dr.clone());
            capability_fields_touched = true;
        }
        if let Some(patched_study) = patch.get("study_mode").and_then(Value::as_bool) {
            req.study_mode = Some(patched_study);
            capability_fields_touched = true;
        }
        if let Some(patched_github) = patch.get("github") {
            req.github = Some(patched_github.clone());
            capability_fields_touched = true;
        }
        let mut model_patched = false;
        if let Some(patched_model) = patch
            .get("model")
            .and_then(Value::as_str)
            .filter(|m| !m.trim().is_empty())
        {
            // Re-run web-search resolution and capability suffix parsing for
            // the plugin-supplied model, then re-validate conflicts below.
            req.model = patched_model.to_string();
            let (new_search, new_resolved) = resolve_web_search(&req);
            let (new_suffix, base) = capability::strip_capability_model_suffix(&new_resolved);
            web_search = new_search;
            suffix_capability = new_suffix;
            model = if base.is_empty() {
                "chatgpt-web".to_string()
            } else {
                base
            };
            model_patched = true;
        }
        if capability_fields_touched || model_patched {
            capability = capability::merge_capabilities(
                resolve_capability_fields(&req)?,
                suffix_capability.clone(),
            )
            .map_err(|msg| ApiError::bad_request(msg))?;
        }
        if let Some(patched_search) = patch.get("web_search").and_then(Value::as_bool) {
            web_search = patched_search;
        }
        if let Some(patched_thinking) = patch.get("thinking_effort").and_then(Value::as_str) {
            thinking_effort = Some(patched_thinking.to_string());
        }
        if let Some(patched_stream) = patch.get("stream").and_then(Value::as_bool) {
            stream = patched_stream;
        }
        let mut messages_patched = false;
        if let Some(msgs_value) = patch.get("messages") {
            if let Ok(messages) = serde_json::from_value::<Vec<Message>>(msgs_value.clone()) {
                if !messages.is_empty() {
                    req.messages = messages;
                    prompt = flatten_messages(&req.messages);
                    messages_patched = true;
                }
            }
        }
        if !messages_patched {
            if let Some(overridden) = patch.get("prompt").and_then(Value::as_str) {
                prompt = overridden.to_string();
            }
        }
    }
    // Re-validate conflicts after upstream.before patches.
    validate_search_thinking(web_search, thinking_effort.as_deref())?;
    validate_capability_conflicts(capability.as_ref(), web_search, thinking_effort.as_deref())?;
    validate_capability_history(capability.as_ref(), history)?;

    if stream {
        Ok(stream_response(
            state,
            request_id,
            prompt,
            id,
            created,
            model,
            web_search,
            thinking_effort,
            history,
            capability,
            selected_group,
        )
        .into_response())
    } else {
        non_stream_response(
            state,
            request_id,
            prompt,
            id,
            created,
            model,
            web_search,
            thinking_effort,
            history,
            capability,
            selected_group,
        )
        .await
    }
}

async fn non_stream_response(
    state: AppState,
    request_id: String,
    prompt: String,
    id: String,
    created: u64,
    model: String,
    web_search: bool,
    thinking_effort: Option<String>,
    history: bool,
    capability: Option<Capability>,
    group: Option<String>,
) -> Result<Response, ApiError> {
    let (tx, mut rx) = mpsc::channel::<String>(64);

    let collect = async move {
        let mut out = String::new();
        while let Some(delta) = rx.recv().await {
            out.push_str(&delta);
        }
        out
    };

    let (result, collected) = tokio::join!(
        state.backend.chat(
            prompt,
            model.clone(),
            web_search,
            thinking_effort,
            history,
            capability,
            group,
            tx
        ),
        collect
    );
    let mut text = match result {
        Ok(full) => {
            if full.is_empty() {
                collected
            } else {
                full
            }
        }
        Err(err) => {
            let api_err = ApiError::from_backend(&err);
            let error_payload = json!({
                "message": api_err.message.clone(),
                "type": api_err.kind.clone(),
                "code": api_err.code.clone(),
                "model": model.clone(),
            });
            let error_out = state
                .plugins
                .dispatch(plugins::Hook::ErrorHandle, &request_id, error_payload)
                .await;
            if let PluginGate::Respond(response) = plugin_gate(&error_out.output)? {
                return Ok(response);
            }
            let patch = &error_out.output.patch;
            let message = patch
                .get("message")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or(api_err.message);
            let kind = patch
                .get("type")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or(api_err.kind);
            let code = patch
                .get("code")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or(api_err.code);
            return Err(ApiError {
                status: api_err.status,
                message,
                kind,
                code,
            });
        }
    };

    let default_usage = json!({
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "total_tokens": 0,
    });
    let mut response_model = model.clone();
    let mut usage = default_usage.clone();

    // Hook: upstream.after (non-streaming responses)
    let upstream_after_payload = json!({
        "content": text.clone(),
        "text": text.clone(),
        "model": response_model.clone(),
        "usage": usage.clone(),
    });
    let upstream_after = state
        .plugins
        .dispatch(
            plugins::Hook::UpstreamAfter,
            &request_id,
            upstream_after_payload,
        )
        .await;
    if let PluginGate::Respond(response) = plugin_gate(&upstream_after.output)? {
        return Ok(response);
    }
    apply_after_patch(
        &mut text,
        &mut response_model,
        &mut usage,
        &upstream_after.output.patch,
    );

    // Hook: response.final (non-streaming responses)
    let response_payload = json!({
        "content": text.clone(),
        "text": text.clone(),
        "model": response_model.clone(),
        "usage": usage.clone(),
    });
    let final_out = state
        .plugins
        .dispatch(
            plugins::Hook::ResponseFinal,
            &request_id,
            response_payload,
        )
        .await;
    if let PluginGate::Respond(response) = plugin_gate(&final_out.output)? {
        return Ok(response);
    }
    apply_after_patch(
        &mut text,
        &mut response_model,
        &mut usage,
        &final_out.output.patch,
    );

    let body = json!({
        "id": id,
        "object": "chat.completion",
        "created": created,
        "model": response_model,
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": text,
            },
            "finish_reason": "stop",
        }],
        "usage": usage,
    });
    Ok(Json(body).into_response())
}

fn stream_response(
    state: AppState,
    request_id: String,
    prompt: String,
    id: String,
    created: u64,
    model: String,
    web_search: bool,
    thinking_effort: Option<String>,
    history: bool,
    capability: Option<Capability>,
    group: Option<String>,
) -> Sse<ReceiverStream<Result<Event, Infallible>>> {
    let (out_tx, out_rx) = mpsc::channel::<Result<Event, Infallible>>(64);

    tokio::spawn(async move {
        let plugins = state.plugins.clone();
        let (delta_tx, mut delta_rx) = mpsc::channel::<String>(64);
        let chat = state.backend.chat(
            prompt,
            model.clone(),
            web_search,
            thinking_effort,
            history,
            capability,
            group,
            delta_tx,
        );
        tokio::pin!(chat);

        let mut result: Option<anyhow::Result<String>> = None;
        let mut sent_any = false;
        let mut streamed = String::new();

        loop {
            tokio::select! {
                res = chat.as_mut(), if result.is_none() => {
                    result = Some(res);
                }
                delta = delta_rx.recv() => {
                    match delta {
                        Some(d) => {
                            if d.is_empty() {
                                continue;
                            }
                            sent_any = true;
                            streamed.push_str(&d);
                            if send_delta_chunk(&out_tx, &id, created, &model, &d).await.is_err() {
                                return;
                            }
                        }
                        None => break,
                    }
                }
            }
        }

        if result.is_none() {
            result = Some(chat.as_mut().await);
        }

        match result {
            Some(Ok(full)) => {
                if !sent_any && !full.is_empty()
                    && send_delta_chunk(&out_tx, &id, created, &model, &full)
                        .await
                        .is_err()
                {
                    return;
                }
                let final_text = if full.is_empty() {
                    streamed.clone()
                } else {
                    full.clone()
                };
                // Hook: upstream.after is dispatched in observe mode at
                // streaming end (the client has already received deltas, so
                // any returned patch is ignored).
                let observe_payload = json!({
                    "content": final_text.clone(),
                    "text": final_text,
                    "model": model.clone(),
                    "usage": {
                        "prompt_tokens": 0,
                        "completion_tokens": 0,
                        "total_tokens": 0,
                    },
                    "stream": true,
                });
                let _ = plugins
                    .dispatch(
                        plugins::Hook::UpstreamAfter,
                        &request_id,
                        observe_payload,
                    )
                    .await;

                let finish = json!({
                    "id": id,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": model,
                    "choices": [{
                        "index": 0,
                        "delta": {},
                        "finish_reason": "stop",
                    }],
                });
                let _ = out_tx
                    .send(Ok(Event::default().data(finish.to_string())))
                    .await;
                let _ = out_tx
                    .send(Ok(Event::default().data("[DONE]")))
                    .await;
            }
            Some(Err(err)) => {
                let api_err = ApiError::from_backend(&err);
                let _ = out_tx
                    .send(Ok(Event::default().data(api_err.body().to_string())))
                    .await;
                let _ = out_tx
                    .send(Ok(Event::default().data("[DONE]")))
                    .await;
            }
            None => {
                let payload = json!({
                    "error": {
                        "message": "Backend ended without producing a response.",
                        "type": "api_error",
                        "code": null,
                    }
                });
                let _ = out_tx
                    .send(Ok(Event::default().data(payload.to_string())))
                    .await;
                let _ = out_tx
                    .send(Ok(Event::default().data("[DONE]")))
                    .await;
            }
        }
    });

    Sse::new(ReceiverStream::new(out_rx))
}

async fn send_delta_chunk(
    tx: &mpsc::Sender<Result<Event, Infallible>>,
    id: &str,
    created: u64,
    model: &str,
    delta: &str,
) -> Result<(), ()> {
    let chunk = json!({
        "id": id,
        "object": "chat.completion.chunk",
        "created": created,
        "model": model,
        "choices": [{
            "index": 0,
            "delta": {
                "role": "assistant",
                "content": delta,
            },
            "finish_reason": null,
        }],
    });
    tx.send(Ok(Event::default().data(chunk.to_string())))
        .await
        .map_err(|_| ())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

enum PluginGate {
    Proceed,
    Respond(Response),
}

fn sanitize_plugin_message(input: &str, fallback: &str) -> String {
    let mut out = String::new();
    for ch in input.chars() {
        if ch.is_control() {
            if matches!(ch, '\n' | '\r' | '\t') {
                out.push(' ');
            }
            continue;
        }
        if out.len() + ch.len_utf8() > 2_048 {
            break;
        }
        out.push(ch);
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

fn plugin_gate(output: &plugins::HookOutput) -> Result<PluginGate, ApiError> {
    match output.action {
        plugins::Action::Continue | plugins::Action::Observe => Ok(PluginGate::Proceed),
        plugins::Action::Reject => {
            let status = output
                .patch
                .get("status")
                .and_then(Value::as_u64)
                .filter(|code| (400..=599).contains(code))
                .and_then(|code| u16::try_from(code).ok())
                .and_then(|code| StatusCode::from_u16(code).ok())
                .unwrap_or(StatusCode::BAD_REQUEST);
            let message = output
                .patch
                .get("message")
                .and_then(Value::as_str)
                .map(|m| sanitize_plugin_message(m, "Request rejected by plugin"))
                .unwrap_or_else(|| "Request rejected by plugin".to_string());
            let code = output
                .patch
                .get("code")
                .and_then(Value::as_str)
                .map(|c| sanitize_plugin_message(c, "plugin_rejected"))
                .filter(|c| c.len() <= 64)
                .unwrap_or_else(|| "plugin_rejected".to_string());
            let kind = if status.is_server_error() {
                "api_error"
            } else {
                "invalid_request_error"
            };
            Err(ApiError::new(status, message, kind, Some(&code)))
        }
        plugins::Action::Respond => {
            let status = output
                .patch
                .get("status")
                .and_then(Value::as_u64)
                .filter(|code| (100..=599).contains(code))
                .and_then(|code| u16::try_from(code).ok())
                .and_then(|code| StatusCode::from_u16(code).ok())
                .unwrap_or(StatusCode::OK);
            let is_text = matches!(output.patch.get("body"), Some(Value::String(_)));
            let body = match output.patch.get("body") {
                Some(Value::String(s)) => s.clone(),
                Some(value) => serde_json::to_string(value).unwrap_or_else(|_| "{}".to_string()),
                None => String::new(),
            };
            let default_ct = if is_text {
                "text/plain; charset=utf-8"
            } else {
                "application/json"
            };
            let content_type = output
                .patch
                .get("content_type")
                .and_then(Value::as_str)
                .filter(|ct| {
                    !ct.is_empty()
                        && ct.len() <= 64
                        && ct.chars().all(|c| {
                            c.is_ascii_alphanumeric()
                                || matches!(c, '/' | ';' | '=' | '.' | '_' | '-' | '+' | ' ')
                        })
                })
                .unwrap_or(default_ct);
            let response = Response::builder()
                .status(status)
                .header(CONTENT_TYPE, content_type)
                .body(axum::body::Body::from(body))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
            Ok(PluginGate::Respond(response))
        }
        _ => Err(ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Plugin returned an unsupported action",
            "api_error",
            Some("plugin_invalid_action"),
        )),
    }
}

struct GroupCandidate {
    name: String,
    total: usize,
    enabled: bool,
    available: usize,
}

fn account_usable_now(view: &crate::accounts::AccountView, now: i64) -> bool {
    if !view.enabled || view.status == crate::accounts::AccountStatus::AuthFailed {
        return false;
    }
    if view.cooldown_until.is_some_and(|until| until > now) {
        return false;
    }
    if let (Some(quota), Some(reset)) = (view.quota_image, view.quota_reset_at) {
        if quota <= 0 && reset > now {
            return false;
        }
    }
    true
}

fn group_candidates(pool: &crate::accounts::AccountPool, now: i64) -> Vec<GroupCandidate> {
    let enabled_by_name: HashMap<String, bool> = pool
        .list_groups_full()
        .into_iter()
        .map(|g| (g.name, g.enabled))
        .collect();
    let mut available_by_group: HashMap<String, usize> = HashMap::new();
    for view in pool.list(None).unwrap_or_default() {
        if account_usable_now(&view, now) {
            *available_by_group.entry(view.group_name).or_insert(0) += 1;
        }
    }
    pool.groups()
        .unwrap_or_default()
        .into_iter()
        .map(|(name, count)| {
            let enabled = enabled_by_name.get(&name).copied().unwrap_or(false);
            let available = available_by_group.get(&name).copied().unwrap_or(0);
            GroupCandidate {
                name,
                total: count,
                enabled,
                available,
            }
        })
        .collect()
}

fn account_selection_summary(state: &AppState, model: &str) -> Value {
    let now = now_unix() as i64;
    let mut total_accounts = 0usize;
    let mut groups = Vec::new();
    if let Some(pool) = &state.pool {
        for candidate in group_candidates(pool, now) {
            total_accounts += candidate.total;
            groups.push(json!({
                "name": candidate.name,
                "count": candidate.total,
                "enabled": candidate.enabled,
                "available": candidate.available,
            }));
        }
    }
    json!({
        "model": model,
        "groups": groups,
        "group_count": groups.len(),
        "total_accounts": total_accounts,
        "default_group": state.default_group,
    })
}

fn resolve_selected_group(
    pool: Option<&crate::accounts::AccountPool>,
    default_group: Option<&str>,
    patch: &Value,
) -> Option<String> {
    let Some(pool) = pool else { return None };
    let candidate = patch
        .get("preferred_group")
        .and_then(Value::as_str)
        .or_else(|| {
            patch
                .get("selection")
                .and_then(|selection| selection.get("preferred_group"))
                .and_then(Value::as_str)
        })
        .map(str::trim)
        .filter(|group| !group.is_empty())?;
    if let Some(fixed) = default_group.map(str::trim).filter(|g| !g.is_empty()) {
        if candidate != fixed {
            tracing::warn!(
                suggested_group = %candidate,
                default_group = %fixed,
                "account.select cannot override configured default_group; ignoring"
            );
            return None;
        }
    }
    let candidates = group_candidates(pool, now_unix() as i64);
    let Some(entry) = candidates.iter().find(|g| g.name == candidate) else {
        tracing::warn!(
            suggested_group = %candidate,
            "account.select suggested a group outside the candidate summary; ignoring"
        );
        return None;
    };
    if !entry.enabled {
        tracing::warn!(
            suggested_group = %candidate,
            "account.select suggested a disabled group; ignoring"
        );
        return None;
    }
    if entry.available == 0 {
        tracing::warn!(
            suggested_group = %candidate,
            "account.select suggested a group with no usable accounts; ignoring"
        );
        return None;
    }
    Some(candidate.to_string())
}

fn apply_after_patch(text: &mut String, model: &mut String, usage: &mut Value, patch: &Value) {
    if let Some(content) = patch.get("content").and_then(Value::as_str) {
        *text = content.to_string();
    }
    if let Some(patched_text) = patch.get("text").and_then(Value::as_str) {
        *text = patched_text.to_string();
    }
    if let Some(patched_model) = patch
        .get("model")
        .and_then(Value::as_str)
        .filter(|m| !m.trim().is_empty())
    {
        *model = patched_model.to_string();
    }
    if let Some(patched) = patch.get("usage").and_then(Value::as_object) {
        if let Some(target) = usage.as_object_mut() {
            for (key, value) in patched {
                target.insert(key.clone(), value.clone());
            }
        }
    }
}

fn apply_request_patch(req: &mut ChatRequest, patch: &Value) {
    if let Some(model) = patch.get("model").and_then(Value::as_str) {
        req.model = model.to_string();
    }
    if let Some(temperature) = patch.get("temperature").and_then(Value::as_f64) {
        req.temperature = Some(temperature);
    }
    if let Some(stream) = patch.get("stream").and_then(Value::as_bool) {
        req.stream = Some(stream);
    }
    if let Some(web_search) = patch.get("web_search").and_then(Value::as_bool) {
        req.web_search = Some(web_search);
    }
    if let Some(thinking) = patch.get("thinking_effort").and_then(Value::as_str) {
        req.thinking_effort = Some(thinking.to_string());
    }
    if let Some(reasoning) = patch.get("reasoning_effort").and_then(Value::as_str) {
        req.reasoning_effort = Some(reasoning.to_string());
    }
    if let Some(extended) = patch.get("extended_thinking").and_then(Value::as_bool) {
        req.extended_thinking = Some(extended);
    }
    if let Some(history) = patch.get("history").and_then(Value::as_bool) {
        req.history = Some(history);
    }
    if let Some(capability) = patch.get("capability").and_then(Value::as_str) {
        req.capability = Some(capability.to_string());
        req.deep_research = None;
        req.study_mode = None;
        req.github = None;
    }
    if let Some(deep_research) = patch.get("deep_research") {
        req.deep_research = Some(deep_research.clone());
    }
    if let Some(study_mode) = patch.get("study_mode").and_then(Value::as_bool) {
        req.study_mode = Some(study_mode);
    }
    if let Some(github) = patch.get("github") {
        req.github = Some(github.clone());
    }
    let mut messages_patched = false;
    if let Some(messages) = patch.get("messages") {
        if let Ok(parsed) = serde_json::from_value::<Vec<Message>>(messages.clone()) {
            if !parsed.is_empty() {
                req.messages = parsed;
                messages_patched = true;
            }
        }
    }
    if !messages_patched {
        if let Some(prompt) = patch.get("prompt").and_then(Value::as_str) {
            if !prompt.is_empty() {
                req.messages = vec![Message {
                    role: "user".to_string(),
                    content: Value::String(prompt.to_string()),
                }];
            }
        }
    }
}

fn check_auth(state: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    let expected = match state.api_key.as_deref() {
        Some(key) if !key.is_empty() => key,
        _ => return Ok(()),
    };
    let provided = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            let (scheme, token) = value.split_once(' ')?;
            let token = token.trim();
            if scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() {
                Some(token)
            } else {
                None
            }
        });

    match provided {
        Some(token) if token.len() == expected.len() && token.bytes().zip(expected.bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0 => Ok(()),
        _ => Err(ApiError::unauthorized()),
    }
}

fn flatten_messages(messages: &[Message]) -> String {
    messages
        .iter()
        .map(|msg| {
            let role = match msg.role.as_str() {
                "system" => "system",
                "user" => "user",
                "assistant" => "assistant",
                other => other,
            };
            format!("{}: {}", role, content_to_text(&msg.content))
        })
        .collect::<Vec<_>>()
        .join("\n\n")
}

fn content_to_text(content: &Value) -> String {
    match content {
        Value::String(s) => s.clone(),
        Value::Array(parts) => parts
            .iter()
            .filter_map(part_to_text)
            .collect::<Vec<_>>()
            .join("\n"),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn part_to_text(part: &Value) -> Option<String> {
    match part {
        Value::String(s) => Some(s.clone()),
        Value::Object(map) => {
            let kind = map
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("text");
            if !matches!(kind, "text" | "input_text" | "output_text") {
                return None;
            }
            match map.get("text") {
                Some(Value::String(s)) => Some(s.clone()),
                Some(Value::Object(obj)) => obj
                    .get("value")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                _ => None,
            }
        }
        _ => None,
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}


#[cfg(test)]
mod tests {
    use super::*;

    fn req(json: Value) -> ChatRequest {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn web_search_detection() {
        assert_eq!(resolve_web_search(&req(json!({"model":"gpt-4o","messages":[]}))), (false, "gpt-4o".into()));
        assert!(resolve_web_search(&req(json!({"model":"gpt-4o","web_search":true,"messages":[]}))).0);
        assert!(resolve_web_search(&req(json!({"model":"gpt-4o","web_search_options":{},"messages":[]}))).0);
        assert!(resolve_web_search(&req(json!({"model":"gpt-4o","tools":[{"type":"web_search_preview"}],"messages":[]}))).0);
        assert_eq!(
            resolve_web_search(&req(json!({"model":"chatgpt-web-search","messages":[]}))),
            (true, "chatgpt-web".into())
        );
        assert_eq!(
            resolve_web_search(&req(json!({"model":"gpt-4o-search-preview","messages":[]}))),
            (true, "chatgpt-web".into())
        );
        assert_eq!(
            resolve_web_search(&req(json!({"model":"gpt-5-3-search","messages":[]}))),
            (true, "gpt-5-3".into())
        );
    }

    #[test]
    fn history_resolution_defaults_formal() {
        assert!(resolve_history(&req(json!({"messages":[]}))));
        assert!(resolve_history(&req(json!({"history":true,"messages":[]}))));
        assert!(!resolve_history(&req(json!({"history":false,"messages":[]}))));
        assert!(!resolve_history(&req(json!({"history_and_training_disabled":true,"messages":[]}))));
        assert!(resolve_history(&req(json!({"history_and_training_disabled":false,"messages":[]}))));
        // explicit history wins over the raw alias
        assert!(resolve_history(&req(json!({"history":true,"history_and_training_disabled":true,"messages":[]}))));
    }

    #[test]
    fn thinking_effort_resolution() {
        let r = |v: Value| resolve_thinking_effort(&req(v));
        assert_eq!(r(json!({"model":"gpt-5-5","messages":[]})), None);
        assert_eq!(r(json!({"extended_thinking":true,"messages":[]})).as_deref(), Some("extended"));
        assert_eq!(r(json!({"thinking_effort":"xhigh","messages":[]})).as_deref(), Some("extended"));
        assert_eq!(r(json!({"reasoning_effort":"high","messages":[]})).as_deref(), Some("high"));
        assert_eq!(r(json!({"reasoning":{"effort":"medium"},"messages":[]})).as_deref(), Some("medium"));
        assert_eq!(r(json!({"thinking_effort":"bogus","messages":[]})), None);
    }

    #[test]
    fn search_thinking_conflict_is_400() {
        let err = validate_search_thinking(true, Some("extended")).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.body()["error"]["code"], json!("unsupported_combination"));
        assert!(validate_search_thinking(true, None).is_ok());
        assert!(validate_search_thinking(false, Some("extended")).is_ok());
        // Backend-originated conflict also maps to 400, not 502.
        let err = ApiError::from_backend(&anyhow::anyhow!(SEARCH_THINKING_CONFLICT));
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn request_patch_applies_all_supported_fields() {
        let mut chat = req(json!({"messages": [{"role": "user", "content": "old"}]}));
        apply_request_patch(
            &mut chat,
            &json!({
                "model": "gpt-4o",
                "temperature": 0.25,
                "stream": true,
                "web_search": true,
                "thinking_effort": "high",
                "reasoning_effort": "low",
                "extended_thinking": false,
                "history": false,
                "messages": [{"role": "user", "content": "new"}]
            }),
        );
        assert_eq!(chat.model, "gpt-4o");
        assert_eq!(chat.temperature, Some(0.25));
        assert_eq!(chat.stream, Some(true));
        assert_eq!(chat.web_search, Some(true));
        assert_eq!(chat.thinking_effort.as_deref(), Some("high"));
        assert_eq!(chat.reasoning_effort.as_deref(), Some("low"));
        assert_eq!(chat.extended_thinking, Some(false));
        assert_eq!(chat.history, Some(false));
        assert_eq!(chat.messages[0].content, json!("new"));

        let mut prompt_chat = req(json!({"messages": [{"role": "user", "content": "old"}]}));
        apply_request_patch(&mut prompt_chat, &json!({"prompt": "rewritten"}));
        assert_eq!(prompt_chat.messages.len(), 1);
        assert_eq!(prompt_chat.messages[0].content, json!("rewritten"));

        let mut cap_chat = req(json!({"messages": [{"role": "user", "content": "old"}]}));
        apply_request_patch(
            &mut cap_chat,
            &json!({
                "capability": "github",
                "github": {"repos": ["openai/codex"], "all": true, "connector_id": "conn-1"},
                "study_mode": false
            }),
        );
        assert_eq!(cap_chat.capability.as_deref(), Some("github"));
        assert_eq!(
            cap_chat.github.as_ref().unwrap()["repos"],
            json!(["openai/codex"])
        );
        assert_eq!(cap_chat.study_mode, Some(false));
        let resolved = resolve_capability_fields(&cap_chat).unwrap().unwrap();
        assert_eq!(resolved.github().unwrap().connector_id.as_deref(), Some("conn-1"));
    }

    #[tokio::test]
    async fn plugin_gate_distinguishes_reject_and_respond() {
        let reject = plugins::HookOutput {
            action: plugins::Action::Reject,
            patch: json!({
                "message": "blocked\u{0007} request",
                "code": "policy_denied",
                "status": 403
            }),
            state: None,
        };
        let err = match plugin_gate(&reject) {
            Err(err) => err,
            Ok(_) => panic!("expected rejection"),
        };
        assert_eq!(err.status, StatusCode::FORBIDDEN);
        assert_eq!(err.body()["error"]["message"], json!("blocked request"));
        assert_eq!(err.body()["error"]["code"], json!("policy_denied"));

        let respond = plugins::HookOutput {
            action: plugins::Action::Respond,
            patch: json!({
                "status": 202,
                "body": "accepted",
                "content_type": "text/plain"
            }),
            state: None,
        };
        let response = match plugin_gate(&respond).unwrap() {
            PluginGate::Respond(response) => response,
            PluginGate::Proceed => panic!("expected plugin response"),
        };
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert_eq!(
            response.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
            Some("text/plain")
        );
        let body = axum::body::to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(&body[..], b"accepted");

        let proceed = plugins::HookOutput::continue_with(json!({}));
        assert!(matches!(plugin_gate(&proceed).unwrap(), PluginGate::Proceed));
    }
    use crate::accounts::{AccountPool, NewAccount};
    use std::sync::Mutex;

    #[derive(Debug, Clone)]
    struct BackendCall {
        prompt: String,
        model: String,
        web_search: bool,
        thinking_effort: Option<String>,
        capability: Option<Capability>,
        group: Option<String>,
    }

    struct RecordingBackend {
        reply: String,
        calls: Arc<Mutex<Vec<BackendCall>>>,
    }

    impl ChatBackend for RecordingBackend {
        fn chat<'a>(
            &'a self,
            prompt: String,
            model: String,
            web_search: bool,
            thinking_effort: Option<String>,
            _history: bool,
            capability: Option<Capability>,
            group: Option<String>,
            tx: mpsc::Sender<String>,
            ) -> BoxFuture<'a, anyhow::Result<String>> {
                let reply = self.reply.clone();
                let calls = self.calls.clone();
                Box::pin(async move {
                    calls.lock().unwrap().push(BackendCall {
                        prompt,
                        model,
                        web_search,
                        thinking_effort,
                        capability,
                        group,
                    });
                for chunk in reply.as_bytes().chunks(8) {
                    let _ = tx
                        .send(String::from_utf8_lossy(chunk).into_owned())
                        .await;
                }
                Ok(reply)
            })
        }
    }

    fn plugin_manager_for(
        hook: &str,
        mode: &str,
        permissions: &[&str],
        output: plugins::HookOutput,
    ) -> (
        Arc<plugins::PluginManager>,
        Arc<Mutex<Vec<(plugins::Hook, Value)>>>,
    ) {
        let manifest = plugins::parse_manifest_str(
            &json!({
                "id": "com.example.test",
                "name": "Test Plugin",
                "version": "1.0.0",
                "kind": "rules",
                "api_version": "1.0",
                "hooks": [{"name": hook, "priority": 10, "mode": mode}],
                "permissions": permissions,
            })
            .to_string(),
        )
        .unwrap();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut manager = plugins::PluginManager::new();
        manager
            .add_test_plugin(manifest, output, calls.clone())
            .unwrap();
        manager
            .grant(
                "com.example.test",
                &permissions.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            )
            .unwrap();
        (Arc::new(manager), calls)
    }

    async fn call_chat(state: AppState, body: Value) -> Result<Response, ApiError> {
        let req: ChatRequest = serde_json::from_value(body).unwrap();
        chat_completions(State(state), HeaderMap::new(), Ok(Json(req))).await
    }

    async fn response_json(resp: Response) -> Value {
        let bytes = axum::body::to_bytes(resp.into_body(), 10_000_000)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn add_test_account(pool: &AccountPool, group: &str, token: &str, email: &str) -> String {
        pool.add(NewAccount {
            label: "acct".to_string(),
            group_name: group.to_string(),
            access_token: Some(token.to_string()),
            cookie: Some(format!("sid=cookie-secret-{token}")),
            email: Some(email.to_string()),
            ..Default::default()
        })
        .unwrap()
        .id
    }

    #[tokio::test]
    async fn account_select_payload_is_redacted_and_valid_group_reaches_backend() {
        let pool = Arc::new(AccountPool::open_in_memory().unwrap());
        let account_id = add_test_account(&pool, "alpha", "token-very-secret", "secret@example.com");
        let (plugins, hook_calls) = plugin_manager_for(
            "account.select",
            "transform",
            &["account.selection.propose"],
            plugins::HookOutput::continue_with(json!({"preferred_group": "alpha"})),
        );
        let backend_calls = Arc::new(Mutex::new(Vec::new()));
        let state = AppState {
            backend: Arc::new(RecordingBackend {
                reply: "ok".to_string(),
                calls: backend_calls.clone(),
            }),
            api_key: None,
            plugins,
            pool: Some(pool.clone()),
            default_group: None,
        };
        let resp = call_chat(
            state,
            json!({"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]}),
        )
        .await
        .unwrap();
        let body = response_json(resp).await;
        assert_eq!(body["choices"][0]["message"]["content"], json!("ok"));

        let calls = hook_calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, plugins::Hook::AccountSelect);
        let payload_text = calls[0].1.to_string();
        assert!(!payload_text.contains(&account_id), "account id leaked: {payload_text}");
        assert!(!payload_text.contains("token-very-secret"));
        assert!(!payload_text.contains("secret@example.com"));
        assert!(!payload_text.contains("cookie-secret"));
        let payload = &calls[0].1;
        for forbidden in ["id", "email", "token", "cookie", "access_token", "refresh_token"] {
            assert!(payload.get(forbidden).is_none(), "forbidden key {forbidden}: {payload}");
        }
        assert_eq!(payload["default_group"], Value::Null);
        assert_eq!(payload["total_accounts"], json!(1));
        let groups = payload["groups"].as_array().unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0]["name"], json!("alpha"));
        assert_eq!(groups[0]["count"], json!(1));
        assert_eq!(groups[0]["enabled"], json!(true));
        assert_eq!(groups[0]["available"], json!(1));

        let backend_calls = backend_calls.lock().unwrap();
        assert_eq!(backend_calls.len(), 1);
        assert_eq!(backend_calls[0].group.as_deref(), Some("alpha"));
    }

    #[tokio::test]
    async fn account_select_unknown_group_is_ignored() {
        let pool = Arc::new(AccountPool::open_in_memory().unwrap());
        add_test_account(&pool, "alpha", "token", "a@example.com");
        let (plugins, _) = plugin_manager_for(
            "account.select",
            "transform",
            &["account.selection.propose"],
            plugins::HookOutput::continue_with(json!({"preferred_group": "does-not-exist"})),
        );
        let backend_calls = Arc::new(Mutex::new(Vec::new()));
        let state = AppState {
            backend: Arc::new(RecordingBackend {
                reply: "ok".to_string(),
                calls: backend_calls.clone(),
            }),
            api_key: None,
            plugins,
            pool: Some(pool),
            default_group: None,
        };
        call_chat(
            state,
            json!({"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]}),
        )
        .await
        .unwrap();
        let backend_calls = backend_calls.lock().unwrap();
        assert_eq!(backend_calls[0].group, None);
    }

    #[test]
    fn resolve_selected_group_checks_group_table_and_selection_object() {
        use crate::accounts::AccountUpdate;
        let pool = AccountPool::open_in_memory().unwrap();
        add_test_account(&pool, "alpha", "tok", "a@example.com");
        pool.create_group("empty", None, None);
        let disabled = pool.create_group("disabled", None, None);
        pool.update_group(&disabled.id, None, None, None, Some(false));
        let unavailable_id = add_test_account(&pool, "unavailable", "tok2", "b@example.com");
        pool.update(
            &unavailable_id,
            AccountUpdate {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            resolve_selected_group(
                Some(&pool),
                None,
                &json!({"preferred_group": "alpha"})
            ),
            Some("alpha".to_string())
        );
        assert_eq!(
            resolve_selected_group(
                Some(&pool),
                None,
                &json!({"selection": {"preferred_group": "alpha"}})
            ),
            Some("alpha".to_string())
        );
        // Empty, disabled, and no-usable-account groups are rejected.
        assert_eq!(
            resolve_selected_group(
                Some(&pool),
                None,
                &json!({"selection": {"preferred_group": "empty"}})
            ),
            None
        );
        assert_eq!(
            resolve_selected_group(
                Some(&pool),
                None,
                &json!({"preferred_group": "disabled"})
            ),
            None
        );
        assert_eq!(
            resolve_selected_group(
                Some(&pool),
                None,
                &json!({"preferred_group": "unavailable"})
            ),
            None
        );
        assert_eq!(
            resolve_selected_group(
                Some(&pool),
                None,
                &json!({"preferred_group": "missing"})
            ),
            None
        );
        assert_eq!(
            resolve_selected_group(
                None,
                None,
                &json!({"preferred_group": "alpha"})
            ),
            None
        );
        // Configured server default_group cannot be overridden by a plugin.
        assert_eq!(
            resolve_selected_group(
                Some(&pool),
                Some("alpha"),
                &json!({"preferred_group": "disabled"})
            ),
            None
        );
        assert_eq!(
            resolve_selected_group(
                Some(&pool),
                Some("alpha"),
                &json!({"preferred_group": "alpha"})
            ),
            Some("alpha".to_string())
        );
    }

    #[tokio::test]
    async fn upstream_before_patches_prompt_model_search_and_thinking() {
        let (plugins, hook_calls) = plugin_manager_for(
            "upstream.before",
            "transform",
            &[
                "request.metadata.read",
                "request.content.read",
                "request.content.transform",
            ],
            plugins::HookOutput::continue_with(json!({
                "prompt": "rewritten upstream",
                "model": "gpt-5-5",
                "web_search": false,
                "thinking_effort": "high"
            })),
        );
        let backend_calls = Arc::new(Mutex::new(Vec::new()));
        let state = AppState {
            backend: Arc::new(RecordingBackend {
                reply: "done".to_string(),
                calls: backend_calls.clone(),
            }),
            api_key: None,
            plugins,
            pool: None,
            default_group: None,
        };
        let resp = call_chat(
            state,
            json!({
                "model": "gpt-4o",
                "messages": [{"role": "user", "content": "hi"}],
                "thinking_effort": "low"
            }),
        )
        .await
        .unwrap();
        let body = response_json(resp).await;
        assert_eq!(body["model"], json!("gpt-5-5"));
        let calls = hook_calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, plugins::Hook::UpstreamBefore);
        assert_eq!(calls[0].1["prompt"], json!("user: hi"));
        let backend_calls = backend_calls.lock().unwrap();
        assert_eq!(backend_calls[0].prompt, "rewritten upstream");
        assert_eq!(backend_calls[0].model, "gpt-5-5");
        assert_eq!(backend_calls[0].thinking_effort.as_deref(), Some("high"));
        assert!(!backend_calls[0].web_search);
    }

    #[tokio::test]
    async fn upstream_before_payload_carries_capability_and_patch_can_set_it() {
        let (plugins, hook_calls) = plugin_manager_for(
            "upstream.before",
            "transform",
            &[
                "request.metadata.read",
                "request.content.read",
                "capability.propose",
            ],
            plugins::HookOutput::continue_with(json!({
                "capability": "deep_research_heavy"
            })),
        );
        let backend_calls = Arc::new(Mutex::new(Vec::new()));
        let state = AppState {
            backend: Arc::new(RecordingBackend {
                reply: "done".to_string(),
                calls: backend_calls.clone(),
            }),
            api_key: None,
            plugins,
            pool: None,
            default_group: None,
        };
        let resp = call_chat(
            state.clone(),
            json!({
                "model": "gpt-5-5-study",
                "messages": [{"role": "user", "content": "hi"}]
            }),
        )
        .await
        .unwrap();
        let body = response_json(resp).await;
        assert_eq!(body["choices"][0]["message"]["content"], json!("done"));
        {
            let calls = hook_calls.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].0, plugins::Hook::UpstreamBefore);
            assert_eq!(calls[0].1["capability"], json!("study"));
            assert_eq!(calls[0].1["model"], json!("gpt-5-5"));
        }
        let backend_calls = backend_calls.lock().unwrap();
        assert_eq!(
            backend_calls[0].capability,
            Some(Capability::DeepResearch { heavy: true })
        );

        // A patch introducing a conflicting web_search is rejected with 400.
        let (conflict_plugins, _) = plugin_manager_for(
            "upstream.before",
            "transform",
            &["request.content.read"],
            plugins::HookOutput::continue_with(json!({"web_search": true})),
        );
        let state = AppState {
            backend: Arc::new(RecordingBackend {
                reply: "never".to_string(),
                calls: Arc::new(Mutex::new(Vec::new())),
            }),
            api_key: None,
            plugins: conflict_plugins,
            pool: None,
            default_group: None,
        };
        let err = call_chat(
            state,
            json!({
                "model": "gpt-5-5",
                "study_mode": true,
                "messages": [{"role": "user", "content": "hi"}]
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.body()["error"]["code"], json!("unsupported_combination"));
    }

    #[tokio::test]
    async fn upstream_before_revalidates_search_thinking_conflict() {
        let (plugins, _) = plugin_manager_for(
            "upstream.before",
            "transform",
            &["request.content.read"],
            plugins::HookOutput::continue_with(json!({
                "web_search": true,
                "thinking_effort": "extended"
            })),
        );
        let backend_calls = Arc::new(Mutex::new(Vec::new()));
        let state = AppState {
            backend: Arc::new(RecordingBackend {
                reply: "never".to_string(),
                calls: backend_calls.clone(),
            }),
            api_key: None,
            plugins,
            pool: None,
            default_group: None,
        };
        let err = match call_chat(
            state,
            json!({"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]}),
        )
        .await
        {
            Err(err) => err,
            Ok(_) => panic!("expected 400 search/thinking conflict"),
        };
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.body()["error"]["code"], json!("unsupported_combination"));
        assert!(backend_calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn upstream_after_modifies_non_streaming_content_model_and_usage() {
        let (plugins, hook_calls) = plugin_manager_for(
            "upstream.after",
            "transform",
            &["response.content.read", "response.content.transform"],
            plugins::HookOutput::continue_with(json!({
                "content": "patched content",
                "model": "patched-model",
                "usage": {"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7}
            })),
        );
        let backend_calls = Arc::new(Mutex::new(Vec::new()));
        let state = AppState {
            backend: Arc::new(RecordingBackend {
                reply: "raw-model-output".to_string(),
                calls: backend_calls,
            }),
            api_key: None,
            plugins,
            pool: None,
            default_group: None,
        };
        let resp = call_chat(
            state,
            json!({"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]}),
        )
        .await
        .unwrap();
        let body = response_json(resp).await;
        assert_eq!(body["choices"][0]["message"]["content"], json!("patched content"));
        assert_eq!(body["model"], json!("patched-model"));
        assert_eq!(body["usage"]["prompt_tokens"], json!(3));
        assert_eq!(body["usage"]["completion_tokens"], json!(4));
        assert_eq!(body["usage"]["total_tokens"], json!(7));
        let calls = hook_calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, plugins::Hook::UpstreamAfter);
        assert_eq!(calls[0].1["content"], json!("raw-model-output"));
        assert_eq!(calls[0].1["model"], json!("gpt-4o"));
    }

    #[tokio::test]
    async fn upstream_after_observes_streaming_end() {
        let (plugins, hook_calls) = plugin_manager_for(
            "upstream.after",
            "observe",
            &["response.content.read"],
            plugins::HookOutput::observe(),
        );
        let backend_calls = Arc::new(Mutex::new(Vec::new()));
        let state = AppState {
            backend: Arc::new(RecordingBackend {
                reply: "streamed-hello".to_string(),
                calls: backend_calls,
            }),
            api_key: None,
            plugins,
            pool: None,
            default_group: None,
        };
        let resp = call_chat(
            state,
            json!({
                "model": "gpt-4o",
                "stream": true,
                "messages": [{"role": "user", "content": "hi"}]
            }),
        )
        .await
        .unwrap();
        let bytes = axum::body::to_bytes(resp.into_body(), 10_000_000)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("chat.completion.chunk"), "sse: {text}");
        assert!(text.contains("[DONE]"), "sse: {text}");
        let calls = hook_calls.lock().unwrap();
        assert_eq!(calls.len(), 1, "upstream.after not dispatched at stream end");
        assert_eq!(calls[0].0, plugins::Hook::UpstreamAfter);
        assert_eq!(calls[0].1["content"], json!("streamed-hello"));
        assert_eq!(calls[0].1["stream"], json!(true));
        assert_eq!(calls[0].1["model"], json!("gpt-4o"));
    }

    #[test]
    fn capability_fields_resolve_and_reject_conflicts() {
        let resolve = |v: Value| resolve_capability_fields(&req(v));
        assert_eq!(
            resolve(json!({"capability": "deep_research", "messages": []})).unwrap(),
            Some(Capability::DeepResearch { heavy: false })
        );
        assert_eq!(
            resolve(json!({"deep_research": true, "messages": []})).unwrap(),
            Some(Capability::DeepResearch { heavy: false })
        );
        assert_eq!(
            resolve(json!({"deep_research": {"heavy": true}, "messages": []})).unwrap(),
            Some(Capability::DeepResearch { heavy: true })
        );
        assert_eq!(
            resolve(json!({"capability": "deep_research_heavy", "messages": []})).unwrap(),
            Some(Capability::DeepResearch { heavy: true })
        );
        assert_eq!(
            resolve(json!({"study_mode": true, "messages": []})).unwrap(),
            Some(Capability::Study)
        );
        let gh = resolve(json!({
            "github": {"repos": ["openai/codex"], "all": false, "connector_id": "conn-github"},
            "messages": []
        }))
        .unwrap()
        .unwrap();
        let cfg = gh.github().unwrap();
        assert_eq!(cfg.repos, vec!["openai/codex"]);
        assert_eq!(cfg.connector_id.as_deref(), Some("conn-github"));

        // Unknown capability / bad repo / conflicting intents are 400.
        let err = resolve(json!({"capability": "bogus", "messages": []})).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.body()["error"]["code"], json!("invalid_capability"));
        let err = resolve(json!({"github": {"repos": ["not-a-repo"]}, "messages": []}))
            .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        let err = resolve(json!({
            "capability": "study",
            "deep_research": true,
            "messages": []
        }))
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert!(err.body()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("conflicting capability"));

        let err = validate_capability_conflicts(
            Some(&Capability::DeepResearch { heavy: false }),
            true,
            None,
        )
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.body()["error"]["code"], json!("unsupported_combination"));
        assert!(err.body()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("web_search"));
        let err = validate_capability_conflicts(
            Some(&Capability::Study),
            false,
            Some("extended"),
        )
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert!(err.body()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("thinking_effort"));

        // Deep Research / GitHub connectors reject temporary chats (history=false).
        for cap in [
            Capability::DeepResearch { heavy: false },
            Capability::DeepResearch { heavy: true },
            Capability::Github {
                config: capability::GithubCapability::default(),
            },
        ] {
            let err = validate_capability_history(Some(&cap), false).unwrap_err();
            assert_eq!(err.status, StatusCode::BAD_REQUEST);
            assert_eq!(err.body()["error"]["code"], json!("unsupported_combination"));
            assert!(err.body()["error"]["message"]
                .as_str()
                .unwrap()
                .contains("history=false"));
            assert!(validate_capability_history(Some(&cap), true).is_ok());
        }
        assert!(validate_capability_history(Some(&Capability::Study), false).is_ok());
        assert!(validate_capability_history(None, false).is_ok());
    }

    #[tokio::test]
    async fn capability_reaches_backend_and_conflict_is_400() {
        let backend_calls = Arc::new(Mutex::new(Vec::new()));
        let state = AppState {
            backend: Arc::new(RecordingBackend {
                reply: "ok".to_string(),
                calls: backend_calls.clone(),
            }),
            api_key: None,
            plugins: Arc::new(plugins::PluginManager::new()),
            pool: None,
            default_group: None,
        };
        let resp = call_chat(
            state.clone(),
            json!({
                "model": "gpt-5-5-deep-research",
                "deep_research": {"heavy": true},
                "messages": [{"role": "user", "content": "hi"}]
            }),
        )
        .await
        .unwrap();
        let body = response_json(resp).await;
        assert_eq!(body["choices"][0]["message"]["content"], json!("ok"));
        {
            let calls = backend_calls.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].model, "gpt-5-5");
            assert_eq!(
                calls[0].capability,
                Some(Capability::DeepResearch { heavy: true })
            );
        }
        let err = call_chat(
            state.clone(),
            json!({
                "model": "gpt-5-5",
                "capability": "study",
                "web_search": true,
                "messages": [{"role": "user", "content": "hi"}]
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.body()["error"]["code"], json!("unsupported_combination"));
        let err = call_chat(
            state.clone(),
            json!({
                "model": "gpt-5-5",
                "capability": "study",
                "extended_thinking": true,
                "messages": [{"role": "user", "content": "hi"}]
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        for payload in [
            json!({
                "model": "gpt-5-5",
                "capability": "deep_research",
                "history": false,
                "messages": [{"role": "user", "content": "hi"}]
            }),
            json!({
                "model": "gpt-5-5",
                "capability": "github",
                "history_and_training_disabled": true,
                "messages": [{"role": "user", "content": "hi"}]
            }),
        ] {
            let err = call_chat(state.clone(), payload).await.unwrap_err();
            assert_eq!(err.status, StatusCode::BAD_REQUEST);
            assert_eq!(err.body()["error"]["code"], json!("unsupported_combination"));
            assert!(err.body()["error"]["message"]
                .as_str()
                .unwrap()
                .contains("history=false"));
        }
        assert_eq!(backend_calls.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn model_resolve_mapping_preserves_model_suffix_capability() {
        let (plugins, _) = plugin_manager_for(
            "model.resolve",
            "transform",
            &["request.metadata.read"],
            plugins::HookOutput::continue_with(json!({"model": "gpt-4o"})),
        );
        let backend_calls = Arc::new(Mutex::new(Vec::new()));
        let state = AppState {
            backend: Arc::new(RecordingBackend {
                reply: "ok".to_string(),
                calls: backend_calls.clone(),
            }),
            api_key: None,
            plugins,
            pool: None,
            default_group: None,
        };
        let resp = call_chat(
            state,
            json!({
                "model": "gpt-5-5-study",
                "messages": [{"role": "user", "content": "hi"}]
            }),
        )
        .await
        .unwrap();
        let body = response_json(resp).await;
        assert_eq!(body["model"], json!("gpt-4o"));
        let calls = backend_calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].model, "gpt-4o");
        assert_eq!(calls[0].capability, Some(Capability::Study));
    }

    #[test]
    fn request_patch_capability_clears_old_convenience_fields() {
        let mut chat = req(json!({
            "capability": "github",
            "deep_research": true,
            "study_mode": true,
            "github": {"repos": ["openai/codex"]},
            "messages": [{"role": "user", "content": "old"}]
        }));
        apply_request_patch(&mut chat, &json!({"capability": "study"}));
        assert_eq!(chat.capability.as_deref(), Some("study"));
        assert_eq!(chat.deep_research, None);
        assert_eq!(chat.study_mode, None);
        assert_eq!(chat.github, None);
        let resolved = resolve_capability_fields(&chat).unwrap().unwrap();
        assert_eq!(resolved, Capability::Study);
    }

    #[tokio::test]
    async fn upstream_patch_deep_research_false_keeps_model_suffix_capability() {
        let (plugins, _) = plugin_manager_for(
            "upstream.before",
            "transform",
            &["request.content.read", "capability.propose"],
            plugins::HookOutput::continue_with(json!({"deep_research": false})),
        );
        let backend_calls = Arc::new(Mutex::new(Vec::new()));
        let state = AppState {
            backend: Arc::new(RecordingBackend {
                reply: "ok".to_string(),
                calls: backend_calls.clone(),
            }),
            api_key: None,
            plugins,
            pool: None,
            default_group: None,
        };
        call_chat(
            state,
            json!({
                "model": "gpt-5-5-deep-research",
                "deep_research": true,
                "messages": [{"role": "user", "content": "hi"}]
            }),
        )
        .await
        .unwrap();
        let calls = backend_calls.lock().unwrap();
        assert_eq!(
            calls[0].capability,
            Some(Capability::DeepResearch { heavy: false })
        );
    }

    #[tokio::test]
    async fn upstream_patch_model_reruns_search_resolution_and_conflict_checks() {
        // Mapped to a search model: web_search becomes true.
        let (plugins, _) = plugin_manager_for(
            "upstream.before",
            "transform",
            &["request.content.read"],
            plugins::HookOutput::continue_with(json!({"model": "gpt-5-3-search"})),
        );
        let backend_calls = Arc::new(Mutex::new(Vec::new()));
        let state = AppState {
            backend: Arc::new(RecordingBackend {
                reply: "ok".to_string(),
                calls: backend_calls.clone(),
            }),
            api_key: None,
            plugins,
            pool: None,
            default_group: None,
        };
        let resp = call_chat(
            state,
            json!({"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]}),
        )
        .await
        .unwrap();
        let body = response_json(resp).await;
        assert_eq!(body["model"], json!("gpt-5-3"));
        {
            let calls = backend_calls.lock().unwrap();
            assert_eq!(calls[0].model, "gpt-5-3");
            assert!(calls[0].web_search);
        }

        // Search model + thinking_effort is rejected after patch model re-resolve.
        let (plugins, _) = plugin_manager_for(
            "upstream.before",
            "transform",
            &["request.content.read"],
            plugins::HookOutput::continue_with(json!({"model": "gpt-5-3-search"})),
        );
        let state = AppState {
            backend: Arc::new(RecordingBackend {
                reply: "never".to_string(),
                calls: Arc::new(Mutex::new(Vec::new())),
            }),
            api_key: None,
            plugins,
            pool: None,
            default_group: None,
        };
        let err = call_chat(
            state,
            json!({
                "model": "gpt-4o",
                "thinking_effort": "low",
                "messages": [{"role": "user", "content": "hi"}]
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.body()["error"]["code"], json!("unsupported_combination"));
    }

    #[tokio::test]
    async fn upstream_patch_capability_clears_convenience_fields() {
        let (plugins, _) = plugin_manager_for(
            "upstream.before",
            "transform",
            &["request.content.read", "capability.propose"],
            plugins::HookOutput::continue_with(json!({"capability": "study"})),
        );
        let backend_calls = Arc::new(Mutex::new(Vec::new()));
        let state = AppState {
            backend: Arc::new(RecordingBackend {
                reply: "ok".to_string(),
                calls: backend_calls.clone(),
            }),
            api_key: None,
            plugins,
            pool: None,
            default_group: None,
        };
        call_chat(
            state,
            json!({
                "model": "gpt-5-5",
                "capability": "github",
                "github": {"repos": ["openai/codex"]},
                "messages": [{"role": "user", "content": "hi"}]
            }),
        )
        .await
        .unwrap();
        let calls = backend_calls.lock().unwrap();
        assert_eq!(calls[0].capability, Some(Capability::Study));
    }

}
