//! Pure conversion layer for the extra API surfaces (`/v1/responses`,
//! `/v1/messages`, `/v1/search`, web-search citations).
//!
//! Clean-room reimplementation of the *observable behaviour* of the upstream
//! `services/protocol/{openai_v1_response,anthropic_v1_messages,
//! web_search_tool,openai_search}.py` modules: request JSON in, a flattened
//! prompt plus routing flags out; answer text plus sources in, response JSON
//! (or a stream-event sequence) out. No I/O, no backend calls, no clock and
//! no randomness — ids and timestamps are supplied by the caller so every
//! function here is deterministic and unit-testable. Only `serde` /
//! `serde_json` (and `std`) are used.
//!
//! Wiring note: this module is intentionally not referenced from `main.rs`
//! yet; the HTTP layer decides when to mount the routes and which backend
//! executes the prompt / search.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

// ---------------------------------------------------------------------------
// Shared types
// ---------------------------------------------------------------------------

/// One flattened conversation turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleMessage {
    pub role: String,
    pub text: String,
}

/// Token counts supplied by the caller (this layer never tokenizes for real;
/// see [`estimate_tokens`] for a rough fallback).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
}

impl TokenUsage {
    pub fn new(input_tokens: u64, output_tokens: u64) -> Self {
        Self {
            input_tokens,
            output_tokens,
        }
    }

    pub fn total_tokens(&self) -> u64 {
        self.input_tokens + self.output_tokens
    }

    /// Responses-API usage shape.
    pub fn to_responses_json(&self) -> Value {
        json!({
            "input_tokens": self.input_tokens,
            "input_tokens_details": {
                "text_tokens": self.input_tokens,
                "image_tokens": 0,
                "cached_tokens": 0,
            },
            "output_tokens": self.output_tokens,
            "output_tokens_details": { "reasoning_tokens": 0 },
            "total_tokens": self.total_tokens(),
        })
    }

    /// Anthropic Messages usage shape.
    pub fn to_anthropic_json(&self) -> Value {
        json!({
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
        })
    }
}

/// Rough token estimate (~4 chars/token, rounded up). Only a fallback for
/// callers without a real tokenizer; never present it as exact usage.
pub fn estimate_tokens(text: &str) -> u64 {
    (text.chars().count() as u64).div_ceil(4)
}

/// Flatten turns the same way `api::flatten_messages` does: `role: text`
/// blocks joined by a blank line. Empty turns are dropped.
pub fn flatten_prompt(messages: &[RoleMessage]) -> String {
    messages
        .iter()
        .filter(|m| !m.text.trim().is_empty())
        .map(|m| format!("{}: {}", m.role, m.text.trim()))
        .collect::<Vec<_>>()
        .join("\n\n")
}

fn str_field<'a>(body: &'a Value, key: &str) -> &'a str {
    body.get(key).and_then(Value::as_str).unwrap_or("")
}

fn model_or_auto(body: &Value) -> String {
    let model = str_field(body, "model").trim();
    if model.is_empty() {
        "auto".to_string()
    } else {
        model.to_string()
    }
}

fn stream_flag(body: &Value) -> bool {
    body.get("stream").and_then(Value::as_bool).unwrap_or(false)
}

/// Extract readable text from a content value: a plain string, or an array
/// of strings / part objects (`text`, `input_text`, `output_text`, where
/// `text` may itself be `{"value": ...}`). Non-text parts (images, …) are
/// skipped — this layer is text-only.
pub fn content_text(content: &Value) -> String {
    match content {
        Value::String(s) => s.trim().to_string(),
        Value::Array(parts) => parts
            .iter()
            .filter_map(part_text)
            .filter(|t| !t.is_empty())
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

fn part_text(part: &Value) -> Option<String> {
    match part {
        Value::String(s) => Some(s.trim().to_string()),
        Value::Object(map) => {
            let kind = map.get("type").and_then(Value::as_str).unwrap_or("text");
            if !matches!(kind, "text" | "input_text" | "output_text") {
                return None;
            }
            if let Some(s) = map.get("text").and_then(Value::as_str) {
                return Some(s.trim().to_string());
            }
            if let Some(s) = map
                .get("text")
                .and_then(|t| t.get("value"))
                .and_then(Value::as_str)
            {
                return Some(s.trim().to_string());
            }
            map.get("input_text")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_string())
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Web-search detection (web_search_tool.py behaviour)
// ---------------------------------------------------------------------------

/// Tool `type` values that request web search.
pub const WEB_SEARCH_TOOL_TYPES: [&str; 3] = [
    "web_search",
    "web_search_preview",
    "web_search_preview_2025_03_11",
];

/// Chat model names that imply web search even without a tool.
pub const SEARCH_MODEL_PREFIXES: [&str; 3] = [
    "gpt-4o-search-preview",
    "gpt-4o-mini-search-preview",
    "gpt-5-search-api",
];

fn tool_type(tool: &Value) -> &str {
    tool.get("type")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
}

/// True when `tools` contains a web-search tool. Mirrors upstream exactly:
/// if `tools` is a list it alone decides; only otherwise is `tool_choice`
/// consulted.
/// Extended-thinking effort from a request body
/// (thinking_effort / reasoning_effort / reasoning.effort / extended_thinking).
pub fn thinking_effort_from_body(body: &Value) -> Option<String> {
    if body.get("extended_thinking").and_then(Value::as_bool) == Some(true) {
        return Some("extended".to_string());
    }
    let raw = body.get("thinking_effort").and_then(Value::as_str)
        .or_else(|| body.get("reasoning_effort").and_then(Value::as_str))
        .or_else(|| body.get("reasoning").and_then(|r| r.get("effort")).and_then(Value::as_str))?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "low" | "medium" | "high" => Some(raw.trim().to_ascii_lowercase()),
        "extended" | "xhigh" => Some("extended".to_string()),
        _ => None,
    }
}

/// Formal-conversation mode from a request body: `"history": true`
/// (default) records in ChatGPT history; `"history": false` (or
/// `"history_and_training_disabled": true`) is a temporary chat.
pub fn history_from_body(body: &Value) -> bool {
    if let Some(h) = body.get("history").and_then(Value::as_bool) { return h; }
    if let Some(d) = body.get("history_and_training_disabled").and_then(Value::as_bool) { return !d; }
    true
}

pub fn has_web_search_tool(body: &Value) -> bool {
    if let Some(tools) = body.get("tools").and_then(Value::as_array) {
        return tools
            .iter()
            .any(|t| WEB_SEARCH_TOOL_TYPES.contains(&tool_type(t)));
    }
    match body.get("tool_choice") {
        Some(choice) => WEB_SEARCH_TOOL_TYPES.contains(&tool_type(choice)),
        None => false,
    }
}

/// True when a chat-style request wants web search by any signal: a
/// web-search tool, a `web_search_options` object, or a search model name
/// (exact prefix, or prefix followed by `-…`).
pub fn is_web_search_request(body: &Value) -> bool {
    if has_web_search_tool(body) {
        return true;
    }
    if body
        .get("web_search_options")
        .map(Value::is_object)
        .unwrap_or(false)
    {
        return true;
    }
    let model = str_field(body, "model").trim();
    SEARCH_MODEL_PREFIXES
        .iter()
        .any(|p| model == *p || model.starts_with(&format!("{p}-")))
}

/// True when `tools` contains any tool whose type is not in `allowed`.
pub fn has_unsupported_tools(body: &Value, allowed: &[&str]) -> bool {
    match body.get("tools").and_then(Value::as_array) {
        Some(tools) => tools
            .iter()
            .filter(|t| t.is_object())
            .any(|t| !allowed.contains(&tool_type(t))),
        None => false,
    }
}

/// Last non-empty user turn — the query a web search should run.
pub fn search_query_from_messages(messages: &[RoleMessage]) -> String {
    messages
        .iter()
        .rev()
        .find(|m| m.role.eq_ignore_ascii_case("user") && !m.text.trim().is_empty())
        .map(|m| m.text.trim().to_string())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Search citations: private-use annotation cleanup, sources, annotations
// ---------------------------------------------------------------------------

/// One normalized search source.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    pub title: String,
    pub url: String,
    #[serde(default)]
    pub snippet: String,
}

/// Normalize a search result's `sources` array: keep objects with a
/// non-empty URL, trim fields, de-duplicate by URL (first wins).
pub fn normalized_sources(result: &Value) -> Vec<Source> {
    let mut out: Vec<Source> = Vec::new();
    if let Some(items) = result.get("sources").and_then(Value::as_array) {
        for item in items {
            if !item.is_object() {
                continue;
            }
            let url = str_field(item, "url").trim().to_string();
            if url.is_empty() || out.iter().any(|s| s.url == url) {
                continue;
            }
            out.push(Source {
                title: str_field(item, "title").trim().to_string(),
                url,
                snippet: str_field(item, "snippet").trim().to_string(),
            });
        }
    }
    out
}

const ANNOTATION_START: char = '\u{e200}';
const ANNOTATION_END: char = '\u{e201}';
const ANNOTATION_SEP: char = '\u{e202}';

/// First human-readable annotation field: skips empties, pure numbers and
/// internal markers (`turn…`, `source…`).
fn readable_annotation_part(parts: &[&str]) -> String {
    for part in parts {
        let value = part.trim();
        let lower = value.to_lowercase();
        let internal = lower.starts_with("turn")
            || lower.starts_with("source")
            || (!value.is_empty() && value.chars().all(|c| c.is_ascii_digit()));
        if !value.is_empty() && !internal {
            return value.to_string();
        }
    }
    String::new()
}

fn render_annotation(inner: &str) -> String {
    let parts: Vec<&str> = inner.split(ANNOTATION_SEP).collect();
    let kind = parts.first().map(|p| p.trim().to_lowercase()).unwrap_or_default();
    let data: Vec<&str> = parts.iter().skip(1).copied().collect();
    if kind == "url" {
        let label = data.first().map(|s| s.trim()).unwrap_or("");
        let url = data.get(1).map(|s| s.trim()).unwrap_or("");
        if !label.is_empty() && (url.starts_with("http://") || url.starts_with("https://")) {
            return format!("{label} ({url})");
        }
        return if label.is_empty() {
            url.to_string()
        } else {
            label.to_string()
        };
    }
    // "cite" and every other kind: surface the first readable field.
    readable_annotation_part(&data)
}

/// Rewrite ChatGPT's private-use citation markers
/// (`\u{e200}kind\u{e202}field…\u{e201}`) into readable text, drop an
/// unterminated trailing marker, and pull punctuation back against the
/// preceding word (`word .` → `word.`).
pub fn clean_search_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        match rest.find(ANNOTATION_START) {
            None => {
                out.push_str(rest);
                break;
            }
            Some(start) => {
                out.push_str(&rest[..start]);
                let after = &rest[start + ANNOTATION_START.len_utf8()..];
                match after.find(ANNOTATION_END) {
                    Some(end) => {
                        out.push_str(&render_annotation(&after[..end]));
                        rest = &after[end + ANNOTATION_END.len_utf8()..];
                    }
                    // Unterminated marker: drop it and everything after.
                    None => break,
                }
            }
        }
    }
    // Collapse whitespace before sentence punctuation.
    let mut cleaned = String::with_capacity(out.len());
    let mut chars = out.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_whitespace() {
            let mut lookahead = chars.clone();
            let mut skipped = String::new();
            while let Some(&next) = lookahead.peek() {
                if next.is_whitespace() {
                    skipped.push(lookahead.next().unwrap());
                } else {
                    break;
                }
            }
            match lookahead.peek() {
                Some(p) if ".,;:!?".contains(*p) => {
                    // Drop the whitespace run; punctuation follows directly.
                    for _ in 0..skipped.chars().count() {
                        chars.next();
                    }
                }
                _ => cleaned.push(c),
            }
        } else {
            cleaned.push(c);
        }
    }
    cleaned.trim().to_string()
}

/// Clean `answer`, append a numbered `Sources:` list, and return the text
/// plus `url_citation` annotations pointing at each URL inside that list.
/// Annotation indices count Unicode scalar values (chars), matching the
/// upstream Python `len()` semantics — not bytes.
pub fn text_with_citations(answer: &str, sources: &[Source]) -> (String, Vec<Value>) {
    let mut text = clean_search_text(answer);
    let mut annotations: Vec<Value> = Vec::new();
    if !sources.is_empty() {
        if !text.is_empty() {
            text.push_str("\n\n");
        }
        text.push_str("Sources:\n");
        for (i, source) in sources.iter().enumerate() {
            let title = if source.title.is_empty() {
                source.url.as_str()
            } else {
                source.title.as_str()
            };
            text.push_str(&format!("{}. {}", i + 1, title));
            text.push_str(" - ");
            let start = text.chars().count();
            text.push_str(&source.url);
            annotations.push(json!({
                "type": "url_citation",
                "start_index": start,
                "end_index": text.chars().count(),
                "url": source.url,
                "title": title,
            }));
            text.push('\n');
        }
    }
    (text.trim().to_string(), annotations)
}

/// [`text_with_citations`] over a raw search result
/// (`{"answer": …, "sources": […]}`).
pub fn text_with_url_citations(result: &Value) -> (String, Vec<Value>) {
    let answer = str_field(result, "answer");
    text_with_citations(answer, &normalized_sources(result))
}

// ---------------------------------------------------------------------------
// /v1/responses (openai_v1_response.py behaviour, text path)
// ---------------------------------------------------------------------------

/// Injected when the request carries tools this backend cannot execute, so
/// the model does not claim to have run them.
pub const TOOL_UNAVAILABLE_SYSTEM_MESSAGE: &str = "This compatibility backend cannot execute local tools, shell commands, non-search tools, \
or file operations. Do not claim to have run tools or inspected external resources. \
If a user asks you to use a tool, say that tool execution is unavailable through this backend.";

const RESPONSE_PART_TYPES: [&str; 6] = [
    "text",
    "input_text",
    "output_text",
    "image_url",
    "input_image",
    "image",
];

fn is_response_content_part(value: &Value) -> bool {
    let Some(map) = value.as_object() else {
        return false;
    };
    let kind = map.get("type").and_then(Value::as_str).unwrap_or("").trim();
    RESPONSE_PART_TYPES.contains(&kind) || (map.contains_key("image_url") && kind != "message")
}

/// Convert a Responses `input` (+ `instructions`) into turns. `input` may be
/// a string, a single message/part object, or an array mixing message
/// objects (`{role, content}`) and bare content parts (grouped into one
/// user turn). Image parts contribute no text.
pub fn messages_from_input(input: &Value, instructions: Option<&str>) -> Vec<RoleMessage> {
    let mut messages: Vec<RoleMessage> = Vec::new();
    if let Some(system) = instructions.map(str::trim).filter(|s| !s.is_empty()) {
        messages.push(RoleMessage {
            role: "system".to_string(),
            text: system.to_string(),
        });
    }
    let mut push = |messages: &mut Vec<RoleMessage>, role: &str, text: String| {
        if !text.trim().is_empty() {
            messages.push(RoleMessage {
                role: if role.trim().is_empty() {
                    "user".to_string()
                } else {
                    role.trim().to_string()
                },
                text: text.trim().to_string(),
            });
        }
    };
    match input {
        Value::String(s) => push(&mut messages, "user", s.clone()),
        Value::Object(_) => {
            if is_response_content_part(input) {
                push(&mut messages, "user", content_text(&Value::Array(vec![input.clone()])));
            } else {
                let role = str_field(input, "role");
                let text = content_text(input.get("content").unwrap_or(&Value::Null));
                push(&mut messages, role, text);
            }
        }
        Value::Array(items) => {
            if !items.is_empty() && items.iter().all(is_response_content_part) {
                push(&mut messages, "user", content_text(input));
                return messages;
            }
            let mut pending: Vec<Value> = Vec::new();
            for item in items {
                if is_response_content_part(item) {
                    pending.push(item.clone());
                    continue;
                }
                if !pending.is_empty() {
                    let text = content_text(&Value::Array(std::mem::take(&mut pending)));
                    push(&mut messages, "user", text);
                }
                match item {
                    Value::String(s) => push(&mut messages, "user", s.clone()),
                    Value::Object(_) => {
                        let role = str_field(item, "role");
                        let text = content_text(item.get("content").unwrap_or(&Value::Null));
                        push(&mut messages, role, text);
                    }
                    _ => {}
                }
            }
            if !pending.is_empty() {
                let text = content_text(&Value::Array(pending));
                push(&mut messages, "user", text);
            }
        }
        _ => {}
    }
    messages
}

/// Parsed `/v1/responses` request, ready for a text backend or a search.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponsesRequest {
    pub model: String,
    pub stream: bool,
    /// A web-search tool was requested (any of [`WEB_SEARCH_TOOL_TYPES`]).
    pub web_search: bool,
    /// Tools other than web-search / image-generation were requested; the
    /// prompt then carries [`TOOL_UNAVAILABLE_SYSTEM_MESSAGE`] and the
    /// caller should not take the search path.
    pub unsupported_tools: bool,
    pub messages: Vec<RoleMessage>,
    pub prompt: String,
    /// Last user turn, for the web-search path.
    pub search_query: String,
}

pub fn parse_responses_request(body: &Value) -> ResponsesRequest {
    let instructions = body.get("instructions").and_then(Value::as_str);
    let mut messages = messages_from_input(body.get("input").unwrap_or(&Value::Null), instructions);
    let mut allowed: Vec<&str> = vec!["image_generation"];
    allowed.extend(WEB_SEARCH_TOOL_TYPES);
    let unsupported_tools = has_unsupported_tools(body, &allowed);
    if unsupported_tools {
        messages.insert(
            0,
            RoleMessage {
                role: "system".to_string(),
                text: TOOL_UNAVAILABLE_SYSTEM_MESSAGE.to_string(),
            },
        );
    }
    let search_query = search_query_from_messages(&messages);
    let prompt = flatten_prompt(&messages);
    ResponsesRequest {
        model: model_or_auto(body),
        stream: stream_flag(body),
        web_search: has_web_search_tool(body),
        unsupported_tools,
        messages,
        prompt,
        search_query,
    }
}

/// One assistant message output item.
pub fn text_output_item(text: &str, item_id: &str, status: &str, annotations: &[Value]) -> Value {
    json!({
        "id": item_id,
        "type": "message",
        "status": status,
        "role": "assistant",
        "content": [{
            "type": "output_text",
            "text": text,
            "annotations": annotations,
        }],
    })
}

/// One `web_search_call` output item.
pub fn web_search_call_item(query: &str, item_id: &str, status: &str, sources: &[Source]) -> Value {
    let mut action = json!({
        "type": "search",
        "query": query,
        "queries": [query],
    });
    if !sources.is_empty() {
        action["sources"] = Value::Array(
            sources
                .iter()
                .filter(|s| !s.url.is_empty())
                .map(|s| json!({"type": "url", "url": s.url}))
                .collect(),
        );
    }
    json!({
        "id": item_id,
        "type": "web_search_call",
        "status": status,
        "action": action,
    })
}

fn response_object(
    response_id: &str,
    model: &str,
    created_at: i64,
    status: &str,
    output: Vec<Value>,
    usage: Option<TokenUsage>,
) -> Value {
    let mut response = json!({
        "id": response_id,
        "object": "response",
        "created_at": created_at,
        "status": status,
        "error": null,
        "incomplete_details": null,
        "model": model,
        "output": output,
        "parallel_tool_calls": false,
    });
    if let Some(usage) = usage {
        response["usage"] = usage.to_responses_json();
    }
    response
}

/// Non-streaming `/v1/responses` body for a plain text answer.
pub fn build_responses_response(
    response_id: &str,
    item_id: &str,
    model: &str,
    created_at: i64,
    text: &str,
    annotations: &[Value],
    usage: Option<TokenUsage>,
) -> Value {
    response_object(
        response_id,
        model,
        created_at,
        "completed",
        vec![text_output_item(text, item_id, "completed", annotations)],
        usage,
    )
}

/// Non-streaming `/v1/responses` body for a web-search answer: a
/// `web_search_call` item followed by the cited message item. `text` and
/// `annotations` normally come from [`text_with_url_citations`].
pub fn build_responses_search_response(
    response_id: &str,
    search_item_id: &str,
    item_id: &str,
    model: &str,
    created_at: i64,
    query: &str,
    text: &str,
    annotations: &[Value],
    sources: &[Source],
    usage: Option<TokenUsage>,
) -> Value {
    response_object(
        response_id,
        model,
        created_at,
        "completed",
        vec![
            web_search_call_item(query, search_item_id, "completed", sources),
            text_output_item(text, item_id, "completed", annotations),
        ],
        usage,
    )
}

/// `response.created` stream event.
pub fn response_created_event(response_id: &str, model: &str, created_at: i64) -> Value {
    json!({
        "type": "response.created",
        "response": response_object(response_id, model, created_at, "in_progress", vec![], None),
    })
}

/// `response.completed` stream event wrapping the final output items.
pub fn response_completed_event(
    response_id: &str,
    model: &str,
    created_at: i64,
    output: Vec<Value>,
    usage: Option<TokenUsage>,
) -> Value {
    json!({
        "type": "response.completed",
        "response": response_object(response_id, model, created_at, "completed", output, usage),
    })
}

/// Full stream-event sequence for a text answer delivered as `deltas`
/// (their concatenation is the final text).
pub fn responses_stream_events(
    response_id: &str,
    item_id: &str,
    model: &str,
    created_at: i64,
    deltas: &[String],
    annotations: &[Value],
    usage: Option<TokenUsage>,
) -> Vec<Value> {
    let full_text: String = deltas.concat();
    let mut events = vec![
        response_created_event(response_id, model, created_at),
        json!({
            "type": "response.output_item.added",
            "output_index": 0,
            "item": text_output_item("", item_id, "in_progress", &[]),
        }),
    ];
    for delta in deltas {
        events.push(json!({
            "type": "response.output_text.delta",
            "item_id": item_id,
            "output_index": 0,
            "content_index": 0,
            "delta": delta,
        }));
    }
    let item = text_output_item(&full_text, item_id, "completed", annotations);
    events.push(json!({
        "type": "response.output_text.done",
        "item_id": item_id,
        "output_index": 0,
        "content_index": 0,
        "text": full_text,
    }));
    events.push(json!({
        "type": "response.output_item.done",
        "output_index": 0,
        "item": item.clone(),
    }));
    events.push(response_completed_event(
        response_id,
        model,
        created_at,
        vec![item],
        usage,
    ));
    events
}

/// Full stream-event sequence for a web-search answer, in upstream order:
/// search item lifecycle first, then the cited message as a single delta.
#[allow(clippy::too_many_arguments)]
pub fn responses_search_stream_events(
    response_id: &str,
    search_item_id: &str,
    item_id: &str,
    model: &str,
    created_at: i64,
    query: &str,
    text: &str,
    annotations: &[Value],
    sources: &[Source],
    usage: Option<TokenUsage>,
) -> Vec<Value> {
    let search_item = web_search_call_item(query, search_item_id, "completed", sources);
    let message_item = text_output_item(text, item_id, "completed", annotations);
    let mut events = vec![
        response_created_event(response_id, model, created_at),
        json!({
            "type": "response.output_item.added",
            "output_index": 0,
            "item": web_search_call_item(query, search_item_id, "in_progress", &[]),
        }),
        json!({"type": "response.web_search_call.in_progress", "output_index": 0, "item_id": search_item_id}),
        json!({"type": "response.web_search_call.searching", "output_index": 0, "item_id": search_item_id}),
        json!({"type": "response.web_search_call.completed", "output_index": 0, "item_id": search_item_id}),
        json!({"type": "response.output_item.done", "output_index": 0, "item": search_item.clone()}),
        json!({
            "type": "response.output_item.added",
            "output_index": 1,
            "item": text_output_item("", item_id, "in_progress", annotations),
        }),
    ];
    if !text.is_empty() {
        events.push(json!({
            "type": "response.output_text.delta",
            "item_id": item_id,
            "output_index": 1,
            "content_index": 0,
            "delta": text,
        }));
    }
    events.push(json!({
        "type": "response.output_text.done",
        "item_id": item_id,
        "output_index": 1,
        "content_index": 0,
        "text": text,
    }));
    events.push(json!({
        "type": "response.output_item.done",
        "output_index": 1,
        "item": message_item.clone(),
    }));
    events.push(response_completed_event(
        response_id,
        model,
        created_at,
        vec![search_item, message_item],
        usage,
    ));
    events
}

// ---------------------------------------------------------------------------
// /v1/messages (anthropic_v1_messages.py behaviour)
// ---------------------------------------------------------------------------

/// Short tool rule substituted when the system prompt is Claude Code's,
/// whose own prompt already explains tool use at length.
pub const XML_TOOL_RULE: &str = "Tool output adapter: when calling tools, output ONLY this XML and no prose/markdown:\n\
<tool_calls><tool_call><tool_name>TOOL_NAME</tool_name><parameters><PARAM><![CDATA[value]]></PARAM></parameters></tool_call></tool_calls>";

/// Render Anthropic `tools` (`{name, description, input_schema}`, also
/// accepting OpenAI-style `{function: {...}}`) as a system-prompt block
/// instructing the model to emit XML tool calls. Empty when no usable tool.
pub fn build_tool_prompt(tools: &Value) -> String {
    let Some(tools) = tools.as_array() else {
        return String::new();
    };
    let mut blocks: Vec<String> = Vec::new();
    for tool in tools {
        if !tool.is_object() {
            continue;
        }
        let function = tool.get("function").filter(|f| f.is_object());
        let pick = |key: &str| -> &str {
            let direct = str_field(tool, key);
            if !direct.is_empty() {
                return direct;
            }
            function.map(|f| str_field(f, key)).unwrap_or("")
        };
        let name = pick("name").trim();
        if name.is_empty() {
            continue;
        }
        let schema = tool
            .get("input_schema")
            .or_else(|| tool.get("parameters"))
            .or_else(|| function.and_then(|f| f.get("input_schema")))
            .or_else(|| function.and_then(|f| f.get("parameters")))
            .cloned()
            .unwrap_or_else(|| json!({}));
        blocks.push(format!(
            "Tool: {}\nDescription: {}\nParameters: {}",
            name,
            pick("description").trim(),
            schema
        ));
    }
    if blocks.is_empty() {
        return String::new();
    }
    format!(
        "Available tools:\n{}\n\nTool use rules:\n\
- If the user asks to list/read/search files, inspect project state, run a command, or answer from local code, you MUST call a suitable tool first. Do not say you cannot access files.\n\
- To call tools, output ONLY XML and no prose/markdown:\n\
<tool_calls><tool_call><tool_name>TOOL_NAME</tool_name><parameters><PARAM><![CDATA[value]]></PARAM></parameters></tool_call></tool_calls>\n\
- Put parameters under <parameters> using the exact schema names.",
        blocks.join("\n")
    )
}

/// System prompt text from an Anthropic `system` value (string or text
/// blocks), with the tool prompt merged in.
pub fn anthropic_system_text(system: &Value, tools: &Value) -> String {
    let base = content_text(system);
    let extra = if base.contains("You are Claude Code") {
        // Only swap in the short rule when tools were actually offered.
        if build_tool_prompt(tools).is_empty() {
            String::new()
        } else {
            XML_TOOL_RULE.to_string()
        }
    } else {
        build_tool_prompt(tools)
    };
    match (base.is_empty(), extra.is_empty()) {
        (true, _) => extra,
        (_, true) => base,
        _ => format!("{base}\n\n{extra}"),
    }
}

/// Text of one Anthropic content block. `tool_use` history is replayed as
/// the same XML the model is asked to emit; `tool_result` becomes a plain
/// labelled line (its content may be a string or nested blocks). Image and
/// unknown blocks contribute nothing.
pub fn anthropic_block_text(block: &Value) -> String {
    match block {
        Value::String(s) => s.trim().to_string(),
        Value::Object(map) => match map.get("type").and_then(Value::as_str).unwrap_or("") {
            "text" => str_field(block, "text").trim().to_string(),
            "tool_use" => format!(
                "<tool_calls><tool_call><tool_name>{}</tool_name><parameters>{}</parameters></tool_call></tool_calls>",
                str_field(block, "name"),
                block.get("input").cloned().unwrap_or_else(|| json!({}))
            ),
            "tool_result" => {
                let inner = match block.get("content") {
                    Some(Value::String(s)) => s.trim().to_string(),
                    Some(Value::Array(_)) => content_text(block.get("content").unwrap()),
                    Some(other) => other.to_string(),
                    None => String::new(),
                };
                format!("Tool result {}: {}", str_field(block, "tool_use_id"), inner)
                    .trim()
                    .to_string()
            }
            _ => String::new(),
        },
        _ => String::new(),
    }
}

/// Parsed `/v1/messages` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnthropicRequest {
    pub model: String,
    pub stream: bool,
    pub max_tokens: Option<u64>,
    pub system: String,
    pub has_tools: bool,
    pub messages: Vec<RoleMessage>,
    pub prompt: String,
}

pub fn parse_anthropic_request(body: &Value) -> AnthropicRequest {
    let tools = body.get("tools").cloned().unwrap_or(Value::Null);
    let has_tools = tools.as_array().map(|t| !t.is_empty()).unwrap_or(false);
    let system = anthropic_system_text(body.get("system").unwrap_or(&Value::Null), &tools);

    let mut messages: Vec<RoleMessage> = Vec::new();
    if !system.is_empty() {
        messages.push(RoleMessage {
            role: "system".to_string(),
            text: system.clone(),
        });
    }
    if let Some(items) = body.get("messages").and_then(Value::as_array) {
        for item in items {
            if !item.is_object() {
                continue;
            }
            let role = {
                let r = str_field(item, "role").trim();
                if r.is_empty() { "user" } else { r }
            };
            let text = match item.get("content") {
                Some(Value::String(s)) => s.trim().to_string(),
                Some(Value::Array(blocks)) => blocks
                    .iter()
                    .map(anthropic_block_text)
                    .filter(|t| !t.is_empty())
                    .collect::<Vec<_>>()
                    .join("\n"),
                _ => String::new(),
            };
            if !text.is_empty() {
                messages.push(RoleMessage {
                    role: role.to_string(),
                    text,
                });
            }
        }
    }
    let prompt = flatten_prompt(&messages);
    AnthropicRequest {
        model: model_or_auto(body),
        stream: stream_flag(body),
        max_tokens: body.get("max_tokens").and_then(Value::as_u64),
        system,
        has_tools,
        messages,
        prompt,
    }
}

// --- XML tool-call parsing (model output -> Anthropic tool_use blocks) ---

fn html_unescape(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Inner text of the first `<tag>…</tag>` (case-insensitive), unwrapping a
/// CDATA section and unescaping entities. Empty when absent.
pub fn xml_value(text: &str, tag: &str) -> String {
    let lower = text.to_lowercase();
    let open = format!("<{}", tag.to_lowercase());
    let Some(start) = lower.find(&open) else {
        return String::new();
    };
    let Some(gt) = lower[start..].find('>') else {
        return String::new();
    };
    let inner_start = start + gt + 1;
    let close = format!("</{}>", tag.to_lowercase());
    let Some(end) = lower[inner_start..].find(&close) else {
        return String::new();
    };
    let inner = text[inner_start..inner_start + end].trim();
    let inner = inner
        .strip_prefix("<![CDATA[")
        .and_then(|s| s.strip_suffix("]]>"))
        .unwrap_or(inner);
    html_unescape(inner).trim().to_string()
}

fn parse_tool_value(raw: &str) -> Value {
    let value = xml_value(&format!("<x>{raw}</x>"), "x");
    serde_json::from_str(&value).unwrap_or(Value::String(value))
}

/// Tool parameters: a JSON object if it parses as one, else child XML tags
/// (`<name>value</name>`), values JSON-parsed when possible.
pub fn parse_tool_params(raw: &str) -> Value {
    let raw = raw.trim();
    if let Ok(parsed) = serde_json::from_str::<Value>(raw) {
        if parsed.is_object() {
            return parsed;
        }
    }
    let mut map = serde_json::Map::new();
    let mut rest = raw;
    while let Some(lt) = rest.find('<') {
        let after = &rest[lt + 1..];
        if after.starts_with('/') || after.starts_with('!') {
            rest = after;
            continue;
        }
        let name_end = after
            .find(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '.' | '-')))
            .unwrap_or(after.len());
        if name_end == 0 {
            break;
        }
        let name = &after[..name_end];
        let value = xml_value(&rest[lt..], name);
        let close = format!("</{name}>");
        match rest[lt..].to_lowercase().find(&close.to_lowercase()) {
            Some(pos) => {
                map.insert(name.to_string(), parse_tool_value(&value));
                rest = &rest[lt + pos + close.len()..];
            }
            None => break,
        }
    }
    Value::Object(map)
}

const TOOL_TAGS: [&str; 4] = ["tool_calls", "tool_call", "function_call", "invoke"];

/// Remove tool-call markup (`<tool_calls>…`, `<tool_call>…`,
/// `<function_call>…`, `<invoke>…`) from model output.
pub fn strip_tool_markup(text: &str) -> String {
    let mut out = text.to_string();
    for tag in TOOL_TAGS {
        loop {
            let lower = out.to_lowercase();
            let open = format!("<{tag}");
            let Some(start) = lower.find(&open) else { break };
            // Word boundary after the tag name, so <tool_calls> is not
            // matched as <tool_call> etc.
            let after_name = start + open.len();
            if lower[after_name..]
                .chars()
                .next()
                .map(|c| c.is_alphanumeric() || c == '_')
                .unwrap_or(false)
            {
                break;
            }
            let close = format!("</{tag}>");
            match lower[start..].find(&close) {
                Some(pos) => {
                    let end = start + pos + close.len();
                    out.replace_range(start..end, "");
                }
                None => {
                    out.truncate(start);
                    break;
                }
            }
        }
    }
    out.trim().to_string()
}

/// Text that is safe to stream before tool markup begins.
pub fn streamable_text(text: &str) -> String {
    let lower = text.to_lowercase();
    let mut cut = text.len();
    for tag in TOOL_TAGS {
        if let Some(pos) = lower.find(&format!("<{tag}")) {
            cut = cut.min(pos);
        }
    }
    text[..cut].trim_end().to_string()
}

/// Parse XML tool calls out of model output (fenced code blocks ignored).
/// Returns `(name, input)` pairs in order.
pub fn parse_tool_calls(text: &str) -> Vec<(String, Value)> {
    // Drop fenced code blocks so examples are not executed.
    let mut cleaned = String::new();
    let mut in_fence = false;
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if !in_fence {
            cleaned.push_str(line);
            cleaned.push('\n');
        }
    }
    let mut calls = Vec::new();
    let mut rest: &str = &cleaned;
    loop {
        let lower = rest.to_lowercase();
        // Earliest opening tag among the single-call forms.
        let mut best: Option<(usize, &'static str)> = None;
        for tag in ["tool_call", "function_call", "invoke"] {
            let mut offset = 0;
            while let Some(rel) = lower[offset..].find(&format!("<{tag}")) {
                let pos = offset + rel;
                let after = pos + tag.len() + 1;
                let boundary = !lower[after..]
                    .chars()
                    .next()
                    .map(|c| c.is_alphanumeric() || c == '_')
                    .unwrap_or(false);
                if boundary {
                    if best.map(|(b, _)| pos < b).unwrap_or(true) {
                        best = Some((pos, tag));
                    }
                    break;
                }
                offset = pos + 1;
            }
        }
        let Some((start, tag)) = best else { break };
        let close = format!("</{tag}>");
        let Some(end_rel) = lower[start..].find(&close) else {
            break;
        };
        let block = &rest[start..start + end_rel + close.len()];
        let name = ["tool_name", "name", "function"]
            .iter()
            .map(|t| xml_value(block, t))
            .find(|v| !v.is_empty())
            .unwrap_or_default();
        if !name.is_empty() {
            let params = ["parameters", "input", "arguments"]
                .iter()
                .map(|t| xml_value(block, t))
                .find(|v| !v.is_empty())
                .unwrap_or_else(|| "{}".to_string());
            calls.push((name, parse_tool_params(&params)));
        }
        rest = &rest[start + end_rel + close.len()..];
    }
    calls
}

/// Anthropic content blocks + stop reason for a model answer. Tool calls
/// are only honoured when the request offered tools. `id_seed` makes the
/// generated `tool_use` ids deterministic (`toolu_{id_seed}_{n}`).
pub fn anthropic_content_blocks(
    text: &str,
    has_tools: bool,
    id_seed: &str,
) -> (Vec<Value>, &'static str) {
    let calls = if has_tools {
        parse_tool_calls(text)
    } else {
        Vec::new()
    };
    let visible = strip_tool_markup(text);
    if calls.is_empty() {
        return (vec![json!({"type": "text", "text": visible})], "end_turn");
    }
    let mut content: Vec<Value> = Vec::new();
    if !visible.is_empty() {
        content.push(json!({"type": "text", "text": visible}));
    }
    for (i, (name, input)) in calls.into_iter().enumerate() {
        content.push(json!({
            "type": "tool_use",
            "id": format!("toolu_{}_{}", id_seed, i + 1),
            "name": name,
            "input": input,
        }));
    }
    (content, "tool_use")
}

/// Non-streaming `/v1/messages` response body.
pub fn build_anthropic_response(
    message_id: &str,
    model: &str,
    text: &str,
    usage: TokenUsage,
    has_tools: bool,
) -> Value {
    let (content, stop_reason) = anthropic_content_blocks(text, has_tools, message_id);
    json!({
        "id": message_id,
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": content,
        "stop_reason": stop_reason,
        "stop_sequence": null,
        "usage": usage.to_anthropic_json(),
    })
}

/// Full Anthropic stream-event sequence for an answer delivered as deltas.
/// Text after tool markup starts is withheld and re-emitted as buffered
/// `tool_use` blocks, mirroring upstream.
pub fn anthropic_stream_events(
    message_id: &str,
    model: &str,
    deltas: &[String],
    usage: TokenUsage,
    has_tools: bool,
) -> Vec<Value> {
    let full_text: String = deltas.concat();
    let (content, stop_reason) = anthropic_content_blocks(&full_text, has_tools, message_id);
    let visible = if has_tools {
        streamable_text(&full_text)
    } else {
        full_text.clone()
    };

    let mut events = vec![json!({
        "type": "message_start",
        "message": {
            "id": message_id,
            "type": "message",
            "role": "assistant",
            "model": model,
            "content": [],
            "stop_reason": null,
            "stop_sequence": null,
            "usage": {"input_tokens": usage.input_tokens, "output_tokens": 0},
        },
    })];

    // Stream the visible text in the caller's delta chunks, truncated at
    // the visible boundary.
    let mut streamed = String::new();
    let mut text_open = false;
    if !has_tools || !visible.is_empty() {
        text_open = true;
        events.push(json!({
            "type": "content_block_start",
            "index": 0,
            "content_block": {"type": "text", "text": ""},
        }));
    }
    for delta in deltas {
        if streamed.len() >= visible.len() {
            break;
        }
        let remaining = &visible[streamed.len()..];
        let piece = if delta.len() <= remaining.len() && remaining.starts_with(delta.as_str()) {
            delta.clone()
        } else {
            remaining.to_string()
        };
        if piece.is_empty() {
            continue;
        }
        streamed.push_str(&piece);
        events.push(json!({
            "type": "content_block_delta",
            "index": 0,
            "delta": {"type": "text_delta", "text": piece},
        }));
    }
    if text_open {
        events.push(json!({"type": "content_block_stop", "index": 0}));
    }

    // Buffered non-text blocks (tool_use) after the text block.
    let mut index = if text_open { 1 } else { 0 };
    for block in content.iter().filter(|b| str_field(b, "type") == "tool_use") {
        events.push(json!({
            "type": "content_block_start",
            "index": index,
            "content_block": {
                "type": "tool_use",
                "id": block["id"],
                "name": block["name"],
                "input": {},
            },
        }));
        events.push(json!({
            "type": "content_block_delta",
            "index": index,
            "delta": {
                "type": "input_json_delta",
                "partial_json": block["input"].to_string(),
            },
        }));
        events.push(json!({"type": "content_block_stop", "index": index}));
        index += 1;
    }

    events.push(json!({
        "type": "message_delta",
        "delta": {"stop_reason": stop_reason, "stop_sequence": null},
        "usage": {"output_tokens": usage.output_tokens},
    }));
    events.push(json!({"type": "message_stop"}));
    events
}

// ---------------------------------------------------------------------------
// /v1/search (openai_search.py behaviour)
// ---------------------------------------------------------------------------

/// Default model reported for search when the request names none
/// (upstream `SEARCH_MODEL`).
pub const SEARCH_MODEL: &str = "gpt-5-5";

/// Parsed `/v1/search` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchRequest {
    pub query: String,
    pub model: String,
}

/// Upstream reads `body["prompt"]` and fails when it is missing; `query`
/// and `input` are accepted as fallbacks. Empty query is an error.
pub fn parse_search_request(body: &Value) -> Result<SearchRequest, String> {
    let query = ["prompt", "query", "input"]
        .iter()
        .map(|k| str_field(body, k).trim())
        .find(|v| !v.is_empty())
        .unwrap_or("");
    if query.is_empty() {
        return Err("prompt is required".to_string());
    }
    let model = str_field(body, "model").trim();
    Ok(SearchRequest {
        query: query.to_string(),
        model: if model.is_empty() {
            SEARCH_MODEL.to_string()
        } else {
            model.to_string()
        },
    })
}

/// Assemble a `/v1/search` response from a raw search result
/// (`{"answer": …, "sources": […]}`): cleaned answer, cited text with a
/// `Sources:` list, de-duplicated sources and `url_citation` annotations.
pub fn build_search_response(query: &str, model: &str, result: &Value) -> Value {
    let sources = normalized_sources(result);
    let answer = clean_search_text(str_field(result, "answer"));
    let (text, annotations) = text_with_citations(&answer, &sources);
    json!({
        "query": query,
        "model": model,
        "answer": answer,
        "text": text,
        "sources": sources,
        "annotations": annotations,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_search_detection() {
        assert!(has_web_search_tool(&json!({"tools": [{"type": "web_search"}]})));
        assert!(has_web_search_tool(
            &json!({"tools": [{"type": "function"}, {"type": "web_search_preview_2025_03_11"}]})
        ));
        assert!(!has_web_search_tool(&json!({"tools": [{"type": "function"}]})));
        // tools list present (even empty) decides alone; tool_choice ignored.
        assert!(!has_web_search_tool(
            &json!({"tools": [], "tool_choice": {"type": "web_search"}})
        ));
        assert!(has_web_search_tool(
            &json!({"tool_choice": {"type": "web_search_preview"}})
        ));
        assert!(!has_web_search_tool(&json!({})));

        assert!(is_web_search_request(&json!({"web_search_options": {}})));
        assert!(!is_web_search_request(&json!({"web_search_options": true})));
        assert!(is_web_search_request(&json!({"model": "gpt-4o-search-preview"})));
        assert!(is_web_search_request(
            &json!({"model": "gpt-5-search-api-2025-10-14"})
        ));
        assert!(!is_web_search_request(&json!({"model": "gpt-4o-search"})));
        assert!(!is_web_search_request(&json!({"model": "auto"})));

        assert!(has_unsupported_tools(
            &json!({"tools": [{"type": "web_search"}, {"type": "function"}]}),
            &WEB_SEARCH_TOOL_TYPES
        ));
        assert!(!has_unsupported_tools(
            &json!({"tools": [{"type": "web_search"}]}),
            &WEB_SEARCH_TOOL_TYPES
        ));
        assert!(!has_unsupported_tools(&json!({}), &WEB_SEARCH_TOOL_TYPES));
    }

    #[test]
    fn clean_search_text_annotations() {
        // url annotation -> "label (url)"
        let text = "See \u{e200}url\u{e202}Example\u{e202}https://example.com\u{e201}.";
        assert_eq!(clean_search_text(text), "See Example (https://example.com).");
        // cite annotation -> first readable field, internal markers skipped
        let text = "Fact\u{e200}cite\u{e202}turn0search1\u{e202}42\u{e202}Some Title\u{e201} holds .";
        assert_eq!(clean_search_text(text), "FactSome Title holds.");
        // unterminated trailing marker dropped
        assert_eq!(clean_search_text("done \u{e200}cite\u{e202}turn1"), "done");
        // punctuation pulled back, normal spacing kept
        assert_eq!(clean_search_text("a  ,  b !"), "a,  b!");
        assert_eq!(clean_search_text("  plain  "), "plain");
    }

    #[test]
    fn sources_dedup_and_citations() {
        let result = json!({
            "answer": "Answer.",
            "sources": [
                {"title": " One ", "url": "https://a.example", "snippet": "s"},
                {"title": "Dup", "url": "https://a.example"},
                {"title": "No URL", "url": "  "},
                "junk",
                {"url": "https://b.example"},
            ],
        });
        let sources = normalized_sources(&result);
        assert_eq!(sources.len(), 2);
        assert_eq!(sources[0].title, "One");

        let (text, annotations) = text_with_url_citations(&result);
        assert_eq!(
            text,
            "Answer.\n\nSources:\n1. One - https://a.example\n2. https://b.example - https://b.example"
        );
        assert_eq!(annotations.len(), 2);
        assert_eq!(annotations[0]["type"], "url_citation");
        let chars: Vec<char> = text.chars().collect();
        let start = annotations[0]["start_index"].as_u64().unwrap() as usize;
        let end = annotations[0]["end_index"].as_u64().unwrap() as usize;
        assert_eq!(
            chars[start..end].iter().collect::<String>(),
            "https://a.example"
        );
        // No sources -> cleaned answer only.
        let (text, annotations) = text_with_citations("hi \u{e200}cite\u{e202}T\u{e201}", &[]);
        assert_eq!(text, "hi T");
        assert!(annotations.is_empty());
    }

    #[test]
    fn responses_request_string_input() {
        let req = parse_responses_request(&json!({
            "model": "gpt-5",
            "instructions": "Be terse.",
            "input": "hello",
            "tools": [{"type": "web_search"}],
            "stream": true,
        }));
        assert_eq!(req.model, "gpt-5");
        assert!(req.stream && req.web_search && !req.unsupported_tools);
        assert_eq!(req.prompt, "system: Be terse.\n\nuser: hello");
        assert_eq!(req.search_query, "hello");
    }

    #[test]
    fn responses_request_array_input() {
        let req = parse_responses_request(&json!({
            "input": [
                {"role": "user", "content": [{"type": "input_text", "text": "first"}]},
                {"role": "assistant", "content": "reply"},
                {"type": "input_text", "text": "second"},
                {"type": "input_image", "image_url": "https://x/y.png"},
                {"role": "user", "content": "third"},
            ],
        }));
        assert_eq!(req.model, "auto");
        assert!(!req.web_search);
        assert_eq!(
            req.prompt,
            "user: first\n\nassistant: reply\n\nuser: second\n\nuser: third"
        );
        assert_eq!(req.search_query, "third");

        // Bare content-part array is one user turn.
        let req = parse_responses_request(&json!({
            "input": [{"type": "input_text", "text": "a"}, {"type": "text", "text": "b"}],
        }));
        assert_eq!(req.prompt, "user: a\nb");

        // Unsupported tools inject the disclaimer and block the search path.
        let req = parse_responses_request(&json!({
            "input": "hi",
            "tools": [{"type": "web_search"}, {"type": "function", "name": "f"}],
        }));
        assert!(req.web_search && req.unsupported_tools);
        assert!(req.prompt.starts_with("system: This compatibility backend"));
    }

    #[test]
    fn responses_response_and_stream() {
        let usage = TokenUsage::new(10, 5);
        let body = build_responses_response("resp_1", "msg_1", "auto", 123, "hi", &[], Some(usage));
        assert_eq!(body["object"], "response");
        assert_eq!(body["status"], "completed");
        assert_eq!(body["created_at"], 123);
        assert_eq!(body["output"][0]["type"], "message");
        assert_eq!(body["output"][0]["content"][0]["type"], "output_text");
        assert_eq!(body["output"][0]["content"][0]["text"], "hi");
        assert_eq!(body["usage"]["total_tokens"], 15);

        let deltas = vec!["he".to_string(), "llo".to_string()];
        let events = responses_stream_events("resp_1", "msg_1", "auto", 123, &deltas, &[], Some(usage));
        let types: Vec<&str> = events.iter().map(|e| e["type"].as_str().unwrap()).collect();
        assert_eq!(
            types,
            [
                "response.created",
                "response.output_item.added",
                "response.output_text.delta",
                "response.output_text.delta",
                "response.output_text.done",
                "response.output_item.done",
                "response.completed",
            ]
        );
        assert_eq!(events[4]["text"], "hello");
        assert_eq!(events[6]["response"]["output"][0]["content"][0]["text"], "hello");
    }

    #[test]
    fn responses_search_stream() {
        let sources = vec![Source {
            title: "T".into(),
            url: "https://a.example".into(),
            snippet: String::new(),
        }];
        let (text, annotations) = text_with_citations("Ans.", &sources);
        let events = responses_search_stream_events(
            "resp_1", "ws_1", "msg_1", "auto", 1, "q?", &text, &annotations, &sources, None,
        );
        let types: Vec<&str> = events.iter().map(|e| e["type"].as_str().unwrap()).collect();
        assert_eq!(
            types,
            [
                "response.created",
                "response.output_item.added",
                "response.web_search_call.in_progress",
                "response.web_search_call.searching",
                "response.web_search_call.completed",
                "response.output_item.done",
                "response.output_item.added",
                "response.output_text.delta",
                "response.output_text.done",
                "response.output_item.done",
                "response.completed",
            ]
        );
        let output = &events.last().unwrap()["response"]["output"];
        assert_eq!(output[0]["type"], "web_search_call");
        assert_eq!(output[0]["action"]["sources"][0]["url"], "https://a.example");
        assert_eq!(
            output[1]["content"][0]["annotations"][0]["type"],
            "url_citation"
        );
    }

    #[test]
    fn anthropic_request_parsing() {
        let req = parse_anthropic_request(&json!({
            "model": "claude-x",
            "max_tokens": 1024,
            "stream": true,
            "system": [{"type": "text", "text": "You are helpful."}],
            "messages": [
                {"role": "user", "content": "hi"},
                {"role": "assistant", "content": [
                    {"type": "text", "text": "checking"},
                    {"type": "tool_use", "id": "toolu_1", "name": "read", "input": {"path": "a.txt"}},
                ]},
                {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": "toolu_1",
                     "content": [{"type": "text", "text": "file body"}]},
                ]},
            ],
            "tools": [{"name": "read", "description": "Read a file",
                       "input_schema": {"type": "object"}}],
        }));
        assert_eq!(req.model, "claude-x");
        assert_eq!(req.max_tokens, Some(1024));
        assert!(req.stream && req.has_tools);
        assert!(req.system.starts_with("You are helpful.\n\nAvailable tools:"));
        assert!(req.prompt.contains("user: hi"));
        assert!(req.prompt.contains("<tool_name>read</tool_name>"));
        assert!(req.prompt.contains("Tool result toolu_1: file body"));
    }

    #[test]
    fn anthropic_response_and_tool_calls() {
        let usage = TokenUsage::new(7, 3);
        let body = build_anthropic_response("msg_1", "auto", "hello", usage, false);
        assert_eq!(body["type"], "message");
        assert_eq!(body["content"][0]["text"], "hello");
        assert_eq!(body["stop_reason"], "end_turn");
        assert_eq!(body["usage"]["input_tokens"], 7);

        let text = "Let me check.\n<tool_calls><tool_call><tool_name>read</tool_name>\
                    <parameters><path><![CDATA[a.txt]]></path><limit>5</limit></parameters>\
                    </tool_call></tool_calls>";
        let body = build_anthropic_response("msg_2", "auto", text, usage, true);
        assert_eq!(body["stop_reason"], "tool_use");
        assert_eq!(body["content"][0]["text"], "Let me check.");
        assert_eq!(body["content"][1]["type"], "tool_use");
        assert_eq!(body["content"][1]["name"], "read");
        assert_eq!(body["content"][1]["input"]["path"], "a.txt");
        assert_eq!(body["content"][1]["input"]["limit"], 5);

        // JSON parameters and no-tools mode.
        let calls = parse_tool_calls(
            "<tool_call><tool_name>f</tool_name><parameters>{\"x\": 1}</parameters></tool_call>",
        );
        assert_eq!(calls[0].1["x"], 1);
        let (_, stop) = anthropic_content_blocks(text, false, "seed");
        assert_eq!(stop, "end_turn");
        assert_eq!(streamable_text("abc<tool_call>…"), "abc");
    }

    #[test]
    fn anthropic_stream_events_shape() {
        let deltas = vec!["hel".to_string(), "lo".to_string()];
        let events = anthropic_stream_events("msg_1", "auto", &deltas, TokenUsage::new(2, 2), false);
        let types: Vec<&str> = events.iter().map(|e| e["type"].as_str().unwrap()).collect();
        assert_eq!(
            types,
            [
                "message_start",
                "content_block_start",
                "content_block_delta",
                "content_block_delta",
                "content_block_stop",
                "message_delta",
                "message_stop",
            ]
        );
        assert_eq!(events[5]["delta"]["stop_reason"], "end_turn");
        assert_eq!(events[5]["usage"]["output_tokens"], 2);

        // Tool markup is withheld from the text stream, emitted as tool_use.
        let deltas = vec![
            "ok ".to_string(),
            "<tool_call><tool_name>read</tool_name><parameters>{}</parameters></tool_call>".to_string(),
        ];
        let events = anthropic_stream_events("msg_2", "auto", &deltas, TokenUsage::new(2, 2), true);
        let tool_start = events
            .iter()
            .find(|e| e["content_block"]["type"] == "tool_use")
            .expect("tool_use block");
        assert_eq!(tool_start["content_block"]["name"], "read");
        assert_eq!(events[events.len() - 2]["delta"]["stop_reason"], "tool_use");
    }

    #[test]
    fn search_request_and_response() {
        let req = parse_search_request(&json!({"prompt": " rust news "})).unwrap();
        assert_eq!(req.query, "rust news");
        assert_eq!(req.model, SEARCH_MODEL);
        assert!(parse_search_request(&json!({})).is_err());
        assert_eq!(
            parse_search_request(&json!({"query": "q", "model": "m"})).unwrap().model,
            "m"
        );

        let body = build_search_response(
            "rust news",
            SEARCH_MODEL,
            &json!({
                "answer": "News\u{e200}cite\u{e202}turn0\u{e202}Blog\u{e201}.",
                "sources": [{"title": "Blog", "url": "https://blog.example"}],
            }),
        );
        assert_eq!(body["query"], "rust news");
        assert_eq!(body["answer"], "NewsBlog.");
        assert!(body["text"].as_str().unwrap().contains("Sources:\n1. Blog - https://blog.example"));
        assert_eq!(body["sources"][0]["url"], "https://blog.example");
        assert_eq!(body["annotations"][0]["type"], "url_citation");
    }

    #[test]
    fn helpers() {
        assert_eq!(estimate_tokens(""), 0);
        assert_eq!(estimate_tokens("abcd"), 1);
        assert_eq!(estimate_tokens("abcde"), 2);
        assert_eq!(content_text(&json!(" x ")), "x");
        assert_eq!(
            content_text(&json!([{"type": "text", "text": {"value": "v"}}, {"type": "image"}])),
            "v"
        );
    }
}
