//! Media / file pure-logic layer (clean-room).
//!
//! Everything here is deterministic value transformation: no network, no
//! filesystem access, no clock reads except [`now_unix_seconds`]. Callers in
//! the protocol / API layers own transport and persistence; this module owns
//! parameter validation, payload extraction, request/response shaping, the
//! editable-file task state machine, storage-path planning, and base64 /
//! data-URL decoding.
//!
//! Behaviour was re-derived from the observable upstream protocol (image
//! model naming, `sediment://` / `file-service://` asset pointers, the
//! `/backend-api/files` upload handshake, `/mnt/data/...` sandbox exports,
//! `data/files/{ppt,psd}` output layout). No upstream source was copied.

use std::fmt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Error type for the whole media layer.
///
/// `InvalidParam` carries the offending request parameter name so the API
/// layer can render an OpenAI-shaped error body via
/// [`MediaError::to_openai_error`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaError {
    InvalidParam {
        param: &'static str,
        message: String,
    },
    InvalidData {
        message: String,
    },
    InvalidTransition {
        from: TaskStatus,
        to: TaskStatus,
    },
}

impl MediaError {
    pub fn invalid_param(param: &'static str, message: impl Into<String>) -> Self {
        MediaError::InvalidParam {
            param,
            message: message.into(),
        }
    }

    pub fn invalid_data(message: impl Into<String>) -> Self {
        MediaError::InvalidData {
            message: message.into(),
        }
    }

    /// Offending parameter name, when the error is tied to one.
    pub fn param(&self) -> Option<&'static str> {
        match self {
            MediaError::InvalidParam { param, .. } => Some(param),
            _ => None,
        }
    }

    /// OpenAI-style error envelope: `{"error": {message, type, param, code}}`.
    pub fn to_openai_error(&self) -> Value {
        json!({
            "error": {
                "message": self.to_string(),
                "type": "invalid_request_error",
                "param": self.param(),
                "code": Value::Null,
            }
        })
    }
}

impl fmt::Display for MediaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MediaError::InvalidParam { param, message } => {
                write!(f, "invalid parameter `{param}`: {message}")
            }
            MediaError::InvalidData { message } => write!(f, "{message}"),
            MediaError::InvalidTransition { from, to } => write!(
                f,
                "editable file task cannot transition from {} to {}",
                from.as_str(),
                to.as_str()
            ),
        }
    }
}

impl std::error::Error for MediaError {}

pub type MediaResult<T> = Result<T, MediaError>;

fn invalid<T>(param: &'static str, message: impl Into<String>) -> MediaResult<T> {
    Err(MediaError::invalid_param(param, message))
}

/// Current Unix time in whole seconds (for the `created` response field).
pub fn now_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// 1) Image request validation / normalisation
// ---------------------------------------------------------------------------

pub const DEFAULT_IMAGE_MODEL: &str = "gpt-image-2";
pub const MIN_IMAGE_COUNT: u8 = 1;
pub const MAX_IMAGE_COUNT: u8 = 10;
pub const MAX_IMAGE_PROMPT_CHARS: usize = 32_000;
/// Largest accepted width/height for an explicit `WxH` size.
pub const MAX_IMAGE_DIMENSION: u32 = 8192;

/// True for `gpt-image-*` model names (and the `codex-gpt-image-*` variant
/// routed through the codex responses endpoint upstream).
pub fn is_image_model(model: &str) -> bool {
    let model = model.trim().to_ascii_lowercase();
    let suffix = model
        .strip_prefix("gpt-image-")
        .or_else(|| model.strip_prefix("codex-gpt-image-"));
    match suffix {
        Some(rest) => {
            !rest.is_empty()
                && rest
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
        }
        None => false,
    }
}

/// Normalise a model name: trim, lowercase, default when absent/empty.
pub fn normalize_image_model(model: Option<&str>) -> MediaResult<String> {
    let model = model.map(str::trim).filter(|m| !m.is_empty());
    match model {
        None => Ok(DEFAULT_IMAGE_MODEL.to_string()),
        Some(m) if is_image_model(m) => Ok(m.to_ascii_lowercase()),
        Some(m) => invalid(
            "model",
            format!("unsupported image model `{m}`; expected a gpt-image-* model"),
        ),
    }
}

/// Requested image size: `auto` or explicit `WIDTHxHEIGHT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ImageSize {
    #[default]
    Auto,
    Dimensions { width: u32, height: u32 },
}

impl ImageSize {
    pub fn parse(value: &str) -> MediaResult<Self> {
        let text = value.trim().to_ascii_lowercase();
        if text.is_empty() || text == "auto" {
            return Ok(ImageSize::Auto);
        }
        let mut parts = text.splitn(2, 'x');
        let (Some(w), Some(h)) = (parts.next(), parts.next()) else {
            return invalid("size", format!("expected `auto` or `WIDTHxHEIGHT`, got `{value}`"));
        };
        let parse_dim = |s: &str| -> MediaResult<u32> {
            let n: u32 = s
                .trim()
                .parse()
                .map_err(|_| MediaError::invalid_param("size", format!("bad dimension in `{value}`")))?;
            if n == 0 || n > MAX_IMAGE_DIMENSION || n % 16 != 0 {
                return invalid(
                    "size",
                    format!(
                        "dimensions must be multiples of 16 between 16 and {MAX_IMAGE_DIMENSION}, got `{value}`"
                    ),
                );
            }
            Ok(n)
        };
        Ok(ImageSize::Dimensions {
            width: parse_dim(w)?,
            height: parse_dim(h)?,
        })
    }

    pub fn as_str(&self) -> String {
        match self {
            ImageSize::Auto => "auto".to_string(),
            ImageSize::Dimensions { width, height } => format!("{width}x{height}"),
        }
    }

    pub fn dimensions(&self) -> Option<(u32, u32)> {
        match self {
            ImageSize::Auto => None,
            ImageSize::Dimensions { width, height } => Some((*width, *height)),
        }
    }
}

impl fmt::Display for ImageSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_str())
    }
}

/// Image quality. Legacy `standard`/`hd` spellings normalise to
/// `medium`/`high`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ImageQuality {
    #[default]
    Auto,
    Low,
    Medium,
    High,
}

impl ImageQuality {
    pub fn parse(value: &str) -> MediaResult<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(ImageQuality::Auto),
            "low" => Ok(ImageQuality::Low),
            "medium" | "standard" => Ok(ImageQuality::Medium),
            "high" | "hd" => Ok(ImageQuality::High),
            other => invalid(
                "quality",
                format!("expected auto/low/medium/high, got `{other}`"),
            ),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ImageQuality::Auto => "auto",
            ImageQuality::Low => "low",
            ImageQuality::Medium => "medium",
            ImageQuality::High => "high",
        }
    }
}

/// How image results are returned to the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseFormat {
    #[default]
    B64Json,
    Url,
}

impl ResponseFormat {
    pub fn parse(value: &str) -> MediaResult<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "b64_json" => Ok(ResponseFormat::B64Json),
            "url" => Ok(ResponseFormat::Url),
            other => invalid(
                "response_format",
                format!("expected b64_json or url, got `{other}`"),
            ),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ResponseFormat::B64Json => "b64_json",
            ResponseFormat::Url => "url",
        }
    }
}

/// Encoded output format. `jpg` normalises to `jpeg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    #[default]
    Png,
    Jpeg,
    Webp,
    Gif,
    Svg,
}

impl OutputFormat {
    pub fn parse(value: &str) -> MediaResult<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "png" => Ok(OutputFormat::Png),
            "jpeg" | "jpg" => Ok(OutputFormat::Jpeg),
            "webp" => Ok(OutputFormat::Webp),
            "gif" => Ok(OutputFormat::Gif),
            "svg" => Ok(OutputFormat::Svg),
            other => invalid(
                "output_format",
                format!("expected png/jpeg/webp/gif/svg, got `{other}`"),
            ),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            OutputFormat::Png => "png",
            OutputFormat::Jpeg => "jpeg",
            OutputFormat::Webp => "webp",
            OutputFormat::Gif => "gif",
            OutputFormat::Svg => "svg",
        }
    }

    pub fn mime_type(&self) -> &'static str {
        match self {
            OutputFormat::Png => "image/png",
            OutputFormat::Jpeg => "image/jpeg",
            OutputFormat::Webp => "image/webp",
            OutputFormat::Gif => "image/gif",
            OutputFormat::Svg => "image/svg+xml",
        }
    }

    /// Filename extension (note `jpeg` -> `jpg`).
    pub fn extension(&self) -> &'static str {
        match self {
            OutputFormat::Jpeg => "jpg",
            other => other.as_str(),
        }
    }
}

/// A validated, normalised image generation/edit request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRequest {
    pub prompt: String,
    pub model: String,
    /// Number of images, `1..=10`.
    pub n: u8,
    pub size: ImageSize,
    pub quality: ImageQuality,
    pub response_format: ResponseFormat,
    /// `None` when the caller did not specify an output format.
    pub output_format: Option<OutputFormat>,
}

impl ImageRequest {
    /// Parse and validate from an OpenAI-style JSON request body.
    ///
    /// Defaults: model `gpt-image-2`, `n` 1, size `auto`, quality `auto`,
    /// response_format `b64_json`, output_format unspecified. `n` accepts a
    /// JSON number or a numeric string.
    pub fn from_value(body: &Value) -> MediaResult<Self> {
        let obj = body
            .as_object()
            .ok_or_else(|| MediaError::invalid_data("image request body must be a JSON object"))?;

        let prompt = match obj.get("prompt") {
            Some(Value::String(s)) => s.trim().to_string(),
            Some(_) => return invalid("prompt", "prompt must be a string"),
            None => return invalid("prompt", "prompt is required"),
        };

        let model = match obj.get("model") {
            None | Some(Value::Null) => normalize_image_model(None)?,
            Some(Value::String(s)) => normalize_image_model(Some(s))?,
            Some(_) => return invalid("model", "model must be a string"),
        };

        let n = parse_image_count(obj.get("n"))?;

        let size = match obj.get("size") {
            None | Some(Value::Null) => ImageSize::Auto,
            Some(Value::String(s)) => ImageSize::parse(s)?,
            Some(_) => return invalid("size", "size must be a string"),
        };

        let quality = match obj.get("quality") {
            None | Some(Value::Null) => ImageQuality::Auto,
            Some(Value::String(s)) => ImageQuality::parse(s)?,
            Some(_) => return invalid("quality", "quality must be a string"),
        };

        let response_format = match obj.get("response_format") {
            None | Some(Value::Null) => ResponseFormat::B64Json,
            Some(Value::String(s)) => ResponseFormat::parse(s)?,
            Some(_) => return invalid("response_format", "response_format must be a string"),
        };

        let output_format = match obj.get("output_format") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if s.trim().is_empty() => None,
            Some(Value::String(s)) => Some(OutputFormat::parse(s)?),
            Some(_) => return invalid("output_format", "output_format must be a string"),
        };

        let request = ImageRequest {
            prompt,
            model,
            n,
            size,
            quality,
            response_format,
            output_format,
        };
        request.validate()?;
        Ok(request)
    }

    /// Re-validate a manually constructed request.
    pub fn validate(&self) -> MediaResult<()> {
        if self.prompt.trim().is_empty() {
            return invalid("prompt", "prompt must not be empty");
        }
        if self.prompt.chars().count() > MAX_IMAGE_PROMPT_CHARS {
            return invalid(
                "prompt",
                format!("prompt exceeds {MAX_IMAGE_PROMPT_CHARS} characters"),
            );
        }
        if !is_image_model(&self.model) {
            return invalid(
                "model",
                format!("unsupported image model `{}`; expected a gpt-image-* model", self.model),
            );
        }
        if !(MIN_IMAGE_COUNT..=MAX_IMAGE_COUNT).contains(&self.n) {
            return invalid(
                "n",
                format!("n must be between {MIN_IMAGE_COUNT} and {MAX_IMAGE_COUNT}, got {}", self.n),
            );
        }
        if let ImageSize::Dimensions { width, height } = self.size {
            // Round-trip through the parser to reuse the dimension rules.
            ImageSize::parse(&format!("{width}x{height}"))?;
        }
        Ok(())
    }

    /// Effective output format, defaulting to PNG when unspecified.
    pub fn output_format_or_default(&self) -> OutputFormat {
        self.output_format.unwrap_or_default()
    }

    /// Normalised request as JSON (round-trips through [`Self::from_value`]).
    pub fn to_json(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("prompt".into(), json!(self.prompt));
        obj.insert("model".into(), json!(self.model));
        obj.insert("n".into(), json!(self.n));
        obj.insert("size".into(), json!(self.size.as_str()));
        obj.insert("quality".into(), json!(self.quality.as_str()));
        obj.insert("response_format".into(), json!(self.response_format.as_str()));
        if let Some(format) = self.output_format {
            obj.insert("output_format".into(), json!(format.as_str()));
        }
        Value::Object(obj)
    }
}

/// Parse the `n` field: absent/null -> 1, number or numeric string -> 1..=10.
pub fn parse_image_count(value: Option<&Value>) -> MediaResult<u8> {
    let count: i64 = match value {
        None | Some(Value::Null) => return Ok(1),
        Some(Value::Number(num)) => {
            if let Some(u) = num.as_u64() {
                i64::try_from(u).unwrap_or(i64::MAX)
            } else if let Some(i) = num.as_i64() {
                i
            } else if let Some(f) = num.as_f64() {
                if f.fract() != 0.0 {
                    return invalid("n", format!("n must be an integer, got {f}"));
                }
                f as i64
            } else {
                return invalid("n", "n must be an integer");
            }
        }
        Some(Value::String(s)) => s
            .trim()
            .parse::<i64>()
            .map_err(|_| MediaError::invalid_param("n", format!("n must be an integer, got `{s}`")))?,
        Some(_) => return invalid("n", "n must be an integer"),
    };
    if count < i64::from(MIN_IMAGE_COUNT) || count > i64::from(MAX_IMAGE_COUNT) {
        return invalid(
            "n",
            format!("n must be between {MIN_IMAGE_COUNT} and {MAX_IMAGE_COUNT}, got {count}"),
        );
    }
    Ok(count as u8)
}

// ---------------------------------------------------------------------------
// 2) Extraction from conversation SSE / document payloads
// ---------------------------------------------------------------------------

/// Recursion cap for payload walkers; deeper subtrees are ignored rather
/// than risking stack overflow on hostile input.
pub const MAX_PAYLOAD_DEPTH: usize = 64;

fn is_id_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '_'
}

fn push_unique(values: &mut Vec<String>, candidate: &str) {
    if !candidate.is_empty() && !values.iter().any(|v| v == candidate) {
        values.push(candidate.to_string());
    }
}

/// Find every `<prefix><id>` occurrence in `text`, where `<id>` is a maximal
/// run of `[A-Za-z0-9_-]`. Returns ids in first-seen order, deduplicated.
fn scan_prefixed_ids(text: &str, prefix: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut start = 0;
    while let Some(rel) = text[start..].find(prefix) {
        let id_start = start + rel + prefix.len();
        let id_end = text[id_start..]
            .find(|c: char| !is_id_char(c))
            .map(|i| id_start + i)
            .unwrap_or(text.len());
        if id_end > id_start {
            push_unique(&mut out, &text[id_start..id_end]);
        }
        start = id_end.max(start + rel + 1);
        if start >= text.len() {
            break;
        }
    }
    out
}

/// Real generated-image file ids look like `file_00000000` followed by
/// exactly 24 hex characters. Loose `file-...` mentions in prose are *not*
/// image ids, so they are deliberately not matched here.
fn scan_real_image_file_ids(text: &str) -> Vec<String> {
    const PREFIX: &str = "file_00000000";
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut start = 0;
    while let Some(rel) = text[start..].find(PREFIX) {
        let pos = start + rel;
        let hex_start = pos + PREFIX.len();
        let hex_end = hex_start + 24;
        let preceded_ok = pos == 0 || !is_id_char(text[..pos].chars().next_back().unwrap());
        if preceded_ok
            && hex_end <= bytes.len()
            && bytes[hex_start..hex_end].iter().all(|b| b.is_ascii_hexdigit())
            && (hex_end == bytes.len() || !is_id_char(bytes[hex_end] as char))
        {
            push_unique(&mut out, &text[pos..hex_end]);
        }
        start = pos + PREFIX.len();
    }
    out
}

/// Loose file ids (`file-...` / `file_...`) as used in attachment metadata.
/// The `file-service` scheme name itself is excluded.
fn scan_file_ids(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for prefix in ["file-", "file_"] {
        let mut start = 0;
        while let Some(rel) = text[start..].find(prefix) {
            let pos = start + rel;
            let rest = &text[pos + prefix.len()..];
            let id_len = rest.find(|c: char| !is_id_char(c)).unwrap_or(rest.len());
            let id = &rest[..id_len];
            // "file-service://..." is a scheme, not an id; "file-serviceX" is an id.
            let is_scheme = prefix == "file-"
                && (id == "service" || id.starts_with("service-") && rest[id_len..].starts_with("://"));
            if !id.is_empty() && !is_scheme {
                push_unique(&mut out, &text[pos..pos + prefix.len() + id_len]);
            }
            start = pos + prefix.len() + id_len.max(1);
            if start >= text.len() {
                break;
            }
        }
    }
    out
}

/// Which asset-pointer scheme an id arrived through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AssetPointerKind {
    FileService,
    Sediment,
}

impl AssetPointerKind {
    pub fn prefix(&self) -> &'static str {
        match self {
            AssetPointerKind::FileService => "file-service://",
            AssetPointerKind::Sediment => "sediment://",
        }
    }
}

/// A parsed `file-service://<id>` or `sediment://<id>` asset pointer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetPointer {
    pub kind: AssetPointerKind,
    pub id: String,
}

impl AssetPointer {
    pub fn new(kind: AssetPointerKind, id: impl Into<String>) -> Self {
        AssetPointer { kind, id: id.into() }
    }

    /// Render back to `scheme://id` form.
    pub fn raw(&self) -> String {
        format!("{}{}", self.kind.prefix(), self.id)
    }
}

impl fmt::Display for AssetPointer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw())
    }
}

/// Parse a whole-string asset pointer; trailing junk makes it invalid.
pub fn parse_asset_pointer(value: &str) -> Option<AssetPointer> {
    let value = value.trim();
    for kind in [AssetPointerKind::FileService, AssetPointerKind::Sediment] {
        if let Some(id) = value.strip_prefix(kind.prefix()) {
            if !id.is_empty() && id.chars().all(is_id_char) {
                return Some(AssetPointer::new(kind, id));
            }
            return None;
        }
    }
    None
}

/// Find every asset pointer embedded in free text, deduplicated in order.
pub fn find_asset_pointers_in_text(text: &str) -> Vec<AssetPointer> {
    let mut out: Vec<AssetPointer> = Vec::new();
    for kind in [AssetPointerKind::FileService, AssetPointerKind::Sediment] {
        for id in scan_prefixed_ids(text, kind.prefix()) {
            let pointer = AssetPointer::new(kind, id);
            if !out.contains(&pointer) {
                out.push(pointer);
            }
        }
    }
    out
}

/// Image ids harvested from a payload, split by scheme.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageRefs {
    /// `file-service://` ids plus bare real image file ids.
    pub file_ids: Vec<String>,
    /// `sediment://` ids.
    pub sediment_ids: Vec<String>,
}

impl ImageRefs {
    pub fn is_empty(&self) -> bool {
        self.file_ids.is_empty() && self.sediment_ids.is_empty()
    }

    pub fn len(&self) -> usize {
        self.file_ids.len() + self.sediment_ids.len()
    }

    fn absorb_text(&mut self, text: &str) {
        for id in scan_prefixed_ids(text, AssetPointerKind::FileService.prefix()) {
            push_unique(&mut self.file_ids, &id);
        }
        for id in scan_real_image_file_ids(text) {
            push_unique(&mut self.file_ids, &id);
        }
        for id in scan_prefixed_ids(text, AssetPointerKind::Sediment.prefix()) {
            push_unique(&mut self.sediment_ids, &id);
        }
    }
}

/// Extract image ids from *every* string in a payload (tool messages, SSE
/// patches, conversation documents). This is the permissive variant; for
/// assistant messages prefer [`extract_asset_pointer_refs`] so ids merely
/// mentioned in prose are not mistaken for generated images.
pub fn extract_image_refs(payload: &Value) -> ImageRefs {
    fn walk(value: &Value, depth: usize, refs: &mut ImageRefs) {
        if depth > MAX_PAYLOAD_DEPTH {
            return;
        }
        match value {
            Value::String(s) => refs.absorb_text(s),
            Value::Array(items) => items.iter().for_each(|i| walk(i, depth + 1, refs)),
            Value::Object(map) => map.values().for_each(|v| walk(v, depth + 1, refs)),
            _ => {}
        }
    }
    let mut refs = ImageRefs::default();
    walk(payload, 0, &mut refs);
    refs
}

/// Extract image ids only from structured `asset_pointer` fields.
pub fn extract_asset_pointer_refs(payload: &Value) -> ImageRefs {
    fn walk(value: &Value, depth: usize, refs: &mut ImageRefs) {
        if depth > MAX_PAYLOAD_DEPTH {
            return;
        }
        match value {
            Value::Array(items) => items.iter().for_each(|i| walk(i, depth + 1, refs)),
            Value::Object(map) => {
                if let Some(Value::String(pointer)) = map.get("asset_pointer") {
                    refs.absorb_text(pointer);
                }
                for item in map.values() {
                    if item.is_object() || item.is_array() {
                        walk(item, depth + 1, refs);
                    }
                }
            }
            _ => {}
        }
    }
    let mut refs = ImageRefs::default();
    walk(payload, 0, &mut refs);
    refs
}

/// True when the payload contains a structured image asset pointer
/// (`content_type: "image_asset_pointer"` or an `asset_pointer` field with a
/// known scheme).
pub fn has_image_asset_pointer(payload: &Value) -> bool {
    fn walk(value: &Value, depth: usize) -> bool {
        if depth > MAX_PAYLOAD_DEPTH {
            return false;
        }
        match value {
            Value::Array(items) => items.iter().any(|i| walk(i, depth + 1)),
            Value::Object(map) => {
                if map.get("content_type").and_then(Value::as_str) == Some("image_asset_pointer") {
                    return true;
                }
                if let Some(Value::String(pointer)) = map.get("asset_pointer") {
                    if parse_asset_pointer(pointer).is_some() {
                        return true;
                    }
                }
                map.values().any(|v| walk(v, depth + 1))
            }
            _ => false,
        }
    }
    walk(payload, 0)
}

/// First non-empty string value for `key` anywhere in the payload
/// (depth-first, object order preserved).
pub fn find_string_value(payload: &Value, key: &str) -> Option<String> {
    fn walk(value: &Value, key: &str, depth: usize) -> Option<String> {
        if depth > MAX_PAYLOAD_DEPTH {
            return None;
        }
        match value {
            Value::Object(map) => {
                if let Some(Value::String(s)) = map.get(key) {
                    if !s.is_empty() {
                        return Some(s.clone());
                    }
                }
                map.values().find_map(|v| walk(v, key, depth + 1))
            }
            Value::Array(items) => items.iter().find_map(|i| walk(i, key, depth + 1)),
            _ => None,
        }
    }
    walk(payload, key, 0)
}

/// Conversation id from a payload object, or from a raw SSE/JSON text blob
/// containing `"conversation_id": "..."`.
pub fn find_conversation_id(payload: &Value) -> Option<String> {
    if let Some(id) = find_string_value(payload, "conversation_id") {
        return Some(id);
    }
    let text = payload.as_str()?;
    let marker = "\"conversation_id\"";
    let after = &text[text.find(marker)? + marker.len()..];
    let after = after.trim_start().strip_prefix(':')?.trim_start();
    let after = after.strip_prefix('"')?;
    let end = after.find('"')?;
    let id = &after[..end];
    (!id.is_empty()).then(|| id.to_string())
}

/// `revised_prompt` from a payload, when the upstream provides one.
pub fn extract_revised_prompt(payload: &Value) -> Option<String> {
    find_string_value(payload, "revised_prompt")
}

/// A file referenced by a conversation payload: attachment metadata, an
/// asset-pointer part, or an inferred sandbox export.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FileReference {
    pub attachment_id: String,
    pub file_id: String,
    /// Sanitised display filename (may be empty).
    pub name: String,
    /// Lowercased MIME type without parameters (may be empty).
    pub mime_type: String,
    /// `/mnt/data/...` sandbox path, when the file was produced there.
    pub sandbox_path: String,
    pub message_id: String,
    pub author_role: String,
    pub create_time: f64,
}

impl FileReference {
    /// Best available identifier: attachment id, else file id, else name,
    /// else sandbox path.
    pub fn key(&self) -> &str {
        for candidate in [&self.attachment_id, &self.file_id, &self.name, &self.sandbox_path] {
            if !candidate.is_empty() {
                return candidate;
            }
        }
        ""
    }

    fn merge_from(&mut self, other: FileReference) {
        if self.attachment_id.is_empty() {
            self.attachment_id = other.attachment_id;
        }
        if self.file_id.is_empty() {
            self.file_id = other.file_id;
        }
        if self.name.is_empty() {
            self.name = other.name;
        }
        if self.mime_type.is_empty() {
            self.mime_type = other.mime_type;
        }
        if self.sandbox_path.is_empty() {
            self.sandbox_path = other.sandbox_path;
        }
        if self.message_id.is_empty() {
            self.message_id = other.message_id;
        }
        if self.author_role.is_empty() {
            self.author_role = other.author_role;
        }
        self.create_time = self.create_time.max(other.create_time);
    }

    fn same_file(&self, other: &FileReference) -> bool {
        (!self.attachment_id.is_empty() && self.attachment_id == other.attachment_id)
            || (!self.file_id.is_empty() && self.file_id == other.file_id)
            || (!self.sandbox_path.is_empty() && self.sandbox_path == other.sandbox_path)
    }
}

/// Deduplicate/merge references describing the same file, then sort by
/// `create_time` (stable for equal times).
fn merge_file_references(refs: Vec<FileReference>) -> Vec<FileReference> {
    let mut merged: Vec<FileReference> = Vec::new();
    for reference in refs {
        match merged.iter_mut().find(|existing| existing.same_file(&reference)) {
            Some(existing) => existing.merge_from(reference),
            None => merged.push(reference),
        }
    }
    merged.sort_by(|a, b| {
        a.create_time
            .partial_cmp(&b.create_time)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    merged
}

#[derive(Debug, Clone, Default)]
struct MessageContext {
    message_id: String,
    author_role: String,
    create_time: f64,
}

fn message_context(map: &Map<String, Value>, parent: &MessageContext) -> MessageContext {
    let mut ctx = parent.clone();
    let looks_like_message = map.contains_key("author") && map.contains_key("content");
    if looks_like_message {
        if let Some(id) = map.get("id").and_then(Value::as_str) {
            if !id.is_empty() {
                ctx.message_id = id.to_string();
            }
        }
        if let Some(role) = map
            .get("author")
            .and_then(|a| a.get("role"))
            .and_then(Value::as_str)
        {
            ctx.author_role = role.trim().to_string();
        }
        if let Some(t) = map.get("create_time").and_then(Value::as_f64) {
            ctx.create_time = t;
        }
    }
    ctx
}

/// Normalise a MIME type: lowercase, strip parameters, require `type/subtype`.
pub fn clean_mime_type(value: &str) -> String {
    let text = value.trim().to_ascii_lowercase();
    let text = text.split(';').next().unwrap_or("").trim();
    if text.contains('/') {
        text.to_string()
    } else {
        String::new()
    }
}

fn file_reference_from_object(
    map: &Map<String, Value>,
    ctx: &MessageContext,
) -> Option<FileReference> {
    const MARKER_KEYS: [&str; 8] = [
        "id",
        "file_id",
        "asset_pointer",
        "name",
        "file_name",
        "filename",
        "mime_type",
        "mimeType",
    ];
    if !MARKER_KEYS.iter().any(|k| map.contains_key(*k)) {
        return None;
    }
    // A message object itself is not a file; its attachments are visited
    // separately with this message as context.
    if map.contains_key("author") && map.contains_key("content") {
        return None;
    }
    let text_of = |key: &str| map.get(key).and_then(Value::as_str).unwrap_or("");
    let mut attachment_id = scan_file_ids(text_of("id")).into_iter().next().unwrap_or_default();
    let mut file_id = scan_file_ids(text_of("file_id")).into_iter().next().unwrap_or_default();
    for pointer in find_asset_pointers_in_text(text_of("asset_pointer")) {
        if attachment_id.is_empty() {
            attachment_id = pointer.id.clone();
        }
        if file_id.is_empty() {
            file_id = pointer.id;
        }
    }
    if attachment_id.is_empty() && file_id.is_empty() {
        // Last resort: any file id embedded in this object's own scalar
        // strings (not nested objects, which are visited separately).
        let mut ids = Vec::new();
        for value in map.values() {
            if let Value::String(s) = value {
                ids.extend(scan_file_ids(s));
                ids.extend(find_asset_pointers_in_text(s).into_iter().map(|p| p.id));
            }
        }
        if let Some(first) = ids.into_iter().next() {
            attachment_id = first.clone();
            file_id = first;
        }
    }
    if attachment_id.is_empty() && file_id.is_empty() {
        return None;
    }
    let raw_name = ["name", "file_name", "filename", "title"]
        .iter()
        .map(|k| text_of(k).trim())
        .find(|s| !s.is_empty())
        .unwrap_or("");
    let sandbox_path = map
        .values()
        .filter_map(Value::as_str)
        .find_map(|s| extract_sandbox_paths(s, None).into_iter().next())
        .unwrap_or_default();
    Some(FileReference {
        attachment_id,
        file_id,
        name: sanitize_filename(raw_name),
        mime_type: clean_mime_type(if !text_of("mime_type").is_empty() {
            text_of("mime_type")
        } else {
            text_of("mimeType")
        }),
        sandbox_path,
        message_id: ctx.message_id.clone(),
        author_role: ctx.author_role.clone(),
        create_time: ctx.create_time,
    })
}

/// Extract every file reference from a conversation payload: attachment
/// metadata, asset-pointer parts, and nested file objects. Message context
/// (id / author role / create_time) is attached when discoverable.
pub fn extract_file_references(payload: &Value) -> Vec<FileReference> {
    fn walk(value: &Value, ctx: &MessageContext, depth: usize, out: &mut Vec<FileReference>) {
        if depth > MAX_PAYLOAD_DEPTH {
            return;
        }
        match value {
            Value::Array(items) => items.iter().for_each(|i| walk(i, ctx, depth + 1, out)),
            Value::Object(map) => {
                let ctx = message_context(map, ctx);
                if let Some(reference) = file_reference_from_object(map, &ctx) {
                    out.push(reference);
                }
                for item in map.values() {
                    walk(item, &ctx, depth + 1, out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(payload, &MessageContext::default(), 0, &mut out);
    merge_file_references(out)
}

/// Find `/mnt/data/...` sandbox export paths in text. When `kind` is given,
/// only that kind's extensions (primary + `.zip`) are kept.
pub fn extract_sandbox_paths(text: &str, kind: Option<EditableKind>) -> Vec<String> {
    const PREFIX: &str = "/mnt/data/";
    let mut out = Vec::new();
    let mut start = 0;
    while let Some(rel) = text[start..].find(PREFIX) {
        let pos = start + rel;
        let rest = &text[pos..];
        let end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '<' | '>'))
            .unwrap_or(rest.len());
        let path = rest[..end].trim_end_matches(['.', ',', ';', ':', '。', '，']);
        let basename = path.rsplit('/').next().unwrap_or("");
        let has_extension = basename.rsplit_once('.').is_some_and(|(_, ext)| !ext.is_empty());
        let kind_ok = match kind {
            None => has_extension,
            Some(kind) => kind
                .allowed_extensions()
                .iter()
                .any(|ext| path.to_ascii_lowercase().ends_with(ext)),
        };
        if path.len() > PREFIX.len() && kind_ok {
            push_unique(&mut out, path);
        }
        start = pos + PREFIX.len();
        if start >= text.len() {
            break;
        }
    }
    out
}

/// True when a reference looks like the primary editable file for `kind`
/// (by filename / sandbox extension or MIME type).
pub fn is_primary_artifact(reference: &FileReference, kind: EditableKind) -> bool {
    let name = reference.name.to_ascii_lowercase();
    let path = reference.sandbox_path.to_ascii_lowercase();
    kind.primary_extensions()
        .iter()
        .any(|ext| name.ends_with(ext) || path.ends_with(ext))
        || kind.primary_mime_types().contains(&reference.mime_type.as_str())
        || kind
            .primary_mime_keywords()
            .iter()
            .any(|kw| reference.mime_type.contains(kw))
}

/// True when a reference looks like the companion `.zip` archive.
pub fn is_zip_artifact(reference: &FileReference) -> bool {
    reference.name.to_ascii_lowercase().ends_with(".zip")
        || reference.sandbox_path.to_ascii_lowercase().ends_with(".zip")
        || matches!(
            reference.mime_type.as_str(),
            "application/zip" | "application/x-zip-compressed"
        )
        || reference.mime_type.ends_with("/zip")
}

/// Extract editable-file (ppt/psd) references from a conversation payload:
/// structured file references that look like the primary file or its zip,
/// plus inferred references from `/mnt/data/...` paths in message text.
pub fn extract_editable_refs(payload: &Value, kind: EditableKind) -> Vec<FileReference> {
    let mut refs: Vec<FileReference> = extract_file_references(payload)
        .into_iter()
        .filter(|r| is_primary_artifact(r, kind) || is_zip_artifact(r))
        .collect();

    fn walk_strings(
        value: &Value,
        ctx: &MessageContext,
        depth: usize,
        kind: EditableKind,
        out: &mut Vec<FileReference>,
    ) {
        if depth > MAX_PAYLOAD_DEPTH {
            return;
        }
        match value {
            Value::String(s) => {
                for path in extract_sandbox_paths(s, Some(kind)) {
                    out.push(FileReference {
                        name: sanitize_filename(path.rsplit('/').next().unwrap_or("")),
                        sandbox_path: path,
                        message_id: ctx.message_id.clone(),
                        author_role: ctx.author_role.clone(),
                        create_time: ctx.create_time,
                        ..Default::default()
                    });
                }
            }
            Value::Array(items) => {
                items.iter().for_each(|i| walk_strings(i, ctx, depth + 1, kind, out))
            }
            Value::Object(map) => {
                let ctx = message_context(map, ctx);
                for item in map.values() {
                    walk_strings(item, &ctx, depth + 1, kind, out);
                }
            }
            _ => {}
        }
    }
    walk_strings(payload, &MessageContext::default(), 0, kind, &mut refs);
    merge_file_references(refs)
}

/// Pick the latest primary file and latest zip archive. Both must exist for
/// an editable export to be considered complete.
pub fn pick_editable_targets<'a>(
    refs: &'a [FileReference],
    kind: EditableKind,
) -> Option<(&'a FileReference, &'a FileReference)> {
    let primary = refs.iter().rev().find(|r| is_primary_artifact(r, kind))?;
    let archive = refs.iter().rev().find(|r| is_zip_artifact(r))?;
    Some((primary, archive))
}

// ---------------------------------------------------------------------------
// 3) File upload metadata (`/backend-api/files` handshake)
// ---------------------------------------------------------------------------

/// Step 1 of the upload handshake: `POST /backend-api/files`.
pub const FILES_PATH: &str = "/backend-api/files";

/// `use_case` values for the upload handshake. `Multimodal` is what image
/// inputs use; `Custom` is an escape hatch for other upstream use cases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UploadUseCase {
    Multimodal,
    Custom(String),
}

impl UploadUseCase {
    pub fn as_str(&self) -> &str {
        match self {
            UploadUseCase::Multimodal => "multimodal",
            UploadUseCase::Custom(value) => value,
        }
    }
}

impl Default for UploadUseCase {
    fn default() -> Self {
        UploadUseCase::Multimodal
    }
}

/// Request body for `POST /backend-api/files`. Optional fields are omitted
/// from the JSON when `None`, matching the upstream payloads:
/// plain image uploads send width/height; editable-file image uploads send
/// the library-persistence fields instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileUploadRequest {
    pub file_name: String,
    pub file_size: u64,
    pub use_case: UploadUseCase,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub timezone_offset_min: Option<i32>,
    pub reset_rate_limits: Option<bool>,
    pub store_in_library: Option<bool>,
    pub library_persistence_mode: Option<String>,
}

impl FileUploadRequest {
    pub fn new(file_name: impl Into<String>, file_size: u64) -> Self {
        FileUploadRequest {
            file_name: file_name.into(),
            file_size,
            use_case: UploadUseCase::Multimodal,
            width: None,
            height: None,
            timezone_offset_min: None,
            reset_rate_limits: None,
            store_in_library: None,
            library_persistence_mode: None,
        }
    }

    /// Image reference upload (includes pixel dimensions).
    pub fn for_image(file_name: impl Into<String>, file_size: u64, width: u32, height: u32) -> Self {
        let mut request = Self::new(file_name, file_size);
        request.width = Some(width);
        request.height = Some(height);
        request
    }

    /// Editable-file (ppt/psd) source image upload: stored in the library
    /// with opportunistic persistence, as the upstream flow does.
    pub fn for_editable_image(file_name: impl Into<String>, file_size: u64) -> Self {
        let mut request = Self::new(file_name, file_size);
        request.timezone_offset_min = Some(-480);
        request.reset_rate_limits = Some(false);
        request.store_in_library = Some(true);
        request.library_persistence_mode = Some("opportunistic".to_string());
        request
    }

    pub fn path(&self) -> &'static str {
        FILES_PATH
    }

    pub fn validate(&self) -> MediaResult<()> {
        validate_upload_file_name(&self.file_name)?;
        if self.file_size == 0 {
            return invalid("file_size", "file_size must be greater than zero");
        }
        if self.use_case.as_str().trim().is_empty() {
            return invalid("use_case", "use_case must not be empty");
        }
        Ok(())
    }

    pub fn to_json(&self) -> MediaResult<Value> {
        self.validate()?;
        let mut obj = Map::new();
        obj.insert("file_name".into(), json!(self.file_name));
        obj.insert("file_size".into(), json!(self.file_size));
        obj.insert("use_case".into(), json!(self.use_case.as_str()));
        if let Some(width) = self.width {
            obj.insert("width".into(), json!(width));
        }
        if let Some(height) = self.height {
            obj.insert("height".into(), json!(height));
        }
        if let Some(offset) = self.timezone_offset_min {
            obj.insert("timezone_offset_min".into(), json!(offset));
        }
        if let Some(reset) = self.reset_rate_limits {
            obj.insert("reset_rate_limits".into(), json!(reset));
        }
        if let Some(store) = self.store_in_library {
            obj.insert("store_in_library".into(), json!(store));
        }
        if let Some(mode) = &self.library_persistence_mode {
            obj.insert("library_persistence_mode".into(), json!(mode));
        }
        Ok(Value::Object(obj))
    }
}

/// Upload filenames must be a bare name: no path separators, no controls.
pub fn validate_upload_file_name(file_name: &str) -> MediaResult<()> {
    let name = file_name.trim();
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.chars().any(|c| matches!(c, '/' | '\\') || c.is_control())
    {
        return invalid("file_name", format!("invalid file_name `{file_name}`"));
    }
    Ok(())
}

/// Validate an upstream file id before interpolating it into a URL path.
pub fn validate_file_id(file_id: &str) -> MediaResult<&str> {
    let id = file_id.trim();
    if id.is_empty() || !id.chars().all(is_id_char) {
        return invalid("file_id", format!("invalid file_id `{file_id}`"));
    }
    Ok(id)
}

/// Step 3 of the handshake: `POST /backend-api/files/{file_id}/uploaded`
/// (after the bytes were PUT to the signed `upload_url`).
pub fn uploaded_path(file_id: &str) -> MediaResult<String> {
    Ok(format!("{FILES_PATH}/{}/uploaded", validate_file_id(file_id)?))
}

/// Body sent to the `uploaded` confirmation endpoint.
pub fn uploaded_body() -> Value {
    json!({})
}

/// Headers for the signed-blob PUT (step 2). Origin/Referer/User-Agent are
/// transport concerns and are added by the caller.
pub fn blob_put_headers(mime_type: &str) -> Vec<(String, String)> {
    vec![
        ("Content-Type".to_string(), mime_type.to_string()),
        ("x-ms-blob-type".to_string(), "BlockBlob".to_string()),
        ("x-ms-version".to_string(), "2020-04-08".to_string()),
    ]
}

/// Parsed response of `POST /backend-api/files`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadMeta {
    pub file_id: String,
    pub upload_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub library_file_id: String,
}

impl UploadMeta {
    pub fn from_value(payload: &Value) -> MediaResult<Self> {
        let text_of = |key: &str| {
            payload
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string()
        };
        let meta = UploadMeta {
            file_id: text_of("file_id"),
            upload_url: text_of("upload_url"),
            library_file_id: text_of("library_file_id"),
        };
        if meta.file_id.is_empty() || meta.upload_url.is_empty() {
            return Err(MediaError::invalid_data(format!(
                "invalid upload response: missing file_id/upload_url in {payload}"
            )));
        }
        validate_file_id(&meta.file_id)?;
        Ok(meta)
    }

    pub fn uploaded_path(&self) -> MediaResult<String> {
        uploaded_path(&self.file_id)
    }
}

/// A completed upload, ready to reference from a conversation message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadedFile {
    pub file_id: String,
    pub file_name: String,
    pub file_size: u64,
    pub mime_type: String,
    pub width: u32,
    pub height: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub library_file_id: String,
}

impl UploadedFile {
    pub fn asset_pointer(&self) -> AssetPointer {
        AssetPointer::new(AssetPointerKind::FileService, self.file_id.clone())
    }

    /// Multimodal content part referencing this file.
    pub fn asset_pointer_part(&self) -> Value {
        asset_pointer_part(
            AssetPointerKind::FileService,
            &self.file_id,
            self.width,
            self.height,
            self.file_size,
        )
    }

    /// `metadata.attachments[]` entry referencing this file.
    pub fn attachment_metadata(&self) -> Value {
        attachment_metadata(
            &self.file_id,
            &self.mime_type,
            &self.file_name,
            self.file_size,
            self.width,
            self.height,
        )
    }
}

/// Build an `image_asset_pointer` content part.
pub fn asset_pointer_part(
    kind: AssetPointerKind,
    file_id: &str,
    width: u32,
    height: u32,
    size_bytes: u64,
) -> Value {
    json!({
        "content_type": "image_asset_pointer",
        "asset_pointer": AssetPointer::new(kind, file_id).raw(),
        "width": width,
        "height": height,
        "size_bytes": size_bytes,
    })
}

/// Build a `metadata.attachments[]` entry (note upstream's `mimeType` key).
pub fn attachment_metadata(
    file_id: &str,
    mime_type: &str,
    name: &str,
    size: u64,
    width: u32,
    height: u32,
) -> Value {
    json!({
        "id": file_id,
        "mimeType": mime_type,
        "name": name,
        "size": size,
        "width": width,
        "height": height,
    })
}

// ---------------------------------------------------------------------------
// 4) OpenAI images response assembly
// ---------------------------------------------------------------------------

/// One generated image, in whichever form the caller obtained it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageOutput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub b64_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revised_prompt: Option<String>,
}

impl ImageOutput {
    pub fn from_bytes(bytes: &[u8], revised_prompt: Option<String>) -> Self {
        ImageOutput {
            b64_json: Some(BASE64.encode(bytes)),
            url: None,
            revised_prompt,
        }
    }

    pub fn from_b64_json(b64_json: impl Into<String>, revised_prompt: Option<String>) -> Self {
        ImageOutput {
            b64_json: Some(b64_json.into()),
            url: None,
            revised_prompt,
        }
    }

    pub fn from_url(url: impl Into<String>, revised_prompt: Option<String>) -> Self {
        ImageOutput {
            b64_json: None,
            url: Some(url.into()),
            revised_prompt,
        }
    }

    fn to_json(&self, response_format: ResponseFormat) -> MediaResult<Value> {
        let mut obj = Map::new();
        match response_format {
            ResponseFormat::B64Json => {
                let b64 = self.b64_json.as_deref().filter(|s| !s.is_empty()).ok_or_else(|| {
                    MediaError::invalid_data("image output is missing b64_json data")
                })?;
                obj.insert("b64_json".into(), json!(b64));
            }
            ResponseFormat::Url => {
                let url = self.url.as_deref().filter(|s| !s.is_empty()).ok_or_else(|| {
                    MediaError::invalid_data("image output is missing url")
                })?;
                obj.insert("url".into(), json!(url));
            }
        }
        if let Some(revised) = self.revised_prompt.as_deref().filter(|s| !s.is_empty()) {
            obj.insert("revised_prompt".into(), json!(revised));
        }
        Ok(Value::Object(obj))
    }
}

/// Optional top-level fields echoed in a gpt-image response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImagesResponseOptions {
    pub background: Option<String>,
    pub output_format: Option<OutputFormat>,
    pub quality: Option<ImageQuality>,
    pub size: Option<ImageSize>,
}

/// Assemble `{"created": ..., "data": [...]}` for `/v1/images/generations`.
/// Each entry carries only the field matching `response_format`, plus
/// `revised_prompt` when present.
pub fn build_images_response(
    created: u64,
    outputs: &[ImageOutput],
    response_format: ResponseFormat,
) -> MediaResult<Value> {
    build_images_response_with_options(created, outputs, response_format, &ImagesResponseOptions::default())
}

pub fn build_images_response_with_options(
    created: u64,
    outputs: &[ImageOutput],
    response_format: ResponseFormat,
    options: &ImagesResponseOptions,
) -> MediaResult<Value> {
    if outputs.is_empty() {
        return Err(MediaError::invalid_data("no image outputs to return"));
    }
    let mut data = Vec::with_capacity(outputs.len());
    for output in outputs {
        data.push(output.to_json(response_format)?);
    }
    let mut obj = Map::new();
    obj.insert("created".into(), json!(created));
    if let Some(background) = &options.background {
        obj.insert("background".into(), json!(background));
    }
    if let Some(format) = options.output_format {
        obj.insert("output_format".into(), json!(format.as_str()));
    }
    if let Some(quality) = options.quality {
        obj.insert("quality".into(), json!(quality.as_str()));
    }
    if let Some(size) = options.size {
        obj.insert("size".into(), json!(size.as_str()));
    }
    obj.insert("data".into(), Value::Array(data));
    Ok(Value::Object(obj))
}

// ---------------------------------------------------------------------------
// 5) Editable file tasks (ppt / psd) and local storage layout
// ---------------------------------------------------------------------------

/// Root of the local editable-file store, relative to the data directory.
pub const EDITABLE_FILES_ROOT: &str = "data/files";
pub const EDITABLE_PPT_OUTPUT_DIR: &str = "data/files/ppt";
pub const EDITABLE_PSD_OUTPUT_DIR: &str = "data/files/psd";
pub const EDITABLE_TASK_ID_MAX_LENGTH: usize = 160;
pub const EDITABLE_STORAGE_PREFIX: &str = "asset-";

/// Which editable file a task produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EditableKind {
    Ppt,
    Psd,
}

impl EditableKind {
    pub fn parse(value: &str) -> MediaResult<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "ppt" | "pptx" => Ok(EditableKind::Ppt),
            "psd" => Ok(EditableKind::Psd),
            other => invalid("kind", format!("expected ppt or psd, got `{other}`")),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            EditableKind::Ppt => "ppt",
            EditableKind::Psd => "psd",
        }
    }

    /// API endpoint that creates tasks of this kind.
    pub fn endpoint(&self) -> String {
        format!("/v1/{}/generations", self.as_str())
    }

    /// Extensions of the primary deliverable.
    pub fn primary_extensions(&self) -> &'static [&'static str] {
        match self {
            EditableKind::Ppt => &[".ppt", ".pptx"],
            EditableKind::Psd => &[".psd"],
        }
    }

    /// All extensions allowed in the published output directory.
    pub fn allowed_extensions(&self) -> &'static [&'static str] {
        match self {
            EditableKind::Ppt => &[".ppt", ".pptx", ".zip"],
            EditableKind::Psd => &[".psd", ".zip"],
        }
    }

    pub fn default_primary_extension(&self) -> &'static str {
        match self {
            EditableKind::Ppt => ".pptx",
            EditableKind::Psd => ".psd",
        }
    }

    pub fn primary_mime_types(&self) -> &'static [&'static str] {
        match self {
            EditableKind::Ppt => &[
                "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                "application/vnd.ms-powerpoint",
            ],
            EditableKind::Psd => &["image/vnd.adobe.photoshop", "application/vnd.adobe.photoshop"],
        }
    }

    pub fn primary_mime_keywords(&self) -> &'static [&'static str] {
        match self {
            EditableKind::Ppt => &["presentationml", "powerpoint"],
            EditableKind::Psd => &["photoshop"],
        }
    }

    /// Default output directory (`data/files/ppt` or `data/files/psd`).
    pub fn default_output_dir(&self) -> &'static str {
        match self {
            EditableKind::Ppt => EDITABLE_PPT_OUTPUT_DIR,
            EditableKind::Psd => EDITABLE_PSD_OUTPUT_DIR,
        }
    }
}

/// Editable task lifecycle: `pending -> running -> completed | failed`.
/// `pending` may also fail directly (e.g. rejected before starting).
/// Terminal states accept no further transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TaskStatus {
    Pending,
    Running,
    Completed,
    Failed,
}

impl TaskStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            TaskStatus::Pending => "pending",
            TaskStatus::Running => "running",
            TaskStatus::Completed => "completed",
            TaskStatus::Failed => "failed",
        }
    }

    /// Parse a status string, accepting the upstream aliases
    /// `queued` / `success` / `error` as well as the canonical names.
    pub fn parse(value: &str) -> MediaResult<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "pending" | "queued" => Ok(TaskStatus::Pending),
            "running" => Ok(TaskStatus::Running),
            "completed" | "success" => Ok(TaskStatus::Completed),
            "failed" | "error" => Ok(TaskStatus::Failed),
            other => invalid("status", format!("unknown task status `{other}`")),
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self, TaskStatus::Completed | TaskStatus::Failed)
    }

    pub fn is_active(&self) -> bool {
        !self.is_terminal()
    }

    pub fn can_transition_to(&self, next: TaskStatus) -> bool {
        matches!(
            (self, next),
            (TaskStatus::Pending, TaskStatus::Running)
                | (TaskStatus::Pending, TaskStatus::Failed)
                | (TaskStatus::Running, TaskStatus::Completed)
                | (TaskStatus::Running, TaskStatus::Failed)
        )
    }
}

impl fmt::Display for TaskStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Client-supplied task ids: 1-160 chars of `[A-Za-z0-9._-]`, never `.`/`..`.
pub fn is_valid_task_id(task_id: &str) -> bool {
    !task_id.is_empty()
        && task_id.len() <= EDITABLE_TASK_ID_MAX_LENGTH
        && task_id != "."
        && task_id != ".."
        && task_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Resolve a client task id, generating a UUID when none was supplied.
pub fn resolve_task_id(client_task_id: Option<&str>) -> MediaResult<String> {
    match client_task_id.map(str::trim).filter(|id| !id.is_empty()) {
        None => Ok(uuid::Uuid::new_v4().to_string()),
        Some(id) if is_valid_task_id(id) => Ok(id.to_string()),
        Some(_) => invalid(
            "client_task_id",
            "client_task_id must be 1-160 characters using letters, numbers, '.', '_' or '-'",
        ),
    }
}

/// Fresh storage id: `asset-<uuid>`. The storage id, not the client task
/// id, names the on-disk directory, so client ids can never traverse paths.
pub fn new_storage_id() -> String {
    format!("{EDITABLE_STORAGE_PREFIX}{}", uuid::Uuid::new_v4())
}

pub fn is_storage_id(value: &str) -> bool {
    let Some(uuid_part) = value.trim().strip_prefix(EDITABLE_STORAGE_PREFIX) else {
        return false;
    };
    uuid::Uuid::parse_str(uuid_part)
        .map(|parsed| parsed.to_string() == uuid_part)
        .unwrap_or(false)
}

/// Downloadable result of a completed editable task.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditableTaskResult {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub conversation_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub primary_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub zip_url: String,
}

impl EditableTaskResult {
    pub fn has_download(&self) -> bool {
        !self.primary_url.trim().is_empty() || !self.zip_url.trim().is_empty()
    }
}

/// One editable-file generation task. Timestamps are Unix seconds (float,
/// matching upstream `*_ts` fields); the caller supplies `now` so the state
/// machine stays pure and testable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EditableFileTask {
    pub id: String,
    pub storage_id: String,
    pub owner_id: String,
    pub kind: EditableKind,
    pub status: TaskStatus,
    pub created_ts: f64,
    pub updated_ts: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_ts: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_ts: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<EditableTaskResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub delete_pending: bool,
}

impl EditableFileTask {
    /// New `pending` task. `client_task_id` follows [`resolve_task_id`];
    /// empty owner becomes `anonymous`.
    pub fn new(
        kind: EditableKind,
        client_task_id: Option<&str>,
        owner_id: &str,
        now_ts: f64,
    ) -> MediaResult<Self> {
        Ok(EditableFileTask {
            id: resolve_task_id(client_task_id)?,
            storage_id: new_storage_id(),
            owner_id: if owner_id.trim().is_empty() {
                "anonymous".to_string()
            } else {
                owner_id.trim().to_string()
            },
            kind,
            status: TaskStatus::Pending,
            created_ts: now_ts,
            updated_ts: now_ts,
            started_ts: None,
            ended_ts: None,
            result: None,
            error: None,
            delete_pending: false,
        })
    }

    fn transition(&mut self, next: TaskStatus, now_ts: f64) -> MediaResult<()> {
        if !self.status.can_transition_to(next) {
            return Err(MediaError::InvalidTransition {
                from: self.status,
                to: next,
            });
        }
        self.status = next;
        self.updated_ts = now_ts;
        Ok(())
    }

    pub fn mark_running(&mut self, now_ts: f64) -> MediaResult<()> {
        self.transition(TaskStatus::Running, now_ts)?;
        self.started_ts = Some(now_ts);
        self.error = None;
        Ok(())
    }

    pub fn mark_completed(&mut self, result: EditableTaskResult, now_ts: f64) -> MediaResult<()> {
        self.transition(TaskStatus::Completed, now_ts)?;
        self.result = Some(result);
        self.error = None;
        self.ended_ts = Some(now_ts);
        Ok(())
    }

    pub fn mark_failed(&mut self, error: impl Into<String>, now_ts: f64) -> MediaResult<()> {
        self.transition(TaskStatus::Failed, now_ts)?;
        let error = error.into();
        self.error = Some(if error.trim().is_empty() {
            "editable file task failed".to_string()
        } else {
            error
        });
        self.ended_ts = Some(now_ts);
        Ok(())
    }

    pub fn elapsed_seconds(&self, now_ts: f64) -> u64 {
        let start = self.started_ts.unwrap_or(self.created_ts);
        let end = self.ended_ts.unwrap_or(now_ts);
        if start <= 0.0 || end <= start {
            0
        } else {
            (end - start) as u64
        }
    }

    pub fn can_download(&self) -> bool {
        !self.delete_pending
            && self.status == TaskStatus::Completed
            && self.result.as_ref().is_some_and(|r| r.has_download())
    }

    pub fn can_delete(&self) -> bool {
        self.status.is_terminal()
    }

    /// Public JSON view of the task (no owner/storage internals beyond the
    /// download URLs already present in `result`).
    pub fn to_public_json(&self, now_ts: f64) -> Value {
        let mut obj = Map::new();
        obj.insert("id".into(), json!(self.id));
        obj.insert("status".into(), json!(self.status.as_str()));
        obj.insert("kind".into(), json!(self.kind.as_str()));
        obj.insert("created_ts".into(), json!(self.created_ts));
        obj.insert("updated_ts".into(), json!(self.updated_ts));
        obj.insert("elapsed_seconds".into(), json!(self.elapsed_seconds(now_ts)));
        obj.insert("is_active".into(), json!(self.status.is_active()));
        obj.insert("can_download".into(), json!(self.can_download()));
        obj.insert("can_delete".into(), json!(self.can_delete()));
        if let Some(result) = &self.result {
            obj.insert(
                "result".into(),
                serde_json::to_value(result).unwrap_or(Value::Null),
            );
        }
        if let Some(error) = &self.error {
            obj.insert("error".into(), json!(error));
        }
        Value::Object(obj)
    }
}

/// On-disk layout planning for editable files:
///
/// ```text
/// <root>/ppt/asset-<uuid>/<primary>.pptx
/// <root>/ppt/asset-<uuid>/<assets>.zip
/// <root>/psd/asset-<uuid>/<primary>.psd
/// <root>/.staging/{ppt,psd}/asset-<uuid>/...   (pre-publish)
/// ```
///
/// With the default root this is `data/files/{ppt,psd}/...`. Pure path
/// arithmetic: nothing here touches the filesystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditableStorageLayout {
    pub root: PathBuf,
}

impl Default for EditableStorageLayout {
    fn default() -> Self {
        EditableStorageLayout {
            root: PathBuf::from(EDITABLE_FILES_ROOT),
        }
    }
}

impl EditableStorageLayout {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        EditableStorageLayout { root: root.into() }
    }

    pub fn kind_dir(&self, kind: EditableKind) -> PathBuf {
        self.root.join(kind.as_str())
    }

    /// Published output directory for one task.
    pub fn output_dir(&self, kind: EditableKind, storage_id: &str) -> MediaResult<PathBuf> {
        if !is_storage_id(storage_id) {
            return invalid("storage_id", "editable file task storage id is invalid");
        }
        Ok(self.kind_dir(kind).join(storage_id))
    }

    pub fn task_output_dir(&self, task: &EditableFileTask) -> MediaResult<PathBuf> {
        self.output_dir(task.kind, &task.storage_id)
    }

    /// Staging directory used before results are published atomically.
    pub fn staging_dir(&self, kind: EditableKind, storage_id: &str) -> MediaResult<PathBuf> {
        if !is_storage_id(storage_id) {
            return invalid("storage_id", "editable file task storage id is invalid");
        }
        Ok(self.root.join(".staging").join(kind.as_str()).join(storage_id))
    }

    /// Relative public path `{kind}/{storage_id}/{filename}`, validated
    /// against the kind's allowed extensions.
    pub fn public_relative_path(
        &self,
        kind: EditableKind,
        storage_id: &str,
        filename: &str,
    ) -> MediaResult<String> {
        if !is_storage_id(storage_id) {
            return invalid("storage_id", "editable file task storage id is invalid");
        }
        if !is_safe_public_filename(filename) {
            return invalid("filename", format!("unsafe filename `{filename}`"));
        }
        let lower = filename.to_ascii_lowercase();
        if !kind.allowed_extensions().iter().any(|ext| lower.ends_with(ext)) {
            return invalid(
                "filename",
                format!("extension not allowed for {} files: `{filename}`", kind.as_str()),
            );
        }
        Ok(format!("{}/{storage_id}/{filename}", kind.as_str()))
    }

    /// Absolute path for a validated public relative path.
    pub fn public_file_path(&self, relative_path: &str) -> MediaResult<PathBuf> {
        let (kind, storage_id, filename) = validate_public_relative_path(relative_path)?;
        Ok(self.output_dir(kind, &storage_id)?.join(filename))
    }

    /// Download URL for a public relative path: `{base}/files/{rel}` with
    /// each segment percent-encoded. Empty base yields a root-relative URL.
    pub fn file_url(&self, base_url: &str, relative_path: &str) -> String {
        let encoded = relative_path
            .split('/')
            .map(percent_encode_segment)
            .collect::<Vec<_>>()
            .join("/");
        let prefix = base_url.trim().trim_end_matches('/');
        if prefix.is_empty() {
            format!("/files/{encoded}")
        } else {
            format!("{prefix}/files/{encoded}")
        }
    }
}

/// Validate a public relative path of the form `{kind}/{storage_id}/{file}`.
/// Returns the parsed parts. Rejects traversal, backslashes, control
/// characters, unknown kinds/extensions, and non-`asset-<uuid>` storage ids.
pub fn validate_public_relative_path(
    relative_path: &str,
) -> MediaResult<(EditableKind, String, String)> {
    if relative_path.contains('\\') || relative_path.chars().any(|c| c.is_control()) {
        return invalid("path", "invalid file path");
    }
    let raw = relative_path.trim_start_matches('/');
    let parts: Vec<&str> = raw.split('/').collect();
    if parts.len() != 3 {
        return invalid("path", "file path must be {kind}/{storage_id}/{filename}");
    }
    let kind = EditableKind::parse(parts[0])
        .map_err(|_| MediaError::invalid_param("path", format!("unknown file kind `{}`", parts[0])))?;
    if parts[0] != kind.as_str() {
        return invalid("path", format!("unknown file kind `{}`", parts[0]));
    }
    let storage_id = parts[1];
    if !is_storage_id(storage_id) {
        return invalid("path", "invalid storage id in file path");
    }
    let filename = parts[2];
    if !is_safe_public_filename(filename) {
        return invalid("path", format!("unsafe filename `{filename}`"));
    }
    let lower = filename.to_ascii_lowercase();
    if !kind.allowed_extensions().iter().any(|ext| lower.ends_with(ext)) {
        return invalid("path", format!("extension not allowed for {} files", kind.as_str()));
    }
    Ok((kind, storage_id.to_string(), filename.to_string()))
}

/// A filename safe to expose under the public files root: bare name, no
/// separators/traversal/controls, no leading dot, bounded length.
pub fn is_safe_public_filename(filename: &str) -> bool {
    !filename.is_empty()
        && filename.len() <= 255
        && filename != "."
        && filename != ".."
        && !filename.starts_with('.')
        && !filename
            .chars()
            .any(|c| matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') || c.is_control())
}

/// Reduce an arbitrary upstream filename to a safe bare name: basename only,
/// unsafe characters replaced with `_`, surrounding dots/spaces trimmed.
/// Returns an empty string when nothing usable remains.
pub fn sanitize_filename(value: &str) -> String {
    let basename = value.rsplit(['/', '\\']).next().unwrap_or("").trim();
    let cleaned: String = basename
        .chars()
        .map(|c| {
            if matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    cleaned.trim_matches([' ', '.']).to_string()
}

fn percent_encode_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// 6) base64 / data-URL parsing
// ---------------------------------------------------------------------------

/// A decoded `data:` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataUrl {
    /// Declared MIME type, lowercased, when present.
    pub mime_type: Option<String>,
    pub data: Vec<u8>,
}

/// Decode a base64 payload leniently: whitespace is ignored, missing
/// padding is restored, and the URL-safe alphabet (`-`/`_`) is accepted.
pub fn decode_base64_payload(payload: &str) -> MediaResult<Vec<u8>> {
    let mut cleaned: String = payload
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    if cleaned.is_empty() {
        return Err(MediaError::invalid_data("base64 payload is empty"));
    }
    while cleaned.len() % 4 != 0 {
        cleaned.push('=');
    }
    BASE64
        .decode(cleaned.as_bytes())
        .map_err(|e| MediaError::invalid_data(format!("invalid base64 payload: {e}")))
}

fn percent_decode(payload: &str) -> MediaResult<Vec<u8>> {
    let bytes = payload.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = payload
                .get(i + 1..i + 3)
                .ok_or_else(|| MediaError::invalid_data("truncated percent-encoding in data URL"))?;
            let byte = u8::from_str_radix(hex, 16)
                .map_err(|_| MediaError::invalid_data("invalid percent-encoding in data URL"))?;
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

/// Parse `data:[<mime>][;<param>...][;base64],<payload>`. Non-base64
/// payloads are percent-decoded.
pub fn parse_data_url(input: &str) -> MediaResult<DataUrl> {
    let input = input.trim();
    let rest = input
        .get(..5)
        .filter(|prefix| prefix.eq_ignore_ascii_case("data:"))
        .map(|_| &input[5..])
        .ok_or_else(|| MediaError::invalid_data("not a data URL"))?;
    let (header, payload) = rest
        .split_once(',')
        .ok_or_else(|| MediaError::invalid_data("data URL is missing the ',' separator"))?;
    let mut mime_type = None;
    let mut is_base64 = false;
    for (index, part) in header.split(';').enumerate() {
        let part = part.trim();
        if part.eq_ignore_ascii_case("base64") {
            is_base64 = true;
        } else if index == 0 && part.contains('/') {
            mime_type = Some(part.to_ascii_lowercase());
        }
    }
    let data = if is_base64 {
        decode_base64_payload(payload)?
    } else {
        percent_decode(payload)?
    };
    Ok(DataUrl { mime_type, data })
}

/// Encode bytes as a base64 data URL.
pub fn encode_data_url(mime_type: &str, data: &[u8]) -> String {
    format!("data:{mime_type};base64,{}", BASE64.encode(data))
}

/// Sniff an image MIME type from magic bytes (PNG/JPEG/GIF/WebP/BMP/SVG).
pub fn sniff_image_mime(data: &[u8]) -> Option<&'static str> {
    if data.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some("image/png")
    } else if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        Some("image/webp")
    } else if data.starts_with(b"BM") {
        Some("image/bmp")
    } else if std::str::from_utf8(&data[..data.len().min(1024)])
        .map(|head| head.trim_start().starts_with('<') && head.contains("<svg"))
        .unwrap_or(false)
    {
        Some("image/svg+xml")
    } else {
        None
    }
}

pub fn extension_for_mime(mime_type: &str) -> Option<&'static str> {
    match clean_mime_type(mime_type).as_str() {
        "image/png" => Some("png"),
        "image/jpeg" => Some("jpg"),
        "image/webp" => Some("webp"),
        "image/gif" => Some("gif"),
        "image/bmp" => Some("bmp"),
        "image/svg+xml" => Some("svg"),
        "application/pdf" => Some("pdf"),
        "application/zip" | "application/x-zip-compressed" => Some("zip"),
        "application/vnd.openxmlformats-officedocument.presentationml.presentation" => Some("pptx"),
        "application/vnd.ms-powerpoint" => Some("ppt"),
        "image/vnd.adobe.photoshop" | "application/vnd.adobe.photoshop" => Some("psd"),
        _ => None,
    }
}

pub fn mime_for_extension(extension: &str) -> Option<&'static str> {
    match extension.trim().trim_start_matches('.').to_ascii_lowercase().as_str() {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "webp" => Some("image/webp"),
        "gif" => Some("image/gif"),
        "bmp" => Some("image/bmp"),
        "svg" => Some("image/svg+xml"),
        "pdf" => Some("application/pdf"),
        "zip" => Some("application/zip"),
        "pptx" => Some("application/vnd.openxmlformats-officedocument.presentationml.presentation"),
        "ppt" => Some("application/vnd.ms-powerpoint"),
        "psd" => Some("image/vnd.adobe.photoshop"),
        _ => None,
    }
}

/// An image decoded from a base64 string or data URL, with the metadata the
/// upload handshake needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedImage {
    pub data: Vec<u8>,
    pub mime_type: String,
    /// `image_{index}.{ext}`, matching the upstream naming.
    pub file_name: String,
}

impl DecodedImage {
    pub fn file_size(&self) -> u64 {
        self.data.len() as u64
    }
}

/// Decode a base64 image (raw base64 or `data:image/...;base64,...`).
/// The sniffed MIME type wins over the declared one; a payload that is
/// neither recognisable image bytes nor declared `image/*` is rejected.
pub fn parse_base64_image(input: &str, index: usize) -> MediaResult<DecodedImage> {
    let raw = input.trim();
    if raw.is_empty() {
        return Err(MediaError::invalid_data("base64 image is empty"));
    }
    let is_data_url = raw
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("data:"));
    let (declared_mime, data) = if is_data_url {
        let parsed = parse_data_url(raw)?;
        (parsed.mime_type, parsed.data)
    } else {
        (None, decode_base64_payload(raw)?)
    };
    if data.is_empty() {
        return Err(MediaError::invalid_data("base64 image is empty"));
    }
    let mime_type = match (sniff_image_mime(&data), declared_mime) {
        (Some(sniffed), _) => sniffed.to_string(),
        (None, Some(declared)) if declared.starts_with("image/") => declared,
        (None, _) => {
            return Err(MediaError::invalid_data(
                "base64 payload is not a recognised image",
            ))
        }
    };
    let extension = extension_for_mime(&mime_type).unwrap_or("png");
    Ok(DecodedImage {
        data,
        file_name: format!("image_{index}.{extension}"),
        mime_type,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // 1) Image request -------------------------------------------------------

    #[test]
    fn image_request_defaults() {
        let req = ImageRequest::from_value(&json!({"prompt": "a cat"})).unwrap();
        assert_eq!(req.model, "gpt-image-2");
        assert_eq!(req.n, 1);
        assert_eq!(req.size, ImageSize::Auto);
        assert_eq!(req.quality, ImageQuality::Auto);
        assert_eq!(req.response_format, ResponseFormat::B64Json);
        assert_eq!(req.output_format, None);
        assert_eq!(req.output_format_or_default(), OutputFormat::Png);
    }

    #[test]
    fn image_request_normalises_fields() {
        let req = ImageRequest::from_value(&json!({
            "prompt": "  a cat  ",
            "model": " GPT-Image-1 ",
            "n": "3",
            "size": "1536X1024",
            "quality": "HD",
            "response_format": "URL",
            "output_format": "jpg",
        }))
        .unwrap();
        assert_eq!(req.prompt, "a cat");
        assert_eq!(req.model, "gpt-image-1");
        assert_eq!(req.n, 3);
        assert_eq!(req.size.dimensions(), Some((1536, 1024)));
        assert_eq!(req.quality, ImageQuality::High);
        assert_eq!(req.response_format, ResponseFormat::Url);
        assert_eq!(req.output_format, Some(OutputFormat::Jpeg));
        // Round-trip through JSON.
        assert_eq!(ImageRequest::from_value(&req.to_json()).unwrap(), req);
    }

    #[test]
    fn image_request_rejects_bad_params() {
        for (body, param) in [
            (json!({}), "prompt"),
            (json!({"prompt": "  "}), "prompt"),
            (json!({"prompt": "x", "model": "gpt-5"}), "model"),
            (json!({"prompt": "x", "model": "gpt-image-"}), "model"),
            (json!({"prompt": "x", "n": 0}), "n"),
            (json!({"prompt": "x", "n": 11}), "n"),
            (json!({"prompt": "x", "n": 1.5}), "n"),
            (json!({"prompt": "x", "size": "100x100"}), "size"),
            (json!({"prompt": "x", "size": "big"}), "size"),
            (json!({"prompt": "x", "quality": "ultra"}), "quality"),
            (json!({"prompt": "x", "response_format": "png"}), "response_format"),
            (json!({"prompt": "x", "output_format": "tiff"}), "output_format"),
        ] {
            let err = ImageRequest::from_value(&body).unwrap_err();
            assert_eq!(err.param(), Some(param), "body={body}");
            assert_eq!(err.to_openai_error()["error"]["param"], json!(param));
        }
    }

    #[test]
    fn image_model_detection() {
        assert!(is_image_model("gpt-image-2"));
        assert!(is_image_model("codex-gpt-image-2"));
        assert!(!is_image_model("gpt-image"));
        assert!(!is_image_model("dall-e-3"));
        assert_eq!(parse_image_count(Some(&json!(10))).unwrap(), 10);
        assert!(parse_image_count(Some(&json!(-1))).is_err());
    }

    // 2) Extraction ----------------------------------------------------------

    #[test]
    fn asset_pointer_parse_and_scan() {
        let pointer = parse_asset_pointer("sediment://abc-123_X").unwrap();
        assert_eq!(pointer.kind, AssetPointerKind::Sediment);
        assert_eq!(pointer.raw(), "sediment://abc-123_X");
        assert!(parse_asset_pointer("sediment://abc extra").is_none());
        assert!(parse_asset_pointer("https://example.com/x").is_none());

        let found = find_asset_pointers_in_text(
            "see file-service://file_1 and sediment://s2, again file-service://file_1",
        );
        assert_eq!(found.len(), 2);
    }

    #[test]
    fn extract_image_refs_from_sse_payload() {
        let payload = json!({
            "v": {"message": {"content": {"parts": [
                {"content_type": "image_asset_pointer",
                 "asset_pointer": "file-service://file_00000000abcdef0123456789abcdef"},
                "draft at sediment://sed_42 and file_00000000112233445566778899aabbcc done",
                "mentioning file-service://not-an-image-part in prose",
            ]}}}
        });
        let refs = extract_image_refs(&payload);
        assert_eq!(
            refs.file_ids,
            vec![
                "file_00000000abcdef0123456789abcdef",
                "file_00000000112233445566778899aabbcc",
                "not-an-image-part",
            ]
        );
        assert_eq!(refs.sediment_ids, vec!["sed_42"]);
        assert!(has_image_asset_pointer(&payload));

        // Structured-only variant ignores prose mentions.
        let structured = extract_asset_pointer_refs(&payload);
        assert_eq!(structured.file_ids, vec!["file_00000000abcdef0123456789abcdef"]);
        assert!(structured.sediment_ids.is_empty());
    }

    #[test]
    fn extract_file_references_with_message_context() {
        let payload = json!({
            "mapping": {
                "m1": {"message": {
                    "id": "msg-1",
                    "author": {"role": "assistant"},
                    "create_time": 100.0,
                    "content": {"content_type": "text", "parts": ["here"]},
                    "metadata": {"attachments": [{
                        "id": "file-abc123",
                        "name": "deck.pptx",
                        "mimeType": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                        "size": 42
                    }]}
                }}
            }
        });
        let refs = extract_file_references(&payload);
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].attachment_id, "file-abc123");
        assert_eq!(refs[0].name, "deck.pptx");
        assert_eq!(refs[0].message_id, "msg-1");
        assert_eq!(refs[0].author_role, "assistant");
        assert_eq!(refs[0].create_time, 100.0);
    }

    #[test]
    fn extract_editable_refs_and_pick_targets() {
        let payload = json!({
            "mapping": {
                "m1": {"message": {
                    "id": "msg-1",
                    "author": {"role": "tool"},
                    "create_time": 10.0,
                    "content": {"content_type": "text", "parts": [
                        "saved sandbox:/mnt/data/poster.psd and /mnt/data/layers.zip, ignore /mnt/data/notes.txt"
                    ]},
                    "metadata": {"attachments": [{
                        "id": "file-zip1", "name": "layers.zip", "mime_type": "application/zip"
                    }]}
                }}
            }
        });
        let refs = extract_editable_refs(&payload, EditableKind::Psd);
        let (primary, archive) = pick_editable_targets(&refs, EditableKind::Psd).unwrap();
        assert_eq!(primary.sandbox_path, "/mnt/data/poster.psd");
        assert_eq!(archive.name, "layers.zip");
        // The txt export is filtered out for psd, kept when unfiltered.
        assert_eq!(
            extract_sandbox_paths("see /mnt/data/notes.txt.", None),
            vec!["/mnt/data/notes.txt"]
        );
        assert!(extract_sandbox_paths("see /mnt/data/notes.txt", Some(EditableKind::Ppt)).is_empty());
    }

    #[test]
    fn conversation_id_and_revised_prompt() {
        assert_eq!(
            find_conversation_id(&json!({"v": {"conversation_id": "conv-1"}})).as_deref(),
            Some("conv-1")
        );
        assert_eq!(
            find_conversation_id(&json!("{\"conversation_id\": \"conv-2\"}")).as_deref(),
            Some("conv-2")
        );
        assert_eq!(
            extract_revised_prompt(&json!({"data": [{"revised_prompt": "a red cat"}]})).as_deref(),
            Some("a red cat")
        );
    }

    // 3) Upload --------------------------------------------------------------

    #[test]
    fn upload_request_bodies() {
        let image = FileUploadRequest::for_image("cat.png", 1234, 1024, 768);
        assert_eq!(image.path(), "/backend-api/files");
        assert_eq!(
            image.to_json().unwrap(),
            json!({
                "file_name": "cat.png", "file_size": 1234, "use_case": "multimodal",
                "width": 1024, "height": 768
            })
        );

        let editable = FileUploadRequest::for_editable_image("image_0.png", 99);
        assert_eq!(
            editable.to_json().unwrap(),
            json!({
                "file_name": "image_0.png", "file_size": 99, "use_case": "multimodal",
                "timezone_offset_min": -480, "reset_rate_limits": false,
                "store_in_library": true, "library_persistence_mode": "opportunistic"
            })
        );

        assert!(FileUploadRequest::new("../evil.png", 1).to_json().is_err());
        assert!(FileUploadRequest::new("ok.png", 0).to_json().is_err());
    }

    #[test]
    fn upload_meta_and_uploaded_path() {
        let meta = UploadMeta::from_value(&json!({
            "file_id": "file-abc", "upload_url": "https://blob.example/x?sig=1",
            "library_file_id": "lib-1"
        }))
        .unwrap();
        assert_eq!(meta.uploaded_path().unwrap(), "/backend-api/files/file-abc/uploaded");
        assert_eq!(uploaded_body(), json!({}));
        assert!(UploadMeta::from_value(&json!({"file_id": "file-abc"})).is_err());
        assert!(uploaded_path("../../etc").is_err());
        assert_eq!(
            blob_put_headers("image/png")[1],
            ("x-ms-blob-type".to_string(), "BlockBlob".to_string())
        );
    }

    #[test]
    fn uploaded_file_reference_parts() {
        let file = UploadedFile {
            file_id: "file-abc".into(),
            file_name: "cat.png".into(),
            file_size: 10,
            mime_type: "image/png".into(),
            width: 4,
            height: 3,
            library_file_id: String::new(),
        };
        assert_eq!(file.asset_pointer_part()["asset_pointer"], json!("file-service://file-abc"));
        assert_eq!(file.attachment_metadata()["mimeType"], json!("image/png"));
    }

    // 4) Images response -----------------------------------------------------

    #[test]
    fn build_images_response_b64_and_url() {
        let outputs = vec![ImageOutput::from_bytes(b"png-bytes", Some("a red cat".into()))];
        let response = build_images_response(1_700_000_000, &outputs, ResponseFormat::B64Json).unwrap();
        assert_eq!(response["created"], json!(1_700_000_000u64));
        assert_eq!(response["data"][0]["b64_json"], json!(BASE64.encode(b"png-bytes")));
        assert_eq!(response["data"][0]["revised_prompt"], json!("a red cat"));
        assert!(response["data"][0].get("url").is_none());

        // Wrong form for the requested format is an error, not a silent swap.
        assert!(build_images_response(0, &outputs, ResponseFormat::Url).is_err());
        assert!(build_images_response(0, &[], ResponseFormat::B64Json).is_err());

        let url_outputs = vec![ImageOutput::from_url("https://example.com/a.png", None)];
        let options = ImagesResponseOptions {
            output_format: Some(OutputFormat::Png),
            quality: Some(ImageQuality::High),
            size: Some(ImageSize::parse("1024x1024").unwrap()),
            ..Default::default()
        };
        let response =
            build_images_response_with_options(7, &url_outputs, ResponseFormat::Url, &options).unwrap();
        assert_eq!(response["data"][0]["url"], json!("https://example.com/a.png"));
        assert_eq!(response["output_format"], json!("png"));
        assert_eq!(response["size"], json!("1024x1024"));
    }

    // 5) Editable tasks ------------------------------------------------------

    #[test]
    fn editable_task_state_machine() {
        let mut task = EditableFileTask::new(EditableKind::Ppt, Some("my-task_1"), "", 100.0).unwrap();
        assert_eq!(task.id, "my-task_1");
        assert_eq!(task.owner_id, "anonymous");
        assert!(is_storage_id(&task.storage_id));
        assert_eq!(task.status, TaskStatus::Pending);
        assert!(task.status.is_active() && !task.can_delete() && !task.can_download());

        // Cannot complete before running.
        assert!(task.mark_completed(EditableTaskResult::default(), 101.0).is_err());

        task.mark_running(110.0).unwrap();
        assert_eq!(task.elapsed_seconds(130.0), 20);
        task.mark_completed(
            EditableTaskResult {
                conversation_id: "conv-1".into(),
                primary_url: "/files/ppt/x/deck.pptx".into(),
                zip_url: "/files/ppt/x/assets.zip".into(),
            },
            160.0,
        )
        .unwrap();
        assert!(task.can_download() && task.can_delete());
        assert_eq!(task.elapsed_seconds(999.0), 50);
        // Terminal: no further transitions.
        assert!(task.mark_failed("late", 200.0).is_err());

        let public = task.to_public_json(999.0);
        assert_eq!(public["status"], json!("completed"));
        assert_eq!(public["kind"], json!("ppt"));
        assert_eq!(public["can_download"], json!(true));
    }

    #[test]
    fn editable_task_failure_and_id_rules() {
        let mut task = EditableFileTask::new(EditableKind::Psd, None, "owner", 0.0).unwrap();
        assert!(uuid::Uuid::parse_str(&task.id).is_ok());
        task.mark_failed("", 5.0).unwrap();
        assert_eq!(task.error.as_deref(), Some("editable file task failed"));
        assert!(task.can_delete() && !task.can_download());

        assert!(is_valid_task_id("a.B-c_1"));
        assert!(!is_valid_task_id(".."));
        assert!(!is_valid_task_id("a/b"));
        assert!(!is_valid_task_id(&"x".repeat(161)));
        assert!(resolve_task_id(Some("bad id!")).is_err());
        assert_eq!(TaskStatus::parse("queued").unwrap(), TaskStatus::Pending);
        assert_eq!(TaskStatus::parse("success").unwrap(), TaskStatus::Completed);
        assert_eq!(TaskStatus::parse("error").unwrap(), TaskStatus::Failed);
    }

    #[test]
    fn editable_storage_layout() {
        let layout = EditableStorageLayout::default();
        let storage_id = new_storage_id();
        assert_eq!(
            layout.output_dir(EditableKind::Ppt, &storage_id).unwrap(),
            PathBuf::from(format!("data/files/ppt/{storage_id}"))
        );
        assert_eq!(
            layout.staging_dir(EditableKind::Psd, &storage_id).unwrap(),
            PathBuf::from(format!("data/files/.staging/psd/{storage_id}"))
        );
        assert!(layout.output_dir(EditableKind::Ppt, "../escape").is_err());

        let rel = layout
            .public_relative_path(EditableKind::Ppt, &storage_id, "my deck.pptx")
            .unwrap();
        assert_eq!(rel, format!("ppt/{storage_id}/my deck.pptx"));
        assert_eq!(
            layout.file_url("https://example.com/", &rel),
            format!("https://example.com/files/ppt/{storage_id}/my%20deck.pptx")
        );
        assert_eq!(
            validate_public_relative_path(&rel).unwrap(),
            (EditableKind::Ppt, storage_id.clone(), "my deck.pptx".to_string())
        );
        // Traversal, wrong kind/extension, and bad storage ids are rejected.
        assert!(validate_public_relative_path("ppt/../secret.pptx").is_err());
        assert!(validate_public_relative_path(&format!("ppt/{storage_id}/evil.exe")).is_err());
        assert!(validate_public_relative_path(&format!("psd/{storage_id}/deck.pptx")).is_err());
        assert!(layout.public_relative_path(EditableKind::Psd, &storage_id, ".hidden.psd").is_err());
    }

    #[test]
    fn filename_sanitising() {
        assert_eq!(sanitize_filename("/mnt/data/my deck?.pptx"), "my deck_.pptx");
        assert_eq!(sanitize_filename("..\\..\\evil.psd"), "evil.psd");
        assert_eq!(sanitize_filename("  .hidden.  "), "hidden");
        assert!(is_safe_public_filename("deck.pptx"));
        assert!(!is_safe_public_filename("../deck.pptx"));
        assert!(!is_safe_public_filename(".deck.pptx"));
    }

    // 6) base64 / data URL ---------------------------------------------------

    #[test]
    fn data_url_parsing() {
        let png = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3];
        let url = encode_data_url("image/png", &png);
        let parsed = parse_data_url(&url).unwrap();
        assert_eq!(parsed.mime_type.as_deref(), Some("image/png"));
        assert_eq!(parsed.data, png);

        let text = parse_data_url("data:text/plain,hello%20world").unwrap();
        assert_eq!(text.data, b"hello world");
        assert!(parse_data_url("https://example.com").is_err());
        assert!(parse_data_url("data:image/png;base64,!!!").is_err());
        // Missing padding + URL-safe alphabet are tolerated.
        assert_eq!(decode_base64_payload("aGk").unwrap(), b"hi");
    }

    #[test]
    fn base64_image_decoding() {
        let jpeg = [0xFF, 0xD8, 0xFF, 0xE0, 0, 0];
        // Declared png, actual jpeg: sniffed type wins.
        let input = encode_data_url("image/png", &jpeg);
        let image = parse_base64_image(&input, 2).unwrap();
        assert_eq!(image.mime_type, "image/jpeg");
        assert_eq!(image.file_name, "image_2.jpg");
        assert_eq!(image.file_size(), jpeg.len() as u64);

        // Raw base64 without a data: prefix.
        let raw = BASE64.encode(jpeg);
        assert_eq!(parse_base64_image(&raw, 0).unwrap().mime_type, "image/jpeg");

        assert!(parse_base64_image("", 0).is_err());
        assert!(parse_base64_image(&BASE64.encode(b"not an image"), 0).is_err());
        assert_eq!(sniff_image_mime(b"GIF89a...."), Some("image/gif"));
        assert_eq!(
            mime_for_extension(".pptx"),
            Some("application/vnd.openxmlformats-officedocument.presentationml.presentation")
        );
        assert_eq!(extension_for_mime("image/jpeg"), Some("jpg"));
    }
}
