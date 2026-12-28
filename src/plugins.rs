//! Plugin core: manifest validation, permission whitelist/grants, hook
//! contract, declarative rule plugins (`kind=rules`), Wasmtime sandboxed
//! plugins (`kind=wasm`, behind the `plugin-wasm` Cargo feature), directory
//! loading, lifecycle and failure isolation.
//!
//! Security boundary: plugins only see redacted, schema-checked payloads and
//! can only return whitelisted JSON patches. WASM plugins run in the
//! zero-import, fuel/epoch-bounded sandbox from `plugin_wasm.rs`.

use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::future::Future;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tokio::time::timeout as tokio_timeout;

use crate::capability;

pub const API_VERSION: &str = "1.0";
pub const API_MAJOR: u32 = 1;

pub const DEFAULT_FAILURE_THRESHOLD: u32 = 5;
pub const DEFAULT_CIRCUIT_COOLDOWN: Duration = Duration::from_secs(30);

pub const HOST_MAX_MEMORY_MIB: u32 = 128;
pub const HOST_MAX_CONCURRENCY: u32 = 16;
pub const HOST_MAX_INPUT_BYTES: usize = 1_048_576;
pub const HOST_MAX_OUTPUT_BYTES: usize = 262_144;

const MAX_HOOKS_PER_PLUGIN: usize = 16;
const MAX_PERMISSIONS_PER_PLUGIN: usize = 32;
const MAX_RULES: usize = 128;
const MAX_PATCH_DEPTH: usize = 8;
const MAX_FILE_BYTES: usize = 1_048_576;
/// Host hard cap for a plugin's effective concurrency (single-hook plugins
/// included), even when a manifest requests more through resources.
const MAX_PLUGIN_CONCURRENCY: usize = 8;
/// Upper bound on bytes inspected by declarative rule matching per payload.
const MAX_RULE_SCAN_BYTES: usize = 524_288;
const MAX_RULE_SCAN_NODES: usize = 65_536;
const MAX_MESSAGE_CONTENT_PARTS: usize = 256;
#[cfg(feature = "plugin-wasm")]
const MAX_WASM_FILE_BYTES: usize = 16 * 1024 * 1024;

/// Hooks that are actually invoked by the host request path. Any other hook
/// declared by a loaded plugin emits a load-time warning.
pub const WIRED_HOOKS: &[Hook] = &[
    Hook::RequestNormalized,
    Hook::ModelResolve,
    Hook::AccountSelect,
    Hook::PromptBefore,
    Hook::UpstreamBefore,
    Hook::UpstreamAfter,
    Hook::ResponseFinal,
    Hook::ErrorHandle,
];

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginError(pub String);

impl PluginError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

impl fmt::Display for PluginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PluginError {}

fn de_custom<E: DeError>(msg: impl Into<String>) -> E {
    E::custom(msg.into())
}

// ---------------------------------------------------------------------------
// Hooks
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Hook {
    #[serde(rename = "request.normalized")]
    RequestNormalized,
    #[serde(rename = "model.resolve")]
    ModelResolve,
    #[serde(rename = "account.select")]
    AccountSelect,
    #[serde(rename = "prompt.before")]
    PromptBefore,
    #[serde(rename = "upstream.before")]
    UpstreamBefore,
    #[serde(rename = "upstream.after")]
    UpstreamAfter,
    #[serde(rename = "response.final")]
    ResponseFinal,
    #[serde(rename = "error.handle")]
    ErrorHandle,
}

impl Hook {
    /// The 8 MVP hooks exposed by this build.
    pub const ALL: [Hook; 8] = [
        Hook::RequestNormalized,
        Hook::ModelResolve,
        Hook::AccountSelect,
        Hook::PromptBefore,
        Hook::UpstreamBefore,
        Hook::UpstreamAfter,
        Hook::ResponseFinal,
        Hook::ErrorHandle,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Hook::RequestNormalized => "request.normalized",
            Hook::ModelResolve => "model.resolve",
            Hook::AccountSelect => "account.select",
            Hook::PromptBefore => "prompt.before",
            Hook::UpstreamBefore => "upstream.before",
            Hook::UpstreamAfter => "upstream.after",
            Hook::ResponseFinal => "response.final",
            Hook::ErrorHandle => "error.handle",
        }
    }

    pub fn parse(s: &str) -> Result<Hook, PluginError> {
        match s {
            "request.normalized" => Ok(Hook::RequestNormalized),
            "model.resolve" => Ok(Hook::ModelResolve),
            "account.select" => Ok(Hook::AccountSelect),
            "prompt.before" => Ok(Hook::PromptBefore),
            "upstream.before" => Ok(Hook::UpstreamBefore),
            "upstream.after" => Ok(Hook::UpstreamAfter),
            "response.final" => Ok(Hook::ResponseFinal),
            "error.handle" => Ok(Hook::ErrorHandle),
            other => Err(PluginError::new(format!("unknown hook: {other}"))),
        }
    }

    pub fn default_timeout(self) -> Duration {
        match self {
            Hook::RequestNormalized => Duration::from_millis(5),
            Hook::ModelResolve => Duration::from_millis(5),
            Hook::AccountSelect => Duration::from_millis(5),
            Hook::PromptBefore => Duration::from_millis(10),
            Hook::UpstreamBefore => Duration::from_millis(10),
            Hook::UpstreamAfter => Duration::from_millis(10),
            Hook::ResponseFinal => Duration::from_millis(10),
            Hook::ErrorHandle => Duration::from_millis(3),
        }
    }

    /// Base permission required to receive this hook's payload.
    pub fn required_permission(self) -> &'static str {
        match self {
            Hook::RequestNormalized => "request.content.read",
            Hook::ModelResolve => "request.metadata.read",
            Hook::AccountSelect => "account.selection.propose",
            Hook::PromptBefore => "request.content.read",
            Hook::UpstreamBefore => "request.content.read",
            Hook::UpstreamAfter => "response.content.read",
            Hook::ResponseFinal => "response.content.read",
            Hook::ErrorHandle => "request.metadata.read",
        }
    }
}

impl fmt::Display for Hook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ---------------------------------------------------------------------------
// Permissions
// ---------------------------------------------------------------------------

pub const ALLOWED_PERMISSIONS: &[&str] = &[
    "request.metadata.read",
    "request.content.read",
    "request.content.transform",
    "response.content.read",
    "response.content.transform",
    "account.selection.propose",
    "capability.propose",
    "audit.emit",
    "kv.read",
    "kv.write",
    "timer.register",
];

pub const FORBIDDEN_PERMISSIONS: &[&str] = &[
    "secrets.read",
    "account.credentials.read",
    "oauth.tokens.read",
    "cookies.read",
    "admin.key.read",
    "filesystem.root",
    "environment.read",
    "process.spawn",
    "raw_network",
    "database.raw",
];

fn valid_service_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Validate a permission against the host whitelist and forbidden list.
pub fn validate_permission(perm: &str) -> Result<(), PluginError> {
    if perm.is_empty() || perm.len() > 128 || perm.trim() != perm {
        return Err(PluginError::new(format!("invalid permission: {perm:?}")));
    }
    if FORBIDDEN_PERMISSIONS.contains(&perm) {
        return Err(PluginError::new(format!(
            "forbidden permission requested: {perm}"
        )));
    }
    if ALLOWED_PERMISSIONS.contains(&perm) {
        return Ok(());
    }
    if let Some(service_id) = perm.strip_prefix("service.call:") {
        if valid_service_id(service_id) {
            return Ok(());
        }
    }
    Err(PluginError::new(format!(
        "permission not in host whitelist: {perm}"
    )))
}

/// Host-provided capabilities actually implemented by this MVP build.
/// Permissions that are only reserved in the manifest whitelist (KV, timers,
/// service connectors, audit emission) are not advertised as host-allowed.
pub fn host_allows(perm: &str) -> bool {
    matches!(
        perm,
        "request.metadata.read"
            | "request.content.read"
            | "request.content.transform"
            | "response.content.read"
            | "response.content.transform"
            | "account.selection.propose"
            | "capability.propose"
    )
}

/// Effective permissions = requested ∩ granted ∩ host-allowed.
pub fn effective_permissions(
    requested: &[String],
    granted: &[String],
) -> Result<Vec<String>, PluginError> {
    for perm in requested {
        validate_permission(perm)?;
    }
    for perm in granted {
        validate_permission(perm)?;
    }
    let granted_set: HashSet<&str> = granted.iter().map(|s| s.as_str()).collect();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for perm in requested {
        if granted_set.contains(perm.as_str()) && host_allows(perm) && seen.insert(perm.clone()) {
            out.push(perm.clone());
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Manifest / resources / fail policy
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiVersion {
    pub major: u32,
    pub minor: u32,
}

impl ApiVersion {
    pub fn new(major: u32, minor: u32) -> Self {
        Self { major, minor }
    }

    pub fn parse(s: &str) -> Result<Self, PluginError> {
        let parts: Vec<&str> = s.trim().split('.').collect();
        if parts.len() != 2 && parts.len() != 3 {
            return Err(PluginError::new(format!("invalid api_version: {s}")));
        }
        let major = parts[0]
            .parse::<u32>()
            .map_err(|_| PluginError::new(format!("invalid api_version: {s}")))?;
        let minor = parts[1]
            .parse::<u32>()
            .map_err(|_| PluginError::new(format!("invalid api_version: {s}")))?;
        if parts.len() == 3 {
            parts[2]
                .parse::<u32>()
                .map_err(|_| PluginError::new(format!("invalid api_version: {s}")))?;
        }
        Ok(Self { major, minor })
    }

    pub fn is_compatible(&self) -> bool {
        self.major == API_MAJOR
    }
}

impl fmt::Display for ApiVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

impl Serialize for ApiVersion {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for ApiVersion {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        match value {
            Value::String(s) => ApiVersion::parse(&s).map_err(|e| de_custom(e.0)),
            Value::Object(map) => {
                let major = map
                    .get("major")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| de_custom("api object missing numeric major"))?
                    as u32;
                let minor = map.get("minor").and_then(Value::as_u64).unwrap_or(0) as u32;
                Ok(ApiVersion { major, minor })
            }
            _ => Err(de_custom("api_version must be a string or object")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FailPolicy {
    Open,
    Closed,
}

impl Default for FailPolicy {
    fn default() -> Self {
        FailPolicy::Open
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookMode {
    Transform,
    Observe,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookConfig {
    pub hook: Hook,
    pub priority: i32,
    pub mode: HookMode,
}

impl<'de> Deserialize<'de> for HookConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        match value {
            Value::String(s) => Ok(HookConfig {
                hook: Hook::parse(&s).map_err(|e| de_custom(e.0))?,
                priority: 100,
                mode: HookMode::Transform,
            }),
            Value::Object(map) => {
                let name = map
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| de_custom("hook object missing string name"))?;
                let hook = Hook::parse(name).map_err(|e| de_custom(e.0))?;
                let priority = match map.get("priority") {
                    None => 100,
                    Some(Value::Number(n)) => n
                        .as_i64()
                        .and_then(|v| i32::try_from(v).ok())
                        .ok_or_else(|| de_custom("hook priority must be an i32"))?,
                    Some(_) => return Err(de_custom("hook priority must be a number")),
                };
                let mode = match map.get("mode").and_then(Value::as_str) {
                    None | Some("transform") => HookMode::Transform,
                    Some("observe") => HookMode::Observe,
                    Some(other) => {
                        return Err(de_custom(format!("unsupported hook mode: {other}")));
                    }
                };
                Ok(HookConfig {
                    hook,
                    priority,
                    mode,
                })
            }
            _ => Err(de_custom("hook must be a string or object")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct Resources {
    pub memory_mib: u32,
    pub max_concurrency: u32,
    pub max_input_bytes: usize,
    pub max_output_bytes: usize,
}

impl Default for Resources {
    fn default() -> Self {
        Self {
            memory_mib: 32,
            max_concurrency: 4,
            max_input_bytes: 1_048_576,
            max_output_bytes: 262_144,
        }
    }
}

impl Resources {
    pub fn validate(&self) -> Result<(), PluginError> {
        if self.memory_mib == 0 || self.memory_mib > HOST_MAX_MEMORY_MIB {
            return Err(PluginError::new(format!(
                "resources.memory_mib must be in 1..={HOST_MAX_MEMORY_MIB}"
            )));
        }
        if self.max_concurrency == 0 || self.max_concurrency > HOST_MAX_CONCURRENCY {
            return Err(PluginError::new(format!(
                "resources.max_concurrency must be in 1..={HOST_MAX_CONCURRENCY}"
            )));
        }
        if self.max_input_bytes == 0 || self.max_input_bytes > HOST_MAX_INPUT_BYTES {
            return Err(PluginError::new(format!(
                "resources.max_input_bytes must be in 1..={HOST_MAX_INPUT_BYTES}"
            )));
        }
        if self.max_output_bytes == 0 || self.max_output_bytes > HOST_MAX_OUTPUT_BYTES {
            return Err(PluginError::new(format!(
                "resources.max_output_bytes must be in 1..={HOST_MAX_OUTPUT_BYTES}"
            )));
        }
        Ok(())
    }
}

fn default_schema_version() -> String {
    "1".to_string()
}

fn default_kind() -> String {
    "rules".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub struct Manifest {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default = "default_kind")]
    pub kind: String,
    #[serde(alias = "api")]
    pub api_version: ApiVersion,
    #[serde(default)]
    pub hooks: Vec<HookConfig>,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub resources: Resources,
    #[serde(default, alias = "failure_policy")]
    pub fail_policy: FailPolicy,
}

fn validate_plugin_id(id: &str) -> Result<(), PluginError> {
    if id.is_empty() || id.len() > 128 {
        return Err(PluginError::new("manifest id must be 1..=128 chars"));
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(PluginError::new(format!(
            "manifest id contains invalid characters: {id}"
        )));
    }
    if !id.chars().any(|c| c.is_ascii_alphanumeric()) {
        return Err(PluginError::new("manifest id must contain a letter or digit"));
    }
    Ok(())
}

fn validate_plugin_version(version: &str) -> Result<(), PluginError> {
    let parts: Vec<&str> = version.split('.').collect();
    if parts.len() != 3
        || parts
            .iter()
            .any(|p| p.is_empty() || p.len() > 8 || !p.chars().all(|c| c.is_ascii_digit()))
    {
        return Err(PluginError::new(format!(
            "manifest version must be semver-like x.y.z: {version}"
        )));
    }
    Ok(())
}

impl Manifest {
    pub fn validate(&self) -> Result<(), PluginError> {
        if self.schema_version != "1" {
            return Err(PluginError::new(format!(
                "unsupported manifest schema_version: {}",
                self.schema_version
            )));
        }
        validate_plugin_id(&self.id)?;
        if self.name.trim().is_empty() || self.name.len() > 128 {
            return Err(PluginError::new("manifest name must be 1..=128 chars"));
        }
        validate_plugin_version(&self.version)?;
        if self.kind != "rules" && self.kind != "wasm" {
            return Err(PluginError::new(format!(
                "unsupported plugin kind: {} (supported: rules, wasm)",
                self.kind
            )));
        }
        if !self.api_version.is_compatible() {
            return Err(PluginError::new(format!(
                "incompatible api_version {}.{} (host supports {}.x)",
                self.api_version.major, self.api_version.minor, API_MAJOR
            )));
        }
        if self.hooks.is_empty() {
            return Err(PluginError::new("manifest must declare at least one hook"));
        }
        if self.hooks.len() > MAX_HOOKS_PER_PLUGIN {
            return Err(PluginError::new(format!(
                "too many hooks (max {MAX_HOOKS_PER_PLUGIN})"
            )));
        }
        let mut seen_hooks = HashSet::new();
        for h in &self.hooks {
            if !seen_hooks.insert(h.hook) {
                return Err(PluginError::new(format!(
                    "duplicate hook declaration: {}",
                    h.hook
                )));
            }
            if !(-10_000..=10_000).contains(&h.priority) {
                return Err(PluginError::new(format!(
                    "hook priority out of range: {}",
                    h.priority
                )));
            }
        }
        if self.permissions.len() > MAX_PERMISSIONS_PER_PLUGIN {
            return Err(PluginError::new(format!(
                "too many permissions (max {MAX_PERMISSIONS_PER_PLUGIN})"
            )));
        }
        let mut seen_perms = HashSet::new();
        for perm in &self.permissions {
            validate_permission(perm)?;
            if !seen_perms.insert(perm) {
                return Err(PluginError::new(format!(
                    "duplicate permission declaration: {perm}"
                )));
            }
        }
        self.resources.validate()?;
        Ok(())
    }

    /// Effective permissions for this manifest given an admin grant set.
    pub fn effective_permissions(&self, granted: &[String]) -> Result<Vec<String>, PluginError> {
        effective_permissions(&self.permissions, granted)
    }
}

pub fn parse_manifest_str(text: &str) -> Result<Manifest, PluginError> {
    let manifest: Manifest = serde_json::from_str(text)
        .map_err(|e| PluginError::new(format!("invalid manifest.json: {e}")))?;
    manifest.validate()?;
    Ok(manifest)
}

fn warn_unwired_hooks(manifest: &Manifest) {
    for cfg in &manifest.hooks {
        if !WIRED_HOOKS.contains(&cfg.hook) {
            tracing::warn!(
                plugin_id = %manifest.id,
                hook = %cfg.hook,
                "plugin declares a hook that is not wired into the host request path; it will not be invoked"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Declarative rules
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Rule {
    ModelMap {
        #[serde(default)]
        from: Option<String>,
        #[serde(default)]
        to: Option<String>,
        #[serde(default)]
        map: Option<BTreeMap<String, String>>,
    },
    PromptPrefix {
        prefix: String,
    },
    RejectIfContains {
        #[serde(alias = "pattern", alias = "substring")]
        contains: String,
        #[serde(default)]
        message: Option<String>,
        #[serde(default)]
        case_sensitive: bool,
    },
    RejectIfModel {
        #[serde(default)]
        models: Vec<String>,
        #[serde(default)]
        model: Option<String>,
        #[serde(default)]
        message: Option<String>,
    },
}

#[derive(Debug, Clone, Deserialize)]
pub struct RulesFile {
    pub rules: Vec<Rule>,
}

fn validate_model_name(name: &str) -> Result<(), PluginError> {
    if name.is_empty()
        || name.len() > 128
        || name.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(PluginError::new(format!("invalid model name: {name:?}")));
    }
    Ok(())
}

pub fn validate_rules(rules: &[Rule]) -> Result<(), PluginError> {
    if rules.len() > MAX_RULES {
        return Err(PluginError::new(format!(
            "too many rules (max {MAX_RULES})"
        )));
    }
    for rule in rules {
        match rule {
            Rule::ModelMap { from, to, map } => {
                let has_pair = from.is_some() || to.is_some();
                let has_map = map.as_ref().map(|m| !m.is_empty()).unwrap_or(false);
                if !has_pair && !has_map {
                    return Err(PluginError::new(
                        "model_map rule requires from/to or a non-empty map",
                    ));
                }
                if has_pair {
                    let from = from.as_deref().ok_or_else(|| {
                        PluginError::new("model_map rule requires both from and to")
                    })?;
                    let to = to.as_deref().ok_or_else(|| {
                        PluginError::new("model_map rule requires both from and to")
                    })?;
                    validate_model_name(from)?;
                    validate_model_name(to)?;
                }
                if let Some(m) = map {
                    if m.len() > 64 {
                        return Err(PluginError::new("model_map map has too many entries"));
                    }
                    for (from, to) in m {
                        validate_model_name(from)?;
                        validate_model_name(to)?;
                    }
                }
            }
            Rule::PromptPrefix { prefix } => {
                if prefix.is_empty() || prefix.len() > 8_192 {
                    return Err(PluginError::new(
                        "prompt_prefix prefix must be 1..=8192 bytes",
                    ));
                }
            }
            Rule::RejectIfContains { contains, .. } => {
                if contains.is_empty() || contains.len() > 1_024 {
                    return Err(PluginError::new(
                        "reject_if_contains pattern must be 1..=1024 bytes",
                    ));
                }
            }
            Rule::RejectIfModel { models, model, .. } => {
                let mut count = 0usize;
                for m in models {
                    validate_model_name(m)?;
                    count += 1;
                }
                if let Some(m) = model {
                    validate_model_name(m)?;
                    count += 1;
                }
                if count == 0 {
                    return Err(PluginError::new(
                        "reject_if_model requires at least one model",
                    ));
                }
            }
        }
    }
    Ok(())
}

pub fn parse_rules_str(text: &str) -> Result<Vec<Rule>, PluginError> {
    let value: Value = serde_json::from_str(text)
        .map_err(|e| PluginError::new(format!("invalid rules.json: {e}")))?;
    let rules: Vec<Rule> = if value.is_array() {
        serde_json::from_value(value)
            .map_err(|e| PluginError::new(format!("invalid rules.json: {e}")))?
    } else if value.is_object() {
        let file: RulesFile = serde_json::from_value(value)
            .map_err(|e| PluginError::new(format!("invalid rules.json: {e}")))?;
        file.rules
    } else {
        return Err(PluginError::new(
            "rules.json must be an array or an object with a rules array",
        ));
    };
    validate_rules(&rules)?;
    Ok(rules)
}

// ---------------------------------------------------------------------------
// Hook JSON contract
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Continue,
    Reject,
    Respond,
    Drop,
    Terminate,
    Observe,
}

fn empty_object() -> Value {
    Value::Object(Map::new())
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HookInput {
    pub api_version: String,
    pub hook: Hook,
    pub request_id: String,
    pub deadline_ms: u64,
    pub payload: Value,
}

impl HookInput {
    pub fn new(hook: Hook, request_id: impl Into<String>, deadline_ms: u64, payload: Value) -> Self {
        Self {
            api_version: API_VERSION.to_string(),
            hook,
            request_id: request_id.into(),
            deadline_ms,
            payload,
        }
    }

    pub fn validate(&self) -> Result<(), PluginError> {
        let version = ApiVersion::parse(&self.api_version)?;
        if !version.is_compatible() {
            return Err(PluginError::new(format!(
                "incompatible hook input api_version: {}",
                self.api_version
            )));
        }
        if self.request_id.trim().is_empty() || self.request_id.len() > 128 {
            return Err(PluginError::new("request_id must be 1..=128 chars"));
        }
        if self.deadline_ms == 0 || self.deadline_ms > 60_000 {
            return Err(PluginError::new("deadline_ms must be in 1..=60000"));
        }
        if !self.payload.is_object() {
            return Err(PluginError::new("hook payload must be a JSON object"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HookOutput {
    pub action: Action,
    #[serde(default = "empty_object")]
    pub patch: Value,
    #[serde(default)]
    pub state: Option<Value>,
}

impl HookOutput {
    pub fn continue_with(patch: Value) -> Self {
        Self {
            action: Action::Continue,
            patch,
            state: None,
        }
    }

    pub fn observe() -> Self {
        Self {
            action: Action::Observe,
            patch: empty_object(),
            state: None,
        }
    }

    pub fn reject(message: impl Into<String>) -> Self {
        Self {
            action: Action::Reject,
            patch: json!({
                "message": message.into(),
                "code": "plugin_rejected",
            }),
            state: None,
        }
    }

    pub fn parse_json(text: &str) -> Result<Self, PluginError> {
        serde_json::from_str(text)
            .map_err(|e| PluginError::new(format!("invalid hook output: {e}")))
    }
}

// ---------------------------------------------------------------------------
// Redaction and patch validation
// ---------------------------------------------------------------------------

fn key_tokens(key: &str) -> Vec<String> {
    let chars: Vec<char> = key.chars().collect();
    let mut tokens = Vec::new();
    let mut current = String::new();
    let flush = |current: &mut String, tokens: &mut Vec<String>| {
        if !current.is_empty() {
            tokens.push(current.to_ascii_lowercase());
            current.clear();
        }
    };
    for (idx, c) in chars.iter().copied().enumerate() {
        if !c.is_ascii_alphanumeric() {
            flush(&mut current, &mut tokens);
            continue;
        }
        if !current.is_empty() && c.is_ascii_uppercase() {
            let prev = chars[idx - 1];
            if prev.is_ascii_lowercase()
                || (prev.is_ascii_uppercase()
                    && chars.get(idx + 1).map(|n| n.is_ascii_lowercase()).unwrap_or(false))
            {
                flush(&mut current, &mut tokens);
            }
        }
        current.push(c);
    }
    flush(&mut current, &mut tokens);
    tokens
}

/// Keys matching this predicate are never passed to plugins and are rejected
/// inside plugin patches.
///
/// Matching is token-based (snake_case, kebab-case, dotted and camelCase are
/// split into words) so credential-like names are caught without treating
/// usage counters such as `prompt_tokens` as secrets.
pub fn is_sensitive_key(key: &str) -> bool {
    let tokens = key_tokens(key);
    if tokens.is_empty() {
        return false;
    }
    let has = |word: &str| tokens.iter().any(|t| t == word);

    const SINGLE_SENSITIVE: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "passcode",
        "pwd",
        "secret",
        "secrets",
        "cookie",
        "cookies",
        "authorization",
        "bearer",
        "jwt",
        "oauth",
        "credential",
        "credentials",
        "session",
        "sessions",
        "apikey",
        "accesskey",
        "secretkey",
        "privatekey",
        "masterkey",
    ];
    if tokens
        .iter()
        .any(|t| SINGLE_SENSITIVE.contains(&t.as_str()))
    {
        return true;
    }
    if has("auth") {
        return true;
    }

    const KEY_PREFIXES: &[&str] = &[
        "api",
        "admin",
        "private",
        "access",
        "secret",
        "auth",
        "signing",
        "encryption",
        "session",
        "master",
        "client",
        "service",
        "ssh",
        "jwt",
        "oauth",
    ];
    if has("key") || has("keys") {
        if tokens
            .iter()
            .any(|t| KEY_PREFIXES.contains(&t.as_str()))
        {
            return true;
        }
    }

    let has_token_word = has("token") || has("tokens");
    if has_token_word {
        const TOKEN_QUALIFIERS: &[&str] = &[
            "access",
            "refresh",
            "id",
            "auth",
            "session",
            "bearer",
            "jwt",
            "oauth",
            "api",
            "secret",
            "admin",
            "private",
            "csrf",
            "xsrf",
        ];
        if tokens
            .iter()
            .any(|t| TOKEN_QUALIFIERS.contains(&t.as_str()))
        {
            return true;
        }
        const USAGE_CONTEXT: &[&str] = &[
            "prompt",
            "completion",
            "total",
            "max",
            "min",
            "input",
            "output",
            "usage",
            "count",
            "limit",
            "budget",
            "remaining",
            "num",
            "number",
            "per",
            "used",
        ];
        let other_are_usage = tokens
            .iter()
            .filter(|t| t.as_str() != "token" && t.as_str() != "tokens")
            .all(|t| {
                USAGE_CONTEXT.contains(&t.as_str())
                    || t.chars().all(|c| c.is_ascii_digit())
            });
        if other_are_usage && tokens.len() > 1 {
            return false;
        }
        if has("tokens") {
            return !other_are_usage;
        }
        return true;
    }
    false
}

fn redact_value(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.retain(|key, _| !is_sensitive_key(key));
            for v in map.values_mut() {
                redact_value(v);
            }
        }
        Value::Array(arr) => {
            for v in arr.iter_mut() {
                redact_value(v);
            }
        }
        _ => {}
    }
}

/// Remove any sensitive fields (token/cookie/authorization/etc.) recursively.
pub fn redact_payload(value: &mut Value) {
    redact_value(value);
}

fn find_sensitive_field(value: &Value) -> Option<String> {
    match value {
        Value::Object(map) => {
            for (key, v) in map {
                if is_sensitive_key(key) {
                    return Some(key.clone());
                }
                if let Some(found) = find_sensitive_field(v) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(arr) => {
            for v in arr {
                if let Some(found) = find_sensitive_field(v) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

fn check_depth(value: &Value, current: usize, max: usize) -> Result<(), PluginError> {
    if current > max {
        return Err(PluginError::new(format!(
            "patch exceeds maximum nesting depth {max}"
        )));
    }
    match value {
        Value::Object(map) => {
            for v in map.values() {
                check_depth(v, current + 1, max)?;
            }
        }
        Value::Array(arr) => {
            for v in arr {
                check_depth(v, current + 1, max)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn allowed_patch_keys(hook: Hook) -> &'static [&'static str] {
    match hook {
        Hook::RequestNormalized => &[
            "model",
            "messages",
            "prompt",
            "temperature",
            "stream",
            "web_search",
            "thinking_effort",
            "reasoning_effort",
            "extended_thinking",
            "history",
            "capability",
            "deep_research",
            "study_mode",
            "github",
        ],
        Hook::ModelResolve => &["model"],
        Hook::AccountSelect => &[
            "selection",
            "preferred_group",
            "required_tags",
            "excluded_tags",
            "weights",
        ],
        Hook::PromptBefore => &["messages", "prompt"],
        Hook::UpstreamBefore => &[
            "model",
            "messages",
            "prompt",
            "temperature",
            "stream",
            "web_search",
            "thinking_effort",
            "capability",
            "deep_research",
            "study_mode",
            "github",
        ],
        Hook::UpstreamAfter => &["content", "text", "model", "usage"],
        Hook::ResponseFinal => &["content", "text", "model", "usage"],
        Hook::ErrorHandle => &["message", "type", "code"],
    }
}

fn patch_transform_permission(hook: Hook, patch: &Value) -> Option<&'static str> {
    let touches_messages = patch.get("messages").is_some() || patch.get("prompt").is_some();
    let touches_response = patch.get("content").is_some() || patch.get("text").is_some();
    let touches_response_meta = patch.get("model").is_some() || patch.get("usage").is_some();
    match hook {
        Hook::RequestNormalized | Hook::PromptBefore | Hook::UpstreamBefore
            if touches_messages =>
        {
            Some("request.content.transform")
        }
        Hook::UpstreamAfter | Hook::ResponseFinal
            if touches_response || touches_response_meta =>
        {
            Some("response.content.transform")
        }
        _ => None,
    }
}

fn patch_touches_capability(patch: &Value) -> bool {
    ["capability", "github", "deep_research", "study_mode", "history"]
        .iter()
        .any(|key| patch.get(*key).is_some())
}

fn has_forbidden_control(s: &str, allow_ws_controls: bool) -> bool {
    s.chars().any(|c| {
        c.is_control()
            && !(allow_ws_controls && matches!(c, '\n' | '\r' | '\t'))
    })
}

fn validate_string_field(key: &str, value: &Value, max_len: usize) -> Result<(), PluginError> {
    match value {
        Value::String(s) if s.len() > max_len => Err(PluginError::new(format!(
            "patch field {key} exceeds {max_len} bytes"
        ))),
        Value::String(s) if has_forbidden_control(s, false) => Err(PluginError::new(format!(
            "patch field {key} contains control characters"
        ))),
        Value::String(_) => Ok(()),
        _ => Err(PluginError::new(format!(
            "patch field {key} must be a string"
        ))),
    }
}

fn validate_text_string(key: &str, value: &Value, max_len: usize) -> Result<(), PluginError> {
    match value {
        Value::String(s) if s.len() > max_len => Err(PluginError::new(format!(
            "patch field {key} exceeds {max_len} bytes"
        ))),
        Value::String(s) if has_forbidden_control(s, true) => Err(PluginError::new(format!(
            "patch field {key} contains control characters"
        ))),
        Value::String(_) => Ok(()),
        _ => Err(PluginError::new(format!(
            "patch field {key} must be a string"
        ))),
    }
}

fn validate_string_array(key: &str, value: &Value, max_items: usize) -> Result<(), PluginError> {
    let arr = value
        .as_array()
        .ok_or_else(|| PluginError::new(format!("patch field {key} must be an array")))?;
    if arr.len() > max_items {
        return Err(PluginError::new(format!(
            "patch field {key} has too many items"
        )));
    }
    for item in arr {
        match item {
            Value::String(s) if s.len() <= 128 && !has_forbidden_control(s, false) => {}
            _ => {
                return Err(PluginError::new(format!(
                    "patch field {key} items must be short strings without control characters"
                )))
            }
        }
    }
    Ok(())
}

fn validate_message_content_part(part: &Value) -> Result<(), PluginError> {
    match part {
        Value::String(s) => {
            if s.len() > 1_048_576 || has_forbidden_control(s, true) {
                return Err(PluginError::new(
                    "message content part string is too large or contains control characters",
                ));
            }
            Ok(())
        }
        Value::Object(map) => {
            for key in map.keys() {
                if !matches!(key.as_str(), "type" | "text") {
                    return Err(PluginError::new(format!(
                        "unsupported message content part field in patch: {key}"
                    )));
                }
            }
            if let Some(kind) = map.get("type") {
                match kind.as_str() {
                    Some("text" | "input_text" | "output_text") => {}
                    _ => {
                        return Err(PluginError::new(
                            "message content part type must be text|input_text|output_text",
                        ))
                    }
                }
            }
            let text = map
                .get("text")
                .ok_or_else(|| PluginError::new("message content part requires text"))?;
            match text {
                Value::String(s) => {
                    if s.len() > 1_048_576 || has_forbidden_control(s, true) {
                        return Err(PluginError::new(
                            "message content part text is too large or contains control characters",
                        ));
                    }
                    Ok(())
                }
                Value::Object(obj) => {
                    if obj.len() != 1 || !obj.contains_key("value") {
                        return Err(PluginError::new(
                            "message content part text object must contain only value",
                        ));
                    }
                    let val = &obj["value"];
                    match val {
                        Value::String(s) if s.len() <= 1_048_576 && !has_forbidden_control(s, true) => Ok(()),
                        _ => Err(PluginError::new(
                            "message content part text.value must be a bounded string",
                        )),
                    }
                }
                _ => Err(PluginError::new(
                    "message content part text must be a string or {value: string}",
                )),
            }
        }
        _ => Err(PluginError::new(
            "message content array items must be strings or text part objects",
        )),
    }
}

fn validate_message_content(content: &Value) -> Result<(), PluginError> {
    match content {
        Value::Null => Ok(()),
        Value::String(s) => {
            if s.len() > 1_048_576 {
                return Err(PluginError::new(
                    "message content exceeds 1 MiB",
                ));
            }
            if has_forbidden_control(s, true) {
                return Err(PluginError::new(
                    "message content contains control characters",
                ));
            }
            Ok(())
        }
        Value::Array(parts) => {
            if parts.is_empty() {
                return Err(PluginError::new(
                    "message content array must not be empty",
                ));
            }
            if parts.len() > MAX_MESSAGE_CONTENT_PARTS {
                return Err(PluginError::new(format!(
                    "message content array has more than {MAX_MESSAGE_CONTENT_PARTS} parts"
                )));
            }
            let serialized = serde_json::to_vec(content)
                .map(|v| v.len())
                .unwrap_or(usize::MAX);
            if serialized > 1_048_576 {
                return Err(PluginError::new("message content exceeds 1 MiB"));
            }
            for part in parts {
                validate_message_content_part(part)?;
            }
            Ok(())
        }
        _ => Err(PluginError::new(
            "message content must be string, array or null",
        )),
    }
}

fn validate_messages_value(value: &Value) -> Result<(), PluginError> {
    let arr = value
        .as_array()
        .ok_or_else(|| PluginError::new("patch field messages must be an array"))?;
    if arr.is_empty() || arr.len() > 512 {
        return Err(PluginError::new(
            "patch field messages must contain 1..=512 messages",
        ));
    }
    for msg in arr {
        let obj = msg
            .as_object()
            .ok_or_else(|| PluginError::new("each message must be an object"))?;
        for key in obj.keys() {
            if !matches!(key.as_str(), "role" | "content") {
                return Err(PluginError::new(format!(
                    "unsupported message field in patch: {key}"
                )));
            }
        }
        let role = obj
            .get("role")
            .and_then(Value::as_str)
            .ok_or_else(|| PluginError::new("message requires role string"))?;
        if !matches!(
            role,
            "system" | "user" | "assistant" | "developer" | "tool" | "function"
        ) {
            return Err(PluginError::new(format!(
                "unsupported message role in patch: {role}"
            )));
        }
        if let Some(content) = obj.get("content") {
            validate_message_content(content)?;
        }
    }
    Ok(())
}

fn validate_usage_value(value: &Value) -> Result<(), PluginError> {
    let obj = value
        .as_object()
        .ok_or_else(|| PluginError::new("patch field usage must be an object"))?;
    for (key, value) in obj {
        match key.as_str() {
            "prompt_tokens" | "completion_tokens" | "total_tokens" | "input_tokens"
            | "output_tokens" | "cached_tokens" => match value.as_u64() {
                Some(v) if v <= u32::MAX as u64 => {}
                _ => {
                    return Err(PluginError::new(format!(
                        "usage field {key} must be a non-negative integer"
                    )))
                }
            },
            other => {
                return Err(PluginError::new(format!(
                    "unsupported usage field in patch: {other}"
                )))
            }
        }
    }
    Ok(())
}

fn validate_control_chars_recursive(value: &Value, allow_ws: bool) -> Result<(), PluginError> {
    match value {
        Value::String(s) => {
            if has_forbidden_control(s, allow_ws) {
                Err(PluginError::new("value contains control characters"))
            } else {
                Ok(())
            }
        }
        Value::Array(arr) => {
            for v in arr {
                validate_control_chars_recursive(v, allow_ws)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (k, v) in map {
                if has_forbidden_control(k, false) {
                    return Err(PluginError::new("object key contains control characters"));
                }
                validate_control_chars_recursive(v, allow_ws)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn validate_body_value(value: &Value, max_bytes: usize) -> Result<(), PluginError> {
    let serialized = serde_json::to_vec(value)
        .map_err(|e| PluginError::new(format!("failed to serialize body: {e}")))?;
    if serialized.len() > max_bytes {
        return Err(PluginError::new(format!(
            "patch field body exceeds {max_bytes} bytes"
        )));
    }
    check_depth(value, 0, MAX_PATCH_DEPTH)?;
    validate_control_chars_recursive(value, true)
}

fn validate_weights_value(value: &Value) -> Result<(), PluginError> {
    let weights = value
        .as_object()
        .ok_or_else(|| PluginError::new("patch field weights must be an object"))?;
    if weights.len() > 128 {
        return Err(PluginError::new("patch field weights has too many entries"));
    }
    for (wk, wv) in weights {
        if wk.len() > 64 || has_forbidden_control(wk, false) || !wv.is_number() {
            return Err(PluginError::new(
                "weights entries must be short keys with numeric values",
            ));
        }
    }
    Ok(())
}

fn validate_patch_field(
    hook: Hook,
    key: &str,
    value: &Value,
    max_output_bytes: usize,
) -> Result<(), PluginError> {
    match key {
        "model" => match value {
            Value::String(s) => validate_model_name(s),
            _ => Err(PluginError::new("patch field model must be a string")),
        },
        "prompt" => validate_text_string(key, value, 1_048_576),
        "messages" => validate_messages_value(value),
        "temperature" => match value.as_f64() {
            Some(v) if (0.0..=2.0).contains(&v) => Ok(()),
            _ => Err(PluginError::new(
                "patch field temperature must be a number in 0..=2",
            )),
        },
        "stream" | "web_search" | "extended_thinking" | "history" => {
            if value.is_boolean() {
                Ok(())
            } else {
                Err(PluginError::new(format!(
                    "patch field {key} must be a boolean"
                )))
            }
        }
        "thinking_effort" | "reasoning_effort" => match value.as_str() {
            Some("low" | "medium" | "high" | "extended") => Ok(()),
            _ => Err(PluginError::new(format!(
                "patch field {key} must be low|medium|high|extended"
            ))),
        },
        "capability" => match value.as_str() {
            Some(name) => capability::Capability::parse_name(name)
                .and_then(|cap| cap.validate())
                .map_err(PluginError::new),
            None => Err(PluginError::new("patch field capability must be a string")),
        },
        "deep_research" => capability::parse_deep_research_value(value)
            .map(|_| ())
            .map_err(PluginError::new),
        "study_mode" => {
            if value.is_boolean() {
                Ok(())
            } else {
                Err(PluginError::new("patch field study_mode must be a boolean"))
            }
        }
        "github" => capability::parse_github_value(value)
            .map(|_| ())
            .map_err(PluginError::new),
        "selection" => {
            let obj = value
                .as_object()
                .ok_or_else(|| PluginError::new("patch field selection must be an object"))?;
            for (k, v) in obj {
                match k.as_str() {
                    "preferred_group" => validate_string_field(k, v, 64)?,
                    "required_tags" | "excluded_tags" => validate_string_array(k, v, 32)?,
                    "weights" => validate_weights_value(v)?,
                    "strategy" => validate_string_field(k, v, 32)?,
                    other => {
                        return Err(PluginError::new(format!(
                            "unsupported selection field in patch: {other}"
                        )))
                    }
                }
            }
            Ok(())
        }
        "preferred_group" => validate_string_field(key, value, 64),
        "required_tags" | "excluded_tags" => validate_string_array(key, value, 32),
        "weights" => validate_weights_value(value),
        "content" | "text" => validate_text_string(key, value, 1_048_576),
        "usage" => validate_usage_value(value),
        "message" => validate_string_field(key, value, 4_096),
        "type" | "code" | "content_type" => validate_string_field(key, value, 64),
        "status" => match value.as_u64() {
            Some(v) if (100..=599).contains(&v) => Ok(()),
            _ => Err(PluginError::new(
                "patch field status must be an integer in 100..=599",
            )),
        },
        "body" => validate_body_value(value, max_output_bytes),
        other => Err(PluginError::new(format!(
            "patch field not whitelisted for hook {hook}: {other}"
        ))),
    }
}

/// Validate a plugin patch against the per-hook whitelist, redaction and size
/// limits. This public entry point does not check permissions; call
/// `PluginManager::dispatch` for runtime permission enforcement.
pub fn validate_patch(
    hook: Hook,
    action: Action,
    patch: &Value,
    max_output_bytes: usize,
) -> Result<(), PluginError> {
    validate_patch_inner(hook, action, patch, max_output_bytes, None)
}

fn validate_patch_inner(
    hook: Hook,
    action: Action,
    patch: &Value,
    max_output_bytes: usize,
    effective: Option<&[String]>,
) -> Result<(), PluginError> {
    let obj = patch
        .as_object()
        .ok_or_else(|| PluginError::new("hook patch must be a JSON object"))?;
    if let Some(field) = find_sensitive_field(patch) {
        return Err(PluginError::new(format!(
            "patch contains sensitive field: {field}"
        )));
    }
    let serialized = serde_json::to_vec(patch)
        .map_err(|e| PluginError::new(format!("failed to serialize patch: {e}")))?;
    if serialized.len() > max_output_bytes {
        return Err(PluginError::new(format!(
            "patch size {} exceeds max_output_bytes {}",
            serialized.len(),
            max_output_bytes
        )));
    }
    check_depth(patch, 0, MAX_PATCH_DEPTH)?;

    let allowed: &[&str] = match action {
        Action::Continue => allowed_patch_keys(hook),
        Action::Observe => &[],
        Action::Reject => &["message", "code", "status"],
        Action::Respond => &["status", "body", "content_type"],
        Action::Drop | Action::Terminate => {
            return Err(PluginError::new(format!(
                "action {action:?} is not allowed for hook {hook}"
            )))
        }
    };
    for (key, value) in obj {
        if !allowed.contains(&key.as_str()) {
            return Err(PluginError::new(format!(
                "patch field not whitelisted for hook {hook} action {action:?}: {key}"
            )));
        }
        validate_patch_field(hook, key, value, max_output_bytes)?;
    }

    if action == Action::Continue {
        let mut required_permissions: Vec<&'static str> = Vec::new();
        if let Some(required) = patch_transform_permission(hook, patch) {
            required_permissions.push(required);
        }
        if matches!(hook, Hook::RequestNormalized | Hook::UpstreamBefore)
            && patch_touches_capability(patch)
        {
            required_permissions.push("capability.propose");
        }
        if let Some(eff) = effective {
            for required in required_permissions {
                if !eff.iter().any(|p| p == required) {
                    return Err(PluginError::new(format!(
                        "patch requires missing permission: {required}"
                    )));
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Rule evaluation
// ---------------------------------------------------------------------------

fn prefix_content(content: &mut Value, prefix: &str) -> bool {
    match content {
        Value::String(s) => {
            s.insert_str(0, prefix);
            true
        }
        Value::Array(parts) => {
            for part in parts.iter_mut() {
                match part {
                    Value::String(s) => {
                        s.insert_str(0, prefix);
                        return true;
                    }
                    Value::Object(map) => {
                        if let Some(Value::String(s)) = map.get_mut("text") {
                            s.insert_str(0, prefix);
                            return true;
                        }
                    }
                    _ => {}
                }
            }
            parts.insert(0, Value::String(prefix.to_string()));
            true
        }
        Value::Null => {
            *content = Value::String(prefix.to_string());
            true
        }
        _ => false,
    }
}

fn apply_prompt_prefix(payload: &Value, prefix: &str) -> Option<Value> {
    if let Some(messages) = payload.get("messages").and_then(Value::as_array) {
        if !messages.is_empty() {
            let mut new_messages = messages.clone();
            // Prefix the last user message; fall back to the last message.
            let mut target = None;
            for (idx, msg) in new_messages.iter().enumerate().rev() {
                if msg.get("role").and_then(Value::as_str) == Some("user") {
                    target = Some(idx);
                    break;
                }
            }
            if target.is_none() {
                target = Some(new_messages.len() - 1);
            }
            let idx = target.unwrap();
            if let Some(content) = new_messages[idx].get_mut("content") {
                if prefix_content(content, prefix) {
                    return Some(json!({ "messages": Value::Array(new_messages) }));
                }
            }
            return None;
        }
    }
    if let Some(prompt) = payload.get("prompt").and_then(Value::as_str) {
        return Some(json!({ "prompt": format!("{prefix}{prompt}") }));
    }
    None
}

#[derive(Debug, Clone)]
struct PreparedRule {
    rule: Rule,
    /// Pre-lowercased needle for case-insensitive reject_if_contains rules.
    lower_needle: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct PreparedRules {
    items: Vec<PreparedRule>,
}

impl PreparedRules {
    fn compile(rules: &[Rule]) -> Self {
        let items = rules
            .iter()
            .map(|rule| {
                let lower_needle = match rule {
                    Rule::RejectIfContains {
                        contains,
                        case_sensitive: false,
                        ..
                    } => Some(contains.to_lowercase()),
                    _ => None,
                };
                PreparedRule {
                    rule: rule.clone(),
                    lower_needle,
                }
            })
            .collect();
        Self { items }
    }
}

struct ScanBudget {
    bytes: usize,
    nodes: usize,
    deadline: Option<Instant>,
}

impl ScanBudget {
    fn new(deadline: Option<Instant>) -> Self {
        Self {
            bytes: 0,
            nodes: 0,
            deadline,
        }
    }

    fn tick(&mut self, bytes: usize) -> Result<(), PluginError> {
        self.bytes = self.bytes.saturating_add(bytes);
        self.nodes = self.nodes.saturating_add(1);
        if self.bytes > MAX_RULE_SCAN_BYTES || self.nodes > MAX_RULE_SCAN_NODES {
            return Err(PluginError::new("rule payload scan limit exceeded"));
        }
        self.check_deadline()
    }

    fn check_deadline(&self) -> Result<(), PluginError> {
        if let Some(deadline) = self.deadline {
            if Instant::now() >= deadline {
                return Err(PluginError::new("plugin rule evaluation timed out"));
            }
        }
        Ok(())
    }
}

fn contains_ignore_case_bounded(
    haystack: &str,
    needle_lower: &str,
    budget: &mut ScanBudget,
) -> Result<bool, PluginError> {
    if needle_lower.is_empty() {
        return Ok(true);
    }
    if haystack.len() < needle_lower.len() {
        return Ok(false);
    }
    if haystack.is_ascii() && needle_lower.is_ascii() {
        let hay = haystack.as_bytes();
        let needle = needle_lower.as_bytes();
        let last_start = hay.len() - needle.len();
        for start in 0..=last_start {
            if start % 4096 == 0 {
                budget.check_deadline()?;
            }
            if hay[start..start + needle.len()]
                .iter()
                .zip(needle)
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
            {
                return Ok(true);
            }
        }
        Ok(false)
    } else {
        Ok(haystack.to_lowercase().contains(needle_lower))
    }
}

fn value_contains_text_prepared(
    value: &Value,
    needle: &str,
    lower_needle: Option<&str>,
    case_sensitive: bool,
    budget: &mut ScanBudget,
) -> Result<bool, PluginError> {
    budget.tick(0)?;
    match value {
        Value::String(s) => {
            budget.tick(s.len())?;
            let result = if case_sensitive {
                s.contains(needle)
            } else {
                let needle_lower = lower_needle.unwrap_or(needle);
                contains_ignore_case_bounded(s, needle_lower, budget)?
            };
            budget.check_deadline()?;
            Ok(result)
        }
        Value::Array(arr) => {
            for v in arr {
                if value_contains_text_prepared(v, needle, lower_needle, case_sensitive, budget)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        Value::Object(map) => {
            for v in map.values() {
                if value_contains_text_prepared(v, needle, lower_needle, case_sensitive, budget)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        _ => Ok(false),
    }
}

fn set_working_field(working: &mut Value, key: &str, value: Value) {
    if let Some(obj) = working.as_object_mut() {
        obj.insert(key.to_string(), value);
    }
}

fn evaluate_prepared(
    prepared: &PreparedRules,
    hook: Hook,
    payload: &Value,
    deadline: Option<Instant>,
) -> Result<HookOutput, PluginError> {
    let mut working = payload.clone();
    let mut patch = Map::new();
    let mut budget = ScanBudget::new(deadline);
    for item in &prepared.items {
        budget.check_deadline()?;
        match &item.rule {
            Rule::ModelMap { from, to, map } => {
                let current = match working.get("model").and_then(Value::as_str) {
                    Some(v) => v.to_string(),
                    None => continue,
                };
                let mapped = if let Some(m) = map {
                    m.get(&current).cloned()
                } else if from.as_deref() == Some(current.as_str()) {
                    to.clone()
                } else {
                    None
                };
                if let Some(new_model) = mapped {
                    if new_model != current {
                        let value = Value::String(new_model);
                        patch.insert("model".to_string(), value.clone());
                        set_working_field(&mut working, "model", value);
                    }
                }
            }
            Rule::PromptPrefix { prefix } => {
                if matches!(
                    hook,
                    Hook::PromptBefore | Hook::RequestNormalized | Hook::UpstreamBefore
                ) {
                    if let Some(partial) = apply_prompt_prefix(&working, prefix) {
                        if let Some(obj) = partial.as_object() {
                            for (k, v) in obj {
                                patch.insert(k.clone(), v.clone());
                                set_working_field(&mut working, k, v.clone());
                            }
                        }
                    }
                }
            }
            Rule::RejectIfContains {
                contains,
                message,
                case_sensitive,
            } => {
                if value_contains_text_prepared(
                    &working,
                    contains,
                    item.lower_needle.as_deref(),
                    *case_sensitive,
                    &mut budget,
                )? {
                    return Ok(HookOutput::reject(
                        message
                            .clone()
                            .unwrap_or_else(|| "Rejected by plugin content rule".to_string()),
                    ));
                }
            }
            Rule::RejectIfModel {
                models,
                model,
                message,
            } => {
                if let Some(current) = working.get("model").and_then(Value::as_str) {
                    let hit = model.as_deref() == Some(current)
                        || models.iter().any(|m| m == current);
                    if hit {
                        return Ok(HookOutput::reject(
                            message
                                .clone()
                                .unwrap_or_else(|| "Rejected by plugin model rule".to_string()),
                        ));
                    }
                }
            }
        }
    }
    Ok(HookOutput::continue_with(Value::Object(patch)))
}

/// Execute a rules bundle against a hook payload and produce the unified
/// hook output contract. Rules are linked: each rule sees the payload produced
/// by the preceding rules in the same bundle.
pub fn evaluate_rules(
    rules: &[Rule],
    hook: Hook,
    payload: &Value,
) -> Result<HookOutput, PluginError> {
    let prepared = PreparedRules::compile(rules);
    evaluate_prepared(&prepared, hook, payload, None)
}

// ---------------------------------------------------------------------------
// Circuit breaker / timeout helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CircuitStatus {
    pub enabled: bool,
    pub consecutive_failures: u32,
    pub open: bool,
    pub half_open: bool,
    pub retry_after_ms: u64,
}

#[derive(Debug, Clone)]
struct PluginState {
    enabled: bool,
    granted: HashSet<String>,
    fail_policy: FailPolicy,
    consecutive_failures: u32,
    open_until: Option<Instant>,
    half_open: bool,
    trial_in_flight: bool,
    semaphore: Arc<Semaphore>,
}

fn state_for_manifest(manifest: &Manifest) -> PluginState {
    let permits = (manifest.resources.max_concurrency as usize)
        .clamp(1, MAX_PLUGIN_CONCURRENCY);
    PluginState {
        enabled: true,
        granted: HashSet::new(),
        // Fail policy is host-owned (grants.json / admin API), never trusted
        // from the plugin manifest. Default is fail-open.
        fail_policy: FailPolicy::Open,
        consecutive_failures: 0,
        open_until: None,
        half_open: false,
        trial_in_flight: false,
        semaphore: Arc::new(Semaphore::new(permits)),
    }
}

fn circuit_candidate_allows(state: &PluginState, now: Instant) -> bool {
    match state.open_until {
        Some(until) => now >= until,
        None => !state.half_open || !state.trial_in_flight,
    }
}

/// Claim permission to invoke a plugin, transitioning an elapsed cooldown into
/// half-open and allowing at most one trial invocation at a time.
fn circuit_try_claim(state: &mut PluginState, now: Instant, cooldown: Duration) -> bool {
    if let Some(until) = state.open_until {
        if now < until {
            return false;
        }
        state.open_until = None;
        state.half_open = true;
    }
    if state.half_open {
        if state.trial_in_flight {
            return false;
        }
        state.trial_in_flight = true;
    }
    let _ = cooldown;
    true
}

fn record_failure(
    state: &mut PluginState,
    now: Instant,
    threshold: u32,
    cooldown: Duration,
) -> bool {
    state.consecutive_failures = state.consecutive_failures.saturating_add(1);
    let reopen = state.half_open || state.consecutive_failures >= threshold;
    state.trial_in_flight = false;
    if reopen {
        state.open_until = Some(now + cooldown);
        state.half_open = false;
        true
    } else {
        false
    }
}

fn record_success(state: &mut PluginState) {
    state.consecutive_failures = 0;
    state.open_until = None;
    state.half_open = false;
    state.trial_in_flight = false;
}

/// Run a plugin invocation future with a hard async timeout.
pub async fn with_timeout<F, T>(duration: Duration, fut: F) -> Result<T, PluginError>
where
    F: Future<Output = Result<T, PluginError>>,
{
    match tokio_timeout(duration, fut).await {
        Ok(result) => result,
        Err(_) => Err(PluginError::new(format!(
            "plugin timed out after {}ms",
            duration.as_millis()
        ))),
    }
}

// ---------------------------------------------------------------------------
// Plugin manager
// ---------------------------------------------------------------------------

struct LoadedPlugin {
    manifest: Manifest,
    backend: PluginBackend,
}

enum PluginBackend {
    Rules(Arc<PreparedRules>),
    #[cfg(feature = "plugin-wasm")]
    Wasm(crate::plugin_wasm::WasmPlugin),
    #[cfg(test)]
    Test(Arc<TestPluginBackend>),
}

#[cfg(test)]
struct TestPluginBackend {
    output: HookOutput,
    calls: Arc<Mutex<Vec<(Hook, Value)>>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PluginInfo {
    pub id: String,
    pub name: String,
    pub version: String,
    pub kind: String,
    pub enabled: bool,
    pub hooks: Vec<(String, i32)>,
    pub fail_policy: FailPolicy,
    pub effective_permissions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DispatchFailure {
    pub plugin_id: String,
    pub error: String,
}

#[derive(Debug, Clone)]
pub struct DispatchResult {
    pub output: HookOutput,
    pub applied_plugins: Vec<String>,
    pub failures: Vec<DispatchFailure>,
}

impl DispatchResult {
    fn continue_empty() -> Self {
        Self {
            output: HookOutput::continue_with(empty_object()),
            applied_plugins: Vec::new(),
            failures: Vec::new(),
        }
    }
}

struct PluginSnapshot {
    plugins: Vec<Arc<LoadedPlugin>>,
    states: HashMap<String, PluginState>,
}

pub struct PluginManager {
    snapshot: RwLock<PluginSnapshot>,
    timeouts: Mutex<HashMap<Hook, Duration>>,
    plugins_dir: Mutex<Option<PathBuf>>,
    /// Serializes directory loading/reloading and persisted admin toggles so a
    /// reload cannot interleave with another lifecycle transition.
    reload_lock: Mutex<()>,
    circuit_threshold: u32,
    circuit_cooldown: Duration,
}

impl Default for PluginManager {
    fn default() -> Self {
        Self::new()
    }
}

fn lock_mutex<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn read_limited_file(path: &Path, root: &Path, max_bytes: usize) -> Result<String, PluginError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| PluginError::new(format!("failed to stat {}: {e}", path.display())))?;
    if meta.file_type().is_symlink() {
        return Err(PluginError::new(format!(
            "refusing symlink plugin file: {}",
            path.display()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(PluginError::new(format!(
            "plugin file is not a regular file: {}",
            path.display()
        )));
    }
    let canonical_root = fs::canonicalize(root).map_err(|e| {
        PluginError::new(format!(
            "failed to resolve plugins directory {}: {e}",
            root.display()
        ))
    })?;
    let canonical_path = fs::canonicalize(path)
        .map_err(|e| PluginError::new(format!("failed to resolve {}: {e}", path.display())))?;
    if !canonical_path.starts_with(&canonical_root) {
        return Err(PluginError::new(format!(
            "plugin file escapes plugins directory: {}",
            path.display()
        )));
    }
    let mut file = File::open(&canonical_path)
        .map_err(|e| PluginError::new(format!("failed to open {}: {e}", path.display())))?;
    let opened = file
        .metadata()
        .map_err(|e| PluginError::new(format!("failed to stat {}: {e}", path.display())))?;
    if !opened.is_file() {
        return Err(PluginError::new(format!(
            "plugin path is not a regular file: {}",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    let mut limited = (&mut file).take((max_bytes as u64).saturating_add(1));
    limited
        .read_to_end(&mut buf)
        .map_err(|e| PluginError::new(format!("failed to read {}: {e}", path.display())))?;
    if buf.len() > max_bytes {
        return Err(PluginError::new(format!(
            "{} exceeds size limit {max_bytes}",
            path.display()
        )));
    }
    String::from_utf8(buf)
        .map_err(|_| PluginError::new(format!("{} is not valid UTF-8", path.display())))
}

#[cfg(feature = "plugin-wasm")]
fn read_limited_binary(path: &Path, root: &Path, max_bytes: usize) -> Result<Vec<u8>, PluginError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| PluginError::new(format!("failed to stat {}: {e}", path.display())))?;
    if meta.file_type().is_symlink() {
        return Err(PluginError::new(format!(
            "refusing symlink plugin file: {}",
            path.display()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(PluginError::new(format!(
            "plugin file is not a regular file: {}",
            path.display()
        )));
    }
    let canonical_root = fs::canonicalize(root).map_err(|e| {
        PluginError::new(format!(
            "failed to resolve plugins directory {}: {e}",
            root.display()
        ))
    })?;
    let canonical_path = fs::canonicalize(path)
        .map_err(|e| PluginError::new(format!("failed to resolve {}: {e}", path.display())))?;
    if !canonical_path.starts_with(&canonical_root) {
        return Err(PluginError::new(format!(
            "plugin file escapes plugins directory: {}",
            path.display()
        )));
    }
    let mut file = File::open(&canonical_path)
        .map_err(|e| PluginError::new(format!("failed to open {}: {e}", path.display())))?;
    let opened = file
        .metadata()
        .map_err(|e| PluginError::new(format!("failed to stat {}: {e}", path.display())))?;
    if !opened.is_file() {
        return Err(PluginError::new(format!(
            "plugin path is not a regular file: {}",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    let mut limited = (&mut file).take((max_bytes as u64).saturating_add(1));
    limited
        .read_to_end(&mut buf)
        .map_err(|e| PluginError::new(format!("failed to read {}: {e}", path.display())))?;
    if buf.len() > max_bytes {
        return Err(PluginError::new(format!(
            "{} exceeds size limit {max_bytes}",
            path.display()
        )));
    }
    Ok(buf)
}

#[cfg(feature = "plugin-wasm")]
fn wasm_plugin_backend(manifest: &Manifest, wasm_bytes: &[u8]) -> Result<PluginBackend, PluginError> {
    use crate::plugin_wasm::{WasmRuntime, WasmSandboxConfig};

    let mut config = WasmSandboxConfig::default();
    config.max_memory_bytes = manifest.resources.memory_mib as usize * 1024 * 1024;
    config.max_concurrency = manifest
        .resources
        .max_concurrency
        .clamp(1, MAX_PLUGIN_CONCURRENCY as u32) as usize;
    config.max_input_bytes = manifest.resources.max_input_bytes;
    config.max_output_bytes = manifest.resources.max_output_bytes;

    config.validate().map_err(|e| {
        PluginError::new(format!(
            "invalid wasm sandbox config for plugin '{}': {}",
            manifest.id, e
        ))
    })?;
    let runtime = WasmRuntime::new(config).map_err(|e| {
        PluginError::new(format!(
            "failed to initialize wasm runtime for plugin '{}': {}",
            manifest.id, e
        ))
    })?;
    let plugin = runtime.compile_binary(&manifest.id, wasm_bytes).map_err(|e| {
        PluginError::new(format!(
            "failed to load wasm plugin '{}' ({}): {}",
            manifest.id,
            e.error_code(),
            e
        ))
    })?;
    Ok(PluginBackend::Wasm(plugin))
}

#[cfg(feature = "plugin-wasm")]
fn load_wasm_backend_from_dir(
    manifest: &Manifest,
    dir: &Path,
    root: &Path,
) -> Result<PluginBackend, PluginError> {
    let wasm_path = dir.join("plugin.wasm");
    let wasm_bytes = read_limited_binary(&wasm_path, root, MAX_WASM_FILE_BYTES).map_err(|e| {
        PluginError::new(format!(
            "plugin '{}' kind=wasm requires plugin.wasm: {}",
            manifest.id, e
        ))
    })?;
    wasm_plugin_backend(manifest, &wasm_bytes)
}

#[cfg(not(feature = "plugin-wasm"))]
fn load_wasm_backend_from_dir(
    manifest: &Manifest,
    _dir: &Path,
    _root: &Path,
) -> Result<PluginBackend, PluginError> {
    Err(PluginError::new(format!(
        "plugin '{}' has kind=wasm but this binary was built without the `plugin-wasm` feature; rebuild with `cargo build --features plugin-wasm`",
        manifest.id
    )))
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum GrantsEntry {
    Permissions(Vec<String>),
    Config(GrantConfig),
}

#[derive(Debug, Clone, Deserialize)]
struct GrantConfig {
    #[serde(default, alias = "grants")]
    permissions: Vec<String>,
    #[serde(default, alias = "failure_policy", alias = "failPolicy")]
    fail_policy: Option<FailPolicy>,
    #[serde(default)]
    enabled: Option<bool>,
}

/// Loaded grant entry: permissions, optional fail policy override, optional
/// persistent enabled flag.
type GrantsMap = HashMap<String, (Vec<String>, Option<FailPolicy>, Option<bool>)>;

impl PluginManager {
    pub fn new() -> Self {
        Self::with_circuit(DEFAULT_FAILURE_THRESHOLD, DEFAULT_CIRCUIT_COOLDOWN)
    }

    /// Construct a manager with custom breaker parameters (primarily tests).
    pub fn with_circuit(threshold: u32, cooldown: Duration) -> Self {
        Self {
            snapshot: RwLock::new(PluginSnapshot {
                plugins: Vec::new(),
                states: HashMap::new(),
            }),
            timeouts: Mutex::new(HashMap::new()),
            plugins_dir: Mutex::new(None),
            reload_lock: Mutex::new(()),
            circuit_threshold: threshold.max(1),
            circuit_cooldown: cooldown,
        }
    }

    fn read_snapshot(&self) -> std::sync::RwLockReadGuard<'_, PluginSnapshot> {
        self.snapshot
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn write_snapshot(&self) -> std::sync::RwLockWriteGuard<'_, PluginSnapshot> {
        self.snapshot
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn plugins_dir(&self) -> Option<PathBuf> {
        lock_mutex(&self.plugins_dir).clone()
    }

    pub fn add_plugin(&mut self, manifest: Manifest, rules: Vec<Rule>) -> Result<(), PluginError> {
        manifest.validate()?;
        if manifest.kind != "rules" {
            return Err(PluginError::new(format!(
                "plugin '{}' has kind={} and cannot be added as a rules plugin; use directory loading with plugin.wasm",
                manifest.id, manifest.kind
            )));
        }
        validate_rules(&rules)?;
        let snapshot = self
            .snapshot
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if snapshot
            .plugins
            .iter()
            .any(|p| p.manifest.id == manifest.id)
        {
            return Err(PluginError::new(format!(
                "duplicate plugin id: {}",
                manifest.id
            )));
        }
        let id = manifest.id.clone();
        let state = state_for_manifest(&manifest);
        let backend = PluginBackend::Rules(Arc::new(PreparedRules::compile(&rules)));
        warn_unwired_hooks(&manifest);
        snapshot
            .plugins
            .push(Arc::new(LoadedPlugin { manifest, backend }));
        snapshot.states.insert(id, state);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn add_test_plugin(
        &mut self,
        manifest: Manifest,
        output: HookOutput,
        calls: Arc<Mutex<Vec<(Hook, Value)>>>,
    ) -> Result<(), PluginError> {
        manifest.validate()?;
        let snapshot = self
            .snapshot
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if snapshot
            .plugins
            .iter()
            .any(|p| p.manifest.id == manifest.id)
        {
            return Err(PluginError::new(format!(
                "duplicate plugin id: {}",
                manifest.id
            )));
        }
        let id = manifest.id.clone();
        let state = state_for_manifest(&manifest);
        warn_unwired_hooks(&manifest);
        snapshot.plugins.push(Arc::new(LoadedPlugin {
            manifest,
            backend: PluginBackend::Test(Arc::new(TestPluginBackend { output, calls })),
        }));
        snapshot.states.insert(id, state);
        Ok(())
    }

    /// Add a `kind=wasm` plugin from compiled `.wasm` binary bytes. The module
    /// is statically audited and compiled by `WasmRuntime` before any host
    /// state is mutated.
    #[cfg(feature = "plugin-wasm")]
    pub fn add_wasm_plugin(
        &mut self,
        manifest: Manifest,
        wasm_bytes: &[u8],
    ) -> Result<(), PluginError> {
        self.add_wasm_plugin_inner(manifest, wasm_bytes)
    }

    #[cfg(feature = "plugin-wasm")]
    fn add_wasm_plugin_inner(
        &mut self,
        manifest: Manifest,
        wasm_bytes: &[u8],
    ) -> Result<(), PluginError> {
        manifest.validate()?;
        if manifest.kind != "wasm" {
            return Err(PluginError::new(format!(
                "plugin '{}' has kind={} (expected wasm)",
                manifest.id, manifest.kind
            )));
        }
        let snapshot = self
            .snapshot
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if snapshot
            .plugins
            .iter()
            .any(|p| p.manifest.id == manifest.id)
        {
            return Err(PluginError::new(format!(
                "duplicate plugin id: {}",
                manifest.id
            )));
        }
        let id = manifest.id.clone();
        let state = state_for_manifest(&manifest);
        let backend = wasm_plugin_backend(&manifest, wasm_bytes)?;
        warn_unwired_hooks(&manifest);
        snapshot
            .plugins
            .push(Arc::new(LoadedPlugin { manifest, backend }));
        snapshot.states.insert(id, state);
        Ok(())
    }

    /// `kind=wasm` plugins require the `plugin-wasm` Cargo feature. This
    /// explicit error is returned in default builds instead of silently
    /// skipping or misloading the plugin.
    #[cfg(not(feature = "plugin-wasm"))]
    pub fn add_wasm_plugin(
        &mut self,
        manifest: Manifest,
        _wasm_bytes: &[u8],
    ) -> Result<(), PluginError> {
        Err(PluginError::new(format!(
            "plugin '{}' has kind=wasm but this binary was built without the `plugin-wasm` feature; rebuild with `cargo build --features plugin-wasm`",
            manifest.id
        )))
    }

    fn parse_dir(
        root: &Path,
        existing_ids: &HashSet<String>,
    ) -> Result<(PathBuf, Vec<(Manifest, PluginBackend)>, GrantsMap), PluginError> {
        let canonical_root = fs::canonicalize(root).map_err(|e| {
            PluginError::new(format!(
                "plugins directory not found {}: {e}",
                root.display()
            ))
        })?;
        let root_meta = fs::metadata(&canonical_root).map_err(|e| {
            PluginError::new(format!(
                "failed to stat plugins directory {}: {e}",
                root.display()
            ))
        })?;
        if !root_meta.is_dir() {
            return Err(PluginError::new(format!(
                "plugins directory not found: {}",
                root.display()
            )));
        }
        let mut dirs: Vec<PathBuf> = Vec::new();
        for entry in fs::read_dir(&canonical_root)
            .map_err(|e| PluginError::new(format!("failed to read {}: {e}", root.display())))?
        {
            let entry = entry
                .map_err(|e| PluginError::new(format!("failed to read {}: {e}", root.display())))?;
            let ft = entry.file_type().map_err(|e| {
                PluginError::new(format!(
                    "failed to stat {}: {e}",
                    entry.path().display()
                ))
            })?;
            if ft.is_symlink() {
                return Err(PluginError::new(format!(
                    "refusing symlink entry in plugins directory: {}",
                    entry.path().display()
                )));
            }
            if ft.is_dir() {
                dirs.push(entry.path());
            }
        }
        dirs.sort();

        let mut parsed: Vec<(Manifest, PluginBackend)> = Vec::new();
        for dir in dirs {
            let manifest_text =
                read_limited_file(&dir.join("manifest.json"), &canonical_root, MAX_FILE_BYTES)?;
            let manifest = parse_manifest_str(&manifest_text)?;
            if existing_ids.contains(&manifest.id)
                || parsed.iter().any(|(m, _)| m.id == manifest.id)
            {
                return Err(PluginError::new(format!(
                    "duplicate plugin id across directory: {}",
                    manifest.id
                )));
            }
            let backend = match manifest.kind.as_str() {
                "rules" => {
                    let rules_text = read_limited_file(
                        &dir.join("rules.json"),
                        &canonical_root,
                        MAX_FILE_BYTES,
                    )?;
                    let rules = parse_rules_str(&rules_text)?;
                    PluginBackend::Rules(Arc::new(PreparedRules::compile(&rules)))
                }
                "wasm" => load_wasm_backend_from_dir(&manifest, &dir, &canonical_root)?,
                other => {
                    return Err(PluginError::new(format!(
                        "unsupported plugin kind: {other} (supported: rules, wasm)"
                    )))
                }
            };
            parsed.push((manifest, backend));
        }

        let mut known: HashSet<String> = existing_ids.iter().cloned().collect();
        for (manifest, _) in &parsed {
            known.insert(manifest.id.clone());
        }
        let grants = read_grants_map(&canonical_root, &known)?;
        Ok((canonical_root, parsed, grants))
    }

    /// Load every plugin subdirectory under `root`.
    ///
    /// - `kind=rules` directories require `manifest.json` + `rules.json`.
    /// - `kind=wasm` directories require `manifest.json` + a binary
    ///   `plugin.wasm` (loaded by `WasmRuntime` when `plugin-wasm` is enabled;
    ///   without the feature loading fails with an explicit error).
    ///
    /// An optional host-owned `grants.json` applies permissions, fail policy
    /// and persistent `enabled` state per plugin:
    /// `{ "id": ["perm", ...] }` or
    /// `{ "id": { "permissions": [...], "fail_policy": "closed", "enabled": false } }`.
    ///
    /// Loading is transactional: every manifest, rules bundle, wasm module and
    /// grant is parsed and validated before the manager is mutated. The
    /// plugins directory is remembered for later [`PluginManager::reload`].
    pub fn load_dir(&self, root: impl AsRef<Path>) -> Result<Vec<String>, PluginError> {
        let _reload_guard = lock_mutex(&self.reload_lock);
        let root = root.as_ref();
        // Remember the configured directory even when parsing fails, so an
        // operator can fix the files and recover with `reload()`.
        let remembered = fs::canonicalize(root).unwrap_or_else(|_| {
            if root.is_absolute() {
                root.to_path_buf()
            } else {
                std::env::current_dir()
                    .map(|cwd| cwd.join(root))
                    .unwrap_or_else(|_| root.to_path_buf())
            }
        });
        *lock_mutex(&self.plugins_dir) = Some(remembered);

        let existing_ids: HashSet<String> = self
            .read_snapshot()
            .plugins
            .iter()
            .map(|p| p.manifest.id.clone())
            .collect();
        let (canonical_root, parsed, grants) = Self::parse_dir(root, &existing_ids)?;

        // Commit phase: no fallible operations may run after this point.
        let mut ids = Vec::new();
        let mut new_plugins = Vec::with_capacity(parsed.len());
        let mut new_states = Vec::with_capacity(parsed.len());
        for (manifest, backend) in parsed {
            let id = manifest.id.clone();
            let mut state = state_for_manifest(&manifest);
            if let Some((perms, policy, enabled)) = grants.get(&id) {
                state.granted = perms.iter().cloned().collect();
                if let Some(policy) = policy {
                    state.fail_policy = *policy;
                }
                if let Some(enabled) = enabled {
                    state.enabled = *enabled;
                }
            }
            warn_unwired_hooks(&manifest);
            new_plugins.push(Arc::new(LoadedPlugin { manifest, backend }));
            new_states.push((id.clone(), state));
            ids.push(id);
        }
        {
            let mut snapshot = self.write_snapshot();
            for plugin in &new_plugins {
                if snapshot
                    .plugins
                    .iter()
                    .any(|p| p.manifest.id == plugin.manifest.id)
                {
                    return Err(PluginError::new(format!(
                        "duplicate plugin id across directory: {}",
                        plugin.manifest.id
                    )));
                }
            }
            snapshot.plugins.extend(new_plugins);
            for (id, state) in new_states {
                snapshot.states.insert(id, state);
            }
        }
        *lock_mutex(&self.plugins_dir) = Some(canonical_root);
        Ok(ids)
    }

    fn reload_inner(&self, require_id: Option<&str>) -> Result<Vec<String>, PluginError> {
        let _reload_guard = lock_mutex(&self.reload_lock);
        let dir = lock_mutex(&self.plugins_dir).clone().ok_or_else(|| {
            PluginError::new("no plugins directory configured; call load_dir first")
        })?;
        let empty_ids = HashSet::new();
        let (canonical_root, parsed, _) = Self::parse_dir(&dir, &empty_ids)?;

        let mut ids = Vec::new();
        let mut new_plugins = Vec::with_capacity(parsed.len());
        for (manifest, backend) in parsed {
            ids.push(manifest.id.clone());
            warn_unwired_hooks(&manifest);
            new_plugins.push(Arc::new(LoadedPlugin { manifest, backend }));
        }

        if let Some(required) = require_id {
            if !ids.iter().any(|id| id == required) {
                return Err(PluginError::new(format!(
                    "plugin '{required}' not found in plugins directory after reload"
                )));
            }
        }

        let known: HashSet<String> = ids.iter().cloned().collect();
        // Commit critical section: re-read grants from disk and merge against
        // the latest in-memory host state while holding the snapshot write
        // lock. `grants.json` is authoritative for fields it specifies;
        // absent fields preserve surviving host-owned runtime state.
        let mut snapshot = self.write_snapshot();
        let grants = read_grants_map(&canonical_root, &known)?;
        let mut new_states = HashMap::with_capacity(new_plugins.len());
        for plugin in &new_plugins {
            let id = &plugin.manifest.id;
            let mut state = state_for_manifest(&plugin.manifest);
            if let Some(old) = snapshot.states.get(id) {
                state.enabled = old.enabled;
                state.granted = old.granted.clone();
                state.fail_policy = old.fail_policy;
            }
            if let Some((perms, policy, enabled)) = grants.get(id) {
                state.granted = perms.iter().cloned().collect();
                if let Some(policy) = policy {
                    state.fail_policy = *policy;
                }
                if let Some(enabled) = enabled {
                    state.enabled = *enabled;
                }
            }
            new_states.insert(id.clone(), state);
        }
        *snapshot = PluginSnapshot {
            plugins: new_plugins,
            states: new_states,
        };
        drop(snapshot);
        *lock_mutex(&self.plugins_dir) = Some(canonical_root);
        Ok(ids)
    }

    /// Rebuild the plugin set from the remembered plugins directory and
    /// atomically replace the live snapshot. On any error the previous
    /// snapshot remains active. For surviving plugins, fields explicitly set
    /// in `grants.json` (`permissions`, `fail_policy`, `enabled`) override
    /// runtime state; unspecified fields preserve the latest host-owned state.
    pub fn reload(&self) -> Result<Vec<String>, PluginError> {
        self.reload_inner(None)
    }

    /// Reload all plugins from disk, requiring `plugin_id` to still exist.
    pub fn reload_plugin(&self, plugin_id: &str) -> Result<PluginInfo, PluginError> {
        if self.get(plugin_id).is_none() {
            return Err(PluginError::new(format!("unknown plugin: {plugin_id}")));
        }
        self.reload_inner(Some(plugin_id))?;
        self.get(plugin_id)
            .ok_or_else(|| PluginError::new(format!("unknown plugin: {plugin_id}")))
    }

    /// Replace the administrator grant set for a plugin. Every permission is
    /// validated against the host whitelist first.
    pub fn grant(&self, plugin_id: &str, permissions: &[String]) -> Result<(), PluginError> {
        if !self
            .read_snapshot()
            .plugins
            .iter()
            .any(|p| p.manifest.id == plugin_id)
        {
            return Err(PluginError::new(format!("unknown plugin: {plugin_id}")));
        }
        for perm in permissions {
            validate_permission(perm)?;
        }
        let mut snapshot = self.write_snapshot();
        let state = snapshot
            .states
            .get_mut(plugin_id)
            .ok_or_else(|| PluginError::new(format!("unknown plugin: {plugin_id}")))?;
        state.granted = permissions.iter().cloned().collect();
        Ok(())
    }

    /// Replace the host-owned fail policy for a plugin. The manifest's
    /// fail_policy field is ignored.
    pub fn set_fail_policy(&self, plugin_id: &str, policy: FailPolicy) -> Result<(), PluginError> {
        let mut snapshot = self.write_snapshot();
        let state = snapshot
            .states
            .get_mut(plugin_id)
            .ok_or_else(|| PluginError::new(format!("unknown plugin: {plugin_id}")))?;
        state.fail_policy = policy;
        Ok(())
    }

    pub fn fail_policy_of(&self, plugin_id: &str) -> Option<FailPolicy> {
        self.read_snapshot()
            .states
            .get(plugin_id)
            .map(|state| state.fail_policy)
    }

    /// Grant every whitelisted permission the manifest requested.
    pub fn grant_requested(&self, plugin_id: &str) -> Result<(), PluginError> {
        let permissions = {
            let snapshot = self.read_snapshot();
            snapshot
                .plugins
                .iter()
                .find(|p| p.manifest.id == plugin_id)
                .ok_or_else(|| PluginError::new(format!("unknown plugin: {plugin_id}")))?
                .manifest
                .permissions
                .clone()
        };
        self.grant(plugin_id, &permissions)
    }

    pub fn revoke(&self, plugin_id: &str, permission: &str) -> Result<(), PluginError> {
        let mut snapshot = self.write_snapshot();
        let state = snapshot
            .states
            .get_mut(plugin_id)
            .ok_or_else(|| PluginError::new(format!("unknown plugin: {plugin_id}")))?;
        state.granted.remove(permission);
        Ok(())
    }

    pub fn effective_permissions_of(&self, plugin_id: &str) -> Result<Vec<String>, PluginError> {
        let snapshot = self.read_snapshot();
        let manifest = snapshot
            .plugins
            .iter()
            .find(|p| p.manifest.id == plugin_id)
            .ok_or_else(|| PluginError::new(format!("unknown plugin: {plugin_id}")))?;
        let state = snapshot
            .states
            .get(plugin_id)
            .ok_or_else(|| PluginError::new(format!("unknown plugin: {plugin_id}")))?;
        let granted: Vec<String> = state.granted.iter().cloned().collect();
        manifest.manifest.effective_permissions(&granted)
    }

    pub fn set_enabled(&self, plugin_id: &str, enabled: bool) -> Result<(), PluginError> {
        let mut snapshot = self.write_snapshot();
        let state = snapshot
            .states
            .get_mut(plugin_id)
            .ok_or_else(|| PluginError::new(format!("unknown plugin: {plugin_id}")))?;
        state.enabled = enabled;
        Ok(())
    }

    pub fn enable(&self, plugin_id: &str) -> Result<(), PluginError> {
        self.set_enabled(plugin_id, true)
    }

    pub fn disable(&self, plugin_id: &str) -> Result<(), PluginError> {
        self.set_enabled(plugin_id, false)
    }

    /// Enable/disable a plugin and persist the flag to `grants.json` when a
    /// plugins directory is known. The lifecycle lock keeps the file write and
    /// live state transition ordered with respect to `reload()`.
    pub fn set_enabled_persisted(
        &self,
        plugin_id: &str,
        enabled: bool,
    ) -> Result<(), PluginError> {
        let _reload_guard = lock_mutex(&self.reload_lock);
        if self.get(plugin_id).is_none() {
            return Err(PluginError::new(format!("unknown plugin: {plugin_id}")));
        }
        if let Some(dir) = lock_mutex(&self.plugins_dir).clone() {
            persist_plugin_enabled(&dir, plugin_id, enabled)?;
        }
        self.set_enabled(plugin_id, enabled)
    }

    pub fn is_enabled(&self, plugin_id: &str) -> Option<bool> {
        self.read_snapshot()
            .states
            .get(plugin_id)
            .map(|s| s.enabled)
    }

    pub fn set_timeout(&self, hook: Hook, duration: Duration) {
        lock_mutex(&self.timeouts).insert(hook, duration);
    }

    fn timeout_for(&self, hook: Hook) -> Duration {
        lock_mutex(&self.timeouts)
            .get(&hook)
            .copied()
            .unwrap_or_else(|| hook.default_timeout())
    }

    fn info_for(snapshot: &PluginSnapshot, plugin: &Arc<LoadedPlugin>) -> PluginInfo {
        let state = snapshot.states.get(&plugin.manifest.id);
        let granted: Vec<String> = state
            .map(|s| s.granted.iter().cloned().collect())
            .unwrap_or_default();
        let effective = plugin
            .manifest
            .effective_permissions(&granted)
            .unwrap_or_default();
        PluginInfo {
            id: plugin.manifest.id.clone(),
            name: plugin.manifest.name.clone(),
            version: plugin.manifest.version.clone(),
            kind: plugin.manifest.kind.clone(),
            enabled: state.map(|s| s.enabled).unwrap_or(false),
            hooks: plugin
                .manifest
                .hooks
                .iter()
                .map(|h| (h.hook.as_str().to_string(), h.priority))
                .collect(),
            fail_policy: state
                .map(|s| s.fail_policy)
                .unwrap_or(FailPolicy::Open),
            effective_permissions: effective,
        }
    }

    pub fn list(&self) -> Vec<PluginInfo> {
        let snapshot = self.read_snapshot();
        snapshot
            .plugins
            .iter()
            .map(|p| Self::info_for(&snapshot, p))
            .collect()
    }

    pub fn get(&self, plugin_id: &str) -> Option<PluginInfo> {
        let snapshot = self.read_snapshot();
        snapshot
            .plugins
            .iter()
            .find(|p| p.manifest.id == plugin_id)
            .map(|p| Self::info_for(&snapshot, p))
    }

    pub fn circuit_status(&self, plugin_id: &str) -> Option<CircuitStatus> {
        let snapshot = self.read_snapshot();
        let state = snapshot.states.get(plugin_id)?;
        let now = Instant::now();
        let (open, retry_after_ms) = match state.open_until {
            Some(until) if now < until => (true, (until - now).as_millis() as u64),
            _ => (false, 0),
        };
        let cooldown_elapsed = state
            .open_until
            .map(|until| now >= until)
            .unwrap_or(false);
        Some(CircuitStatus {
            enabled: state.enabled,
            consecutive_failures: state.consecutive_failures,
            open,
            half_open: state.half_open || cooldown_elapsed,
            retry_after_ms,
        })
    }

    pub fn reset_circuit(&self, plugin_id: &str) -> Result<(), PluginError> {
        let mut snapshot = self.write_snapshot();
        let state = snapshot
            .states
            .get_mut(plugin_id)
            .ok_or_else(|| PluginError::new(format!("unknown plugin: {plugin_id}")))?;
        record_success(state);
        Ok(())
    }

    fn record_plugin_failure(&self, plugin_id: &str) {
        let mut snapshot = self.write_snapshot();
        if let Some(state) = snapshot.states.get_mut(plugin_id) {
            let _ = record_failure(
                state,
                Instant::now(),
                self.circuit_threshold,
                self.circuit_cooldown,
            );
        }
    }

    fn record_plugin_success(&self, plugin_id: &str) {
        let mut snapshot = self.write_snapshot();
        if let Some(state) = snapshot.states.get_mut(plugin_id) {
            record_success(state);
        }
    }

    fn release_plugin_trial(&self, plugin_id: &str) {
        let mut snapshot = self.write_snapshot();
        if let Some(state) = snapshot.states.get_mut(plugin_id) {
            if state.half_open {
                state.trial_in_flight = false;
            }
        }
    }

    /// Dispatch a hook through all enabled plugins in priority order (tie
    /// broken by plugin id). Patches are validated and merged sequentially.
    pub async fn dispatch(
        &self,
        hook: Hook,
        request_id: &str,
        payload: Value,
    ) -> DispatchResult {
        let mut current_payload = payload;
        redact_payload(&mut current_payload);

        let hook_permission = hook.required_permission();
        let mut candidates: Vec<(i32, String, Arc<LoadedPlugin>, HookMode)> = Vec::new();
        {
            let snapshot = self.read_snapshot();
            let now = Instant::now();
            for plugin in &snapshot.plugins {
                let cfg = match plugin.manifest.hooks.iter().find(|h| h.hook == hook) {
                    Some(c) => c,
                    None => continue,
                };
                let state = match snapshot.states.get(&plugin.manifest.id) {
                    Some(s) => s,
                    None => continue,
                };
                if !state.enabled {
                    continue;
                }
                if !circuit_candidate_allows(state, now) {
                    continue;
                }
                let granted: Vec<String> = state.granted.iter().cloned().collect();
                let effective = match plugin.manifest.effective_permissions(&granted) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                if !effective.iter().any(|p| p == hook_permission) {
                    continue;
                }
                candidates.push((
                    cfg.priority,
                    plugin.manifest.id.clone(),
                    plugin.clone(),
                    cfg.mode,
                ));
            }
        }
        if candidates.is_empty() {
            return DispatchResult::continue_empty();
        }
        candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let timeout_dur = self.timeout_for(hook);
        let mut accumulated = Map::new();
        let mut applied = Vec::new();
        let mut failures = Vec::new();
        let mut last_state: Option<Value> = None;

        for (_, plugin_id, plugin, mode) in candidates {
            // Re-check lifecycle, breaker, permissions and concurrency right
            // before invoking.
            let mut pre_failure: Option<(String, FailPolicy)> = None;
            let mut ready: Option<(Vec<String>, Arc<Semaphore>, FailPolicy)> = None;
            {
                let mut snapshot = self.write_snapshot();
                if let Some(state) = snapshot.states.get_mut(&plugin_id) {
                    if state.enabled {
                        let granted: Vec<String> = state.granted.iter().cloned().collect();
                        match plugin.manifest.effective_permissions(&granted) {
                            Ok(effective) => {
                                if effective.iter().any(|p| p == hook_permission) {
                                    if circuit_try_claim(
                                        state,
                                        Instant::now(),
                                        self.circuit_cooldown,
                                    ) {
                                        ready = Some((
                                            effective,
                                            state.semaphore.clone(),
                                            state.fail_policy,
                                        ));
                                    }
                                }
                            }
                            Err(e) => {
                                pre_failure = Some((e.to_string(), state.fail_policy));
                            }
                        }
                    }
                }
            }
            if let Some((err, fail_policy)) = pre_failure {
                failures.push(DispatchFailure {
                    plugin_id: plugin_id.clone(),
                    error: err.clone(),
                });
                tracing::warn!(
                    plugin_id = %plugin_id,
                    hook = %hook,
                    request_id = %request_id,
                    error = %err,
                    "plugin permission check failed"
                );
                self.record_plugin_failure(&plugin_id);
                if fail_policy == FailPolicy::Closed {
                    return DispatchResult {
                        output: HookOutput::reject("Plugin failure (fail-closed policy)"),
                        applied_plugins: applied,
                        failures,
                    };
                }
                continue;
            }
            let (effective, semaphore, fail_policy) = match ready {
                Some(v) => v,
                None => continue,
            };

            let input_bytes = serde_json::to_vec(&current_payload)
                .map(|v| v.len())
                .unwrap_or(usize::MAX);
            let failure: Option<(String, bool)> = if input_bytes > plugin.manifest.resources.max_input_bytes
            {
                Some((
                    format!(
                        "input size {input_bytes} exceeds max_input_bytes {}",
                        plugin.manifest.resources.max_input_bytes
                    ),
                    true,
                ))
            } else {
                let permit = match semaphore.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        self.release_plugin_trial(&plugin_id);
                        let err = format!(
                            "plugin {plugin_id} max_concurrency {} limit reached",
                            plugin.manifest.resources.max_concurrency.min(MAX_PLUGIN_CONCURRENCY as u32)
                        );
                        failures.push(DispatchFailure {
                            plugin_id: plugin_id.clone(),
                            error: err.clone(),
                        });
                        tracing::warn!(
                            plugin_id = %plugin_id,
                            hook = %hook,
                            request_id = %request_id,
                            error = %err,
                            "plugin concurrency limit reached"
                        );
                        if fail_policy == FailPolicy::Closed {
                            return DispatchResult {
                                output: HookOutput::reject("Plugin failure (fail-closed policy)"),
                                applied_plugins: applied,
                                failures,
                            };
                        }
                        continue;
                    }
                };
                let _permit = permit;
                let input = HookInput::new(
                    hook,
                    request_id,
                    timeout_dur.as_millis().max(1) as u64,
                    current_payload.clone(),
                );
                let invoked: Result<HookOutput, (String, bool)> = match &plugin.backend {
                    PluginBackend::Rules(prepared) => {
                        let prepared = prepared.clone();
                        let payload_for_rules = input.payload.clone();
                        let deadline = Instant::now() + timeout_dur;
                        with_timeout(timeout_dur, async move {
                            let input_ref = &input;
                            input_ref.validate()?;
                            evaluate_prepared(&prepared, hook, &payload_for_rules, Some(deadline))
                        })
                        .await
                        .map_err(|e| (e.to_string(), true))
                    }
                    #[cfg(feature = "plugin-wasm")]
                    PluginBackend::Wasm(wasm) => {
                        if let Err(e) = input.validate() {
                            Err((e.to_string(), true))
                        } else {
                            let request = crate::plugin_wasm::HookRequest::new(
                                hook.as_str(),
                                request_id,
                                timeout_dur,
                                input.payload.clone(),
                            );
                            let limits = crate::plugin_wasm::InvocationLimits {
                                timeout: Some(timeout_dur),
                                ..Default::default()
                            };
                            match wasm.invoke_async(&request, Some(limits)).await {
                                Ok(result) => Ok(hook_output_from_wasm(result.response)),
                                Err(e) => Err((
                                    format!(
                                        "wasm plugin error [{}]: {}",
                                        e.error_code(),
                                        e
                                    ),
                                    e.counts_toward_circuit_breaker(),
                                )),
                            }
                        }
                    }
                    #[cfg(test)]
                    PluginBackend::Test(test) => {
                        if let Err(e) = input.validate() {
                            Err((e.to_string(), true))
                        } else {
                            if let Ok(mut calls) = test.calls.lock() {
                                calls.push((hook, input.payload.clone()));
                            }
                            Ok(test.output.clone())
                        }
                    }
                };
                match invoked {
                    Err(e) => Some(e),
                    Ok(output) => {
                        let validation = validate_output(
                            &plugin.manifest,
                            hook,
                            mode,
                            &effective,
                            &output,
                        );
                        match validation {
                            Err(e) => Some((e.to_string(), true)),
                            Ok(()) => {
                                self.record_plugin_success(&plugin_id);
                                tracing::info!(
                                    plugin_id = %plugin_id,
                                    hook = %hook,
                                    request_id = %request_id,
                                    action = ?output.action,
                                    "plugin hook audit: applied"
                                );
                                if let Some(state_val) = output.state.clone() {
                                    last_state = Some(state_val);
                                }
                                if matches!(output.action, Action::Reject | Action::Respond) {
                                    applied.push(plugin_id.clone());
                                    return DispatchResult {
                                        output,
                                        applied_plugins: applied,
                                        failures,
                                    };
                                }
                                if matches!(
                                    output.action,
                                    Action::Drop | Action::Terminate
                                ) {
                                    applied.push(plugin_id.clone());
                                    return DispatchResult {
                                        output,
                                        applied_plugins: applied,
                                        failures,
                                    };
                                }
                                if output.action == Action::Continue {
                                    if let Some(map) = output.patch.as_object() {
                                        for (k, v) in map {
                                            accumulated.insert(k.clone(), v.clone());
                                            if let Some(payload_obj) = current_payload.as_object_mut()
                                            {
                                                payload_obj.insert(k.clone(), v.clone());
                                            }
                                        }
                                    }
                                }
                                applied.push(plugin_id.clone());
                                None
                            }
                        }
                    }
                }
            };

            if let Some((err, counts_toward_breaker)) = failure {
                failures.push(DispatchFailure {
                    plugin_id: plugin_id.clone(),
                    error: err.clone(),
                });
                tracing::warn!(
                    plugin_id = %plugin_id,
                    hook = %hook,
                    request_id = %request_id,
                    error = %err,
                    "plugin hook audit: failure"
                );
                if counts_toward_breaker {
                    self.record_plugin_failure(&plugin_id);
                } else {
                    self.release_plugin_trial(&plugin_id);
                }
                if fail_policy == FailPolicy::Closed {
                    return DispatchResult {
                        output: HookOutput::reject("Plugin failure (fail-closed policy)"),
                        applied_plugins: applied,
                        failures,
                    };
                }
            }
        }

        DispatchResult {
            output: HookOutput {
                action: Action::Continue,
                patch: Value::Object(accumulated),
                state: last_state,
            },
            applied_plugins: applied,
            failures,
        }
    }
}

fn read_grants_map(canonical_root: &Path, known: &HashSet<String>) -> Result<GrantsMap, PluginError> {
    let grants_path = canonical_root.join("grants.json");
    let mut grants: GrantsMap = HashMap::new();
    match fs::symlink_metadata(&grants_path) {
        Ok(_) => {
            let grants_text = read_limited_file(&grants_path, canonical_root, MAX_FILE_BYTES)?;
            let raw: HashMap<String, GrantsEntry> = serde_json::from_str(&grants_text)
                .map_err(|e| PluginError::new(format!("invalid grants.json: {e}")))?;
            for (id, entry) in raw {
                let (perms, policy, enabled) = match entry {
                    GrantsEntry::Permissions(perms) => (perms, None, None),
                    GrantsEntry::Config(cfg) => (cfg.permissions, cfg.fail_policy, cfg.enabled),
                };
                if !known.contains(&id) {
                    return Err(PluginError::new(format!(
                        "grants.json references unknown plugin: {id}"
                    )));
                }
                for perm in &perms {
                    validate_permission(perm)?;
                }
                grants.insert(id, (perms, policy, enabled));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            tracing::warn!(
                path = %grants_path.display(),
                "plugins grants.json is missing; all plugins load without permissions and default fail_policy=open"
            );
        }
        Err(e) => {
            return Err(PluginError::new(format!(
                "failed to stat {}: {e}",
                grants_path.display()
            )))
        }
    }
    Ok(grants)
}

static GRANTS_WRITE_PROCESS_LOCK: Mutex<()> = Mutex::new(());

struct GrantsFileLock {
    path: PathBuf,
}

impl Drop for GrantsFileLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Cross-process advisory lock via `create_new` lock file with retry. Combined
/// with the in-process mutex this serializes read-modify-write of grants.json.
fn acquire_grants_file_lock(canonical_root: &Path) -> Result<GrantsFileLock, PluginError> {
    use std::io::Write;
    let lock_path = canonical_root.join(".grants.json.lock");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&lock_path) {
            Ok(mut file) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
                }
                let _ = write!(file, "{}", std::process::id());
                let _ = file.sync_all();
                return Ok(GrantsFileLock { path: lock_path });
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // Recover from a lock left behind by a crashed process.
                if let Ok(meta) = fs::metadata(&lock_path) {
                    if let Ok(modified) = meta.modified() {
                        if modified
                            .elapsed()
                            .map(|age| age > Duration::from_secs(30))
                            .unwrap_or(false)
                        {
                            let _ = fs::remove_file(&lock_path);
                            continue;
                        }
                    }
                }
                if Instant::now() >= deadline {
                    return Err(PluginError::new(format!(
                        "timed out waiting for grants lock {}",
                        lock_path.display()
                    )));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                return Err(PluginError::new(format!(
                    "failed to create grants lock {}: {e}",
                    lock_path.display()
                )))
            }
        }
    }
}

/// Persist a plugin's `enabled` flag into `<root>/grants.json` via a temp file
/// + atomic rename. Existing legacy array entries and other fields are kept.
/// Concurrent writers in this process are serialized by a mutex and across
/// processes by a lock file; the replacement file keeps mode 0600.
pub fn persist_plugin_enabled(
    root: impl AsRef<Path>,
    plugin_id: &str,
    enabled: bool,
) -> Result<(), PluginError> {
    use std::io::Write;
    let _process_guard = lock_mutex(&GRANTS_WRITE_PROCESS_LOCK);
    let root = root.as_ref();
    let canonical_root = fs::canonicalize(root).map_err(|e| {
        PluginError::new(format!(
            "plugins directory not found {}: {e}",
            root.display()
        ))
    })?;
    let meta = fs::metadata(&canonical_root)
        .map_err(|e| PluginError::new(format!("failed to stat {}: {e}", root.display())))?;
    if !meta.is_dir() {
        return Err(PluginError::new(format!(
            "plugins directory not found: {}",
            root.display()
        )));
    }
    let grants_path = canonical_root.join("grants.json");
    let _file_lock = acquire_grants_file_lock(&canonical_root)?;
    let mut map: Map<String, Value> = match fs::symlink_metadata(&grants_path) {
        Ok(_) => {
            let text = read_limited_file(&grants_path, &canonical_root, MAX_FILE_BYTES)?;
            let value: Value = serde_json::from_str(&text)
                .map_err(|e| PluginError::new(format!("invalid grants.json: {e}")))?;
            value
                .as_object()
                .cloned()
                .ok_or_else(|| PluginError::new("grants.json must be a JSON object"))?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Map::new(),
        Err(e) => {
            return Err(PluginError::new(format!(
                "failed to stat {}: {e}",
                grants_path.display()
            )))
        }
    };
    match map.get(plugin_id).cloned() {
        Some(Value::Array(perms)) => {
            map.insert(
                plugin_id.to_string(),
                json!({ "permissions": perms, "enabled": enabled }),
            );
        }
        Some(Value::Object(mut obj)) => {
            obj.insert("enabled".to_string(), json!(enabled));
            map.insert(plugin_id.to_string(), Value::Object(obj));
        }
        Some(_) => {
            return Err(PluginError::new(format!(
                "grants.json entry for {plugin_id} must be an array or object"
            )))
        }
        None => {
            map.insert(
                plugin_id.to_string(),
                json!({ "enabled": enabled }),
            );
        }
    }
    let bytes = serde_json::to_vec_pretty(&Value::Object(map))
        .map_err(|e| PluginError::new(format!("failed to serialize grants.json: {e}")))?;
    let tmp = canonical_root.join(format!(
        ".grants.json.tmp-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let write_res = (|| -> Result<(), PluginError> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp)
            .map_err(|e| PluginError::new(format!("failed to create {}: {e}", tmp.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        }
        file.write_all(&bytes)
            .map_err(|e| PluginError::new(format!("failed to write {}: {e}", tmp.display())))?;
        file.sync_all()
            .map_err(|e| PluginError::new(format!("failed to sync {}: {e}", tmp.display())))?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, &grants_path) {
        let _ = fs::remove_file(&tmp);
        return Err(PluginError::new(format!(
            "failed to replace {}: {e}",
            grants_path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&grants_path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn validate_state_value(manifest: &Manifest, state: &Value) -> Result<(), PluginError> {
    let obj = state
        .as_object()
        .ok_or_else(|| PluginError::new("hook output state must be a JSON object"))?;
    if obj.len() > 128 {
        return Err(PluginError::new("hook output state has too many fields"));
    }
    if let Some(field) = find_sensitive_field(state) {
        return Err(PluginError::new(format!(
            "hook output state contains sensitive field: {field}"
        )));
    }
    let len = serde_json::to_vec(state)
        .map(|v| v.len())
        .unwrap_or(usize::MAX);
    if len > manifest.resources.max_output_bytes {
        return Err(PluginError::new("output state exceeds max_output_bytes"));
    }
    check_depth(state, 0, MAX_PATCH_DEPTH)?;
    validate_control_chars_recursive(state, false)
}

#[cfg(feature = "plugin-wasm")]
fn hook_output_from_wasm(response: crate::plugin_wasm::HookResponse) -> HookOutput {
    use crate::plugin_wasm::HookAction;

    let action = match response.action {
        HookAction::Continue => Action::Continue,
        HookAction::Reject => Action::Reject,
        HookAction::Respond => Action::Respond,
        HookAction::Drop => Action::Drop,
        HookAction::Terminate => Action::Terminate,
        HookAction::Observe => Action::Observe,
    };
    let mut patch = response.patch.unwrap_or_else(empty_object);
    if matches!(action, Action::Reject | Action::Respond) {
        if let Some(error) = response.error {
            let mut obj = match patch {
                Value::Object(map) => map,
                Value::Null => Map::new(),
                other => {
                    return HookOutput {
                        action,
                        patch: other,
                        state: response.state,
                    }
                }
            };
            obj.entry("message".to_string())
                .or_insert_with(|| Value::String(error.message));
            if let Some(code) = error.code {
                obj.entry("code".to_string())
                    .or_insert_with(|| Value::String(code));
            }
            if let Some(status) = error.status {
                obj.entry("status".to_string())
                    .or_insert_with(|| json!(status));
            }
            patch = Value::Object(obj);
        }
    }
    HookOutput {
        action,
        patch,
        state: response.state,
    }
}

fn validate_output(
    manifest: &Manifest,
    hook: Hook,
    mode: HookMode,
    effective: &[String],
    output: &HookOutput,
) -> Result<(), PluginError> {
    if mode == HookMode::Observe {
        if !matches!(output.action, Action::Observe | Action::Continue) {
            return Err(PluginError::new(
                "observe-mode hook may only return observe/continue",
            ));
        }
        if output
            .patch
            .as_object()
            .map(|m| !m.is_empty())
            .unwrap_or(true)
        {
            return Err(PluginError::new(
                "observe-mode hook may not return a patch",
            ));
        }
        if let Some(state) = &output.state {
            validate_state_value(manifest, state)?;
        }
        return Ok(());
    }
    match output.action {
        Action::Continue | Action::Observe => validate_patch_inner(
            hook,
            output.action,
            &output.patch,
            manifest.resources.max_output_bytes,
            Some(effective),
        )?,
        Action::Reject | Action::Respond => validate_patch_inner(
            hook,
            output.action,
            &output.patch,
            manifest.resources.max_output_bytes,
            Some(effective),
        )?,
        Action::Drop | Action::Terminate => {
            return Err(PluginError::new(format!(
                "action {:?} is not allowed for hook {hook}",
                output.action
            )))
        }
    }
    if let Some(state) = &output.state {
        validate_state_value(manifest, state)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn base_manifest_json() -> Value {
        json!({
            "schema_version": "1",
            "id": "com.example.model-map",
            "name": "Model Map",
            "version": "1.0.0",
            "kind": "rules",
            "api_version": "1.0",
            "hooks": [
                { "name": "model.resolve", "priority": 100, "mode": "transform" }
            ],
            "permissions": ["request.metadata.read"],
            "resources": {
                "memory_mib": 32,
                "max_concurrency": 4,
                "max_input_bytes": 1048576,
                "max_output_bytes": 262144
            },
            "fail_policy": "open"
        })
    }

    fn manifest_from(value: Value) -> Result<Manifest, PluginError> {
        let text = serde_json::to_string(&value).unwrap();
        parse_manifest_str(&text)
    }

    fn model_map_rule(from: &str, to: &str) -> Rule {
        Rule::ModelMap {
            from: Some(from.to_string()),
            to: Some(to.to_string()),
            map: None,
        }
    }

    fn manager_with(
        manifest: Manifest,
        rules: Vec<Rule>,
        grant: &[&str],
    ) -> PluginManager {
        let mut manager = PluginManager::new();
        let id = manifest.id.clone();
        manager.add_plugin(manifest, rules).unwrap();
        if !grant.is_empty() {
            let perms: Vec<String> = grant.iter().map(|s| s.to_string()).collect();
            manager.grant(&id, &perms).unwrap();
        }
        manager
    }

    fn simple_manifest(id: &str, priority: i32) -> Manifest {
        let mut value = base_manifest_json();
        value["id"] = json!(id);
        value["hooks"][0]["priority"] = json!(priority);
        manifest_from(value).unwrap()
    }

    fn temp_plugin_root(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "chat2api-plugin-test-{name}-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn manifest_parses_and_validates_core_fields() {
        let manifest = manifest_from(base_manifest_json()).unwrap();
        assert_eq!(manifest.id, "com.example.model-map");
        assert_eq!(manifest.name, "Model Map");
        assert_eq!(manifest.version, "1.0.0");
        assert_eq!(manifest.api_version, ApiVersion::new(1, 0));
        assert_eq!(manifest.hooks.len(), 1);
        assert_eq!(manifest.hooks[0].hook, Hook::ModelResolve);
        assert_eq!(manifest.hooks[0].priority, 100);
        assert_eq!(manifest.hooks[0].mode, HookMode::Transform);
        assert_eq!(manifest.permissions, vec!["request.metadata.read"]);
        assert_eq!(manifest.resources, Resources::default());
        assert_eq!(manifest.fail_policy, FailPolicy::Open);
    }

    #[test]
    fn manifest_accepts_api_object_and_hook_string_forms() {
        let mut value = base_manifest_json();
        value
            .as_object_mut()
            .unwrap()
            .remove("api_version");
        value["api"] = json!({"major": 1, "minor": 2});
        value["hooks"] = json!(["prompt.before"]);
        value["fail_policy"] = json!("closed");
        let manifest = manifest_from(value).unwrap();
        assert_eq!(manifest.api_version, ApiVersion::new(1, 2));
        assert_eq!(manifest.hooks[0].hook, Hook::PromptBefore);
        assert_eq!(manifest.hooks[0].priority, 100);
        assert_eq!(manifest.fail_policy, FailPolicy::Closed);
    }

    #[test]
    fn manifest_rejects_invalid_fields() {
        let mut v = base_manifest_json();
        v["id"] = json!("../evil");
        assert!(manifest_from(v).unwrap_err().0.contains("id"));

        let mut v = base_manifest_json();
        v["name"] = json!("  ");
        assert!(manifest_from(v).unwrap_err().0.contains("name"));

        let mut v = base_manifest_json();
        v["version"] = json!("1.0");
        assert!(manifest_from(v).unwrap_err().0.contains("version"));

        let mut v = base_manifest_json();
        v["api_version"] = json!("2.0");
        assert!(manifest_from(v).unwrap_err().0.contains("api_version"));

        let mut v = base_manifest_json();
        v["hooks"] = json!([]);
        assert!(manifest_from(v).unwrap_err().0.contains("hook"));

        let mut v = base_manifest_json();
        v["hooks"] = json!([
            {"name": "model.resolve", "priority": 1},
            {"name": "model.resolve", "priority": 2}
        ]);
        assert!(manifest_from(v).unwrap_err().0.contains("duplicate hook"));

        let mut v = base_manifest_json();
        v["fail_policy"] = json!("sometimes");
        let text = serde_json::to_string(&v).unwrap();
        assert!(parse_manifest_str(&text).is_err());

        let mut v = base_manifest_json();
        v["resources"]["memory_mib"] = json!(0);
        assert!(manifest_from(v).unwrap_err().0.contains("memory_mib"));

        let mut v = base_manifest_json();
        v["resources"]["max_concurrency"] = json!(64);
        assert!(manifest_from(v).unwrap_err().0.contains("max_concurrency"));

        let mut v = base_manifest_json();
        v["kind"] = json!("wasm-component");
        assert!(manifest_from(v).unwrap_err().0.contains("kind"));
    }

    #[test]
    fn permission_whitelist_rejects_forbidden_and_unknown() {
        assert!(validate_permission("request.content.read").is_ok());
        assert!(validate_permission("capability.propose").is_ok());
        assert!(validate_permission("service.call:enterprise-moderation").is_ok());
        assert!(validate_permission("service.call:").is_err());
        assert!(validate_permission("service.call:../bad").is_err());
        assert!(validate_permission("cookies.read").is_err());
        assert!(validate_permission("secrets.read").is_err());
        assert!(validate_permission("oauth.tokens.read").is_err());
        assert!(validate_permission("made.up").is_err());
        assert!(validate_permission(" request.content.read").is_err());

        let mut v = base_manifest_json();
        v["permissions"] = json!(["cookies.read"]);
        assert!(manifest_from(v).unwrap_err().0.contains("forbidden"));

        let mut v = base_manifest_json();
        v["permissions"] = json!(["unknown.perm"]);
        assert!(manifest_from(v).unwrap_err().0.contains("whitelist"));
    }

    #[test]
    fn effective_permissions_intersects_requested_and_granted() {
        let requested = vec![
            "request.metadata.read".to_string(),
            "request.content.read".to_string(),
        ];
        let granted = vec![
            "request.content.read".to_string(),
            "kv.write".to_string(),
        ];
        let eff = effective_permissions(&requested, &granted).unwrap();
        assert_eq!(eff, vec!["request.content.read"]);

        let empty: Vec<String> = Vec::new();
        assert!(effective_permissions(&requested, &empty)
            .unwrap()
            .is_empty());

        let bad_grant = vec!["secrets.read".to_string()];
        assert!(effective_permissions(&requested, &bad_grant).is_err());

        let manifest = manifest_from(base_manifest_json()).unwrap();
        let eff = manifest.effective_permissions(&granted).unwrap();
        assert!(eff.is_empty());
    }

    #[test]
    fn hook_enum_has_eight_mvp_hooks_and_roundtrips() {
        assert_eq!(Hook::ALL.len(), 8);
        for hook in Hook::ALL {
            let serialized = serde_json::to_string(&hook).unwrap();
            let parsed: Hook = serde_json::from_str(&serialized).unwrap();
            assert_eq!(hook, parsed);
            assert_eq!(Hook::parse(hook.as_str()).unwrap(), hook);
        }
        assert!(Hook::parse("unknown.hook").is_err());
        assert_eq!(Hook::PromptBefore.default_timeout(), Duration::from_millis(10));
    }

    #[test]
    fn hook_contract_serializes_and_validates() {
        let input = HookInput::new(
            Hook::ModelResolve,
            "req_123",
            10,
            json!({"model": "gpt-4o", "api": "openai.chat"}),
        );
        input.validate().unwrap();
        let value = serde_json::to_value(&input).unwrap();
        assert_eq!(value["api_version"], json!("1.0"));
        assert_eq!(value["hook"], json!("model.resolve"));
        assert_eq!(value["request_id"], json!("req_123"));
        assert_eq!(value["deadline_ms"], json!(10));
        let roundtrip: HookInput = serde_json::from_value(value).unwrap();
        assert_eq!(roundtrip, input);

        let mut bad = input.clone();
        bad.api_version = "2.0".to_string();
        assert!(bad.validate().is_err());
        bad = input.clone();
        bad.request_id = "".to_string();
        assert!(bad.validate().is_err());
        bad = input.clone();
        bad.deadline_ms = 0;
        assert!(bad.validate().is_err());
        bad = input.clone();
        bad.payload = json!("not-object");
        assert!(bad.validate().is_err());

        let out = HookOutput::parse_json(
            r#"{"action":"continue","patch":{"model":"gpt-4o-mini"},"state":null}"#,
        )
        .unwrap();
        assert_eq!(out.action, Action::Continue);
        assert_eq!(out.patch, json!({"model": "gpt-4o-mini"}));
        assert!(HookOutput::parse_json(r#"{"action":"explode","patch":{}}"#).is_err());
    }

    #[test]
    fn patch_whitelist_validation_rejects_unknown_and_bad_values() {
        let ok = json!({"model": "gpt-4o-mini"});
        validate_patch(Hook::ModelResolve, Action::Continue, &ok, 1024).unwrap();
        // model.resolve only allows model
        let unknown = json!({"model": "gpt-4o-mini", "temperature": 0.5});
        assert!(validate_patch(Hook::ModelResolve, Action::Continue, &unknown, 1024).is_err());
        // request.normalized allows model/temperature/messages but not admin fields
        let bad_admin = json!({"admin": true});
        assert!(
            validate_patch(Hook::RequestNormalized, Action::Continue, &bad_admin, 1024).is_err()
        );
        let bad_temp = json!({"temperature": 9.0});
        assert!(
            validate_patch(Hook::RequestNormalized, Action::Continue, &bad_temp, 1024).is_err()
        );
        let bad_model = json!({"model": "gpt 4o"});
        assert!(validate_patch(Hook::ModelResolve, Action::Continue, &bad_model, 1024).is_err());
        let bad_msgs = json!({"messages": [{"role": "root", "content": "x"}]});
        assert!(validate_patch(Hook::PromptBefore, Action::Continue, &bad_msgs, 1024).is_err());
        let good_msgs = json!({"messages": [{"role": "user", "content": "x"}]});
        validate_patch(Hook::PromptBefore, Action::Continue, &good_msgs, 1024).unwrap();
        // non-object patch rejected
        assert!(validate_patch(Hook::ModelResolve, Action::Continue, &json!([]), 1024).is_err());
        // size limit enforced
        let big = json!({"model": "m".repeat(100)});
        assert!(validate_patch(Hook::ModelResolve, Action::Continue, &big, 16).is_err());
        // drop/terminate not allowed for these hooks
        assert!(
            validate_patch(Hook::ModelResolve, Action::Drop, &json!({}), 1024).is_err()
        );

        // @-capability fields are whitelisted on request.normalized and
        // upstream.before, with the same validation as the API.
        let good_cap = json!({
            "capability": "deep_research_heavy",
            "deep_research": {"heavy": true},
            "study_mode": false,
            "github": {"repos": ["openai/codex"], "all": false, "connector_id": "conn-1"}
        });
        validate_patch(Hook::RequestNormalized, Action::Continue, &good_cap, 4096).unwrap();
        validate_patch(Hook::UpstreamBefore, Action::Continue, &good_cap, 4096).unwrap();
        // capability is not allowed on unrelated hooks
        assert!(validate_patch(Hook::ModelResolve, Action::Continue,
            &json!({"capability": "study"}), 1024).is_err());
        for bad in [
            json!({"capability": "unknown"}),
            json!({"capability": 42}),
            json!({"deep_research": {"heavy": "yes"}}),
            json!({"deep_research": {"other": true}}),
            json!({"study_mode": "yes"}),
            json!({"github": {"repos": ["bad repo"]}}),
            json!({"github": {"repos": ["no-slash"]}}),
            json!({"github": {"all": "yes"}}),
            json!({"github": {"connector_id": "bad id"}}),
            json!({"github": {"extra": true}}),
            json!({"github": ["owner/repo"]}),
        ] {
            assert!(
                validate_patch(Hook::RequestNormalized, Action::Continue, &bad, 4096).is_err(),
                "should reject {bad}"
            );
        }
        // Plugin patches cannot carry credentials/tokens (even nested).
        assert!(validate_patch(
            Hook::UpstreamBefore,
            Action::Continue,
            &json!({"github": {"connector_id": "c", "token": "secret"}}),
            4096
        )
        .is_err());
    }

    #[test]
    fn redaction_rejects_sensitive_patch_fields_and_strips_payload() {
        for key in [
            "token",
            "access_token",
            "refresh-token",
            "Cookie",
            "set-cookie",
            "Authorization",
            "proxy-authorization",
            "api_key",
            "password",
            "client_secret",
        ] {
            let patch = json!({ "model": "gpt-4o-mini", key: "secret" });
            let err = validate_patch(Hook::ModelResolve, Action::Continue, &patch, 4096)
                .unwrap_err();
            assert!(err.0.contains("sensitive"), "key {key}: {err}");
        }
        let nested = json!({
            "messages": [{
                "role": "user",
                "content": "hi",
                "headers": {"Authorization": "Bearer abc"}
            }]
        });
        assert!(
            validate_patch(Hook::PromptBefore, Action::Continue, &nested, 4096).is_err()
        );

        let mut payload = json!({
            "model": "gpt-4o",
            "token": "abc",
            "nested": {"Cookie": "sid=1", "keep": true},
            "list": [{"Authorization": "Bearer x", "ok": 1}]
        });
        redact_payload(&mut payload);
        assert_eq!(payload["model"], json!("gpt-4o"));
        assert!(payload.get("token").is_none());
        assert!(payload["nested"].get("Cookie").is_none());
        assert_eq!(payload["nested"]["keep"], json!(true));
        assert!(payload["list"][0].get("Authorization").is_none());
        assert_eq!(payload["list"][0]["ok"], json!(1));
    }

    #[test]
    fn rules_model_map_executes_through_contract() {
        let rules = vec![
            model_map_rule("gpt-4o", "gpt-4o-mini"),
            Rule::ModelMap {
                from: None,
                to: None,
                map: Some(BTreeMap::from([(
                    "gpt-5".to_string(),
                    "gpt-5-5".to_string(),
                )])),
            },
        ];
        let out = evaluate_rules(
            &rules,
            Hook::ModelResolve,
            &json!({"model": "gpt-4o", "api": "openai.chat"}),
        )
        .unwrap();
        assert_eq!(out.action, Action::Continue);
        assert_eq!(out.patch, json!({"model": "gpt-4o-mini"}));

        let out = evaluate_rules(&rules, Hook::ModelResolve, &json!({"model": "gpt-5"})).unwrap();
        assert_eq!(out.patch, json!({"model": "gpt-5-5"}));

        let out = evaluate_rules(&rules, Hook::ModelResolve, &json!({"model": "other"})).unwrap();
        assert_eq!(out.patch, json!({}));
    }

    #[test]
    fn rules_prompt_prefix_executes_for_messages_and_prompt() {
        let rules = vec![Rule::PromptPrefix {
            prefix: "[guard] ".to_string(),
        }];
        let payload = json!({
            "messages": [
                {"role": "user", "content": "hello"},
                {"role": "user", "content": "world"}
            ]
        });
        let out = evaluate_rules(&rules, Hook::PromptBefore, &payload).unwrap();
        assert_eq!(out.action, Action::Continue);
        let msgs = out.patch["messages"].as_array().unwrap();
        assert_eq!(msgs[0]["content"], json!("hello"));
        assert_eq!(msgs[1]["content"], json!("[guard] world"));
        validate_patch(Hook::PromptBefore, Action::Continue, &out.patch, 4096).unwrap();

        let out = evaluate_rules(
            &rules,
            Hook::PromptBefore,
            &json!({"prompt": "hello"}),
        )
        .unwrap();
        assert_eq!(out.patch, json!({"prompt": "[guard] hello"}));
    }

    #[test]
    fn rules_reject_if_contains_and_reject_if_model() {
        let rules = vec![Rule::RejectIfContains {
            contains: "forbidden".to_string(),
            message: Some("blocked".to_string()),
            case_sensitive: false,
        }];
        let out = evaluate_rules(
            &rules,
            Hook::PromptBefore,
            &json!({"messages": [{"role": "user", "content": "This is FORBIDDEN"}]}),
        )
        .unwrap();
        assert_eq!(out.action, Action::Reject);
        assert_eq!(out.patch["message"], json!("blocked"));
        validate_patch(Hook::PromptBefore, Action::Reject, &out.patch, 4096).unwrap();

        let ok = evaluate_rules(
            &rules,
            Hook::PromptBefore,
            &json!({"messages": [{"role": "user", "content": "fine"}]}),
        )
        .unwrap();
        assert_eq!(ok.action, Action::Continue);

        let rules = vec![Rule::RejectIfModel {
            models: vec!["forbidden-model".to_string()],
            model: None,
            message: None,
        }];
        let out = evaluate_rules(&rules, Hook::ModelResolve, &json!({"model": "forbidden-model"}))
            .unwrap();
        assert_eq!(out.action, Action::Reject);
    }

    #[test]
    fn rules_parsing_rejects_unknown_type_and_bad_config() {
        let unknown = r#"{"rules":[{"type":"shell_exec","cmd":"rm -rf /"}]}"#;
        assert!(parse_rules_str(unknown).is_err());
        let missing = r#"{"rules":[{"type":"model_map","from":"gpt-4o"}]}"#;
        assert!(parse_rules_str(missing).is_err());
        let empty_prefix = r#"{"rules":[{"type":"prompt_prefix","prefix":""}]}"#;
        assert!(parse_rules_str(empty_prefix).is_err());
        let ok = r#"{"rules":[{"type":"model_map","from":"a","to":"b"}]}"#;
        assert_eq!(parse_rules_str(ok).unwrap().len(), 1);
        let bare_array = r#"[{"type":"reject_if_contains","contains":"x"}]"#;
        assert_eq!(parse_rules_str(bare_array).unwrap().len(), 1);
    }

    #[test]
    fn directory_loading_loads_manifest_and_rules_and_handles_enable_disable() {
        let root = temp_plugin_root("load");
        let plugin_dir = root.join("model-map");
        fs::create_dir_all(&plugin_dir).unwrap();
        let manifest = base_manifest_json();
        fs::write(
            plugin_dir.join("manifest.json"),
            serde_json::to_string_pretty(&manifest).unwrap(),
        )
        .unwrap();
        fs::write(
            plugin_dir.join("rules.json"),
            r#"{"rules":[{"type":"model_map","from":"gpt-4o","to":"gpt-4o-mini"}]}"#,
        )
        .unwrap();
        fs::write(
            root.join("grants.json"),
            r#"{"com.example.model-map":["request.metadata.read"]}"#,
        )
        .unwrap();

        let mut manager = PluginManager::new();
        let ids = manager.load_dir(&root).unwrap();
        assert_eq!(ids, vec!["com.example.model-map"]);
        assert_eq!(manager.is_enabled("com.example.model-map"), Some(true));
        assert_eq!(
            manager.effective_permissions_of("com.example.model-map").unwrap(),
            vec!["request.metadata.read"]
        );
        manager.disable("com.example.model-map").unwrap();
        assert_eq!(manager.is_enabled("com.example.model-map"), Some(false));
        manager.enable("com.example.model-map").unwrap();
        assert!(manager.load_dir(&root).is_err()); // duplicate ids on second load
        fs::remove_dir_all(&root).unwrap();
    }

    #[tokio::test]
    async fn dispatch_applies_model_map_and_rechecks_grants() {
        let manifest = manifest_from(base_manifest_json()).unwrap();
        let manager = manager_with(
            manifest,
            vec![model_map_rule("gpt-4o", "gpt-4o-mini")],
            &["request.metadata.read"],
        );
        let result = manager
            .dispatch(
                Hook::ModelResolve,
                "req_1",
                json!({"model": "gpt-4o", "token": "should-be-redacted"}),
            )
            .await;
        assert_eq!(result.output.action, Action::Continue);
        assert_eq!(result.output.patch, json!({"model": "gpt-4o-mini"}));
        assert_eq!(result.applied_plugins, vec!["com.example.model-map"]);
        assert!(result.failures.is_empty());

        // Permission not granted -> plugin skipped, no execution.
        let ungranted = manager_with(
            manifest_from(base_manifest_json()).unwrap(),
            vec![model_map_rule("gpt-4o", "gpt-4o-mini")],
            &[],
        );
        let result = ungranted
            .dispatch(Hook::ModelResolve, "req_2", json!({"model": "gpt-4o"}))
            .await;
        assert_eq!(result.output.patch, json!({}));
        assert!(result.applied_plugins.is_empty());

        // Disabled plugin is skipped.
        manager.disable("com.example.model-map").unwrap();
        let result = manager
            .dispatch(Hook::ModelResolve, "req_3", json!({"model": "gpt-4o"}))
            .await;
        assert_eq!(result.output.patch, json!({}));
    }

    #[tokio::test]
    async fn dispatch_requires_transform_permission_for_message_patch() {
        let mut value = base_manifest_json();
        value["id"] = json!("com.example.prefix");
        value["hooks"] = json!([{"name": "prompt.before", "priority": 10}]);
        value["permissions"] =
            json!(["request.content.read", "request.content.transform"]);
        let manifest = manifest_from(value).unwrap();
        let rules = vec![Rule::PromptPrefix {
            prefix: "[x] ".to_string(),
        }];
        let manager = manager_with(manifest, rules.clone(), &["request.content.read"]);
        let result = manager
            .dispatch(
                Hook::PromptBefore,
                "req_1",
                json!({"messages": [{"role": "user", "content": "hi"}]}),
            )
            .await;
        // Missing request.content.transform causes validation failure (fail-open).
        assert!(result.output.patch.get("messages").is_none());
        assert_eq!(result.failures.len(), 1);
        assert!(result.failures[0].error.contains("request.content.transform"));

        // Granting transform makes the patch pass.
        manager
            .grant(
                "com.example.prefix",
                &[
                    "request.content.read".to_string(),
                    "request.content.transform".to_string(),
                ],
            )
            .unwrap();
        let result = manager
            .dispatch(
                Hook::PromptBefore,
                "req_2",
                json!({"messages": [{"role": "user", "content": "hi"}]}),
            )
            .await;
        assert_eq!(
            result.output.patch["messages"][0]["content"],
            json!("[x] hi")
        );
    }

    #[tokio::test]
    async fn dispatch_orders_by_priority_then_id() {
        // beta priority 5 maps gpt-4o -> gpt-4o-mini; alpha priority 5 maps
        // gpt-4o-mini -> final. Stable tie by id => alpha first, then beta.
        // Wait: alpha runs first, then beta sees patched payload.
        let mut alpha = simple_manifest("alpha", 10);
        alpha.hooks[0].priority = 5;
        let mut beta = simple_manifest("beta", 10);
        beta.hooks[0].priority = 5;
        let mut manager = PluginManager::new();
        manager
            .add_plugin(alpha, vec![model_map_rule("gpt-4o", "gpt-4o-mini")])
            .unwrap();
        manager
            .add_plugin(beta, vec![model_map_rule("gpt-4o-mini", "final")])
            .unwrap();
        let perms = vec!["request.metadata.read".to_string()];
        manager.grant("alpha", &perms).unwrap();
        manager.grant("beta", &perms).unwrap();
        let result = manager
            .dispatch(Hook::ModelResolve, "req", json!({"model": "gpt-4o"}))
            .await;
        assert_eq!(result.applied_plugins, vec!["alpha", "beta"]);
        assert_eq!(result.output.patch, json!({"model": "final"}));

        // Higher priority number executes later: chi(20) after beta(5).
        let mut chi = simple_manifest("chi", 20);
        chi.hooks[0].priority = 20;
        manager
            .add_plugin(chi, vec![model_map_rule("final", "last")])
            .unwrap();
        manager.grant("chi", &perms).unwrap();
        let result = manager
            .dispatch(Hook::ModelResolve, "req2", json!({"model": "gpt-4o"}))
            .await;
        assert_eq!(result.applied_plugins, vec!["alpha", "beta", "chi"]);
        assert_eq!(result.output.patch, json!({"model": "last"}));
    }

    #[tokio::test]
    async fn reject_stops_following_plugins() {
        let mut reject_manifest = simple_manifest("blocker", 10);
        reject_manifest.hooks[0].priority = 10;
        reject_manifest.hooks[0].hook = Hook::ModelResolve;
        let mut map_manifest = simple_manifest("mapper", 20);
        map_manifest.hooks[0].priority = 20;
        let mut manager = PluginManager::new();
        manager
            .add_plugin(
                reject_manifest,
                vec![Rule::RejectIfModel {
                    models: vec!["bad-model".to_string()],
                    model: None,
                    message: Some("no bad-model".to_string()),
                }],
            )
            .unwrap();
        manager
            .add_plugin(map_manifest, vec![model_map_rule("bad-model", "ok")])
            .unwrap();
        let perms = vec!["request.metadata.read".to_string()];
        manager.grant("blocker", &perms).unwrap();
        manager.grant("mapper", &perms).unwrap();
        let result = manager
            .dispatch(Hook::ModelResolve, "req", json!({"model": "bad-model"}))
            .await;
        assert_eq!(result.output.action, Action::Reject);
        assert_eq!(result.output.patch["message"], json!("no bad-model"));
        assert_eq!(result.applied_plugins, vec!["blocker"]);
    }

    #[tokio::test]
    async fn timeout_helper_interrupts_slow_future() {
        let slow = with_timeout(Duration::from_millis(5), async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            Ok::<(), PluginError>(())
        })
        .await;
        assert!(slow.unwrap_err().0.contains("timed out"));

        let fast = with_timeout(Duration::from_millis(100), async {
            Ok::<u32, PluginError>(7)
        })
        .await
        .unwrap();
        assert_eq!(fast, 7);
    }

    #[tokio::test]
    async fn circuit_breaker_opens_after_five_failures_and_cools_down() {
        assert_eq!(DEFAULT_FAILURE_THRESHOLD, 5);
        assert_eq!(DEFAULT_CIRCUIT_COOLDOWN, Duration::from_secs(30));

        let mut value = base_manifest_json();
        value["id"] = json!("com.example.broken");
        value["resources"]["max_output_bytes"] = json!(1);
        let manifest = manifest_from(value).unwrap();
        let mut manager = PluginManager::with_circuit(5, Duration::from_millis(30));
        manager
            .add_plugin(manifest, vec![model_map_rule("gpt-4o", "gpt-4o-mini")])
            .unwrap();
        manager
            .grant(
                "com.example.broken",
                &["request.metadata.read".to_string()],
            )
            .unwrap();

        for i in 0..5 {
            let result = manager
                .dispatch(Hook::ModelResolve, "req", json!({"model": "gpt-4o"}))
                .await;
            assert_eq!(result.failures.len(), 1, "iteration {i}");
            assert!(result.failures[0].error.contains("max_output_bytes"));
        }
        let status = manager.circuit_status("com.example.broken").unwrap();
        assert!(status.open);
        assert_eq!(status.consecutive_failures, 5);
        assert!(status.retry_after_ms > 0);

        // While open, dispatch skips the plugin and does not invoke it.
        let skipped = manager
            .dispatch(Hook::ModelResolve, "req", json!({"model": "gpt-4o"}))
            .await;
        assert!(skipped.failures.is_empty());
        assert!(skipped.applied_plugins.is_empty());

        // Cooldown expiry allows a single half-open trial; a failed trial
        // immediately re-opens the breaker.
        tokio::time::sleep(Duration::from_millis(40)).await;
        let trial = manager
            .dispatch(Hook::ModelResolve, "req", json!({"model": "gpt-4o"}))
            .await;
        assert_eq!(trial.failures.len(), 1);
        let status = manager.circuit_status("com.example.broken").unwrap();
        assert!(status.open);
        assert!(!status.half_open);
        assert!(status.retry_after_ms > 0);

        manager.reset_circuit("com.example.broken").unwrap();
        let status = manager.circuit_status("com.example.broken").unwrap();
        assert!(!status.open);
        assert!(!status.half_open);
        assert_eq!(status.consecutive_failures, 0);
    }

    #[tokio::test]
    async fn fail_policy_open_skips_broken_plugin_and_closed_rejects() {
        let mut broken = base_manifest_json();
        broken["id"] = json!("com.example.broken");
        broken["resources"]["max_output_bytes"] = json!(1);
        broken["hooks"][0]["priority"] = json!(10);
        let broken = manifest_from(broken).unwrap();

        let mut healthy = base_manifest_json();
        healthy["id"] = json!("com.example.healthy");
        healthy["hooks"][0]["priority"] = json!(20);
        let healthy = manifest_from(healthy).unwrap();

        let mut manager = PluginManager::new();
        manager
            .add_plugin(broken.clone(), vec![model_map_rule("gpt-4o", "gpt-4o-mini")])
            .unwrap();
        manager
            .add_plugin(healthy.clone(), vec![model_map_rule("gpt-4o", "healthy-model")])
            .unwrap();
        let perms = vec!["request.metadata.read".to_string()];
        manager.grant("com.example.broken", &perms).unwrap();
        manager.grant("com.example.healthy", &perms).unwrap();

        let result = manager
            .dispatch(Hook::ModelResolve, "req", json!({"model": "gpt-4o"}))
            .await;
        assert_eq!(result.output.action, Action::Continue);
        assert_eq!(result.output.patch, json!({"model": "healthy-model"}));
        assert_eq!(result.failures.len(), 1);
        assert_eq!(result.applied_plugins, vec!["com.example.healthy"]);

        // The manifest fail_policy is ignored; host default stays fail-open.
        let mut closed_value = base_manifest_json();
        closed_value["id"] = json!("com.example.closed");
        closed_value["resources"]["max_output_bytes"] = json!(1);
        closed_value["fail_policy"] = json!("closed");
        let closed = manifest_from(closed_value).unwrap();
        let closed_manager = manager_with(
            closed,
            vec![model_map_rule("gpt-4o", "gpt-4o-mini")],
            &["request.metadata.read"],
        );
        assert_eq!(
            closed_manager
                .fail_policy_of("com.example.closed")
                .unwrap(),
            FailPolicy::Open
        );
        let result = closed_manager
            .dispatch(Hook::ModelResolve, "req", json!({"model": "gpt-4o"}))
            .await;
        assert_eq!(result.output.action, Action::Continue);
        assert_eq!(result.failures.len(), 1);

        // Only the host-owned fail policy can turn failure into a rejection.
        closed_manager
            .reset_circuit("com.example.closed")
            .unwrap();
        closed_manager
            .set_fail_policy("com.example.closed", FailPolicy::Closed)
            .unwrap();
        let result = closed_manager
            .dispatch(Hook::ModelResolve, "req", json!({"model": "gpt-4o"}))
            .await;
        assert_eq!(result.output.action, Action::Reject);
        assert_eq!(result.failures.len(), 1);
        assert!(result.failures[0].error.contains("max_output_bytes"));
        assert!(result.output.patch["message"]
            .as_str()
            .unwrap()
            .contains("fail-closed"));
        assert!(!result.output.patch["message"]
            .as_str()
            .unwrap()
            .contains("max_output_bytes"));
    }

    #[tokio::test]
    async fn input_size_limit_and_list_report() {
        let mut value = base_manifest_json();
        value["id"] = json!("com.example.tiny");
        value["resources"]["max_input_bytes"] = json!(4);
        let manifest = manifest_from(value).unwrap();
        let manager = manager_with(
            manifest,
            vec![model_map_rule("gpt-4o", "gpt-4o-mini")],
            &["request.metadata.read"],
        );
        let result = manager
            .dispatch(Hook::ModelResolve, "req", json!({"model": "gpt-4o"}))
            .await;
        assert!(result.output.patch.get("model").is_none());
        assert_eq!(result.failures.len(), 1);
        assert!(result.failures[0].error.contains("max_input_bytes"));

        let infos = manager.list();
        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0].id, "com.example.tiny");
        assert_eq!(infos[0].hooks, vec![("model.resolve".to_string(), 100)]);
        assert!(infos[0].enabled);
    }

    #[tokio::test]
    async fn observe_mode_rejects_patches() {
        let mut value = base_manifest_json();
        value["id"] = json!("com.example.observer");
        value["hooks"] = json!([{"name": "model.resolve", "priority": 1, "mode": "observe"}]);
        let manifest = manifest_from(value).unwrap();
        let manager = manager_with(
            manifest,
            vec![model_map_rule("gpt-4o", "gpt-4o-mini")],
            &["request.metadata.read"],
        );
        let result = manager
            .dispatch(Hook::ModelResolve, "req", json!({"model": "gpt-4o"}))
            .await;
        assert_eq!(result.output.patch, json!({}));
        assert_eq!(result.failures.len(), 1);
        assert!(result.failures[0].error.contains("observe-mode"));
    }

    #[test]
    fn sensitive_keys_use_token_matching_with_usage_exceptions() {
        for key in [
            "admin_key",
            "private_key",
            "apiKey",
            "x-api-key",
            "credential",
            "credentials",
            "session",
            "session_id",
            "bearer",
            "jwt",
            "oauth",
            "oauth_token",
            "passwd",
            "client_secret",
            "access_token",
            "refresh-token",
            "Cookie",
            "Authorization",
            "token",
        ] {
            assert!(is_sensitive_key(key), "expected sensitive: {key}");
        }
        for key in [
            "prompt_tokens",
            "completion_tokens",
            "total_tokens",
            "input_tokens",
            "output_tokens",
            "max_tokens",
            "token_count",
            "tokens",
            "model",
            "temperature",
            "web_search",
            "content_type",
        ] {
            assert!(!is_sensitive_key(key), "expected non-sensitive: {key}");
        }
    }

    #[test]
    fn host_allows_does_not_advertise_unimplemented_capabilities() {
        assert!(host_allows("request.metadata.read"));
        assert!(host_allows("request.content.transform"));
        assert!(host_allows("response.content.read"));
        assert!(host_allows("capability.propose"));
        assert!(!host_allows("kv.read"));
        assert!(!host_allows("kv.write"));
        assert!(!host_allows("timer.register"));
        assert!(!host_allows("service.call:enterprise-moderation"));
        assert!(!host_allows("audit.emit"));
        assert!(!host_allows("made.up"));
    }

    #[test]
    fn capability_patch_fields_require_capability_propose_permission() {
        let without = vec!["request.content.read".to_string()];
        let with = vec![
            "request.content.read".to_string(),
            "capability.propose".to_string(),
        ];
        let patches = [
            json!({"capability": "study"}),
            json!({"github": {"repos": ["openai/codex"]}}),
            json!({"deep_research": true}),
            json!({"study_mode": true}),
            json!({"history": false}),
        ];
        for patch in patches {
            let err = validate_patch_inner(
                Hook::RequestNormalized,
                Action::Continue,
                &patch,
                4096,
                Some(&without),
            )
            .unwrap_err();
            assert!(
                err.0.contains("capability.propose"),
                "patch {patch} should require capability.propose: {err}"
            );
            validate_patch_inner(
                Hook::RequestNormalized,
                Action::Continue,
                &patch,
                4096,
                Some(&with),
            )
            .unwrap();
        }
        // UpstreamBefore shares the capability fields (except history).
        for patch in [
            json!({"capability": "study"}),
            json!({"github": {"repos": ["openai/codex"]}}),
            json!({"deep_research": true}),
            json!({"study_mode": true}),
        ] {
            let err = validate_patch_inner(
                Hook::UpstreamBefore,
                Action::Continue,
                &patch,
                4096,
                Some(&without),
            )
            .unwrap_err();
            assert!(
                err.0.contains("capability.propose"),
                "patch {patch} should require capability.propose: {err}"
            );
            validate_patch_inner(
                Hook::UpstreamBefore,
                Action::Continue,
                &patch,
                4096,
                Some(&with),
            )
            .unwrap();
        }
    }

    #[test]
    fn patch_validation_checks_content_usage_body_controls_and_state() {
        let good_messages = json!({
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "text", "text": "hello"},
                    "plain"
                ]
            }]
        });
        validate_patch(Hook::PromptBefore, Action::Continue, &good_messages, 4096).unwrap();
        for bad in [
            json!({"messages": [{"role": "user", "content": [123]}]}),
            json!({"messages": [{"role": "user", "content": [{"type": "image_url", "text": "x"}]}]}),
            json!({"messages": [{"role": "user", "content": [{"type": "text", "text": "x", "extra": 1}]}]}),
            json!({"messages": [{"role": "user", "content": "bad\u{0007}ctrl"}]}),
        ] {
            assert!(
                validate_patch(Hook::PromptBefore, Action::Continue, &bad, 4096).is_err(),
                "expected reject: {bad}"
            );
        }

        let good_usage = json!({"usage": {"prompt_tokens": 1, "completion_tokens": 2, "total_tokens": 3}});
        validate_patch(Hook::ResponseFinal, Action::Continue, &good_usage, 4096).unwrap();
        assert!(validate_patch(
            Hook::ResponseFinal,
            Action::Continue,
            &json!({"usage": {"prompt_tokens": "bad"}}),
            4096
        )
        .is_err());
        assert!(validate_patch(
            Hook::ResponseFinal,
            Action::Continue,
            &json!({"usage": {"unknown": 1}}),
            4096
        )
        .is_err());

        validate_patch(
            Hook::ModelResolve,
            Action::Respond,
            &json!({"status": 202, "body": "accepted", "content_type": "text/plain"}),
            4096,
        )
        .unwrap();
        assert!(validate_patch(
            Hook::ModelResolve,
            Action::Respond,
            &json!({"status": 200, "body": "bad\u{0001}body"}),
            4096
        )
        .is_err());
        assert!(validate_patch(
            Hook::ModelResolve,
            Action::Reject,
            &json!({"message": "bad\u{0007}message", "code": "x"}),
            4096
        )
        .is_err());

        let manifest = manifest_from(base_manifest_json()).unwrap();
        let mut output = HookOutput::continue_with(json!({}));
        output.state = Some(json!({"count": 1}));
        validate_output(
            &manifest,
            Hook::ModelResolve,
            HookMode::Transform,
            &["request.metadata.read".to_string()],
            &output,
        )
        .unwrap();
        for bad_state in [
            json!("not-an-object"),
            json!({"token": "secret"}),
            json!({"a": {"b": {"c": {"d": {"e": {"f": {"g": {"h": {"i": 1}}}}}}}}}),
            json!({"bad": "text\u{0000}here"}),
        ] {
            output.state = Some(bad_state);
            assert!(
                validate_output(
                    &manifest,
                    Hook::ModelResolve,
                    HookMode::Transform,
                    &["request.metadata.read".to_string()],
                    &output,
                )
                .is_err()
            );
        }
    }

    #[tokio::test]
    async fn load_dir_uses_host_grants_fail_policy_and_is_atomic() {
        let root = temp_plugin_root("grants");
        let plugin_dir = root.join("guard");
        fs::create_dir_all(&plugin_dir).unwrap();
        let mut manifest = base_manifest_json();
        manifest["id"] = json!("com.example.guard");
        manifest["fail_policy"] = json!("closed");
        fs::write(
            plugin_dir.join("manifest.json"),
            serde_json::to_string(&manifest).unwrap(),
        )
        .unwrap();
        fs::write(
            plugin_dir.join("rules.json"),
            r#"[{"type":"model_map","from":"a","to":"b"}]"#,
        )
        .unwrap();
        fs::write(
            root.join("grants.json"),
            r#"{"com.example.guard":{"permissions":["request.metadata.read"],"fail_policy":"closed"}}"#,
        )
        .unwrap();

        let mut manager = PluginManager::new();
        assert_eq!(
            manager.load_dir(&root).unwrap(),
            vec!["com.example.guard"]
        );
        assert_eq!(
            manager.fail_policy_of("com.example.guard"),
            Some(FailPolicy::Closed)
        );
        assert_eq!(
            manager
                .effective_permissions_of("com.example.guard")
                .unwrap(),
            vec!["request.metadata.read"]
        );

        // Failure in a second plugin must not partially add plugins.
        let mut bad_root = temp_plugin_root("atomic");
        let good_dir = bad_root.join("good");
        fs::create_dir_all(&good_dir).unwrap();
        fs::write(
            good_dir.join("manifest.json"),
            serde_json::to_string(&base_manifest_json()).unwrap(),
        )
        .unwrap();
        fs::write(good_dir.join("rules.json"), "[]").unwrap();
        let bad_dir = bad_root.join("bad");
        fs::create_dir_all(&bad_dir).unwrap();
        fs::write(bad_dir.join("manifest.json"), "{not-json").unwrap();
        let mut atomic_manager = PluginManager::new();
        assert!(atomic_manager.load_dir(&bad_root).is_err());
        assert!(atomic_manager.list().is_empty());

        fs::remove_dir_all(&root).unwrap();
        fs::remove_dir_all(&bad_root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn load_dir_rejects_symlink_files() {
        let root = temp_plugin_root("symlink");
        let plugin_dir = root.join("evil");
        fs::create_dir_all(&plugin_dir).unwrap();
        std::os::unix::fs::symlink("/dev/zero", plugin_dir.join("manifest.json")).unwrap();
        fs::write(plugin_dir.join("rules.json"), "[]").unwrap();
        let mut manager = PluginManager::new();
        let err = manager.load_dir(&root).unwrap_err();
        assert!(err.0.contains("symlink"), "{err}");
        assert!(manager.list().is_empty());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn rules_are_linked_and_scan_budget_is_bounded() {
        let rules = vec![
            model_map_rule("gpt-4o", "gpt-4o-mini"),
            model_map_rule("gpt-4o-mini", "final"),
            Rule::PromptPrefix {
                prefix: "[a] ".to_string(),
            },
            Rule::PromptPrefix {
                prefix: "[b] ".to_string(),
            },
        ];
        let out = evaluate_rules(
            &rules,
            Hook::PromptBefore,
            &json!({
                "model": "gpt-4o",
                "messages": [{"role": "user", "content": "hi"}]
            }),
        )
        .unwrap();
        assert_eq!(out.patch["model"], json!("final"));
        assert_eq!(
            out.patch["messages"][0]["content"],
            json!("[b] [a] hi")
        );

        let huge = json!({
            "messages": [{"role": "user", "content": "x".repeat(MAX_RULE_SCAN_BYTES + 16)}]
        });
        let reject_rules = vec![Rule::RejectIfContains {
            contains: "needle".to_string(),
            message: None,
            case_sensitive: false,
        }];
        let err = evaluate_rules(&reject_rules, Hook::PromptBefore, &huge).unwrap_err();
        assert!(err.0.contains("scan limit"));
    }

    #[tokio::test]
    async fn dispatch_enforces_max_concurrency_try_acquire() {
        let mut value = base_manifest_json();
        value["id"] = json!("com.example.single");
        value["resources"]["max_concurrency"] = json!(1);
        let manifest = manifest_from(value).unwrap();
        let manager = manager_with(
            manifest,
            vec![model_map_rule("gpt-4o", "gpt-4o-mini")],
            &["request.metadata.read"],
        );
        let semaphore = {
            let snapshot = manager.read_snapshot();
            snapshot
                .states
                .get("com.example.single")
                .unwrap()
                .semaphore
                .clone()
        };
        let held = semaphore.try_acquire_owned().unwrap();
        let blocked = manager
            .dispatch(Hook::ModelResolve, "req", json!({"model": "gpt-4o"}))
            .await;
        assert!(blocked.applied_plugins.is_empty());
        assert_eq!(blocked.failures.len(), 1);
        assert!(blocked.failures[0].error.contains("max_concurrency"));
        drop(held);
        let ok = manager
            .dispatch(Hook::ModelResolve, "req", json!({"model": "gpt-4o"}))
            .await;
        assert_eq!(ok.output.patch, json!({"model": "gpt-4o-mini"}));
    }

    #[tokio::test]
    async fn dispatch_recovers_from_poisoned_state_lock() {
        let manifest = manifest_from(base_manifest_json()).unwrap();
        let manager = Arc::new(manager_with(
            manifest,
            vec![model_map_rule("gpt-4o", "gpt-4o-mini")],
            &["request.metadata.read"],
        ));
        let cloned = manager.clone();
        let _ = std::thread::spawn(move || {
            let _guard = cloned.snapshot.write().unwrap();
            panic!("poison state lock");
        })
        .join();
        let result = manager
            .dispatch(Hook::ModelResolve, "req", json!({"model": "gpt-4o"}))
            .await;
        assert_eq!(result.output.patch, json!({"model": "gpt-4o-mini"}));
    }

    #[test]
    fn manifest_accepts_kind_wasm_and_rejects_unknown_kinds() {
        let mut value = base_manifest_json();
        value["kind"] = json!("wasm");
        let manifest = manifest_from(value).unwrap();
        assert_eq!(manifest.kind, "wasm");

        let mut bad = base_manifest_json();
        bad["kind"] = json!("native");
        let err = manifest_from(bad).unwrap_err();
        assert!(err.0.contains("kind"), "{err}");
    }

    /// Minimal valid JSON-ABI wasm module: exposes memory/alloc/dealloc/on_hook,
    /// checks that host input starts with '{', and returns
    /// `{"action":"continue","patch":{"model":"gpt-4o-mini"}}`.
    #[cfg(feature = "plugin-wasm")]
    const MODEL_REWRITE_WASM_HEX: &str = "\
0061736d0100000001110360017f017f60027f7f0060027f7f017e03040300010205030100010726040\
66d656d6f7279020005616c6c6f630000076465616c6c6f630001076f6e5f686f6f6b00020a2303050041\
80200b02000b180020002d000041fb00470440000b4280104220864235840b0b3c01004180100b357b2261\
6374696f6e223a22636f6e74696e7565222c227061746368223a7b226d6f64656c223a226770742d346f\
2d6d696e69227d7d";

    #[cfg(feature = "plugin-wasm")]
    fn model_rewrite_wasm_bytes() -> Vec<u8> {
        let hex = MODEL_REWRITE_WASM_HEX.replace(['\n', ' '], "");
        assert_eq!(hex.len() % 2, 0);
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    #[cfg(feature = "plugin-wasm")]
    fn wasm_manifest_json(mode: &str) -> Value {
        let mut value = base_manifest_json();
        value["id"] = json!("com.example.wasm-model");
        value["kind"] = json!("wasm");
        value["hooks"][0]["mode"] = json!(mode);
        value
    }

    #[cfg(not(feature = "plugin-wasm"))]
    #[test]
    fn plugin_wasm_kind_load_fails_explicitly_without_feature() {
        let root = temp_plugin_root("wasm-off");
        let plugin_dir = root.join("wasm-model");
        fs::create_dir_all(&plugin_dir).unwrap();
        let mut value = base_manifest_json();
        value["id"] = json!("com.example.wasm-model");
        value["kind"] = json!("wasm");
        fs::write(
            plugin_dir.join("manifest.json"),
            serde_json::to_string(&value).unwrap(),
        )
        .unwrap();
        fs::write(plugin_dir.join("plugin.wasm"), b"\0asm\x01\0\0\0").unwrap();

        let mut manager = PluginManager::new();
        let err = manager.load_dir(&root).unwrap_err();
        assert!(err.0.contains("plugin-wasm"), "{err}");
        assert!(manager.list().is_empty());

        let manifest = manifest_from(value).unwrap();
        let err = manager.add_wasm_plugin(manifest, &[]).unwrap_err();
        assert!(err.0.contains("plugin-wasm"), "{err}");
        fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(feature = "plugin-wasm")]
    #[tokio::test]
    async fn plugin_wasm_load_dir_dispatch_permissions_and_validation() {
        let root = temp_plugin_root("wasm-load");
        let plugin_dir = root.join("wasm-model");
        fs::create_dir_all(&plugin_dir).unwrap();
        write_wasm_plugin_dir(&plugin_dir, &wasm_manifest_json("transform"));
        fs::write(
            root.join("grants.json"),
            r#"{"com.example.wasm-model":["request.metadata.read"]}"#,
        )
        .unwrap();

        let mut manager = PluginManager::new();
        let ids = manager.load_dir(&root).unwrap();
        assert_eq!(ids, vec!["com.example.wasm-model"]);
        assert_eq!(manager.list()[0].kind, "wasm");

        let result = manager
            .dispatch(
                Hook::ModelResolve,
                "req_wasm",
                json!({"model": "gpt-4o", "token": "must-be-redacted"}),
            )
            .await;
        assert!(result.failures.is_empty(), "{:?}", result.failures);
        assert_eq!(result.output.action, Action::Continue);
        assert_eq!(result.output.patch, json!({"model": "gpt-4o-mini"}));
        assert_eq!(result.applied_plugins, vec!["com.example.wasm-model"]);

        // Permissions are re-checked before every dispatch: no grant => skipped.
        manager.grant("com.example.wasm-model", &[]).unwrap();
        let skipped = manager
            .dispatch(Hook::ModelResolve, "req_denied", json!({"model": "gpt-4o"}))
            .await;
        assert!(skipped.applied_plugins.is_empty());
        assert!(skipped.failures.is_empty());
        assert!(skipped.output.patch.as_object().unwrap().is_empty());

        // Missing plugin.wasm is an explicit load error (not silent skip).
        let missing_root = temp_plugin_root("wasm-missing-file");
        let missing_dir = missing_root.join("wasm-model");
        fs::create_dir_all(&missing_dir).unwrap();
        fs::write(
            missing_dir.join("manifest.json"),
            serde_json::to_string(&wasm_manifest_json("transform")).unwrap(),
        )
        .unwrap();
        let mut missing_manager = PluginManager::new();
        let err = missing_manager.load_dir(&missing_root).unwrap_err();
        assert!(err.0.contains("plugin.wasm"), "{err}");
        assert!(missing_manager.list().is_empty());

        // Output still goes through validate_output: observe mode rejects patch
        // and counts toward the existing circuit breaker.
        let observe_root = temp_plugin_root("wasm-observe");
        let observe_dir = observe_root.join("wasm-model");
        fs::create_dir_all(&observe_dir).unwrap();
        write_wasm_plugin_dir(&observe_dir, &wasm_manifest_json("observe"));
        fs::write(
            observe_root.join("grants.json"),
            r#"{"com.example.wasm-model":["request.metadata.read"]}"#,
        )
        .unwrap();
        let mut observe_manager = PluginManager::with_circuit(1, Duration::from_secs(60));
        assert_eq!(
            observe_manager.load_dir(&observe_root).unwrap(),
            vec!["com.example.wasm-model"]
        );
        let denied = observe_manager
            .dispatch(Hook::ModelResolve, "req_observe", json!({"model": "gpt-4o"}))
            .await;
        assert!(denied.applied_plugins.is_empty());
        assert_eq!(denied.failures.len(), 1);
        assert!(denied.failures[0].error.contains("observe-mode"));
        let status = observe_manager
            .circuit_status("com.example.wasm-model")
            .unwrap();
        assert!(status.open, "circuit should open after validation failure: {status:?}");

        fs::remove_dir_all(&root).unwrap();
        fs::remove_dir_all(&missing_root).unwrap();
        fs::remove_dir_all(&observe_root).unwrap();
    }

    #[cfg(feature = "plugin-wasm")]
    fn write_wasm_plugin_dir(dir: &Path, manifest: &Value) {
        fs::write(
            dir.join("manifest.json"),
            serde_json::to_string_pretty(manifest).unwrap(),
        )
        .unwrap();
        fs::write(dir.join("plugin.wasm"), model_rewrite_wasm_bytes()).unwrap();
    }
    #[test]
    fn wired_hooks_cover_all_eight_mvp_hooks() {
        assert_eq!(WIRED_HOOKS.len(), 8);
        for hook in Hook::ALL {
            assert!(WIRED_HOOKS.contains(&hook), "missing wired hook: {hook}");
        }
    }

    fn write_rules_plugin(root: &Path, dir_name: &str, id: &str, rules: &str) {
        let dir = root.join(dir_name);
        fs::create_dir_all(&dir).unwrap();
        let mut value = base_manifest_json();
        value["id"] = json!(id);
        fs::write(
            dir.join("manifest.json"),
            serde_json::to_string_pretty(&value).unwrap(),
        )
        .unwrap();
        fs::write(dir.join("rules.json"), rules).unwrap();
    }

    #[test]
    fn grants_enabled_roundtrip_and_persist_plugin_enabled_is_atomic() {
        let root = temp_plugin_root("enabled-grants");
        let id = "com.example.guard";
        write_rules_plugin(
            &root,
            "guard",
            id,
            r#"{"rules":[{"type":"model_map","from":"a","to":"b"}]}"#,
        );
        fs::write(
            root.join("grants.json"),
            format!(
                r#"{{"{id}":{{"permissions":["request.metadata.read"],"fail_policy":"closed","enabled":false}}}}"#
            ),
        )
        .unwrap();
        let manager = PluginManager::new();
        manager.load_dir(&root).unwrap();
        let info = manager.get(id).unwrap();
        assert!(!info.enabled);
        assert_eq!(info.fail_policy, FailPolicy::Closed);
        assert_eq!(info.effective_permissions, vec!["request.metadata.read"]);

        persist_plugin_enabled(&root, id, true).unwrap();
        let raw: Value =
            serde_json::from_str(&fs::read_to_string(root.join("grants.json")).unwrap()).unwrap();
        assert_eq!(raw[id]["enabled"], json!(true));
        assert_eq!(raw[id]["permissions"], json!(["request.metadata.read"]));
        assert_eq!(raw[id]["fail_policy"], json!("closed"));
        let leftovers: Vec<String> = fs::read_dir(&root)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".grants.json.tmp"))
            .collect();
        assert!(leftovers.is_empty(), "temp files left: {leftovers:?}");

        let reloaded = PluginManager::new();
        reloaded.load_dir(&root).unwrap();
        assert_eq!(reloaded.is_enabled(id), Some(true));

        // Legacy array form keeps permissions when enabled is persisted.
        fs::write(
            root.join("grants.json"),
            format!(r#"{{"{id}":["request.metadata.read"]}}"#),
        )
        .unwrap();
        persist_plugin_enabled(&root, id, false).unwrap();
        let raw: Value =
            serde_json::from_str(&fs::read_to_string(root.join("grants.json")).unwrap()).unwrap();
        assert_eq!(raw[id]["enabled"], json!(false));
        assert_eq!(raw[id]["permissions"], json!(["request.metadata.read"]));
        let legacy = PluginManager::new();
        legacy.load_dir(&root).unwrap();
        assert_eq!(legacy.is_enabled(id), Some(false));
        assert_eq!(
            legacy.effective_permissions_of(id).unwrap(),
            vec!["request.metadata.read"]
        );
        assert_eq!(legacy.get(id).unwrap().fail_policy, FailPolicy::Open);
        fs::remove_dir_all(&root).unwrap();
    }

    #[tokio::test]
    async fn reload_is_transactional_and_preserves_surviving_state() {
        let root = temp_plugin_root("reload");
        let alpha = "com.example.alpha";
        let beta = "com.example.beta";
        write_rules_plugin(
            &root,
            "alpha",
            alpha,
            r#"{"rules":[{"type":"model_map","from":"a","to":"v1"}]}"#,
        );
        write_rules_plugin(
            &root,
            "beta",
            beta,
            r#"{"rules":[{"type":"model_map","from":"b","to":"b1"}]}"#,
        );
        fs::write(
            root.join("grants.json"),
            format!(
                r#"{{"{alpha}":["request.metadata.read"],"{beta}":["request.metadata.read"]}}"#
            ),
        )
        .unwrap();
        let manager = PluginManager::new();
        manager.load_dir(&root).unwrap();
        assert_eq!(manager.plugins_dir(), Some(fs::canonicalize(&root).unwrap()));

        manager.disable(alpha).unwrap();
        manager.set_fail_policy(alpha, FailPolicy::Closed).unwrap();
        manager.grant(alpha, &["request.metadata.read".to_string()]).unwrap();
        let before = manager
            .dispatch(Hook::ModelResolve, "req1", json!({"model":"b"}))
            .await;
        assert_eq!(before.output.patch["model"], json!("b1"));

        // Change beta on disk and add gamma; reload replaces the snapshot.
        write_rules_plugin(
            &root,
            "beta",
            beta,
            r#"{"rules":[{"type":"model_map","from":"b","to":"b2"}]}"#,
        );
        write_rules_plugin(
            &root,
            "gamma",
            "com.example.gamma",
            r#"{"rules":[]}"#,
        );
        let ids = manager.reload().unwrap();
        assert!(ids.contains(&"com.example.gamma".to_string()));
        let alpha_info = manager.get(alpha).unwrap();
        assert!(!alpha_info.enabled);
        assert_eq!(alpha_info.fail_policy, FailPolicy::Closed);
        assert_eq!(alpha_info.effective_permissions, vec!["request.metadata.read"]);
        let after = manager
            .dispatch(Hook::ModelResolve, "req2", json!({"model":"b"}))
            .await;
        assert_eq!(after.output.patch["model"], json!("b2"));

        // Broken manifest on disk: reload fails and old snapshot stays active.
        fs::write(root.join("beta").join("manifest.json"), "{not-json").unwrap();
        assert!(manager.reload().is_err());
        assert_eq!(manager.list().len(), 3);
        let still = manager
            .dispatch(Hook::ModelResolve, "req3", json!({"model":"b"}))
            .await;
        assert_eq!(still.output.patch["model"], json!("b2"));
        assert!(!manager.is_enabled(alpha).unwrap());

        let no_dir = PluginManager::new();
        assert!(no_dir.reload().is_err());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn content_bearing_hooks_require_request_content_read() {
        for hook in [
            Hook::RequestNormalized,
            Hook::PromptBefore,
            Hook::UpstreamBefore,
        ] {
            assert_eq!(hook.required_permission(), "request.content.read");
        }
        assert_eq!(Hook::ModelResolve.required_permission(), "request.metadata.read");
        assert_eq!(Hook::ErrorHandle.required_permission(), "request.metadata.read");
    }

    #[tokio::test]
    async fn dispatch_skips_content_hooks_without_content_read_grant() {
        for hook in [Hook::RequestNormalized, Hook::UpstreamBefore] {
            let mut value = base_manifest_json();
            value["id"] = json!(format!(
                "com.example.{}",
                hook.as_str().replace('.', "-")
            ));
            value["hooks"] = json!([{"name": hook.as_str(), "priority": 10, "mode": "transform"}]);
            value["permissions"] = json!(["request.metadata.read", "request.content.read"]);
            let manifest = manifest_from(value).unwrap();
            let id = manifest.id.clone();
            let calls = Arc::new(Mutex::new(Vec::new()));
            let mut manager = PluginManager::new();
            manager
                .add_test_plugin(
                    manifest,
                    HookOutput::continue_with(json!({})),
                    calls.clone(),
                )
                .unwrap();
            manager
                .grant(&id, &["request.metadata.read".to_string()])
                .unwrap();
            let payload = json!({
                "model": "gpt-4o",
                "messages": [{"role": "user", "content": "hi"}],
                "prompt": "user: hi"
            });
            let denied = manager
                .dispatch(hook, "req_denied", payload.clone())
                .await;
            assert!(denied.applied_plugins.is_empty());
            assert!(denied.failures.is_empty());
            assert!(calls.lock().unwrap().is_empty());

            manager
                .grant(
                    &id,
                    &[
                        "request.metadata.read".to_string(),
                        "request.content.read".to_string(),
                    ],
                )
                .unwrap();
            let allowed = manager.dispatch(hook, "req_allowed", payload).await;
            assert_eq!(allowed.applied_plugins, vec![id]);
            assert_eq!(calls.lock().unwrap().len(), 1);
        }
    }

    #[tokio::test]
    async fn dispatch_requires_response_transform_for_model_and_usage_patches() {
        for hook in [Hook::UpstreamAfter, Hook::ResponseFinal] {
            for patch in [
                json!({"model": "patched-model"}),
                json!({"usage": {"prompt_tokens": 1, "completion_tokens": 2, "total_tokens": 3}}),
            ] {
                let mut value = base_manifest_json();
                value["id"] = json!("com.example.response-transform");
                value["hooks"] =
                    json!([{"name": hook.as_str(), "priority": 10, "mode": "transform"}]);
                value["permissions"] =
                    json!(["response.content.read", "response.content.transform"]);
                let manifest = manifest_from(value).unwrap();
                let id = manifest.id.clone();
                let calls = Arc::new(Mutex::new(Vec::new()));
                let mut manager = PluginManager::new();
                manager
                    .add_test_plugin(
                        manifest,
                        HookOutput::continue_with(patch.clone()),
                        calls,
                    )
                    .unwrap();
                manager
                    .grant(&id, &["response.content.read".to_string()])
                    .unwrap();
                let denied = manager
                    .dispatch(
                        hook,
                        "req_denied",
                        json!({"content": "x", "model": "gpt-4o"}),
                    )
                    .await;
                assert_eq!(denied.failures.len(), 1, "hook {hook} patch {patch}");
                assert!(
                    denied.failures[0]
                        .error
                        .contains("response.content.transform"),
                    "unexpected error: {}",
                    denied.failures[0].error
                );
                assert!(denied.output.patch.get("model").is_none());
                assert!(denied.output.patch.get("usage").is_none());

                manager
                    .grant(
                        &id,
                        &[
                            "response.content.read".to_string(),
                            "response.content.transform".to_string(),
                        ],
                    )
                    .unwrap();
                let allowed = manager
                    .dispatch(
                        hook,
                        "req_allowed",
                        json!({"content": "x", "model": "gpt-4o"}),
                    )
                    .await;
                assert!(allowed.failures.is_empty(), "{:?}", allowed.failures);
                assert_eq!(allowed.output.patch, patch);
            }
        }
    }

    #[test]
    fn reload_applies_grants_file_changes_to_surviving_plugins() {
        let root = temp_plugin_root("reload-grants-survivor");
        let id = "com.example.guard";
        write_rules_plugin(
            &root,
            "guard",
            id,
            r#"[{"type":"model_map","from":"a","to":"b"}]"#,
        );
        fs::write(
            root.join("grants.json"),
            format!(
                r#"{{"{id}":{{"permissions":["request.metadata.read"],"fail_policy":"open","enabled":true}}}}"#
            ),
        )
        .unwrap();
        let manager = PluginManager::new();
        manager.load_dir(&root).unwrap();
        let info = manager.get(id).unwrap();
        assert!(info.enabled);
        assert_eq!(info.fail_policy, FailPolicy::Open);
        assert_eq!(info.effective_permissions, vec!["request.metadata.read"]);

        fs::write(
            root.join("grants.json"),
            format!(
                r#"{{"{id}":{{"permissions":[],"fail_policy":"closed","enabled":false}}}}"#
            ),
        )
        .unwrap();
        manager.reload().unwrap();
        let info = manager.get(id).unwrap();
        assert!(!info.enabled);
        assert_eq!(info.fail_policy, FailPolicy::Closed);
        assert!(info.effective_permissions.is_empty());

        // Fields omitted from grants.json preserve surviving runtime state.
        fs::write(
            root.join("grants.json"),
            format!(r#"{{"{id}":{{"permissions":["request.metadata.read"],"enabled":true}}}}"#),
        )
        .unwrap();
        manager.reload().unwrap();
        let info = manager.get(id).unwrap();
        assert!(info.enabled);
        assert_eq!(info.fail_policy, FailPolicy::Closed);
        assert_eq!(info.effective_permissions, vec!["request.metadata.read"]);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn set_enabled_persisted_writes_grants_and_reload_keeps_state() {
        let root = temp_plugin_root("enabled-persisted");
        let id = "com.example.guard";
        write_rules_plugin(&root, "guard", id, r#"[]"#);
        fs::write(
            root.join("grants.json"),
            format!(r#"{{"{id}":["request.metadata.read"]}}"#),
        )
        .unwrap();
        let manager = PluginManager::new();
        manager.load_dir(&root).unwrap();

        manager.set_enabled_persisted(id, false).unwrap();
        let raw: Value =
            serde_json::from_str(&fs::read_to_string(root.join("grants.json")).unwrap()).unwrap();
        assert_eq!(raw[id]["enabled"], json!(false));
        assert_eq!(raw[id]["permissions"], json!(["request.metadata.read"]));
        manager.reload().unwrap();
        assert_eq!(manager.is_enabled(id), Some(false));

        manager.set_enabled_persisted(id, true).unwrap();
        let raw: Value =
            serde_json::from_str(&fs::read_to_string(root.join("grants.json")).unwrap()).unwrap();
        assert_eq!(raw[id]["enabled"], json!(true));
        manager.reload().unwrap();
        assert_eq!(manager.is_enabled(id), Some(true));

        assert!(manager
            .set_enabled_persisted("com.example.missing", false)
            .is_err());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn load_dir_failure_remembers_directory_and_reload_recovers() {
        let root = temp_plugin_root("recover");
        let guard = root.join("guard");
        fs::create_dir_all(&guard).unwrap();
        fs::write(guard.join("manifest.json"), "{not-json").unwrap();
        fs::write(guard.join("rules.json"), "[]").unwrap();
        let manager = PluginManager::new();
        assert!(manager.load_dir(&root).is_err());
        assert_eq!(manager.plugins_dir(), Some(fs::canonicalize(&root).unwrap()));
        assert!(manager.list().is_empty());

        let mut manifest = base_manifest_json();
        manifest["id"] = json!("com.example.recovered");
        fs::write(
            guard.join("manifest.json"),
            serde_json::to_string_pretty(&manifest).unwrap(),
        )
        .unwrap();
        let ids = manager.reload().unwrap();
        assert_eq!(ids, vec!["com.example.recovered"]);
        assert_eq!(manager.list().len(), 1);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn persist_plugin_enabled_serializes_concurrent_writers_and_keeps_0600() {
        let root = temp_plugin_root("persist-concurrent");
        let ids: Vec<String> = (0..12).map(|i| format!("com.example.p{i}")).collect();
        let mut handles = Vec::new();
        for (i, id) in ids.iter().cloned().enumerate() {
            let root = root.clone();
            handles.push(std::thread::spawn(move || {
                for round in 0..4 {
                    persist_plugin_enabled(&root, &id, (i + round) % 2 == 0).unwrap();
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let raw: Value =
            serde_json::from_str(&fs::read_to_string(root.join("grants.json")).unwrap()).unwrap();
        for id in &ids {
            assert!(raw.get(id).is_some(), "lost concurrent entry: {id}");
            assert!(raw[id]["enabled"].is_boolean());
        }
        assert!(!root.join(".grants.json.lock").exists());
        let leftovers: Vec<String> = fs::read_dir(&root)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".grants.json.tmp"))
            .collect();
        assert!(leftovers.is_empty(), "temp files left: {leftovers:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(root.join("grants.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "grants.json mode {mode:o}");
        }
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn persist_plugin_enabled_waits_for_grants_lock_file() {
        let root = temp_plugin_root("persist-lock-retry");
        let lock_path = root.join(".grants.json.lock");
        fs::write(&lock_path, b"held").unwrap();
        let release = lock_path.clone();
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(120));
            let _ = fs::remove_file(release);
        });
        let started = Instant::now();
        persist_plugin_enabled(&root, "com.example.lock", false).unwrap();
        let elapsed = started.elapsed();
        handle.join().unwrap();
        assert!(
            elapsed >= Duration::from_millis(80),
            "did not wait for lock file: {elapsed:?}"
        );
        assert!(!lock_path.exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn concurrent_reload_does_not_resurrect_disabled_plugin() {
        let root = temp_plugin_root("reload-race");
        let id = "com.example.alpha";
        write_rules_plugin(&root, "alpha", id, r#"[]"#);
        fs::write(
            root.join("grants.json"),
            format!(r#"{{"{id}":["request.metadata.read"]}}"#),
        )
        .unwrap();
        let manager = Arc::new(PluginManager::new());
        manager.load_dir(&root).unwrap();
        for _ in 0..10 {
            manager.enable(id).unwrap();
            let reloader = manager.clone();
            let handle = std::thread::spawn(move || {
                let _ = reloader.reload();
            });
            std::thread::yield_now();
            manager.disable(id).unwrap();
            handle.join().unwrap();
            assert_eq!(manager.is_enabled(id), Some(false));
        }
        fs::remove_dir_all(&root).unwrap();
    }

}
