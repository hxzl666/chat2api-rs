//! Multi-account pool backed by SQLite.
//!
//! Stores ChatGPT accounts (access token and/or cookie) with grouping,
//! enable/disable, health status, image quota, and least-recently-used
//! rotation with failure cooldown/backoff.
//!
//! Secrets (`access_token`, `cookie`) never appear in `Debug` output, in
//! [`AccountView`] (the masked view returned by `list`), or in error
//! messages. The full [`Account`] (with secrets) is only returned by
//! [`AccountPool::get`] and [`AccountPool::pick`], i.e. to the backend code
//! that actually needs the credential.
//!
//! All timestamps are Unix seconds (`i64`).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

/// Cooldown after a rate-limit failure: `BASE * 2^(fail_count-1)`, capped.
pub const RATE_LIMIT_COOLDOWN_BASE_SECS: i64 = 60;
pub const RATE_LIMIT_COOLDOWN_MAX_SECS: i64 = 3600;
/// Cooldown after a generic failure: `BASE * 2^(fail_count-1)`, capped.
pub const OTHER_COOLDOWN_BASE_SECS: i64 = 15;
pub const OTHER_COOLDOWN_MAX_SECS: i64 = 900;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS accounts (
    id             TEXT PRIMARY KEY,
    label          TEXT NOT NULL DEFAULT '',
    group_name     TEXT NOT NULL DEFAULT '',
    access_token   TEXT,
    cookie         TEXT,
    enabled        INTEGER NOT NULL DEFAULT 1,
    status         TEXT NOT NULL DEFAULT 'active',
    quota_image    INTEGER,
    quota_reset_at INTEGER,
    cooldown_until INTEGER,
    last_used_at   INTEGER,
    created_at     INTEGER NOT NULL,
    fail_count     INTEGER NOT NULL DEFAULT 0,
    -- Internal monotonic use counter: orders rotation deterministically
    -- even for picks within the same second (last_used_at is 1s grain).
    pick_seq       INTEGER NOT NULL DEFAULT 0,
    proxy          TEXT,
    refresh_token  TEXT,
    id_token       TEXT,
    ext_account_id TEXT,
    email          TEXT,
    plan_type      TEXT NOT NULL DEFAULT '',
    source_type    TEXT NOT NULL DEFAULT 'web',
    credential_kind TEXT NOT NULL DEFAULT 'web',
    quota_text     INTEGER,
    quota_text_reset_at INTEGER,
    quota_synced_at INTEGER,
    token_expires_at INTEGER,
    refresh_invalid_at INTEGER,
    last_refresh_at INTEGER,
    token_version  INTEGER NOT NULL DEFAULT 0,
    refresh_lease_until INTEGER,
    refresh_owner  TEXT,
    extra_json     TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_access_token
    ON accounts(access_token)
    WHERE access_token IS NOT NULL AND access_token <> '';
CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_cookie
    ON accounts(cookie)
    WHERE cookie IS NOT NULL AND cookie <> '';
CREATE INDEX IF NOT EXISTS idx_accounts_pick
    ON accounts(group_name, enabled, pick_seq);
CREATE TABLE IF NOT EXISTS groups (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    note       TEXT,
    proxy      TEXT,
    enabled    INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL
);
";

/// Columns added after the first schema version (additive only).
const ADDED_COLUMNS: &[&str] = &[
    "cooldown_until INTEGER",
    "pick_seq INTEGER NOT NULL DEFAULT 0",
    "proxy TEXT",
    "refresh_token TEXT",
    "id_token TEXT",
    "ext_account_id TEXT",
    "email TEXT",
    "plan_type TEXT NOT NULL DEFAULT ''",
    "source_type TEXT NOT NULL DEFAULT 'web'",
    "credential_kind TEXT NOT NULL DEFAULT 'web'",
    "quota_text INTEGER",
    "quota_text_reset_at INTEGER",
    "quota_synced_at INTEGER",
    "token_expires_at INTEGER",
    "refresh_invalid_at INTEGER",
    "last_refresh_at INTEGER",
    "token_version INTEGER NOT NULL DEFAULT 0",
    "refresh_lease_until INTEGER",
    "refresh_owner TEXT",
    "extra_json TEXT",
];

const COLUMNS: &str = "id, label, group_name, access_token, cookie, enabled, status, \
                       quota_image, quota_reset_at, cooldown_until, last_used_at, \
                       created_at, fail_count, proxy, refresh_token, id_token, \
                       ext_account_id, email, plan_type, source_type, credential_kind, \
                       quota_text, quota_text_reset_at, quota_synced_at, \
                       token_expires_at, refresh_invalid_at, last_refresh_at, \
                       token_version, refresh_lease_until, refresh_owner, extra_json";

/// Normalize a plan/subscription name to one of
/// `free|plus|pro|prolite|team|enterprise`; unknown values become `""`.
/// Case, `-`, `_` and spaces are ignored; `business` maps to `team`.
pub fn normalize_plan(raw: &str) -> String {
    let key: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !matches!(c, '-' | '_' | ' '))
        .collect();
    match key.as_str() {
        "free" => "free",
        "plus" => "plus",
        "pro" => "pro",
        "prolite" => "prolite",
        "team" | "business" => "team",
        "enterprise" => "enterprise",
        _ => "",
    }
    .to_string()
}

/// Normalize an import/source marker to `codex` or `web`.
/// `codex|cpa|cpa_json|remote_cpa|sub2api|oauth` (case-insensitive) are
/// Codex OAuth sources; everything else is `web`.
pub fn normalize_source(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "codex" | "cpa" | "cpa_json" | "remote_cpa" | "sub2api" | "oauth" => "codex",
        _ => "web",
    }
    .to_string()
}

/// Resolve `credential_kind` (`web` | `codex_oauth`). An explicit value
/// wins; otherwise a refresh token or a Codex source implies `codex_oauth`.
fn normalize_kind(raw: Option<&str>, has_refresh: bool, source_type: &str) -> String {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("codex_oauth" | "codex" | "oauth") => "codex_oauth".to_string(),
        Some("web" | "web_cookie" | "web_token") => "web".to_string(),
        _ if has_refresh || source_type == "codex" => "codex_oauth".to_string(),
        _ => "web".to_string(),
    }
}

/// Health status of an account. `enabled` is a separate operator switch;
/// a disabled account is never picked regardless of status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountStatus {
    /// Usable.
    Active,
    /// Temporarily sidelined after a failure; usable again once
    /// `cooldown_until` has passed.
    Cooling,
    /// Credential rejected (401/403-style). Never picked until the operator
    /// re-enables the account (see [`AccountPool::update`]) or credentials
    /// are replaced (see [`AccountPool::update_credentials`]).
    AuthFailed,
}

impl AccountStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            AccountStatus::Active => "active",
            AccountStatus::Cooling => "cooling",
            AccountStatus::AuthFailed => "auth_failed",
        }
    }

    fn from_db(s: &str) -> AccountStatus {
        match s {
            "cooling" => AccountStatus::Cooling,
            "auth_failed" => AccountStatus::AuthFailed,
            _ => AccountStatus::Active,
        }
    }
}

/// Why a request using an account failed; drives cooldown policy in
/// [`AccountPool::mark_failure`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    /// Credential invalid/expired: account is parked as
    /// [`AccountStatus::AuthFailed`] with no automatic retry.
    Auth,
    /// Upstream rate limit: exponential cooldown from
    /// [`RATE_LIMIT_COOLDOWN_BASE_SECS`].
    RateLimit,
    /// Anything else: shorter exponential cooldown from
    /// [`OTHER_COOLDOWN_BASE_SECS`].
    Other,
}

/// A full account record, including secrets. `Debug` is redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct Account {
    pub id: String,
    pub label: String,
    /// `""` means ungrouped.
    pub group_name: String,
    pub access_token: Option<String>,
    pub cookie: Option<String>,
    pub enabled: bool,
    pub status: AccountStatus,
    /// Remaining image quota; `None` = unknown / not tracked.
    pub quota_image: Option<i64>,
    /// When `quota_image` resets (Unix seconds), if known.
    pub quota_reset_at: Option<i64>,
    /// Pickable again at/after this time (Unix seconds) while cooling.
    pub cooldown_until: Option<i64>,
    pub last_used_at: Option<i64>,
    pub created_at: i64,
    pub fail_count: i64,
    /// Per-account egress proxy URL (http/https/socks5/socks5h), if set.
    pub proxy: Option<String>,
    /// OAuth refresh token (secret; redacted in `Debug`).
    pub refresh_token: Option<String>,
    /// OAuth id token (secret; redacted in `Debug`).
    pub id_token: Option<String>,
    /// Upstream account id (CPA/Sub2API `account_id`), if known.
    pub ext_account_id: Option<String>,
    pub email: Option<String>,
    /// Normalized plan: `free|plus|pro|prolite|team|enterprise|""` (unknown).
    pub plan_type: String,
    /// Normalized source: `web|codex`.
    pub source_type: String,
    /// `web|codex_oauth`.
    pub credential_kind: String,
    /// Remaining text quota; `None` = unknown / not tracked.
    pub quota_text: Option<i64>,
    pub quota_text_reset_at: Option<i64>,
    /// Last quota sync time (Unix seconds).
    pub quota_synced_at: Option<i64>,
    /// Access-token expiry (Unix seconds), from JWT `exp` or import data.
    pub token_expires_at: Option<i64>,
    /// Set when the refresh token was confirmed invalid (terminal).
    pub refresh_invalid_at: Option<i64>,
    pub last_refresh_at: Option<i64>,
    /// Credential generation; bumped on every successful token refresh.
    pub token_version: i64,
    pub refresh_lease_until: Option<i64>,
    pub refresh_owner: Option<String>,
    /// Non-credential import metadata as JSON text (e.g. Sub2API
    /// `group_ids`/`proxy_id` that have no local counterpart).
    pub extra_json: Option<String>,
}

impl fmt::Debug for Account {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Account")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("group_name", &self.group_name)
            .field("access_token", &self.access_token.as_ref().map(|_| "<redacted>"))
            .field("cookie", &self.cookie.as_ref().map(|_| "<redacted>"))
            .field("enabled", &self.enabled)
            .field("status", &self.status)
            .field("quota_image", &self.quota_image)
            .field("quota_reset_at", &self.quota_reset_at)
            .field("cooldown_until", &self.cooldown_until)
            .field("last_used_at", &self.last_used_at)
            .field("created_at", &self.created_at)
            .field("fail_count", &self.fail_count)
            .field("proxy", &self.proxy.as_ref().map(|_| "***"))
            .field("refresh_token", &self.refresh_token.as_ref().map(|_| "<redacted>"))
            .field("id_token", &self.id_token.as_ref().map(|_| "<redacted>"))
            .field("ext_account_id", &self.ext_account_id)
            .field("email", &self.email)
            .field("plan_type", &self.plan_type)
            .field("source_type", &self.source_type)
            .field("credential_kind", &self.credential_kind)
            .field("quota_text", &self.quota_text)
            .field("quota_text_reset_at", &self.quota_text_reset_at)
            .field("quota_synced_at", &self.quota_synced_at)
            .field("token_expires_at", &self.token_expires_at)
            .field("refresh_invalid_at", &self.refresh_invalid_at)
            .field("last_refresh_at", &self.last_refresh_at)
            .field("token_version", &self.token_version)
            .field("refresh_lease_until", &self.refresh_lease_until)
            .field("refresh_owner", &self.refresh_owner)
            .field("extra_json", &self.extra_json.as_ref().map(|_| "***"))
            .finish()
    }
}

impl Account {
    /// Masked view safe for API responses and logs.
    pub fn view(&self) -> AccountView {
        AccountView {
            id: self.id.clone(),
            label: self.label.clone(),
            group_name: self.group_name.clone(),
            has_access_token: self.access_token.as_deref().is_some_and(|t| !t.is_empty()),
            has_cookie: self.cookie.as_deref().is_some_and(|c| !c.is_empty()),
            token_hint: self.access_token.as_deref().map(mask_hint),
            enabled: self.enabled,
            status: self.status,
            quota_image: self.quota_image,
            quota_reset_at: self.quota_reset_at,
            cooldown_until: self.cooldown_until,
            last_used_at: self.last_used_at,
            created_at: self.created_at,
            fail_count: self.fail_count,
            has_proxy: self.proxy.as_deref().is_some_and(|p| !p.is_empty()),
            email: self.email.clone(),
            plan_type: self.plan_type.clone(),
            source_type: self.source_type.clone(),
            credential_kind: self.credential_kind.clone(),
            has_refresh_token: self.refresh_token.as_deref().is_some_and(|t| !t.is_empty()),
            has_id_token: self.id_token.as_deref().is_some_and(|t| !t.is_empty()),
            ext_account_id: self.ext_account_id.clone(),
            quota_text: self.quota_text,
            quota_text_reset_at: self.quota_text_reset_at,
            quota_synced_at: self.quota_synced_at,
            token_expires_at: self.token_expires_at,
            refresh_invalid_at: self.refresh_invalid_at,
            last_refresh_at: self.last_refresh_at,
        }
    }
}

/// Masked account view: no secrets, only presence flags and a short hint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountView {
    pub id: String,
    pub label: String,
    pub group_name: String,
    pub has_access_token: bool,
    pub has_cookie: bool,
    /// e.g. `eyJh…wxyz`; `None` when the account has no access token.
    pub token_hint: Option<String>,
    pub enabled: bool,
    pub status: AccountStatus,
    pub quota_image: Option<i64>,
    pub quota_reset_at: Option<i64>,
    pub cooldown_until: Option<i64>,
    pub last_used_at: Option<i64>,
    pub created_at: i64,
    pub fail_count: i64,
    pub has_proxy: bool,
    pub email: Option<String>,
    /// Normalized plan (`""` = unknown).
    pub plan_type: String,
    /// `web|codex`.
    pub source_type: String,
    /// `web|codex_oauth`.
    pub credential_kind: String,
    pub has_refresh_token: bool,
    pub has_id_token: bool,
    pub ext_account_id: Option<String>,
    pub quota_text: Option<i64>,
    pub quota_text_reset_at: Option<i64>,
    pub quota_synced_at: Option<i64>,
    pub token_expires_at: Option<i64>,
    pub refresh_invalid_at: Option<i64>,
    pub last_refresh_at: Option<i64>,
}

fn mask_hint(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() > 12 {
        let head: String = chars[..4].iter().collect();
        let tail: String = chars[chars.len() - 4..].iter().collect();
        format!("{head}…{tail}")
    } else {
        "***".to_string()
    }
}

/// Input for [`AccountPool::add`]. At least one of `access_token` /
/// `cookie` / `refresh_token` must be non-empty.
#[derive(Clone, Default)]
pub struct NewAccount {
    pub label: String,
    pub group_name: String,
    pub access_token: Option<String>,
    pub cookie: Option<String>,
    pub proxy: Option<String>,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
    pub ext_account_id: Option<String>,
    pub email: Option<String>,
    /// Raw plan name; normalized on insert (unknown becomes `""`).
    pub plan_type: Option<String>,
    /// Raw source marker; normalized to `web|codex` on insert.
    pub source_type: Option<String>,
    /// `web|codex_oauth`; derived from refresh token / source when absent.
    pub credential_kind: Option<String>,
    /// JSON text with non-credential import metadata.
    pub extra_json: Option<String>,
}

impl fmt::Debug for NewAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewAccount")
            .field("label", &self.label)
            .field("group_name", &self.group_name)
            .field("access_token", &self.access_token.as_ref().map(|_| "<redacted>"))
            .field("cookie", &self.cookie.as_ref().map(|_| "<redacted>"))
            .field("proxy", &self.proxy.as_ref().map(|_| "***"))
            .field("refresh_token", &self.refresh_token.as_ref().map(|_| "<redacted>"))
            .field("id_token", &self.id_token.as_ref().map(|_| "<redacted>"))
            .field("ext_account_id", &self.ext_account_id)
            .field("email", &self.email)
            .field("plan_type", &self.plan_type)
            .field("source_type", &self.source_type)
            .field("credential_kind", &self.credential_kind)
            .field("extra_json", &self.extra_json.as_ref().map(|_| "***"))
            .finish()
    }
}

impl NewAccount {
    pub fn from_token(access_token: impl Into<String>) -> Self {
        NewAccount {
            access_token: Some(access_token.into()),
            ..Default::default()
        }
    }

    pub fn from_cookie(cookie: impl Into<String>) -> Self {
        NewAccount {
            cookie: Some(cookie.into()),
            ..Default::default()
        }
    }
}

/// Patch for [`AccountPool::update`]; `None` fields are left unchanged.
/// `group_name: Some("")` moves the account back to ungrouped.
#[derive(Debug, Clone, Default)]
pub struct AccountUpdate {
    pub label: Option<String>,
    pub group_name: Option<String>,
    pub enabled: Option<bool>,
    /// Some("") clears the proxy.
    pub proxy: Option<String>,
    /// Raw plan name, normalized on write; `Some("")` clears to unknown.
    pub plan_type: Option<String>,
    /// Raw source marker, normalized to `web|codex` on write.
    pub source_type: Option<String>,
    /// `Some("")` clears the email.
    pub email: Option<String>,
}

/// Result of [`AccountPool::import`].
#[derive(Debug, Clone, Default)]
pub struct ImportOutcome {
    pub added: Vec<AccountView>,
    /// Inputs skipped because an account with the same token/cookie exists.
    pub skipped_duplicates: usize,
}

/// Filter for [`AccountPool::list_filtered`]. `None` fields match anything.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AccountFilter {
    /// Exact group name; `Some("")` (or `"__ungrouped__"`) = ungrouped only.
    pub group: Option<String>,
    /// Raw plan name, normalized before comparison.
    pub plan_type: Option<String>,
    /// Raw source marker, normalized before comparison.
    pub source_type: Option<String>,
    /// `active|cooling|auth_failed` (aliases `normal|limited|abnormal`
    /// accepted), or `disabled` for `enabled == false`.
    pub status: Option<String>,
    pub enabled: Option<bool>,
    /// Case-insensitive substring over id/label/group/email/ext id/
    /// plan/source/kind/status. Never matches secret material.
    pub keyword: Option<String>,
}

/// Selection for [`AccountPool::selection_preview`] (pure read).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Selection {
    /// `explicit|filter|all` (anything else behaves as `explicit`).
    pub mode: String,
    /// Account ids for `explicit` mode.
    pub ids: Vec<String>,
    /// Ids to drop from the matching set (`filter`/`all` modes).
    pub excluded_ids: Vec<String>,
    pub filter: AccountFilter,
    /// `text|image`; `image` also drops accounts with known-zero image
    /// quota whose reset is still in the future.
    pub capability: Option<String>,
}

/// Result of [`AccountPool::selection_preview`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionPreview {
    /// Size of the candidate set before exclusion/eligibility drops
    /// (for `explicit`, the number of ids that exist).
    pub matching: usize,
    /// Eligible accounts, in candidate order.
    pub selected: Vec<AccountView>,
    /// Effective exclusions (only ids inside the matching set).
    pub excluded: Vec<String>,
    /// `explicit` ids that do not exist.
    pub not_found: Vec<String>,
    /// Per-account reason a candidate was not selected:
    /// `disabled|auth_failed|cooling|quota_image_zero|excluded`.
    pub reasons: HashMap<String, String>,
}

/// An account group (see [`AccountPool::create_group`] and friends).
/// Accounts reference a group by `name` (`accounts.group_name`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    pub id: String,
    pub name: String,
    pub note: Option<String>,
    pub proxy: Option<String>,
    pub enabled: bool,
    pub created_at: i64,
    /// Accounts currently in this group.
    pub accounts: usize,
}

/// Result of [`AccountPool::export_accounts`]. `body` for `json`/`zip`/
/// `txt` formats contains live credentials — treat as secret.
#[derive(Clone, PartialEq, Eq)]
pub struct ExportData {
    pub content_type: String,
    pub filename: String,
    pub body: Vec<u8>,
}

impl fmt::Debug for ExportData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportData")
            .field("content_type", &self.content_type)
            .field("filename", &self.filename)
            .field("body", &format_args!("<{} bytes>", self.body.len()))
            .finish()
    }
}

/// SQLite-backed account pool. Cheap to share behind an `Arc`; all methods
/// take `&self` and serialize on an internal mutex.
pub struct AccountPool {
    conn: Mutex<Connection>,
}

impl fmt::Debug for AccountPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountPool").finish_non_exhaustive()
    }
}

impl AccountPool {
    /// Open (creating if needed) the pool database at `path`. Parent
    /// directories are created. On Unix the file is chmodded `0600` since
    /// it holds credentials.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("create account db dir {}", parent.display()))?;
            }
        }
        let conn = Connection::open(path)
            .with_context(|| format!("open account db {}", path.display()))?;
        let pool = Self::init(conn)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(pool)
    }

    /// In-memory pool (tests, ephemeral runs).
    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory().context("open in-memory account db")?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;\n\
             PRAGMA busy_timeout = 5000;\n\
             PRAGMA foreign_keys = ON;",
        )
        .context("configure account db")?;
        conn.execute_batch(SCHEMA).context("create accounts schema")?;
        // Columns added after the first schema version; ignore "duplicate
        // column" errors on databases that already have them.
        for column in ADDED_COLUMNS {
            let _ = conn.execute_batch(&format!("ALTER TABLE accounts ADD COLUMN {column}"));
        }
        // Indexes over added columns can only be created once the columns
        // exist on pre-existing databases.
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_accounts_ext \
                 ON accounts(ext_account_id, credential_kind) \
                 WHERE ext_account_id IS NOT NULL AND ext_account_id <> '';\n\
             CREATE INDEX IF NOT EXISTS idx_accounts_refresh_token \
                 ON accounts(refresh_token) \
                 WHERE refresh_token IS NOT NULL AND refresh_token <> '';",
        )
        .context("create account indexes")?;
        // Backfill group rows for group names that predate the groups table.
        let now = now_secs();
        let names: Vec<String> = {
            let mut stmt = conn
                .prepare(
                    "SELECT DISTINCT group_name FROM accounts WHERE group_name <> ''",
                )
                .context("list existing group names")?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .context("list existing group names")?;
            let mut names = Vec::new();
            for row in rows {
                names.push(row.context("read group name")?);
            }
            names
        };
        for name in &names {
            ensure_group_conn(&conn, name, now)?;
        }
        Ok(AccountPool {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Add one account. Idempotent: if an account with the same access
    /// token (or same cookie, when no token) already exists, the existing
    /// account's view is returned unchanged.
    pub fn add(&self, input: NewAccount) -> Result<AccountView> {
        let conn = self.lock();
        let (view, _inserted) = insert_account(&conn, &input, now_secs())?;
        Ok(view)
    }

    /// Import accounts from a free-form string. Accepted shapes:
    ///
    /// - a bare access token;
    /// - a cookie string (`name=value; name2=value2`, or a single
    ///   `name=value` pair);
    /// - a session JSON object (`{"accessToken": …, "user": {"email": …}}`,
    ///   also `access_token` / `token` / `cookie` / `label` / `group` keys);
    /// - a JSON array of session objects and/or bare token strings;
    /// - a browser cookie-export JSON array (`[{"name": …, "value": …}]`),
    ///   joined into one cookie string;
    /// - a CPA/Codex auth object (`{"type":"codex","access_token":…,
    ///   "refresh_token":…,"id_token":…,"account_id":…,"email":…}`),
    ///   including refresh-token-only objects;
    /// - a Sub2API export (`{"accounts":[{"credentials":{…},
    ///   "group_ids":[…],"proxy_id":…}]}`); credentials may also nest
    ///   under `credential` / `tokens` / `auth`, and the account list
    ///   under an `accounts` / `items` / `results` / `data` envelope;
    /// - several of the above, one per line (JSON must be single-line or
    ///   the whole input).
    ///
    /// `label` / `group_name`, when given, override values found in the
    /// input. Duplicates (same ext account id + credential kind, else
    /// same access/refresh token or cookie) are skipped and counted,
    /// not treated as errors.
    pub fn import(
        &self,
        raw: &str,
        label: Option<&str>,
        group_name: Option<&str>,
    ) -> Result<ImportOutcome> {
        let mut inputs = parse_import(raw)?;
        if inputs.is_empty() {
            bail!("no account found in import input");
        }
        for input in &mut inputs {
            if let Some(label) = label {
                input.label = label.to_string();
            }
            if let Some(group) = group_name {
                input.group_name = group.to_string();
            }
        }
        let conn = self.lock();
        let now = now_secs();
        let mut outcome = ImportOutcome::default();
        for input in &inputs {
            let (view, inserted) = insert_account(&conn, input, now)?;
            if inserted {
                outcome.added.push(view);
            } else {
                outcome.skipped_duplicates += 1;
            }
        }
        Ok(outcome)
    }

    /// Masked views of all accounts, oldest first. `group_name: None` lists
    /// every group; `Some("")` lists only ungrouped accounts.
    pub fn list(&self, group_name: Option<&str>) -> Result<Vec<AccountView>> {
        let conn = self.lock();
        let sql = match group_name {
            Some(_) => format!(
                "SELECT {COLUMNS} FROM accounts WHERE group_name = ?1 \
                 ORDER BY created_at ASC, id ASC"
            ),
            None => format!("SELECT {COLUMNS} FROM accounts ORDER BY created_at ASC, id ASC"),
        };
        let mut stmt = conn.prepare(&sql).context("prepare account list")?;
        let rows = match group_name {
            Some(group) => stmt.query_map(params![group], row_to_account),
            None => stmt.query_map([], row_to_account),
        }
        .context("list accounts")?;
        let mut views = Vec::new();
        for row in rows {
            views.push(row.context("read account row")?.view());
        }
        Ok(views)
    }

    /// Full account including secrets, for backend use.
    pub fn get(&self, id: &str) -> Result<Option<Account>> {
        let conn = self.lock();
        get_by_id(&conn, id)
    }

    /// Masked view of one account.
    pub fn get_view(&self, id: &str) -> Result<Option<AccountView>> {
        Ok(self.get(id)?.map(|a| a.view()))
    }

    /// Patch label / group / enabled. Returns the updated view, or `None`
    /// if no such account. Setting `enabled: Some(true)` on an
    /// [`AccountStatus::AuthFailed`] account also resets it to
    /// [`AccountStatus::Active`] with `fail_count = 0` (operator override
    /// after fixing the credential).
    pub fn update(&self, id: &str, patch: AccountUpdate) -> Result<Option<AccountView>> {
        let conn = self.lock();
        let Some(current) = get_by_id(&conn, id)? else {
            return Ok(None);
        };
        let label = patch.label.unwrap_or_else(|| current.label.clone());
        let group_name = patch.group_name.unwrap_or_else(|| current.group_name.clone());
        let enabled = patch.enabled.unwrap_or(current.enabled);
        let proxy = match patch.proxy { Some(v) => non_empty(&v), None => current.proxy.clone() };
        let plan_type = match &patch.plan_type {
            Some(v) => normalize_plan(v),
            None => current.plan_type.clone(),
        };
        let source_type = match &patch.source_type {
            Some(v) => normalize_source(v),
            None => current.source_type.clone(),
        };
        let email = match &patch.email {
            Some(v) => non_empty(v),
            None => current.email.clone(),
        };
        let revive = patch.enabled == Some(true) && current.status == AccountStatus::AuthFailed;
        let (status, fail_count, cooldown_until) = if revive {
            (AccountStatus::Active, 0, None)
        } else {
            (current.status, current.fail_count, current.cooldown_until)
        };
        if !group_name.trim().is_empty() {
            ensure_group_conn(&conn, group_name.trim(), now_secs())?;
        }
        conn.execute(
            "UPDATE accounts SET label = ?1, group_name = ?2, enabled = ?3, \
             status = ?4, fail_count = ?5, cooldown_until = ?6, proxy = ?7, \
             plan_type = ?8, source_type = ?9, email = ?10 WHERE id = ?11",
            params![
                label,
                group_name.trim(),
                enabled as i64,
                status.as_str(),
                fail_count,
                cooldown_until,
                proxy,
                plan_type,
                source_type,
                email,
                id
            ],
        )
        .context("update account")?;
        Ok(get_by_id(&conn, id)?.map(|a| a.view()))
    }

    /// Replace credentials (e.g. after a session refresh). `None` fields are
    /// left unchanged; passing `Some("")` clears that credential. Replacing
    /// a credential on an [`AccountStatus::AuthFailed`] account revives it
    /// to [`AccountStatus::Active`] with `fail_count = 0`. Fails if the new
    /// token/cookie already belongs to another account.
    pub fn update_credentials(
        &self,
        id: &str,
        access_token: Option<&str>,
        cookie: Option<&str>,
    ) -> Result<Option<AccountView>> {
        let conn = self.lock();
        let Some(current) = get_by_id(&conn, id)? else {
            return Ok(None);
        };
        let new_token = match access_token {
            Some(t) => non_empty(t),
            None => current.access_token.clone(),
        };
        let new_cookie = match cookie {
            Some(c) => non_empty(c),
            None => current.cookie.clone(),
        };
        if new_token.is_none()
            && new_cookie.is_none()
            && current.refresh_token.as_deref().is_none_or(|t| t.is_empty())
        {
            bail!("account must keep at least one of access_token / cookie / refresh_token");
        }
        let revive = current.status == AccountStatus::AuthFailed
            && (access_token.is_some() || cookie.is_some());
        let (status, fail_count, cooldown_until) = if revive {
            (AccountStatus::Active, 0, None)
        } else {
            (current.status, current.fail_count, current.cooldown_until)
        };
        let token_expires_at = if access_token.is_some() {
            new_token.as_deref().and_then(jwt_exp)
        } else {
            current.token_expires_at
        };
        conn.execute(
            "UPDATE accounts SET access_token = ?1, cookie = ?2, status = ?3, \
             fail_count = ?4, cooldown_until = ?5, token_expires_at = ?6 WHERE id = ?7",
            params![
                new_token,
                new_cookie,
                status.as_str(),
                fail_count,
                cooldown_until,
                token_expires_at,
                id
            ],
        )
        .map_err(|e| anyhow!("update account credentials: {e}"))?;
        Ok(get_by_id(&conn, id)?.map(|a| a.view()))
    }

    /// Delete an account. Returns `false` if it did not exist.
    pub fn delete(&self, id: &str) -> Result<bool> {
        let conn = self.lock();
        let n = conn
            .execute("DELETE FROM accounts WHERE id = ?1", params![id])
            .context("delete account")?;
        Ok(n > 0)
    }

    /// Pick the next account to use, least-recently-used first (never-used
    /// accounts first), and stamp its `last_used_at` so consecutive picks
    /// rotate. Skips disabled accounts, [`AccountStatus::AuthFailed`]
    /// accounts, accounts still cooling down, and accounts whose image
    /// quota is known to be 0 with a reset time in the future.
    ///
    /// `group_name: None` considers every group; `Some("")` only ungrouped.
    /// Returns the full account (with secrets) for the backend to use.
    pub fn pick(&self, group_name: Option<&str>) -> Result<Option<Account>> {
        self.pick_at(group_name, now_secs())
    }

    /// Like [`AccountPool::pick`], but skips `exclude_ids` (accounts already
    /// tried in this request) so callers can fail over to the next account.
    pub fn pick_excluding(
        &self,
        group_name: Option<&str>,
        exclude_ids: &[String],
    ) -> Result<Option<Account>> {
        self.pick_at_excluding(group_name, now_secs(), exclude_ids)
    }

    fn pick_at(&self, group_name: Option<&str>, now: i64) -> Result<Option<Account>> {
        self.pick_at_excluding(group_name, now, &[])
    }

    fn pick_at_excluding(
        &self,
        group_name: Option<&str>,
        now: i64,
        exclude_ids: &[String],
    ) -> Result<Option<Account>> {
        let conn = self.lock();
        let exclude_json = serde_json::to_string(exclude_ids).unwrap_or_else(|_| "[]".into());
        let sql = format!(
            "SELECT {COLUMNS} FROM accounts \
             WHERE enabled = 1 \
               AND status <> 'auth_failed' \
               AND (cooldown_until IS NULL OR cooldown_until <= ?1) \
               AND NOT (quota_image IS NOT NULL AND quota_image <= 0 \
                        AND quota_reset_at IS NOT NULL AND quota_reset_at > ?1) \
               AND (?2 IS NULL OR group_name = ?2) \
               AND id NOT IN (SELECT value FROM json_each(?3)) \
             ORDER BY pick_seq ASC, created_at ASC, id ASC \
             LIMIT 1"
        );
        let picked = conn
            .query_row(&sql, params![now, group_name, exclude_json], row_to_account)
            .optional()
            .context("pick account")?;
        let Some(mut account) = picked else {
            return Ok(None);
        };
        // Normalize an expired cooldown and stamp usage for rotation.
        conn.execute(
            "UPDATE accounts SET last_used_at = ?1, \
             pick_seq = (SELECT COALESCE(MAX(pick_seq), 0) + 1 FROM accounts), \
             status = CASE WHEN status = 'cooling' THEN 'active' ELSE status END, \
             cooldown_until = CASE WHEN status = 'cooling' THEN NULL \
                                   ELSE cooldown_until END \
             WHERE id = ?2",
            params![now, account.id],
        )
        .context("stamp picked account")?;
        account.last_used_at = Some(now);
        if account.status == AccountStatus::Cooling {
            account.status = AccountStatus::Active;
            account.cooldown_until = None;
        }
        Ok(Some(account))
    }

    /// Record a successful use: back to [`AccountStatus::Active`],
    /// `fail_count = 0`, cooldown cleared, `last_used_at` stamped.
    /// Returns `false` if no such account.
    pub fn mark_success(&self, id: &str) -> Result<bool> {
        let conn = self.lock();
        let n = conn
            .execute(
                "UPDATE accounts SET status = 'active', fail_count = 0, \
                 cooldown_until = NULL, last_used_at = ?1, \
                 pick_seq = (SELECT COALESCE(MAX(pick_seq), 0) + 1 FROM accounts) \
                 WHERE id = ?2",
                params![now_secs(), id],
            )
            .context("mark account success")?;
        Ok(n > 0)
    }

    /// Record a failed use: increments `fail_count` and applies the
    /// cooldown policy for `kind` (see [`FailureKind`]). Returns `false`
    /// if no such account.
    pub fn mark_failure(&self, id: &str, kind: FailureKind) -> Result<bool> {
        self.mark_failure_at(id, kind, now_secs())
    }

    fn mark_failure_at(&self, id: &str, kind: FailureKind, now: i64) -> Result<bool> {
        let conn = self.lock();
        let Some(current) = get_by_id(&conn, id)? else {
            return Ok(false);
        };
        let fail_count = current.fail_count + 1;
        let (status, cooldown_until) = match kind {
            FailureKind::Auth => (AccountStatus::AuthFailed, None),
            FailureKind::RateLimit => (
                AccountStatus::Cooling,
                Some(
                    now + backoff_secs(
                        RATE_LIMIT_COOLDOWN_BASE_SECS,
                        RATE_LIMIT_COOLDOWN_MAX_SECS,
                        fail_count,
                    ),
                ),
            ),
            FailureKind::Other => (
                AccountStatus::Cooling,
                Some(
                    now + backoff_secs(
                        OTHER_COOLDOWN_BASE_SECS,
                        OTHER_COOLDOWN_MAX_SECS,
                        fail_count,
                    ),
                ),
            ),
        };
        conn.execute(
            "UPDATE accounts SET status = ?1, fail_count = ?2, \
             cooldown_until = ?3, last_used_at = ?4, \
             pick_seq = (SELECT COALESCE(MAX(pick_seq), 0) + 1 FROM accounts) \
             WHERE id = ?5",
            params![status.as_str(), fail_count, cooldown_until, now, id],
        )
        .context("mark account failure")?;
        Ok(true)
    }

    /// Update tracked image quota. Both fields are written as given
    /// (`None` = unknown). Returns `false` if no such account.
    pub fn update_quota(
        &self,
        id: &str,
        quota_image: Option<i64>,
        quota_reset_at: Option<i64>,
    ) -> Result<bool> {
        let conn = self.lock();
        let n = conn
            .execute(
                "UPDATE accounts SET quota_image = ?1, quota_reset_at = ?2 WHERE id = ?3",
                params![quota_image, quota_reset_at, id],
            )
            .context("update account quota")?;
        Ok(n > 0)
    }

    /// Distinct group names with account counts, sorted by name. Ungrouped
    /// accounts appear under `""`.
    pub fn groups(&self) -> Result<Vec<(String, usize)>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT group_name, COUNT(*) FROM accounts \
                 GROUP BY group_name ORDER BY group_name ASC",
            )
            .context("prepare account groups")?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
            .context("list account groups")?;
        let mut groups = Vec::new();
        for row in rows {
            let (name, count) = row.context("read account group row")?;
            groups.push((name, count.max(0) as usize));
        }
        Ok(groups)
    }

    /// Masked views matching `filter`, oldest first. Infallible wrapper:
    /// a database error yields an empty list.
    pub fn list_filtered(&self, filter: &AccountFilter) -> Vec<AccountView> {
        self.list_filtered_inner(filter).unwrap_or_default()
    }

    fn list_filtered_inner(&self, filter: &AccountFilter) -> Result<Vec<AccountView>> {
        let conn = self.lock();
        Ok(all_accounts(&conn)?
            .iter()
            .filter(|a| account_matches(a, filter))
            .map(|a| a.view())
            .collect())
    }

    /// Pure-read selection preview: never writes (no pick stamp, no
    /// status normalization). See [`Selection`] for mode semantics.
    /// Infallible wrapper: a database error yields an empty preview.
    pub fn selection_preview(&self, selection: &Selection) -> SelectionPreview {
        self.selection_preview_at(selection, now_secs())
            .unwrap_or_default()
    }

    fn selection_preview_at(
        &self,
        selection: &Selection,
        now: i64,
    ) -> Result<SelectionPreview> {
        let conn = self.lock();
        let all = all_accounts(&conn)?;
        let by_id: HashMap<&str, &Account> =
            all.iter().map(|a| (a.id.as_str(), a)).collect();
        let mode = selection.mode.trim().to_ascii_lowercase();
        let mut preview = SelectionPreview::default();
        let candidates: Vec<&Account> = match mode.as_str() {
            "filter" => all
                .iter()
                .filter(|a| account_matches(a, &selection.filter))
                .collect(),
            "all" => all.iter().collect(),
            // explicit (default): ids in request order, deduped; the
            // filter and exclusion list do not apply.
            _ => {
                let mut seen = HashSet::new();
                let mut found = Vec::new();
                for id in &selection.ids {
                    if !seen.insert(id.as_str()) {
                        continue;
                    }
                    match by_id.get(id.as_str()) {
                        Some(account) => found.push(*account),
                        None => preview.not_found.push(id.clone()),
                    }
                }
                found
            }
        };
        preview.matching = candidates.len();
        // Effective exclusions: only ids inside the matching set.
        let candidate_ids: HashSet<&str> =
            candidates.iter().map(|a| a.id.as_str()).collect();
        let mut excluded_set: HashSet<&str> = HashSet::new();
        if mode == "filter" || mode == "all" {
            for id in &selection.excluded_ids {
                if candidate_ids.contains(id.as_str()) && excluded_set.insert(id.as_str()) {
                    preview.excluded.push(id.clone());
                }
            }
        }
        let want_image = selection
            .capability
            .as_deref()
            .is_some_and(|c| c.trim().eq_ignore_ascii_case("image"));
        for account in candidates {
            let reason = if excluded_set.contains(account.id.as_str()) {
                Some("excluded")
            } else if !account.enabled {
                Some("disabled")
            } else if account.status == AccountStatus::AuthFailed {
                Some("auth_failed")
            } else if account.cooldown_until.is_some_and(|until| until > now) {
                Some("cooling")
            } else if want_image
                && account.quota_image.is_some_and(|q| q <= 0)
                && account.quota_reset_at.is_some_and(|reset| reset > now)
            {
                Some("quota_image_zero")
            } else {
                None
            };
            match reason {
                Some(reason) => {
                    preview
                        .reasons
                        .insert(account.id.clone(), reason.to_string());
                }
                None => preview.selected.push(account.view()),
            }
        }
        Ok(preview)
    }

    /// Export accounts. `ids: None` exports the whole pool; unknown ids
    /// are an error (no partial export). Formats:
    ///
    /// - `json`: full backup incl. refresh/id tokens and cookie; a
    ///   single account is one object, otherwise an array. Re-importable
    ///   via [`AccountPool::import`].
    /// - `txt`: one access token per line (accounts without one skipped).
    /// - `zip`: one CPA-shaped JSON file per account in a stored
    ///   (uncompressed) zip archive.
    /// - `masked`: JSON array of [`AccountView`]s, no secrets.
    pub fn export_accounts(
        &self,
        ids: Option<&[String]>,
        format: &str,
    ) -> Result<ExportData> {
        let format = format.trim().to_ascii_lowercase();
        if !matches!(format.as_str(), "json" | "txt" | "zip" | "masked") {
            bail!("unsupported export format (expected json|txt|zip|masked)");
        }
        let conn = self.lock();
        let all = all_accounts(&conn)?;
        let accounts: Vec<&Account> = match ids {
            None => all.iter().collect(),
            Some(ids) => {
                let by_id: HashMap<&str, &Account> =
                    all.iter().map(|a| (a.id.as_str(), a)).collect();
                let mut seen = HashSet::new();
                let mut picked = Vec::new();
                for id in ids {
                    if !seen.insert(id.as_str()) {
                        continue;
                    }
                    match by_id.get(id.as_str()) {
                        Some(account) => picked.push(*account),
                        None => bail!("account not found: {id}"),
                    }
                }
                picked
            }
        };
        let stamp = file_stamp(now_secs());
        let (content_type, filename, body) = match format.as_str() {
            "txt" => {
                let mut text = String::new();
                for account in &accounts {
                    if let Some(token) =
                        account.access_token.as_deref().filter(|t| !t.is_empty())
                    {
                        text.push_str(token);
                        text.push('\n');
                    }
                }
                (
                    "text/plain; charset=utf-8",
                    format!("codex-access-tokens-{stamp}.txt"),
                    text.into_bytes(),
                )
            }
            "zip" => {
                let mut used_names: HashMap<String, usize> = HashMap::new();
                let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
                for (index, account) in accounts.iter().enumerate() {
                    let base = account
                        .email
                        .as_deref()
                        .filter(|e| !e.is_empty())
                        .map(str::to_string)
                        .or_else(|| account.ext_account_id.clone())
                        .unwrap_or_else(|| format!("account-{:03}", index + 1));
                    let stem = sanitize_file_stem(&base);
                    let count = used_names.entry(stem.clone()).or_insert(0);
                    *count += 1;
                    let name = if *count == 1 {
                        format!("{stem}.json")
                    } else {
                        format!("{stem}-{count}.json")
                    };
                    let mut item = Map::new();
                    item.insert("type".into(), json!("codex"));
                    insert_opt_str(&mut item, "email", account.email.as_deref());
                    insert_opt_str(
                        &mut item,
                        "account_id",
                        account.ext_account_id.as_deref(),
                    );
                    insert_opt_str(
                        &mut item,
                        "access_token",
                        account.access_token.as_deref(),
                    );
                    insert_opt_str(
                        &mut item,
                        "refresh_token",
                        account.refresh_token.as_deref(),
                    );
                    insert_opt_str(&mut item, "id_token", account.id_token.as_deref());
                    if let Some(exp) = account.token_expires_at {
                        item.insert("expired".into(), json!(iso8601_utc(exp)));
                    }
                    if let Some(at) = account.last_refresh_at {
                        item.insert("last_refresh".into(), json!(iso8601_utc(at)));
                    }
                    entries.push((
                        name,
                        serde_json::to_vec_pretty(&Value::Object(item))
                            .context("serialize CPA export item")?,
                    ));
                }
                (
                    "application/zip",
                    format!("codex-accounts-{stamp}.zip"),
                    build_stored_zip(&entries, now_secs()),
                )
            }
            "masked" => {
                let views: Vec<AccountView> =
                    accounts.iter().map(|a| a.view()).collect();
                (
                    "application/json",
                    format!("masked-accounts-{stamp}.json"),
                    serde_json::to_vec_pretty(&views).context("serialize masked export")?,
                )
            }
            _ => {
                // json (full backup)
                let items: Vec<Value> =
                    accounts.iter().map(|a| export_item_json(a)).collect();
                let value = if items.len() == 1 {
                    items.into_iter().next().unwrap()
                } else {
                    Value::Array(items)
                };
                (
                    "application/json",
                    format!("codex-accounts-{stamp}.json"),
                    serde_json::to_vec_pretty(&value).context("serialize export")?,
                )
            }
        };
        Ok(ExportData {
            content_type: content_type.to_string(),
            filename,
            body,
        })
    }
    /// Create a group. If a group with this name already exists it is
    /// returned unchanged. An empty name yields a placeholder for the
    /// ungrouped bucket (`id == ""`) and creates nothing.
    pub fn create_group(&self, name: &str, note: Option<&str>, proxy: Option<&str>) -> Group {
        let name = name.trim();
        let conn = self.lock();
        if name.is_empty() {
            let accounts = count_in_group(&conn, "");
            return Group {
                id: String::new(),
                name: String::new(),
                note: None,
                proxy: None,
                enabled: true,
                created_at: 0,
                accounts,
            };
        }
        let now = now_secs();
        let _ = conn.execute(
            "INSERT OR IGNORE INTO groups (id, name, note, proxy, enabled, created_at) \
             VALUES (?1, ?2, ?3, ?4, 1, ?5)",
            params![
                uuid::Uuid::new_v4().to_string(),
                name,
                note.and_then(non_empty),
                proxy.and_then(non_empty),
                now
            ],
        );
        group_by_name(&conn, name).unwrap_or(Group {
            id: String::new(),
            name: name.to_string(),
            note: note.and_then(non_empty),
            proxy: proxy.and_then(non_empty),
            enabled: true,
            created_at: now,
            accounts: count_in_group(&conn, name),
        })
    }

    /// All groups with live account counts, sorted by name.
    pub fn list_groups_full(&self) -> Vec<Group> {
        let conn = self.lock();
        let Ok(mut stmt) = conn.prepare(
            "SELECT g.id, g.name, g.note, g.proxy, g.enabled, g.created_at, \
                    (SELECT COUNT(*) FROM accounts a WHERE a.group_name = g.name) \
             FROM groups g ORDER BY g.name ASC",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map([], row_to_group) else {
            return Vec::new();
        };
        rows.filter_map(|row| row.ok()).collect()
    }

    /// Patch a group; `None` fields are unchanged, `Some("")` clears
    /// note/proxy. Renaming rewrites `accounts.group_name` for members.
    /// Returns `None` if the group does not exist, the new name is
    /// empty, or another group already has the new name.
    pub fn update_group(
        &self,
        id: &str,
        name: Option<&str>,
        note: Option<&str>,
        proxy: Option<&str>,
        enabled: Option<bool>,
    ) -> Option<Group> {
        let conn = self.lock();
        let current = group_by_id(&conn, id)?;
        let new_name = match name {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return None;
                }
                trimmed.to_string()
            }
            None => current.name.clone(),
        };
        if new_name != current.name && group_by_name(&conn, &new_name).is_some() {
            return None;
        }
        let new_note = match note {
            Some(v) => non_empty(v),
            None => current.note.clone(),
        };
        let new_proxy = match proxy {
            Some(v) => non_empty(v),
            None => current.proxy.clone(),
        };
        let new_enabled = enabled.unwrap_or(current.enabled);
        conn.execute(
            "UPDATE groups SET name = ?1, note = ?2, proxy = ?3, enabled = ?4 WHERE id = ?5",
            params![new_name, new_note, new_proxy, new_enabled as i64, id],
        )
        .ok()?;
        if new_name != current.name {
            let _ = conn.execute(
                "UPDATE accounts SET group_name = ?1 WHERE group_name = ?2",
                params![new_name, current.name],
            );
        }
        group_by_id(&conn, id)
    }

    /// Delete a group. Member accounts move to `move_to` (a group id or
    /// name) or become ungrouped when `move_to` is `None`. Returns
    /// `false` if the group (or a given `move_to` target) does not exist.
    pub fn delete_group(&self, id: &str, move_to: Option<&str>) -> bool {
        let conn = self.lock();
        let Some(current) = group_by_id(&conn, id) else {
            return false;
        };
        let target_name = match move_to {
            None => String::new(),
            Some(target) => {
                let target = target.trim();
                if target.is_empty() {
                    String::new()
                } else if let Some(group) =
                    group_by_id(&conn, target).or_else(|| group_by_name(&conn, target))
                {
                    if group.id == current.id {
                        return false;
                    }
                    group.name
                } else {
                    return false;
                }
            }
        };
        if conn
            .execute(
                "UPDATE accounts SET group_name = ?1 WHERE group_name = ?2",
                params![target_name, current.name],
            )
            .is_err()
        {
            return false;
        }
        conn.execute("DELETE FROM groups WHERE id = ?1", params![id])
            .map(|n| n > 0)
            .unwrap_or(false)
    }

    /// Update image + text quota from a sync and stamp `quota_synced_at`.
    /// Quota fields are written as given (`None` = unknown). `plan_type`,
    /// when given, is normalized and stored. Returns `false` if no such
    /// account.
    pub fn update_quota_full(
        &self,
        id: &str,
        quota_image: Option<i64>,
        quota_image_reset: Option<i64>,
        quota_text: Option<i64>,
        quota_text_reset: Option<i64>,
        plan_type: Option<&str>,
    ) -> bool {
        let conn = self.lock();
        let Some(current) = get_by_id(&conn, id).ok().flatten() else {
            return false;
        };
        let plan = match plan_type {
            Some(raw) => normalize_plan(raw),
            None => current.plan_type.clone(),
        };
        conn.execute(
            "UPDATE accounts SET quota_image = ?1, quota_reset_at = ?2, \
             quota_text = ?3, quota_text_reset_at = ?4, quota_synced_at = ?5, \
             plan_type = ?6 WHERE id = ?7",
            params![
                quota_image,
                quota_image_reset,
                quota_text,
                quota_text_reset,
                now_secs(),
                plan,
                id
            ],
        )
        .map(|n| n > 0)
        .unwrap_or(false)
    }

    /// Replace or clear (`None` / `Some("")`) the refresh token. Setting
    /// a token clears `refresh_invalid_at` and upgrades a `web` account
    /// to `codex_oauth`. Returns the updated view, or `None` if no such
    /// account.
    pub fn update_refresh_token(
        &self,
        id: &str,
        refresh_token: Option<&str>,
    ) -> Result<Option<AccountView>> {
        let conn = self.lock();
        let Some(current) = get_by_id(&conn, id)? else {
            return Ok(None);
        };
        let new_token = refresh_token.and_then(non_empty);
        let kind = if new_token.is_some() && current.credential_kind == "web" {
            "codex_oauth"
        } else {
            current.credential_kind.as_str()
        };
        let invalid_at = if new_token.is_some() {
            None
        } else {
            current.refresh_invalid_at
        };
        if new_token.is_none()
            && current.access_token.as_deref().is_none_or(|t| t.is_empty())
            && current.cookie.as_deref().is_none_or(|c| c.is_empty())
        {
            bail!("account must keep at least one of access_token / cookie / refresh_token");
        }
        conn.execute(
            "UPDATE accounts SET refresh_token = ?1, credential_kind = ?2, \
             refresh_invalid_at = ?3 WHERE id = ?4",
            params![new_token, kind, invalid_at, id],
        )
        .map_err(|e| anyhow!("update refresh token: {e}"))?;
        Ok(get_by_id(&conn, id)?.map(|a| a.view()))
    }

    /// Try to take the refresh lease for an account. On success returns
    /// the current `token_version` (the CAS token for
    /// [`AccountPool::complete_refresh`]). Returns `None` when another
    /// owner holds an unexpired lease, or the account does not exist.
    /// Re-acquiring as the same owner extends the lease.
    pub fn acquire_refresh_lease(
        &self,
        id: &str,
        owner: &str,
        ttl_secs: i64,
    ) -> Result<Option<i64>> {
        let conn = self.lock();
        let now = now_secs();
        let until = now + ttl_secs.clamp(1, 86_400);
        let n = conn
            .execute(
                "UPDATE accounts SET refresh_owner = ?1, refresh_lease_until = ?2 \
                 WHERE id = ?3 AND (refresh_lease_until IS NULL \
                                    OR refresh_lease_until <= ?4 \
                                    OR refresh_owner = ?1)",
                params![owner, until, id, now],
            )
            .context("acquire refresh lease")?;
        if n == 0 {
            return Ok(None);
        }
        let version = conn
            .query_row(
                "SELECT token_version FROM accounts WHERE id = ?1",
                params![id],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .context("read token version")?;
        Ok(version)
    }

    /// Land a successful token refresh, CAS-guarded by lease owner and
    /// `token_version`. Only token columns change: new access token,
    /// refresh/id tokens when supplied (absent = keep old), expiry,
    /// `token_version + 1`, lease and invalid marker cleared,
    /// `last_refresh_at` stamped. Returns `false` on CAS mismatch
    /// (someone else already refreshed — discard this result).
    pub fn complete_refresh(
        &self,
        id: &str,
        owner: &str,
        version: i64,
        new_access_token: &str,
        new_refresh_token: Option<&str>,
        new_id_token: Option<&str>,
        expires_at: Option<i64>,
    ) -> Result<bool> {
        let access_token = non_empty(new_access_token)
            .ok_or_else(|| anyhow!("refreshed access token is empty"))?;
        let conn = self.lock();
        let expiry = expires_at.or_else(|| jwt_exp(&access_token));
        let n = conn
            .execute(
                "UPDATE accounts SET access_token = ?1, \
                 refresh_token = COALESCE(?2, refresh_token), \
                 id_token = COALESCE(?3, id_token), \
                 token_expires_at = ?4, token_version = token_version + 1, \
                 refresh_lease_until = NULL, refresh_owner = NULL, \
                 refresh_invalid_at = NULL, last_refresh_at = ?5 \
                 WHERE id = ?6 AND refresh_owner = ?7 AND token_version = ?8",
                params![
                    access_token,
                    new_refresh_token.and_then(non_empty),
                    new_id_token.and_then(non_empty),
                    expiry,
                    now_secs(),
                    id,
                    owner,
                    version
                ],
            )
            .map_err(|e| anyhow!("complete token refresh: {e}"))?;
        Ok(n > 0)
    }

    /// Mark the refresh token terminally invalid (e.g. `invalid_grant`),
    /// CAS-guarded by lease owner and `token_version`; clears the lease.
    /// Returns `false` on CAS mismatch or missing account.
    pub fn mark_refresh_invalid(&self, id: &str, owner: &str, version: i64) -> bool {
        let conn = self.lock();
        conn.execute(
            "UPDATE accounts SET refresh_invalid_at = ?1, \
             refresh_lease_until = NULL, refresh_owner = NULL \
             WHERE id = ?2 AND refresh_owner = ?3 AND token_version = ?4",
            params![now_secs(), id, owner, version],
        )
        .map(|n| n > 0)
        .unwrap_or(false)
    }

    /// Release the refresh lease if `owner` holds it.
    pub fn release_refresh_lease(&self, id: &str, owner: &str) {
        let conn = self.lock();
        let _ = conn.execute(
            "UPDATE accounts SET refresh_lease_until = NULL, refresh_owner = NULL \
             WHERE id = ?1 AND refresh_owner = ?2",
            params![id, owner],
        );
    }

    /// Accounts whose access token should be refreshed: has a refresh
    /// token, not marked invalid, and the access token expires within
    /// `within_secs`, has unknown expiry, or the account is auth-failed.
    pub fn due_for_refresh(&self, within_secs: i64) -> Vec<Account> {
        let conn = self.lock();
        let horizon = now_secs() + within_secs.max(0);
        let sql = format!(
            "SELECT {COLUMNS} FROM accounts \
             WHERE refresh_token IS NOT NULL AND refresh_token <> '' \
               AND refresh_invalid_at IS NULL \
               AND (token_expires_at IS NULL OR token_expires_at <= ?1 \
                    OR status = 'auth_failed') \
             ORDER BY token_expires_at ASC, created_at ASC, id ASC"
        );
        query_accounts(&conn, &sql, params![horizon])
    }

    /// Enabled accounts whose quota was never synced or is older than
    /// `stale_secs`.
    pub fn due_for_quota_sync(&self, stale_secs: i64) -> Vec<Account> {
        let conn = self.lock();
        let cutoff = now_secs() - stale_secs.max(0);
        let sql = format!(
            "SELECT {COLUMNS} FROM accounts \
             WHERE enabled = 1 \
               AND (quota_synced_at IS NULL OR quota_synced_at <= ?1) \
             ORDER BY quota_synced_at ASC, created_at ASC, id ASC"
        );
        query_accounts(&conn, &sql, params![cutoff])
    }
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `base * 2^(fail_count-1)` capped at `max`; `fail_count` is the count
/// after incrementing, so the first failure waits `base`.
fn backoff_secs(base: i64, max: i64, fail_count: i64) -> i64 {
    let shift = (fail_count - 1).clamp(0, 30) as u32;
    base.saturating_mul(1i64 << shift).min(max)
}

fn non_empty(s: &str) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn row_to_account(row: &Row<'_>) -> rusqlite::Result<Account> {
    Ok(Account {
        id: row.get(0)?,
        label: row.get(1)?,
        group_name: row.get(2)?,
        access_token: row.get(3)?,
        cookie: row.get(4)?,
        enabled: row.get::<_, i64>(5)? != 0,
        status: AccountStatus::from_db(&row.get::<_, String>(6)?),
        quota_image: row.get(7)?,
        quota_reset_at: row.get(8)?,
        cooldown_until: row.get(9)?,
        last_used_at: row.get(10)?,
        created_at: row.get(11)?,
        fail_count: row.get(12)?,
        proxy: row.get(13)?,
        refresh_token: row.get(14)?,
        id_token: row.get(15)?,
        ext_account_id: row.get(16)?,
        email: row.get(17)?,
        plan_type: row.get::<_, Option<String>>(18)?.unwrap_or_default(),
        source_type: row
            .get::<_, Option<String>>(19)?
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "web".to_string()),
        credential_kind: row
            .get::<_, Option<String>>(20)?
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "web".to_string()),
        quota_text: row.get(21)?,
        quota_text_reset_at: row.get(22)?,
        quota_synced_at: row.get(23)?,
        token_expires_at: row.get(24)?,
        refresh_invalid_at: row.get(25)?,
        last_refresh_at: row.get(26)?,
        token_version: row.get::<_, Option<i64>>(27)?.unwrap_or(0),
        refresh_lease_until: row.get(28)?,
        refresh_owner: row.get(29)?,
        extra_json: row.get(30)?,
    })
}

fn all_accounts(conn: &Connection) -> Result<Vec<Account>> {
    let mut stmt = conn
        .prepare(&format!(
            "SELECT {COLUMNS} FROM accounts ORDER BY created_at ASC, id ASC"
        ))
        .context("prepare account list")?;
    let rows = stmt.query_map([], row_to_account).context("list accounts")?;
    let mut accounts = Vec::new();
    for row in rows {
        accounts.push(row.context("read account row")?);
    }
    Ok(accounts)
}

fn query_accounts(
    conn: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
) -> Vec<Account> {
    let Ok(mut stmt) = conn.prepare(sql) else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map(params, row_to_account) else {
        return Vec::new();
    };
    rows.filter_map(|row| row.ok()).collect()
}

fn account_matches(account: &Account, filter: &AccountFilter) -> bool {
    if let Some(group) = &filter.group {
        let group = if group == "__ungrouped__" { "" } else { group.trim() };
        if account.group_name != group {
            return false;
        }
    }
    if let Some(plan) = &filter.plan_type {
        if account.plan_type != normalize_plan(plan) {
            return false;
        }
    }
    if let Some(source) = &filter.source_type {
        if account.source_type != normalize_source(source) {
            return false;
        }
    }
    if let Some(enabled) = filter.enabled {
        if account.enabled != enabled {
            return false;
        }
    }
    if let Some(status) = &filter.status {
        let ok = match status.trim().to_ascii_lowercase().as_str() {
            "" | "all" => true,
            "active" | "normal" | "ready" => account.status == AccountStatus::Active,
            "cooling" | "limited" | "rate_limited" => {
                account.status == AccountStatus::Cooling
            }
            "auth_failed" | "abnormal" | "invalid" | "error" => {
                account.status == AccountStatus::AuthFailed
            }
            "disabled" => !account.enabled,
            _ => false,
        };
        if !ok {
            return false;
        }
    }
    if let Some(keyword) = &filter.keyword {
        let keyword = keyword.trim().to_ascii_lowercase();
        if !keyword.is_empty() {
            let haystacks = [
                account.id.as_str(),
                account.label.as_str(),
                account.group_name.as_str(),
                account.email.as_deref().unwrap_or(""),
                account.ext_account_id.as_deref().unwrap_or(""),
                account.plan_type.as_str(),
                account.source_type.as_str(),
                account.credential_kind.as_str(),
                account.status.as_str(),
            ];
            if !haystacks
                .iter()
                .any(|h| h.to_ascii_lowercase().contains(&keyword))
            {
                return false;
            }
        }
    }
    true
}

fn row_to_group(row: &Row<'_>) -> rusqlite::Result<Group> {
    Ok(Group {
        id: row.get(0)?,
        name: row.get(1)?,
        note: row.get(2)?,
        proxy: row.get(3)?,
        enabled: row.get::<_, i64>(4)? != 0,
        created_at: row.get(5)?,
        accounts: row.get::<_, i64>(6)?.max(0) as usize,
    })
}

const GROUP_COLUMNS: &str = "g.id, g.name, g.note, g.proxy, g.enabled, g.created_at, \
                             (SELECT COUNT(*) FROM accounts a WHERE a.group_name = g.name)";

fn group_by_id(conn: &Connection, id: &str) -> Option<Group> {
    conn.query_row(
        &format!("SELECT {GROUP_COLUMNS} FROM groups g WHERE g.id = ?1"),
        params![id],
        row_to_group,
    )
    .optional()
    .ok()
    .flatten()
}

fn group_by_name(conn: &Connection, name: &str) -> Option<Group> {
    conn.query_row(
        &format!("SELECT {GROUP_COLUMNS} FROM groups g WHERE g.name = ?1"),
        params![name],
        row_to_group,
    )
    .optional()
    .ok()
    .flatten()
}

fn count_in_group(conn: &Connection, name: &str) -> usize {
    conn.query_row(
        "SELECT COUNT(*) FROM accounts WHERE group_name = ?1",
        params![name],
        |row| row.get::<_, i64>(0),
    )
    .map(|n| n.max(0) as usize)
    .unwrap_or(0)
}

/// Create the group row for `name` if missing (no-op for `""`).
fn ensure_group_conn(conn: &Connection, name: &str, now: i64) -> Result<()> {
    let name = name.trim();
    if name.is_empty() {
        return Ok(());
    }
    conn.execute(
        "INSERT OR IGNORE INTO groups (id, name, note, proxy, enabled, created_at) \
         VALUES (?1, ?2, NULL, NULL, 1, ?3)",
        params![uuid::Uuid::new_v4().to_string(), name, now],
    )
    .context("ensure account group")?;
    Ok(())
}

/// Decode a JWT payload and return its `exp` claim (Unix seconds).
/// No signature verification — scheduling hint only.
fn jwt_exp(token: &str) -> Option<i64> {
    let payload = token.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .ok()?;
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    let exp = value.get("exp")?;
    exp.as_i64().or_else(|| exp.as_f64().map(|f| f as i64))
}

fn insert_opt_str(map: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(value) = value.filter(|v| !v.is_empty()) {
        map.insert(key.to_string(), json!(value));
    }
}

fn export_item_json(account: &Account) -> Value {
    let mut item = Map::new();
    item.insert("label".into(), json!(account.label));
    item.insert("group_name".into(), json!(account.group_name));
    insert_opt_str(&mut item, "access_token", account.access_token.as_deref());
    insert_opt_str(&mut item, "refresh_token", account.refresh_token.as_deref());
    insert_opt_str(&mut item, "id_token", account.id_token.as_deref());
    insert_opt_str(&mut item, "cookie", account.cookie.as_deref());
    insert_opt_str(&mut item, "account_id", account.ext_account_id.as_deref());
    insert_opt_str(
        &mut item,
        "ext_account_id",
        account.ext_account_id.as_deref(),
    );
    insert_opt_str(&mut item, "email", account.email.as_deref());
    item.insert("plan_type".into(), json!(account.plan_type));
    item.insert("source_type".into(), json!(account.source_type));
    item.insert("credential_kind".into(), json!(account.credential_kind));
    insert_opt_str(&mut item, "proxy", account.proxy.as_deref());
    item.insert("enabled".into(), json!(account.enabled));
    item.insert("status".into(), json!(account.status.as_str()));
    item.insert("quota_image".into(), json!(account.quota_image));
    item.insert("quota_reset_at".into(), json!(account.quota_reset_at));
    item.insert("quota_text".into(), json!(account.quota_text));
    item.insert(
        "quota_text_reset_at".into(),
        json!(account.quota_text_reset_at),
    );
    item.insert("quota_synced_at".into(), json!(account.quota_synced_at));
    item.insert("token_expires_at".into(), json!(account.token_expires_at));
    if let Some(exp) = account.token_expires_at {
        item.insert("expired".into(), json!(iso8601_utc(exp)));
    }
    item.insert("last_refresh_at".into(), json!(account.last_refresh_at));
    if let Some(extra) = &account.extra_json {
        match serde_json::from_str::<Value>(extra) {
            Ok(value) => {
                item.insert("extra_json".into(), value);
            }
            Err(_) => {
                item.insert("extra_json".into(), json!(extra));
            }
        }
    }
    Value::Object(item)
}

fn sanitize_file_stem(raw: &str) -> String {
    let stem: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '@') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let stem = stem.trim_matches('.').to_string();
    if stem.is_empty() {
        "account".to_string()
    } else {
        stem
    }
}

/// CRC-32 (IEEE 802.3, reflected) as used by zip.
fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Build a stored (method 0, uncompressed) zip archive by hand.
fn build_stored_zip(entries: &[(String, Vec<u8>)], now: i64) -> Vec<u8> {
    let (dos_time, dos_date) = dos_datetime(now);
    let mut out: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    for (name, data) in entries {
        let offset = out.len() as u32;
        let crc = crc32(data);
        let size = data.len() as u32;
        let name_bytes = name.as_bytes();
        // Local file header.
        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 names
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&dos_time.to_le_bytes());
        out.extend_from_slice(&dos_date.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);
        // Central directory entry.
        central.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central.extend_from_slice(&0x0800u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&dos_time.to_le_bytes());
        central.extend_from_slice(&dos_date.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra
        central.extend_from_slice(&0u16.to_le_bytes()); // comment
        central.extend_from_slice(&0u16.to_le_bytes()); // disk start
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }
    let central_offset = out.len() as u32;
    out.extend_from_slice(&central);
    // End of central directory.
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out
}

fn dos_datetime(epoch: i64) -> (u16, u16) {
    let (year, month, day, hour, minute, second) = civil_from_epoch(epoch);
    let year = year.clamp(1980, 2107) as u16;
    let time = ((hour as u16) << 11) | ((minute as u16) << 5) | ((second as u16) / 2);
    let date = ((year - 1980) << 9) | ((month as u16) << 5) | day as u16;
    (time, date)
}

fn file_stamp(epoch: i64) -> String {
    let (y, mo, d, h, mi, s) = civil_from_epoch(epoch);
    format!("{y:04}{mo:02}{d:02}-{h:02}{mi:02}{s:02}")
}

fn iso8601_utc(epoch: i64) -> String {
    let (y, mo, d, h, mi, s) = civil_from_epoch(epoch);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

/// (year, month, day, hour, minute, second) in UTC for a Unix timestamp.
fn civil_from_epoch(epoch: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = epoch.div_euclid(86_400);
    let secs = epoch.rem_euclid(86_400);
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if month <= 2 { y + 1 } else { y };
    (
        year,
        month,
        day,
        (secs / 3600) as u32,
        ((secs % 3600) / 60) as u32,
        (secs % 60) as u32,
    )
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if month > 2 { month - 3 } else { month + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Parse an RFC 3339-ish timestamp (`2026-01-02T03:04:05Z`, offsets and
/// fractional seconds tolerated, date-only allowed) to Unix seconds.
fn parse_timestamp(raw: &str) -> Option<i64> {
    let raw = raw.trim();
    let (date, rest) = match raw.split_once(['T', ' ']) {
        Some((date, rest)) => (date, Some(rest)),
        None => (raw, None),
    };
    let mut parts = date.split('-');
    let year: i64 = parts.next()?.parse().ok()?;
    let month: u32 = parts.next()?.parse().ok()?;
    let day: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let mut epoch = days_from_civil(year, month, day) * 86_400;
    if let Some(rest) = rest {
        let rest = rest.trim();
        let (time, offset_secs) = if let Some(time) = rest.strip_suffix(['Z', 'z']) {
            (time, 0i64)
        } else if let Some(idx) = rest.rfind(['+', '-']) {
            if idx == 0 {
                (rest, 0)
            } else {
                let (time, offset) = rest.split_at(idx);
                let sign = if offset.starts_with('-') { -1 } else { 1 };
                let mut offset_parts = offset[1..].split(':');
                let oh: i64 = offset_parts.next()?.parse().ok()?;
                let om: i64 = offset_parts.next().unwrap_or("0").parse().ok()?;
                (time, sign * (oh * 3600 + om * 60))
            }
        } else {
            (rest, 0)
        };
        let time = time.split('.').next()?;
        let mut time_parts = time.split(':');
        let hour: i64 = time_parts.next()?.parse().ok()?;
        let minute: i64 = time_parts.next().unwrap_or("0").parse().ok()?;
        let second: i64 = time_parts.next().unwrap_or("0").parse().ok()?;
        epoch += hour * 3600 + minute * 60 + second - offset_secs;
    }
    Some(epoch)
}

/// Expiry value from import data: epoch seconds (or milliseconds), or an
/// RFC 3339 string.
fn expiry_from_value(value: &Value) -> Option<i64> {
    match value {
        Value::Number(n) => {
            let v = n.as_i64().or_else(|| n.as_f64().map(|f| f as i64))?;
            // Milliseconds since epoch are ~1.7e12; seconds ~1.7e9.
            Some(if v > 100_000_000_000 { v / 1000 } else { v })
        }
        Value::String(s) => s
            .trim()
            .parse::<i64>()
            .ok()
            .map(|v| if v > 100_000_000_000 { v / 1000 } else { v })
            .or_else(|| parse_timestamp(s)),
        _ => None,
    }
}

fn get_by_id(conn: &Connection, id: &str) -> Result<Option<Account>> {
    conn.query_row(
        &format!("SELECT {COLUMNS} FROM accounts WHERE id = ?1"),
        params![id],
        row_to_account,
    )
    .optional()
    .context("get account")
}

/// Insert unless a duplicate already exists. Dedupe priority:
/// `ext_account_id + credential_kind`, then access token, refresh token,
/// cookie. Returns the view and whether a row was inserted.
fn insert_account(
    conn: &Connection,
    input: &NewAccount,
    now: i64,
) -> Result<(AccountView, bool)> {
    let access_token = input.access_token.as_deref().and_then(non_empty);
    let cookie = input.cookie.as_deref().and_then(non_empty);
    let refresh_token = input.refresh_token.as_deref().and_then(non_empty);
    let id_token = input.id_token.as_deref().and_then(non_empty);
    if access_token.is_none() && cookie.is_none() && refresh_token.is_none() {
        bail!("account needs an access_token, a cookie, or a refresh_token");
    }
    let ext_account_id = input.ext_account_id.as_deref().and_then(non_empty);
    let email = input.email.as_deref().and_then(non_empty);
    let plan_type = input.plan_type.as_deref().map(normalize_plan).unwrap_or_default();
    let source_type = input
        .source_type
        .as_deref()
        .map(normalize_source)
        .unwrap_or_else(|| "web".to_string());
    let credential_kind = normalize_kind(
        input.credential_kind.as_deref(),
        refresh_token.is_some(),
        &source_type,
    );
    let extra_json = match input.extra_json.as_deref().and_then(non_empty) {
        Some(extra) => {
            serde_json::from_str::<Value>(&extra)
                .map_err(|_| anyhow!("extra_json is not valid JSON"))?;
            Some(extra)
        }
        None => None,
    };
    if let Some(ext) = &ext_account_id {
        let existing = conn
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM accounts                      WHERE ext_account_id = ?1 AND credential_kind = ?2                      ORDER BY created_at ASC, id ASC LIMIT 1"
                ),
                params![ext, credential_kind],
                row_to_account,
            )
            .optional()
            .context("find existing account by ext id")?;
        if let Some(existing) = existing {
            return Ok((existing.view(), false));
        }
    }
    if let Some(token) = &access_token {
        if let Some(existing) = find_by_column(conn, "access_token", token)? {
            return Ok((existing.view(), false));
        }
    }
    if let Some(token) = &refresh_token {
        if let Some(existing) = find_by_column(conn, "refresh_token", token)? {
            return Ok((existing.view(), false));
        }
    }
    if let Some(cookie) = &cookie {
        if let Some(existing) = find_by_column(conn, "cookie", cookie)? {
            return Ok((existing.view(), false));
        }
    }
    // Expiry: JWT exp of the access token, else an import-supplied
    // token_expires_at carried in extra_json.
    let token_expires_at = access_token.as_deref().and_then(jwt_exp).or_else(|| {
        extra_json.as_deref().and_then(|extra| {
            let value: Value = serde_json::from_str(extra).ok()?;
            value.get("token_expires_at").and_then(expiry_from_value)
        })
    });
    let group_name = input.group_name.trim();
    ensure_group_conn(conn, group_name, now)?;
    let id = uuid::Uuid::new_v4().to_string();
    conn.execute(
        "INSERT INTO accounts (id, label, group_name, access_token, cookie, \
         enabled, status, created_at, fail_count, proxy, refresh_token, \
         id_token, ext_account_id, email, plan_type, source_type, \
         credential_kind, token_expires_at, extra_json) \
         VALUES (?1, ?2, ?3, ?4, ?5, 1, 'active', ?6, 0, ?7, ?8, ?9, ?10, \
                 ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            id,
            input.label.trim(),
            group_name,
            access_token,
            cookie,
            now,
            input.proxy.as_deref().and_then(non_empty),
            refresh_token,
            id_token,
            ext_account_id,
            email,
            plan_type,
            source_type,
            credential_kind,
            token_expires_at,
            extra_json
        ],
    )
    .context("insert account")?;
    let account = get_by_id(conn, &id)?.ok_or_else(|| anyhow!("inserted account vanished"))?;
    Ok((account.view(), true))
}

fn find_by_column(conn: &Connection, column: &str, value: &str) -> Result<Option<Account>> {
    // `column` is only ever a literal from this module.
    conn.query_row(
        &format!("SELECT {COLUMNS} FROM accounts WHERE {column} = ?1"),
        params![value],
        row_to_account,
    )
    .optional()
    .context("find existing account")
}

/// Parse the free-form import input into account inputs. Error messages
/// never echo the input (it contains secrets).
fn parse_import(raw: &str) -> Result<Vec<NewAccount>> {
    let raw = raw.trim();
    if raw.is_empty() {
        bail!("import input is empty");
    }
    if raw.starts_with('{') || raw.starts_with('[') {
        let value: Value =
            serde_json::from_str(raw).map_err(|_| anyhow!("import input is not valid JSON"))?;
        return parse_import_json(&value);
    }
    let mut inputs = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('{') || line.starts_with('[') {
            let value: Value = serde_json::from_str(line)
                .map_err(|_| anyhow!("import line is not valid JSON"))?;
            inputs.extend(parse_import_json(&value)?);
        } else if looks_like_cookie(line) {
            inputs.push(NewAccount::from_cookie(line));
        } else {
            inputs.push(NewAccount::from_token(line));
        }
    }
    Ok(inputs)
}

fn parse_import_json(value: &Value) -> Result<Vec<NewAccount>> {
    match value {
        Value::Object(map) => {
            // Envelope shapes: {accounts|items|results:[...]},
            // {data:[...]}, {data:{...account...}},
            // {data:{accounts|items|results:[...]}}.
            for key in ["accounts", "items", "results", "data"] {
                match map.get(key) {
                    Some(Value::Array(items)) => return parse_import_items(items),
                    Some(inner @ Value::Object(_)) if key == "data" => {
                        return parse_import_json(inner);
                    }
                    _ => {}
                }
            }
            Ok(vec![account_from_json_object(value)?])
        }
        Value::Array(items) => parse_import_items(items),
        Value::String(s) => parse_import(s),
        _ => bail!("unsupported import JSON shape"),
    }
}

fn parse_import_items(items: &[Value]) -> Result<Vec<NewAccount>> {
    if items.is_empty() {
        bail!("import JSON array is empty");
    }
    if is_cookie_jar(items) {
        let cookie = items
            .iter()
            .filter_map(|item| {
                let name = item.get("name")?.as_str()?;
                let value = item.get("value")?.as_str()?;
                Some(format!("{name}={value}"))
            })
            .collect::<Vec<_>>()
            .join("; ");
        return Ok(vec![NewAccount::from_cookie(cookie)]);
    }
    let mut inputs = Vec::new();
    for item in items {
        match item {
            // Items without any credential are skipped (e.g. Sub2API
            // rows whose credentials were not exported); a lone object
            // with no credential is still an error.
            Value::Object(_) => {
                if let Ok(account) = account_from_json_object(item) {
                    inputs.push(account);
                }
            }
            Value::String(s) => inputs.extend(parse_import(s)?),
            _ => bail!("unsupported item in import JSON array"),
        }
    }
    Ok(inputs)
}

/// A browser cookie export: every item is an object with string `name` and
/// `value` and no token-ish key.
fn is_cookie_jar(items: &[Value]) -> bool {
    !items.is_empty()
        && items.iter().all(|item| {
            item.get("name").and_then(Value::as_str).is_some()
                && item.get("value").and_then(Value::as_str).is_some()
                && item.get("accessToken").is_none()
                && item.get("access_token").is_none()
        })
}

fn json_str(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => non_empty(s),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn account_from_json_object(value: &Value) -> Result<NewAccount> {
    // Credential containers, in priority order, then the root object,
    // then metadata containers (Sub2API `extra`).
    let containers: Vec<&Value> = ["credentials", "credential", "tokens", "auth"]
        .iter()
        .filter_map(|k| value.get(k))
        .filter(|v| v.is_object())
        .collect();
    let metas: Vec<&Value> = ["extra", "metadata", "meta"]
        .iter()
        .filter_map(|k| value.get(k))
        .filter(|v| v.is_object())
        .collect();
    let cred_sources: Vec<&Value> = containers
        .iter()
        .copied()
        .chain(std::iter::once(value))
        .collect();
    let all_sources: Vec<&Value> = containers
        .iter()
        .copied()
        .chain(metas.iter().copied())
        .chain(std::iter::once(value))
        .collect();
    let pick = |sources: &[&Value], keys: &[&str]| -> Option<String> {
        sources.iter().find_map(|source| {
            keys.iter()
                .find_map(|k| source.get(k))
                .and_then(json_str)
        })
    };

    let access_token = pick(&cred_sources, &["access_token", "accessToken", "token"]);
    let refresh_token = pick(&cred_sources, &["refresh_token", "refreshToken"]);
    let id_token = pick(&cred_sources, &["id_token", "idToken"]);
    let cookie = match pick(&cred_sources, &["cookie", "cookies"]) {
        Some(c) => Some(c),
        None => cred_sources
            .iter()
            .find_map(|source| source.get("cookies").and_then(Value::as_array))
            .filter(|items| is_cookie_jar(items))
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| {
                        Some(format!(
                            "{}={}",
                            item.get("name")?.as_str()?,
                            item.get("value")?.as_str()?
                        ))
                    })
                    .collect::<Vec<_>>()
                    .join("; ")
            })
            .and_then(|c| non_empty(&c)),
    };
    if access_token.is_none() && cookie.is_none() && refresh_token.is_none() {
        bail!("session JSON contains no access token, cookie, or refresh token");
    }

    let ext_account_id = pick(
        &all_sources,
        &[
            "ext_account_id",
            "account_id",
            "accountId",
            "chatgpt_account_id",
        ],
    );
    let email = pick(
        &all_sources,
        &["email", "email_address", "account_email", "emailAddress"],
    )
    .or_else(|| {
        value
            .get("user")
            .and_then(|user| user.get("email"))
            .and_then(json_str)
    })
    .or_else(|| {
        pick(&[value], &["name"]).filter(|name| name.contains('@'))
    });
    let label = pick(&[value], &["label", "name"])
        .or_else(|| email.clone())
        .or_else(|| {
            value.get("user").and_then(|user| {
                user.get("email")
                    .and_then(json_str)
                    .or_else(|| user.get("name").and_then(json_str))
            })
        })
        .unwrap_or_default();

    // `type: "codex"` (CPA) and `type: "oauth"` (Sub2API) are export
    // markers, not plans. Any other `type` that names a plan is the plan.
    let type_marker = pick(&all_sources, &["type"]);
    let plan_type = pick(
        &all_sources,
        &["plan_type", "planType", "subscription_tier", "subscriptionTier"],
    )
    .or_else(|| {
        type_marker
            .clone()
            .filter(|t| !normalize_plan(t).is_empty())
    });
    let is_codex_export = type_marker
        .as_deref()
        .is_some_and(|t| matches!(t.trim().to_ascii_lowercase().as_str(), "codex" | "oauth"));
    let source_type = pick(&all_sources, &["source_type", "sourceType"]).or_else(|| {
        if is_codex_export || refresh_token.is_some() {
            Some("codex".to_string())
        } else {
            None
        }
    });
    let credential_kind = pick(&all_sources, &["credential_kind", "kind"]);

    let group_name = pick(&[value], &["group_name", "group"])
        .or_else(|| {
            value.get("group").and_then(|g| match g {
                Value::Object(_) => g.get("name").and_then(json_str),
                _ => None,
            })
        })
        .or_else(|| {
            value
                .get("groups")
                .and_then(Value::as_array)
                .and_then(|groups| groups.first())
                .and_then(|g| match g {
                    Value::String(s) => non_empty(s),
                    Value::Object(_) => g.get("name").and_then(json_str),
                    _ => None,
                })
        })
        .or_else(|| {
            // Legacy shape: a non-numeric group_id was the group name.
            // Numeric ids (Sub2API) go to extra_json instead.
            pick(&[value], &["group_id"])
                .filter(|g| !g.chars().all(|c| c.is_ascii_digit()))
        })
        .unwrap_or_default();
    let proxy = pick(&all_sources, &["proxy", "proxy_url", "proxyUrl"]);

    // extra_json: caller-supplied base, Sub2API metadata, and fields with
    // no local counterpart. Sensitive-looking keys never enter extra.
    let mut extra = Map::new();
    if let Some(base) = value.get("extra_json") {
        let base_value = match base {
            Value::Object(_) => Some(base.clone()),
            Value::String(s) => serde_json::from_str::<Value>(s).ok(),
            _ => None,
        };
        if let Some(Value::Object(base_map)) = base_value {
            for (k, v) in base_map {
                if !is_sensitive_key(&k) {
                    extra.insert(k, v);
                }
            }
        }
    }
    for meta in &metas {
        if let Value::Object(meta_map) = meta {
            for (k, v) in meta_map {
                if !is_sensitive_key(k) {
                    extra.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
        }
    }
    for key in [
        "group_ids",
        "proxy_id",
        "platform",
        "organization_id",
        "chatgpt_user_id",
        "user_id",
    ] {
        if let Some(v) = value.get(key).filter(|v| !v.is_null()) {
            extra.entry(key.to_string()).or_insert_with(|| v.clone());
        }
    }
    if let Some(group_id) = value.get("group_id").filter(|v| !v.is_null()) {
        let numeric = match group_id {
            Value::Number(_) => true,
            Value::String(s) => s.chars().all(|c| c.is_ascii_digit()) && !s.is_empty(),
            _ => false,
        };
        if numeric {
            extra
                .entry("group_id".to_string())
                .or_insert_with(|| group_id.clone());
        }
    }
    // Token expiry (CPA `expired`, Sub2API `expires_at`) rides in
    // extra_json; insert_account lifts it into token_expires_at.
    let expiry = all_sources.iter().find_map(|source| {
        ["token_expires_at", "expired", "expires_at", "expiresAt"]
            .iter()
            .find_map(|k| source.get(k))
            .and_then(expiry_from_value)
    });
    if let Some(expiry) = expiry {
        extra.insert("token_expires_at".to_string(), json!(expiry));
    }
    let extra_json = if extra.is_empty() {
        None
    } else {
        let text = Value::Object(extra.clone()).to_string();
        if text.len() > 65_536 {
            // Keep only the structurally important keys.
            let mut slim = Map::new();
            for key in ["group_ids", "group_id", "proxy_id", "token_expires_at"] {
                if let Some(v) = extra.get(key) {
                    slim.insert(key.to_string(), v.clone());
                }
            }
            if slim.is_empty() {
                None
            } else {
                Some(Value::Object(slim).to_string())
            }
        } else {
            Some(text)
        }
    };

    Ok(NewAccount {
        label,
        group_name,
        access_token,
        cookie,
        proxy,
        refresh_token,
        id_token,
        ext_account_id,
        email,
        plan_type,
        source_type,
        credential_kind,
        extra_json,
    })
}

fn is_sensitive_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    ["token", "secret", "password", "passwd", "api_key", "apikey", "cookie"]
        .iter()
        .any(|needle| key.contains(needle))
}

/// Heuristic: `name=value` (optionally `;`-joined) is a cookie. Cookie
/// names may contain dots (`__Secure-next-auth.session-token`), so a JWT
/// is excluded explicitly instead: it starts with `eyJ` and its first `=`
/// can only be trailing base64 padding, far past any cookie-name length.
fn looks_like_cookie(s: &str) -> bool {
    let Some(eq) = s.find('=') else {
        return false;
    };
    let name = &s[..eq];
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        && !(name.starts_with("eyJ") && name.contains('.'))
        && eq + 1 < s.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool() -> AccountPool {
        AccountPool::open_in_memory().unwrap()
    }

    fn add_token(pool: &AccountPool, token: &str, group: &str) -> AccountView {
        pool.add(NewAccount {
            group_name: group.to_string(),
            ..NewAccount::from_token(token)
        })
        .unwrap()
    }

    #[test]
    fn add_list_get_and_masking() {
        let pool = pool();
        let view = pool
            .add(NewAccount {
                label: "main".into(),
                group_name: "g1".into(),
                access_token: Some("eyJhbGciOiJIUzI1NiJ9.payload.signature".into()),
                cookie: Some("session=abc123".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(view.label, "main");
        assert!(view.has_access_token && view.has_cookie);
        assert_eq!(view.token_hint.as_deref(), Some("eyJh…ture"));
        assert_eq!(view.status, AccountStatus::Active);
        assert!(view.enabled);

        // Neither the view's JSON nor Debug output may contain secrets.
        let json = serde_json::to_string(&view).unwrap();
        assert!(!json.contains("payload") && !json.contains("abc123"));
        let account = pool.get(&view.id).unwrap().unwrap();
        let debug = format!("{account:?}");
        assert!(!debug.contains("payload") && !debug.contains("abc123"));
        assert_eq!(
            account.access_token.as_deref(),
            Some("eyJhbGciOiJIUzI1NiJ9.payload.signature")
        );

        assert_eq!(pool.list(None).unwrap().len(), 1);
        assert_eq!(pool.list(Some("g1")).unwrap().len(), 1);
        assert_eq!(pool.list(Some("other")).unwrap().len(), 0);
        assert!(pool.get("missing").unwrap().is_none());
        assert!(pool.get_view("missing").unwrap().is_none());
    }

    #[test]
    fn add_requires_credential_and_is_idempotent() {
        let pool = pool();
        assert!(pool.add(NewAccount::default()).is_err());
        let first = add_token(&pool, "token-aaa", "");
        let again = add_token(&pool, "token-aaa", "elsewhere");
        assert_eq!(first.id, again.id);
        assert_eq!(pool.list(None).unwrap().len(), 1);
    }

    #[test]
    fn import_shapes_and_dedupe() {
        let pool = pool();
        // Bare token.
        let out = pool.import("token-bare-1", None, None).unwrap();
        assert_eq!(out.added.len(), 1);
        assert!(out.added[0].has_access_token && !out.added[0].has_cookie);
        // Cookie string.
        let out = pool
            .import("__Secure-next-auth.session-token=xyz; _puid=42", None, Some("g"))
            .unwrap();
        assert_eq!(out.added.len(), 1);
        assert!(out.added[0].has_cookie && !out.added[0].has_access_token);
        assert_eq!(out.added[0].group_name, "g");
        // Session JSON: label from user.email.
        let out = pool
            .import(
                r#"{"accessToken":"token-session","user":{"email":"a@example.com","name":"A"}}"#,
                None,
                None,
            )
            .unwrap();
        assert_eq!(out.added[0].label, "a@example.com");
        // Array of objects + bare strings, with a duplicate of token-bare-1.
        let out = pool
            .import(
                r#"[{"access_token":"token-arr-1","label":"arr"},"token-arr-2","token-bare-1"]"#,
                None,
                None,
            )
            .unwrap();
        assert_eq!(out.added.len(), 2);
        assert_eq!(out.skipped_duplicates, 1);
        // Browser cookie-export JSON.
        let out = pool
            .import(
                r#"[{"name":"cf_clearance","value":"v1","domain":".chatgpt.com"},
                    {"name":"_puid","value":"v2","domain":".chatgpt.com"}]"#,
                Some("jar"),
                None,
            )
            .unwrap();
        assert_eq!(out.added.len(), 1);
        let jar = pool.get(&out.added[0].id).unwrap().unwrap();
        assert_eq!(jar.cookie.as_deref(), Some("cf_clearance=v1; _puid=v2"));
        assert_eq!(jar.label, "jar");
        // Multi-line tokens, one repeated within the input.
        let out = pool
            .import("token-line-1\ntoken-line-2\ntoken-line-1\n", None, None)
            .unwrap();
        assert_eq!(out.added.len(), 2);
        assert_eq!(out.skipped_duplicates, 1);
        // Errors do not echo secrets.
        let err = pool.import(r#"{"user":{"email":"x@y.z"}}"#, None, None);
        assert!(err.is_err());
        assert!(pool.import("   ", None, None).is_err());
        assert!(pool.import("{not json", None, None).is_err());
    }

    #[test]
    fn pick_rotates_least_recently_used_and_filters_group() {
        let pool = pool();
        let a = add_token(&pool, "tok-a", "g1");
        let b = add_token(&pool, "tok-b", "g1");
        let c = add_token(&pool, "tok-c", "g2");

        // Same created_at second: id order breaks ties, but rotation must
        // still cycle through both g1 accounts before repeating.
        let first = pool.pick(Some("g1")).unwrap().unwrap();
        let second = pool.pick(Some("g1")).unwrap().unwrap();
        assert_ne!(first.id, second.id);
        assert!(first.id == a.id || first.id == b.id);
        let third = pool.pick(Some("g1")).unwrap().unwrap();
        assert_eq!(third.id, first.id);
        // Group filter: only c is in g2; unknown group picks nothing.
        assert_eq!(pool.pick(Some("g2")).unwrap().unwrap().id, c.id);
        assert!(pool.pick(Some("nope")).unwrap().is_none());
        // Ungrouped filter.
        assert!(pool.pick(Some("")).unwrap().is_none());
    }

    #[test]
    fn pick_skips_disabled_cooling_auth_failed_and_exhausted_quota() {
        let pool = pool();
        let a = add_token(&pool, "tok-a", "");
        let b = add_token(&pool, "tok-b", "");
        let now = now_secs();

        // Disabled accounts are skipped.
        pool.update(
            &a.id,
            AccountUpdate {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(pool.pick_at(None, now).unwrap().unwrap().id, b.id);
        pool.update(
            &a.id,
            AccountUpdate {
                enabled: Some(true),
                ..Default::default()
            },
        )
        .unwrap();

        // Cooling: a rate-limited, only b pickable until cooldown passes.
        pool.mark_failure_at(&a.id, FailureKind::RateLimit, now)
            .unwrap();
        assert_eq!(pool.pick_at(None, now).unwrap().unwrap().id, b.id);
        let after = now + RATE_LIMIT_COOLDOWN_BASE_SECS;
        let picked = pool.pick_at(None, after).unwrap().unwrap();
        assert_eq!(picked.id, a.id); // a is least recently used by then
        assert_eq!(picked.status, AccountStatus::Active); // cooldown normalized

        // Auth failure parks the account until re-enabled.
        pool.mark_failure_at(&a.id, FailureKind::Auth, now).unwrap();
        assert_eq!(
            pool.get_view(&a.id).unwrap().unwrap().status,
            AccountStatus::AuthFailed
        );
        assert_eq!(pool.pick_at(None, now + 86_400).unwrap().unwrap().id, b.id);
        pool.update(
            &a.id,
            AccountUpdate {
                enabled: Some(true),
                ..Default::default()
            },
        )
        .unwrap();
        let view = pool.get_view(&a.id).unwrap().unwrap();
        assert_eq!(view.status, AccountStatus::Active);
        assert_eq!(view.fail_count, 0);

        // Exhausted image quota with future reset is skipped; once the
        // reset time passes the account is eligible again.
        pool.update_quota(&a.id, Some(0), Some(now + 3600)).unwrap();
        pool.update_quota(&b.id, Some(0), Some(now + 3600)).unwrap();
        assert!(pool.pick_at(None, now).unwrap().is_none());
        assert!(pool.pick_at(None, now + 3601).unwrap().is_some());
        // Unknown quota (None) is eligible.
        pool.update_quota(&a.id, None, None).unwrap();
        assert_eq!(pool.pick_at(None, now).unwrap().unwrap().id, a.id);
    }

    #[test]
    fn failure_backoff_grows_and_success_resets() {
        let pool = pool();
        let a = add_token(&pool, "tok-a", "");
        let now = now_secs();

        pool.mark_failure_at(&a.id, FailureKind::RateLimit, now)
            .unwrap();
        let view = pool.get_view(&a.id).unwrap().unwrap();
        assert_eq!(view.fail_count, 1);
        assert_eq!(view.status, AccountStatus::Cooling);
        assert_eq!(
            view.cooldown_until,
            Some(now + RATE_LIMIT_COOLDOWN_BASE_SECS)
        );

        pool.mark_failure_at(&a.id, FailureKind::RateLimit, now)
            .unwrap();
        let view = pool.get_view(&a.id).unwrap().unwrap();
        assert_eq!(view.fail_count, 2);
        assert_eq!(
            view.cooldown_until,
            Some(now + RATE_LIMIT_COOLDOWN_BASE_SECS * 2)
        );

        // Backoff is capped.
        for _ in 0..20 {
            pool.mark_failure_at(&a.id, FailureKind::RateLimit, now)
                .unwrap();
        }
        let view = pool.get_view(&a.id).unwrap().unwrap();
        assert_eq!(view.cooldown_until, Some(now + RATE_LIMIT_COOLDOWN_MAX_SECS));

        assert!(pool.mark_success(&a.id).unwrap());
        let view = pool.get_view(&a.id).unwrap().unwrap();
        assert_eq!(view.status, AccountStatus::Active);
        assert_eq!(view.fail_count, 0);
        assert_eq!(view.cooldown_until, None);
        assert!(view.last_used_at.is_some());

        assert!(!pool.mark_success("missing").unwrap());
        assert!(!pool.mark_failure("missing", FailureKind::Other).unwrap());
    }

    #[test]
    fn update_delete_and_credentials() {
        let pool = pool();
        let a = add_token(&pool, "tok-a", "g1");
        let b = add_token(&pool, "tok-b", "g1");

        let view = pool
            .update(
                &a.id,
                AccountUpdate {
                    label: Some("renamed".into()),
                    group_name: Some("".into()),
                    ..Default::default()
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(view.label, "renamed");
        assert_eq!(view.group_name, "");
        assert!(pool
            .update("missing", AccountUpdate::default())
            .unwrap()
            .is_none());

        // Credential replacement revives an auth-failed account.
        pool.mark_failure(&a.id, FailureKind::Auth).unwrap();
        let view = pool
            .update_credentials(&a.id, Some("tok-a2"), None)
            .unwrap()
            .unwrap();
        assert_eq!(view.status, AccountStatus::Active);
        assert_eq!(view.fail_count, 0);
        // Taking another account's token is rejected; clearing the only
        // credential is rejected.
        assert!(pool.update_credentials(&a.id, Some("tok-b"), None).is_err());
        assert!(pool.update_credentials(&a.id, Some(""), None).is_err());
        assert!(pool
            .update_credentials("missing", Some("x"), None)
            .unwrap()
            .is_none());

        assert_eq!(pool.groups().unwrap(), vec![("".into(), 1), ("g1".into(), 1)]);
        assert!(pool.delete(&b.id).unwrap());
        assert!(!pool.delete(&b.id).unwrap());
        assert_eq!(pool.list(None).unwrap().len(), 1);
    }

    #[test]
    fn pick_excluding_fails_over_to_next_account() {
        let pool = pool();
        let a = add_token(&pool, "tok-a", "");
        let b = add_token(&pool, "tok-b", "");
        let first = pool.pick(None).unwrap().unwrap();
        let second = pool
            .pick_excluding(None, std::slice::from_ref(&first.id))
            .unwrap()
            .unwrap();
        assert_ne!(first.id, second.id);
        assert!(second.id == a.id || second.id == b.id);
        assert!(pool
            .pick_excluding(None, &[a.id.clone(), b.id.clone()])
            .unwrap()
            .is_none());
    }

    #[test]
    fn persists_across_reopen() {
        let dir = std::env::temp_dir().join(format!("accounts-test-{}", uuid::Uuid::new_v4()));
        let path = dir.join("pool.db");
        let id = {
            let pool = AccountPool::open(&path).unwrap();
            let view = add_token(&pool, "tok-persist", "g");
            pool.update_quota(&view.id, Some(7), Some(1_900_000_000))
                .unwrap();
            view.id
        };
        let pool = AccountPool::open(&path).unwrap();
        let account = pool.get(&id).unwrap().unwrap();
        assert_eq!(account.access_token.as_deref(), Some("tok-persist"));
        assert_eq!(account.quota_image, Some(7));
        assert_eq!(account.quota_reset_at, Some(1_900_000_000));
        drop(pool);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalize_plan_and_source() {
        assert_eq!(normalize_plan("Plus"), "plus");
        assert_eq!(normalize_plan("PRO_LITE"), "prolite");
        assert_eq!(normalize_plan("business"), "team");
        assert_eq!(normalize_plan("codex"), "");
        assert_eq!(normalize_plan(""), "");
        assert_eq!(normalize_source("CPA"), "codex");
        assert_eq!(normalize_source("sub2api"), "codex");
        assert_eq!(normalize_source("oauth"), "codex");
        assert_eq!(normalize_source("whatever"), "web");
    }

    #[test]
    fn import_cpa_and_sub2api_and_refresh_only() {
        let pool = pool();
        // CPA single object: type=codex is an export marker, not a plan.
        let out = pool
            .import(
                r#"{"type":"codex","email":"cpa@example.com","account_id":"ext-cpa",
                    "access_token":"at-cpa","refresh_token":"rt-cpa","id_token":"id-cpa",
                    "expired":"2030-01-02T03:04:05Z","last_refresh":"2026-01-01T00:00:00Z"}"#,
                None,
                None,
            )
            .unwrap();
        assert_eq!(out.added.len(), 1);
        let view = &out.added[0];
        assert_eq!(view.email.as_deref(), Some("cpa@example.com"));
        assert_eq!(view.ext_account_id.as_deref(), Some("ext-cpa"));
        assert_eq!(view.plan_type, "");
        assert_eq!(view.source_type, "codex");
        assert_eq!(view.credential_kind, "codex_oauth");
        assert!(view.has_refresh_token && view.has_id_token);
        assert_eq!(
            view.token_expires_at,
            Some(parse_timestamp("2030-01-02T03:04:05Z").unwrap())
        );
        // Secrets stay out of the view JSON and Debug.
        let json = serde_json::to_string(view).unwrap();
        assert!(!json.contains("rt-cpa") && !json.contains("id-cpa"));
        let debug = format!("{:?}", pool.get(&view.id).unwrap().unwrap());
        assert!(!debug.contains("rt-cpa") && !debug.contains("at-cpa"));

        // Sub2API envelope: credentials nested, group_ids/proxy_id in extra.
        let out = pool
            .import(
                r#"{"exported_at":"2026-01-01T00:00:00Z","proxies":[],
                    "accounts":[{"name":"sub@example.com","platform":"openai","type":"oauth",
                      "group_ids":[3,4],"proxy_id":9,
                      "credentials":{"access_token":"at-sub","refresh_token":"rt-sub",
                        "id_token":"id-sub","email":"sub@example.com",
                        "account_id":"ext-sub","plan_type":"Plus",
                        "expires_at":1900000000}}]}"#,
                None,
                None,
            )
            .unwrap();
        assert_eq!(out.added.len(), 1);
        let view = &out.added[0];
        assert_eq!(view.plan_type, "plus");
        assert_eq!(view.source_type, "codex");
        assert_eq!(view.credential_kind, "codex_oauth");
        assert_eq!(view.token_expires_at, Some(1_900_000_000));
        let account = pool.get(&view.id).unwrap().unwrap();
        let extra: Value =
            serde_json::from_str(account.extra_json.as_deref().unwrap()).unwrap();
        assert_eq!(extra["group_ids"], json!([3, 4]));
        assert_eq!(extra["proxy_id"], json!(9));

        // Refresh-token-only import (no access token / cookie).
        let out = pool
            .import(r#"{"refreshToken":"rt-only","email":"rt@example.com"}"#, None, None)
            .unwrap();
        assert_eq!(out.added.len(), 1);
        assert!(!out.added[0].has_access_token && out.added[0].has_refresh_token);
        assert_eq!(out.added[0].credential_kind, "codex_oauth");

        // Dedupe: same ext id + kind wins over a different access token.
        let out = pool
            .import(
                r#"{"type":"codex","account_id":"ext-cpa","access_token":"at-other",
                    "refresh_token":"rt-other"}"#,
                None,
                None,
            )
            .unwrap();
        assert_eq!(out.added.len(), 0);
        assert_eq!(out.skipped_duplicates, 1);
        // Dedupe by refresh token.
        let out = pool.import(r#"{"refresh_token":"rt-only"}"#, None, None).unwrap();
        assert_eq!(out.skipped_duplicates, 1);
        assert_eq!(pool.list(None).unwrap().len(), 3);

        // Envelope variants: {data:{accounts:[...]}} and {items:[...]}.
        let out = pool
            .import(
                r#"{"data":{"accounts":[{"accessToken":"at-env-1"}]}}"#,
                None,
                None,
            )
            .unwrap();
        assert_eq!(out.added.len(), 1);
        let out = pool
            .import(r#"{"items":[{"tokens":{"access_token":"at-env-2"}}]}"#, None, None)
            .unwrap();
        assert_eq!(out.added.len(), 1);
    }

    #[test]
    fn export_json_roundtrip_txt_zip_masked() {
        let pool = pool();
        pool.import(
            r#"{"type":"codex","email":"a@example.com","account_id":"ext-a",
                "access_token":"at-a","refresh_token":"rt-a","id_token":"id-a",
                "plan_type":"pro","group_name":"team-a"}"#,
            None,
            None,
        )
        .unwrap();
        pool.import(r#"{"refresh_token":"rt-b","email":"b@example.com"}"#, None, None)
            .unwrap();

        // Full JSON: array for many, re-importable into a fresh pool.
        let export = pool.export_accounts(None, "json").unwrap();
        assert_eq!(export.content_type, "application/json");
        assert!(export.filename.ends_with(".json"));
        let body = String::from_utf8(export.body).unwrap();
        assert!(body.contains("rt-a") && body.contains("rt-b"));
        let fresh = pool2();
        let out = fresh.import(&body, None, None).unwrap();
        assert_eq!(out.added.len(), 2);
        let views = fresh.list(None).unwrap();
        assert!(views.iter().all(|v| v.has_refresh_token));
        let a = views
            .iter()
            .find(|v| v.email.as_deref() == Some("a@example.com"))
            .unwrap();
        assert_eq!(a.plan_type, "pro");
        assert_eq!(a.group_name, "team-a");
        assert_eq!(a.ext_account_id.as_deref(), Some("ext-a"));

        // Single-account JSON is one object, not an array.
        let one = pool.export_accounts(Some(std::slice::from_ref(&a.id)), "json");
        assert!(one.is_err()); // a.id belongs to the fresh pool
        let ids: Vec<String> = pool.list(None).unwrap().iter().map(|v| v.id.clone()).collect();
        let export = pool
            .export_accounts(Some(std::slice::from_ref(&ids[0])), "json")
            .unwrap();
        let value: Value = serde_json::from_slice(&export.body).unwrap();
        assert!(value.is_object());

        // Unknown id is an error, no partial export.
        assert!(pool
            .export_accounts(Some(&["missing".to_string()]), "json")
            .is_err());
        assert!(pool.export_accounts(None, "yaml").is_err());

        // txt: one access token per line, refresh-only account skipped.
        let export = pool.export_accounts(None, "txt").unwrap();
        assert_eq!(String::from_utf8(export.body).unwrap(), "at-a\n");

        // zip: stored archive with CPA-shaped entries.
        let export = pool.export_accounts(None, "zip").unwrap();
        assert_eq!(export.content_type, "application/zip");
        assert_eq!(&export.body[..4], b"PK\x03\x04");
        let text = String::from_utf8_lossy(&export.body);
        assert!(text.contains("a@example.com.json"));
        assert!(text.contains("\"type\": \"codex\""));
        assert!(text.contains("rt-a"));
        // End-of-central-directory record present.
        assert!(export
            .body
            .windows(4)
            .any(|w| w == b"PK\x05\x06"));

        // masked: no secrets at all.
        let export = pool.export_accounts(None, "masked").unwrap();
        let body = String::from_utf8(export.body).unwrap();
        assert!(!body.contains("at-a") && !body.contains("rt-a") && !body.contains("id-a"));
        assert!(body.contains("a@example.com"));
    }

    fn pool2() -> AccountPool {
        AccountPool::open_in_memory().unwrap()
    }

    #[test]
    fn list_filtered_and_selection_preview() {
        let pool = pool();
        let a = pool
            .import(
                r#"{"type":"codex","email":"a@example.com","access_token":"at-a",
                    "refresh_token":"rt-a","plan_type":"plus","group_name":"g1"}"#,
                None,
                None,
            )
            .unwrap()
            .added[0]
            .clone();
        let b = add_token(&pool, "at-b", "g1");
        let c = add_token(&pool, "at-c", "g2");
        pool.update(
            &c.id,
            AccountUpdate {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(
            pool.list_filtered(&AccountFilter {
                group: Some("g1".into()),
                ..Default::default()
            })
            .len(),
            2
        );
        assert_eq!(
            pool.list_filtered(&AccountFilter {
                plan_type: Some("Plus".into()),
                ..Default::default()
            })
            .len(),
            1
        );
        assert_eq!(
            pool.list_filtered(&AccountFilter {
                source_type: Some("cpa".into()),
                ..Default::default()
            })
            .len(),
            1
        );
        assert_eq!(
            pool.list_filtered(&AccountFilter {
                enabled: Some(false),
                ..Default::default()
            })
            .len(),
            1
        );
        assert_eq!(
            pool.list_filtered(&AccountFilter {
                keyword: Some("A@EXAMPLE".into()),
                ..Default::default()
            })
            .len(),
            1
        );
        assert_eq!(
            pool.list_filtered(&AccountFilter {
                status: Some("disabled".into()),
                ..Default::default()
            })
            .len(),
            1
        );

        // filter mode: matching g1 = {a,b}, exclude b, stray exclusion dropped.
        let preview = pool.selection_preview(&Selection {
            mode: "filter".into(),
            ids: vec![],
            excluded_ids: vec![b.id.clone(), c.id.clone()],
            filter: AccountFilter {
                group: Some("g1".into()),
                ..Default::default()
            },
            capability: None,
        });
        assert_eq!(preview.matching, 2);
        assert_eq!(preview.excluded, vec![b.id.clone()]);
        assert_eq!(preview.selected.len(), 1);
        assert_eq!(preview.selected[0].id, a.id);
        assert_eq!(preview.reasons.get(&b.id).map(String::as_str), Some("excluded"));

        // explicit mode: not_found reported, disabled reasoned out.
        let preview = pool.selection_preview(&Selection {
            mode: "explicit".into(),
            ids: vec![a.id.clone(), c.id.clone(), "missing".into(), a.id.clone()],
            excluded_ids: vec![a.id.clone()],
            filter: AccountFilter::default(),
            capability: None,
        });
        assert_eq!(preview.matching, 2);
        assert_eq!(preview.not_found, vec!["missing".to_string()]);
        assert_eq!(preview.selected.len(), 1);
        assert_eq!(preview.reasons.get(&c.id).map(String::as_str), Some("disabled"));

        // image capability drops known-zero quota with future reset;
        // text capability does not. Preview is a pure read.
        pool.update_quota(&a.id, Some(0), Some(now_secs() + 3600))
            .unwrap();
        let preview = pool.selection_preview(&Selection {
            mode: "all".into(),
            capability: Some("image".into()),
            ..Default::default()
        });
        assert_eq!(preview.matching, 3);
        assert_eq!(
            preview.reasons.get(&a.id).map(String::as_str),
            Some("quota_image_zero")
        );
        assert_eq!(preview.selected.len(), 1); // only b
        let before = pool.get(&b.id).unwrap().unwrap();
        let preview = pool.selection_preview(&Selection {
            mode: "all".into(),
            capability: Some("text".into()),
            ..Default::default()
        });
        assert_eq!(preview.selected.len(), 2); // a and b
        let after = pool.get(&b.id).unwrap().unwrap();
        assert_eq!(before.last_used_at, after.last_used_at);
    }

    #[test]
    fn groups_crud_and_auto_create() {
        let pool = pool();
        let a = add_token(&pool, "at-a", "g1");
        // add() auto-created g1.
        let groups = pool.list_groups_full();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].name, "g1");
        assert_eq!(groups[0].accounts, 1);
        let g1 = groups[0].clone();

        // create_group is idempotent by name.
        let again = pool.create_group("g1", Some("note"), None);
        assert_eq!(again.id, g1.id);
        let g2 = pool.create_group("g2", Some("second"), Some("http://127.0.0.1:8080"));
        assert_eq!(g2.accounts, 0);
        assert_eq!(pool.list_groups_full().len(), 2);
        // Old groups() still works.
        assert_eq!(pool.groups().unwrap(), vec![("g1".to_string(), 1)]);

        // Rename syncs member accounts; rename onto existing name fails.
        assert!(pool
            .update_group(&g2.id, Some("g1"), None, None, None)
            .is_none());
        let renamed = pool
            .update_group(&g1.id, Some("g1-renamed"), Some(""), None, Some(false))
            .unwrap();
        assert_eq!(renamed.name, "g1-renamed");
        assert!(!renamed.enabled);
        assert_eq!(pool.get_view(&a.id).unwrap().unwrap().group_name, "g1-renamed");

        // Delete with move_to (by name) moves members.
        assert!(pool.delete_group(&renamed.id, Some("g2")));
        assert_eq!(pool.get_view(&a.id).unwrap().unwrap().group_name, "g2");
        // Delete without move_to ungroups members.
        assert!(pool.delete_group(&g2.id, None));
        assert_eq!(pool.get_view(&a.id).unwrap().unwrap().group_name, "");
        assert!(!pool.delete_group(&g2.id, None));
        assert!(pool.list_groups_full().is_empty());
    }

    #[test]
    fn refresh_lease_cas_and_due_lists() {
        let pool = pool();
        let view = pool
            .import(
                r#"{"type":"codex","email":"r@example.com","access_token":"at-old",
                    "refresh_token":"rt-old","expired":"2020-01-01T00:00:00Z"}"#,
                None,
                None,
            )
            .unwrap()
            .added[0]
            .clone();
        let other = add_token(&pool, "at-plain", "");

        // Due: expired token with refresh token; plain web account is not.
        let due = pool.due_for_refresh(86_400);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].id, view.id);
        // Quota sync due: both enabled, never synced.
        assert_eq!(pool.due_for_quota_sync(600).len(), 2);
        assert!(pool.update_quota_full(
            &view.id,
            Some(3),
            Some(now_secs() + 3600),
            Some(10),
            Some(now_secs() + 3600),
            Some("Business"),
        ));
        let after = pool.get_view(&view.id).unwrap().unwrap();
        assert_eq!(after.quota_text, Some(10));
        assert_eq!(after.plan_type, "team");
        assert!(after.quota_synced_at.is_some());
        assert_eq!(pool.due_for_quota_sync(600).len(), 1);
        assert!(!pool.update_quota_full("missing", None, None, None, None, None));

        // Lease: first owner wins, second is refused, same owner extends.
        let version = pool.acquire_refresh_lease(&view.id, "owner-1", 90).unwrap();
        assert_eq!(version, Some(0));
        assert_eq!(
            pool.acquire_refresh_lease(&view.id, "owner-2", 90).unwrap(),
            None
        );
        assert_eq!(
            pool.acquire_refresh_lease(&view.id, "owner-1", 90).unwrap(),
            Some(0)
        );
        assert_eq!(pool.acquire_refresh_lease("missing", "o", 90).unwrap(), None);

        // CAS: wrong owner or version cannot land a refresh.
        assert!(!pool
            .complete_refresh(&view.id, "owner-2", 0, "at-x", None, None, None)
            .unwrap());
        assert!(!pool
            .complete_refresh(&view.id, "owner-1", 7, "at-x", None, None, None)
            .unwrap());
        // Correct CAS lands; absent rotation keeps the old refresh token.
        assert!(pool
            .complete_refresh(
                &view.id,
                "owner-1",
                0,
                "at-new",
                None,
                Some("id-new"),
                Some(now_secs() + 86_400),
            )
            .unwrap());
        let account = pool.get(&view.id).unwrap().unwrap();
        assert_eq!(account.access_token.as_deref(), Some("at-new"));
        assert_eq!(account.refresh_token.as_deref(), Some("rt-old"));
        assert_eq!(account.id_token.as_deref(), Some("id-new"));
        assert_eq!(account.token_version, 1);
        assert!(account.refresh_owner.is_none());
        assert!(account.last_refresh_at.is_some());
        // Fresh expiry: no longer due.
        assert!(pool.due_for_refresh(3600).is_empty());

        // mark_refresh_invalid is CAS-guarded and stops due listing.
        let version = pool.acquire_refresh_lease(&view.id, "owner-1", 90).unwrap();
        assert_eq!(version, Some(1));
        assert!(!pool.mark_refresh_invalid(&view.id, "owner-2", 1));
        assert!(pool.mark_refresh_invalid(&view.id, "owner-1", 1));
        assert!(pool.get_view(&view.id).unwrap().unwrap().refresh_invalid_at.is_some());
        // Even auth-failed accounts with an invalid refresh token stay out.
        pool.mark_failure(&view.id, FailureKind::Auth).unwrap();
        assert!(pool.due_for_refresh(86_400).is_empty());

        // Replacing the refresh token clears the invalid marker.
        let view = pool
            .update_refresh_token(&view.id, Some("rt-fresh"))
            .unwrap()
            .unwrap();
        assert!(view.refresh_invalid_at.is_none());
        assert_eq!(pool.due_for_refresh(0).len(), 1); // auth_failed + valid RT

        // Release only works for the holder.
        let _ = pool.acquire_refresh_lease(&other.id, "owner-1", 90).unwrap();
        pool.release_refresh_lease(&other.id, "owner-2");
        assert_eq!(
            pool.acquire_refresh_lease(&other.id, "owner-2", 90).unwrap(),
            None
        );
        pool.release_refresh_lease(&other.id, "owner-1");
        assert!(pool
            .acquire_refresh_lease(&other.id, "owner-2", 90)
            .unwrap()
            .is_some());
    }

    #[test]
    fn timestamp_roundtrip_and_crc32() {
        for epoch in [0, 1_700_000_000, 1_900_000_000, -1] {
            assert_eq!(parse_timestamp(&iso8601_utc(epoch)), Some(epoch));
        }
        assert_eq!(
            parse_timestamp("2026-01-02T03:04:05+08:00"),
            parse_timestamp("2026-01-01T19:04:05Z")
        );
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(expiry_from_value(&json!(1_900_000_000_000i64)), Some(1_900_000_000));
    }
}
