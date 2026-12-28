mod accounts;
mod api;
mod browser;
mod capability;
mod extra_api;
mod full_api;
mod media;
mod config;
mod plugins;
#[cfg(feature = "plugin-wasm")]
mod plugin_wasm;
mod protocol;

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use clap::{Parser, Subcommand};

use api::{AppState, ChatBackend};
use browser::{BrowserConfig, BrowserDriver};
use config::{BackendKind, Config};
use protocol::{ProtocolBackend, ProtocolConfig};

#[derive(Parser)]
#[command(name = "chat2api-rs", version, about = "Local OpenAI-compatible API backed by the ChatGPT web UI")]
struct Cli {
    /// Path to a TOML config file (simple key = value subset)
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Start the OpenAI-compatible HTTP server
    Serve {
        /// Bind address, e.g. 127.0.0.1:8787
        #[arg(long)]
        bind: Option<String>,
        /// Backend: browser, protocol, or mock
        #[arg(long)]
        backend: Option<String>,
        /// Run with a mock backend (alias for --backend mock)
        #[arg(long)]
        mock: bool,
        /// Show the browser window instead of headless (browser backend only)
        #[arg(long)]
        headed: bool,
    },
    /// Manage the account pool (list/add/import/delete)
    Accounts {
        #[command(subcommand)]
        cmd: AccountsCmd,
    },
    /// Print TLS/HTTP2 fingerprint (JA3/JA4/Akamai) via an echo service
    Fingerprint {
        #[arg(long, default_value = "https://tls.peet.ws/api/all")]
        url: String,
    },
    /// Chat directly from the terminal (streaming reply to stdout)
    Chat {
        /// Message to send (multiple words are joined; omit to read stdin)
        message: Vec<String>,
        /// Model slug, e.g. gpt-5-5
        #[arg(long, default_value = "gpt-5-5")]
        model: String,
        /// Backend: protocol (default), browser, or mock
        #[arg(long, default_value = "protocol")]
        backend: String,
        /// Account-pool group to pick from (protocol backend)
        #[arg(long)]
        group: Option<String>,
        /// Enable web search (protocol backend)
        #[arg(long)]
        web_search: bool,
        /// Extended thinking ("深入思考"): thinking_effort=extended
        #[arg(long)]
        extended_thinking: bool,
        /// Thinking effort: low|medium|high|extended
        #[arg(long)]
        thinking_effort: Option<String>,
        /// Core @ capability: deep_research|deep_research_heavy|study|github
        #[arg(long)]
        capability: Option<String>,
        /// Study mode ("学习"): shorthand for --capability study
        #[arg(long)]
        study: bool,
        /// Deep Research: shorthand for --capability deep_research
        #[arg(long)]
        deep_research: bool,
        /// GitHub repo (owner/repo; repeatable); implies github capability
        #[arg(long = "github-repo")]
        github_repo: Vec<String>,
        /// Select all authorized GitHub repos
        #[arg(long)]
        github_all: bool,
        /// GitHub connector id (skip list_apps discovery)
        #[arg(long)]
        github_connector: Option<String>,
        /// Formal conversation recorded in ChatGPT history (default true;
        /// --history=false for a temporary chat with no history record)
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        history: bool,
    },
    /// Check whether the selected backend is logged in to ChatGPT
    LoginCheck {
        /// Backend: browser, protocol, or mock
        #[arg(long)]
        backend: Option<String>,
    },
    /// Inspect, validate and manage plugins
    Plugins {
        /// Plugins directory (default: CHAT2API_PLUGINS_DIR)
        #[arg(long, global = true)]
        dir: Option<PathBuf>,
        #[command(subcommand)]
        cmd: PluginsCmd,
    },
}

#[derive(Subcommand)]
enum PluginsCmd {
    /// List loaded plugins
    List,
    /// Show one plugin as JSON
    Show { id: String },
    /// Validate the plugins directory without serving
    Validate,
    /// Reload plugins from disk and report the active set
    Reload,
    /// Enable a plugin and persist enabled=true in grants.json
    Enable { id: String },
    /// Disable a plugin and persist enabled=false in grants.json
    Disable { id: String },
}

#[derive(Subcommand)]
enum AccountsCmd {
    /// List accounts (masked), optionally filtered
    List {
        #[arg(long)] group: Option<String>,
        #[arg(long)] plan_type: Option<String>,
        #[arg(long)] source_type: Option<String>,
        #[arg(long)] status: Option<String>,
        #[arg(long)] keyword: Option<String>,
    },
    /// Show one account (masked)
    Show { id: String },
    /// Add/import by access token, cookie, or session JSON (stdin)
    Add { #[arg(long)] label: Option<String>, #[arg(long)] group: Option<String> },
    /// Alias of add (bulk import shapes accepted)
    Import { #[arg(long)] label: Option<String>, #[arg(long)] group: Option<String> },
    Delete { id: String },
    Enable { id: String },
    Disable { id: String },
    /// Patch label/group/proxy (empty proxy clears it)
    Update {
        id: String,
        #[arg(long)] label: Option<String>,
        #[arg(long)] group: Option<String>,
        #[arg(long)] proxy: Option<String>,
    },
    /// List groups with counts
    Groups,
    /// Create an account group
    GroupsCreate {
        name: String,
        #[arg(long)] note: Option<String>,
        #[arg(long)] proxy: Option<String>,
    },
    /// Delete an account group (members move to --move-to or ungrouped)
    GroupsDelete {
        id: String,
        #[arg(long)] move_to: Option<String>,
    },
    /// Export accounts to a 0600 file (json|txt|zip carry credentials)
    Export {
        #[arg(long, default_value = "masked")] format: String,
        /// Output path (default: the export filename in the cwd)
        #[arg(long)] out: Option<PathBuf>,
        /// Account id to export (repeatable; default: all)
        #[arg(long = "id")] ids: Vec<String>,
        /// Overwrite --out if it exists
        #[arg(long)] force: bool,
    },
    /// Preview account selection without changing anything
    Preview {
        #[arg(long, default_value = "all")] mode: String,
        #[arg(long = "id")] ids: Vec<String>,
        #[arg(long = "exclude")] excluded_ids: Vec<String>,
        #[arg(long)] group: Option<String>,
        #[arg(long)] plan_type: Option<String>,
        #[arg(long)] source_type: Option<String>,
        #[arg(long)] status: Option<String>,
        #[arg(long)] keyword: Option<String>,
        /// text|image
        #[arg(long)] capability: Option<String>,
    },
    /// Force-refresh one account's access token via its refresh_token
    RefreshToken { id: String },
    /// Sync one account's quota/plan (refreshes an expiring token first)
    Sync { id: String },
    /// Test one account against ChatGPT and refresh image quota
    Test { id: String },
    /// Test every enabled account and refresh image quota
    Refresh,
}

/// Adapter: BrowserDriver -> api::ChatBackend
struct BrowserBackend(Arc<BrowserDriver>);

impl ChatBackend for BrowserBackend {
    fn chat<'a>(
        &'a self,
        prompt: String,
        _model: String,
        _web_search: bool,
        _thinking_effort: Option<String>,
        _history: bool,
        capability: Option<capability::Capability>,
        _group: Option<String>,
        tx: tokio::sync::mpsc::Sender<String>,
    ) -> futures_util::future::BoxFuture<'a, anyhow::Result<String>> {
        // Browser backend uses the web UI's current mode; web_search and
        // core @-capabilities are only honoured by the protocol backend.
        Box::pin(async move {
            if let Some(cap) = capability {
                anyhow::bail!(
                    "Unsupported: capability `{}` is not supported by the browser backend; use --backend protocol",
                    cap.canonical_name()
                );
            }
            self.0.chat_stream(&prompt, tx).await
        })
    }
}

/// Mock backend for tests / offline development.
struct MockBackend;

impl ChatBackend for MockBackend {
    fn chat<'a>(
        &'a self,
        prompt: String,
        _model: String,
        web_search: bool,
        thinking_effort: Option<String>,
        history: bool,
        capability: Option<capability::Capability>,
        _group: Option<String>,
        tx: tokio::sync::mpsc::Sender<String>,
    ) -> futures_util::future::BoxFuture<'a, anyhow::Result<String>> {
        Box::pin(async move {
            let capability = capability.map(|cap| match cap {
                capability::Capability::DeepResearch { heavy } => format!(
                    " [capability={}]",
                    if heavy { "deep_research_heavy" } else { "deep_research" }
                ),
                capability::Capability::Study => " [capability=study]".to_string(),
                capability::Capability::Github { config } => format!(
                    " [capability=github repos={:?} all={} connector={}]",
                    config.repos,
                    config.all,
                    config.connector_id.as_deref().unwrap_or("-")
                ),
            });
            let reply = format!(
                "[mock]{}{}{}{} echo: {}",
                capability.unwrap_or_default(),
                if web_search { " [web_search]" } else { "" },
                thinking_effort.as_deref().map(|e| format!(" [thinking_effort={e}]")).unwrap_or_default(),
                if history { " [history]" } else { " [temporary]" },
                prompt.lines().last().unwrap_or("")
            );
            for chunk in reply.as_bytes().chunks(16) {
                let _ = tx.send(String::from_utf8_lossy(chunk).into_owned()).await;
            }
            Ok(reply)
        })
    }
}

struct ProtocolBackendAdapter(Arc<ProtocolBackend>);

impl ChatBackend for ProtocolBackendAdapter {
    fn chat<'a>(
        &'a self,
        prompt: String,
        model: String,
        web_search: bool,
        thinking_effort: Option<String>,
        history: bool,
        capability: Option<capability::Capability>,
        _group: Option<String>,
        tx: tokio::sync::mpsc::Sender<String>,
    ) -> futures_util::future::BoxFuture<'a, anyhow::Result<String>> {
        Box::pin(async move {
            self.0
                .chat(
                    &prompt,
                    &model,
                    web_search,
                    thinking_effort.as_deref(),
                    history,
                    capability,
                    tx,
                )
                .await
        })
    }
}

/// Protocol backend that rotates through the account pool per request and
/// fails over to the next account when one fails before emitting any delta
/// (auth/rate-limit/other failures mark the account for cooldown). The
/// template credential is used only while the pool is completely empty
/// (so runtime imports take effect); once accounts exist, an all-cooling /
/// disabled / auth-failed pool errors instead of silently using template.
struct PooledProtocolBackend {
    template: ProtocolConfig,
    pool: Arc<accounts::AccountPool>,
    group: Option<String>,
    fallback: Arc<ProtocolBackend>,
}

/// Failover attempts per request: capability turns are never retried across
/// accounts because the turn may already have been submitted/billed upstream.
fn pool_attempt_limit(has_capability: bool) -> usize {
    if has_capability {
        1
    } else {
        5
    }
}

fn failure_kind(err: &anyhow::Error) -> accounts::FailureKind {
    let s = format!("{err:#}").to_lowercase();
    // 403 is usually a Cloudflare challenge / forbidden edge response, not
    // proof the credential is dead: cool down, never park as auth-failed.
    if s.contains("403") || s.contains("challengeblocked") || s.contains("forbidden") {
        accounts::FailureKind::Other
    } else if s.contains("unauthorized") || s.contains("401") {
        accounts::FailureKind::Auth
    } else if s.contains("429") || s.contains("rate") || s.contains("quota") {
        accounts::FailureKind::RateLimit
    } else {
        accounts::FailureKind::Other
    }
}

impl ChatBackend for PooledProtocolBackend {
    fn chat<'a>(
        &'a self,
        prompt: String,
        model: String,
        web_search: bool,
        thinking_effort: Option<String>,
        history: bool,
        capability: Option<capability::Capability>,
        group: Option<String>,
        tx: tokio::sync::mpsc::Sender<String>,
    ) -> futures_util::future::BoxFuture<'a, anyhow::Result<String>> {
        Box::pin(async move {
            // Client error, not an account failure: no pick, no failover,
            // no cooldown marking.
            if web_search && thinking_effort.is_some() {
                return Err(anyhow::anyhow!(api::SEARCH_THINKING_CONFLICT));
            }
            if let Some(cap) = &capability {
                if let Some(msg) =
                    api::capability_conflict_message(cap, web_search, thinking_effort.as_deref())
                {
                    return Err(anyhow::anyhow!(msg));
                }
                if let Some(msg) = api::capability_history_conflict_message(cap, history) {
                    return Err(anyhow::anyhow!(msg));
                }
            }
            let effective_group = group.as_deref().or(self.group.as_deref());
            let mut tried: Vec<String> = Vec::new();
            let mut last_err: Option<anyhow::Error> = None;
            let max_attempts = pool_attempt_limit(capability.is_some());
            // Fail over across at most 5 accounts per request (1 for
            // capability turns: never resubmit an already-submitted turn).
            for _ in 0..max_attempts {
                let account = match self.pool.pick_excluding(effective_group, &tried) {
                    Ok(Some(a)) => a,
                    Ok(None) => break,
                    Err(e) => return Err(e),
                };
                tried.push(account.id.clone());
                let pcfg = self.template.for_account(
                    account.access_token.clone(), account.cookie.clone(), account.proxy.clone());
                let backend = match ProtocolBackend::new(pcfg) {
                    Ok(b) => b,
                    Err(e) => { let _ = self.pool.mark_failure(&account.id, failure_kind(&e)); last_err = Some(e); continue; }
                };
                let (inner_tx, mut inner_rx) = tokio::sync::mpsc::channel::<String>(64);
                let chat = backend.chat(
                    &prompt,
                    &model,
                    web_search,
                    thinking_effort.as_deref(),
                    history,
                    capability.clone(),
                    inner_tx,
                );
                tokio::pin!(chat);
                let mut sent_any = false;
                let mut result: Option<anyhow::Result<String>> = None;
                loop {
                    tokio::select! {
                        r = chat.as_mut(), if result.is_none() => { result = Some(r); }
                        delta = inner_rx.recv() => {
                            match delta {
                                Some(d) => {
                                    if !d.is_empty() {
                                        sent_any = true;
                                        if tx.send(d).await.is_err() {
                                            return Err(anyhow::anyhow!("client disconnected"));
                                        }
                                    }
                                }
                                None => break,
                            }
                        }
                    }
                }
                match result.unwrap_or_else(|| Err(anyhow::anyhow!("chat ended without result"))) {
                    Ok(text) => { let _ = self.pool.mark_success(&account.id); return Ok(text); }
                    Err(e) => {
                        let _ = self.pool.mark_failure(&account.id, failure_kind(&e));
                        if sent_any { return Err(e); }
                        tracing::warn!("account {} failed before output, failing over: {e:#}", account.id);
                        last_err = Some(e);
                    }
                }
            }
            if tried.is_empty() {
                // Template only while pool is empty; accounts imported at
                // runtime are picked on the next request. If accounts exist
                // but none is usable, do not fall back (credential cross-talk
                // / silently billing the template account).
                let pool_empty = self.pool.list(None).map(|v| v.is_empty()).unwrap_or(false);
                if pool_empty {
                    return self
                        .fallback
                        .chat(
                            &prompt,
                            &model,
                            web_search,
                            thinking_effort.as_deref(),
                            history,
                            capability,
                            tx,
                        )
                        .await;
                }
                return Err(anyhow::anyhow!(
                    "no usable account in pool (all cooling, disabled or auth-failed); template credential not used"));
            }
            Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no usable account in pool")))
        })
    }
}

fn protocol_config(cfg: &Config) -> ProtocolConfig {
    ProtocolConfig {
        base_url: cfg.protocol_base_url.clone(),
        profile_dir: cfg.profile_dir.clone(),
        access_token: cfg.access_token.clone(),
        cookie: cfg.cookie.clone(),
        allow_profile_cookie: true,
        user_agent: cfg.user_agent.clone().unwrap_or_else(protocol::default_user_agent),
        timeout: std::time::Duration::from_millis(cfg.protocol_timeout_ms.max(1_000)),
        proxy: cfg.proxy.clone(),
        emulation: cfg.emulation.clone(),
    }
}

fn apply_backend_arg(cfg: &mut Config, backend: Option<String>, mock: bool) -> anyhow::Result<()> {
    if let Some(backend) = backend {
        cfg.backend = BackendKind::parse(&backend)?;
    }
    if mock {
        if cfg.backend != BackendKind::Browser && cfg.backend != BackendKind::Mock {
            anyhow::bail!("--mock conflicts with --backend {}", cfg.backend.as_str());
        }
        cfg.backend = BackendKind::Mock;
        cfg.mock = true;
    }
    Ok(())
}

fn browser_config(cfg: &Config) -> BrowserConfig {
    BrowserConfig {
        firefox_binary: cfg.firefox_binary.clone(),
        profile_dir: cfg.profile_dir.clone(),
        geckodriver: cfg.geckodriver.clone(),
        headless: cfg.headless,
    }
}

/// Test/sync one account: refresh an expiring access token first (when a
/// refresh_token is available), then probe quota (image + text) and plan.
async fn test_one_account(cfg: &Config, pool: &accounts::AccountPool, id: &str) -> bool {
    match full_api::sync_account(pool, &protocol_config(cfg), id).await {
        Ok(_) => true,
        Err(e) => {
            tracing::warn!("account {id} sync failed: {e:#}");
            false
        }
    }
}

/// Background account maintenance for `serve`: every
/// `CHAT2API_SYNC_INTERVAL_SECS` (default 300, 0 disables) refresh access
/// tokens expiring within 24h and sync quota for accounts not synced within
/// twice the interval, at most 3 accounts concurrently. Skipped in mock mode.
fn spawn_account_sync(
    pool: Arc<accounts::AccountPool>,
    template: ProtocolConfig,
    mock: bool,
) {
    if mock {
        return;
    }
    let interval_secs: u64 = match std::env::var("CHAT2API_SYNC_INTERVAL_SECS") {
        Ok(v) => match v.trim().parse() {
            Ok(n) => n,
            Err(_) => {
                tracing::warn!("invalid CHAT2API_SYNC_INTERVAL_SECS={v:?}, using 300");
                300
            }
        },
        Err(_) => 300,
    };
    if interval_secs == 0 {
        tracing::info!("account sync scheduler disabled (CHAT2API_SYNC_INTERVAL_SECS=0)");
        return;
    }
    tracing::info!("account sync scheduler every {interval_secs}s (refresh <=24h, quota stale >{}s)",
                   interval_secs.saturating_mul(2));
    tokio::spawn(async move {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(3));
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(interval_secs)).await;
            // Merge both due sets; an account in both is refreshed first,
            // then quota-synced, in a single task.
            let mut refresh_ids: Vec<String> = pool.due_for_refresh(86_400)
                .into_iter().map(|a| a.id).collect();
            let quota_ids: Vec<String> = pool
                .due_for_quota_sync((interval_secs.saturating_mul(2)) as i64)
                .into_iter().map(|a| a.id).collect();
            let mut ids: Vec<String> = Vec::new();
            for id in refresh_ids.iter().chain(quota_ids.iter()) {
                if !ids.contains(id) {
                    ids.push(id.clone());
                }
            }
            if ids.is_empty() {
                continue;
            }
            tracing::info!("account sync: {} due ({} refresh, {} quota)",
                           ids.len(), refresh_ids.len(), quota_ids.len());
            let mut handles = Vec::new();
            for id in ids {
                let do_refresh = refresh_ids.contains(&id);
                let do_quota = quota_ids.contains(&id);
                let pool = pool.clone();
                let template = template.clone();
                let semaphore = semaphore.clone();
                handles.push(tokio::spawn(async move {
                    let _permit = semaphore.acquire().await;
                    if do_refresh && !do_quota {
                        match full_api::refresh_account_token(&pool, &template, &id).await {
                            Ok(_) => tracing::info!("account {id}: access token refreshed"),
                            Err(e) => tracing::warn!("account {id}: token refresh failed: {e:#}"),
                        }
                    } else {
                        // sync_account refreshes an expiring token itself.
                        match full_api::sync_account(&pool, &template, &id).await {
                            Ok(_) => tracing::info!("account {id}: quota synced"),
                            Err(e) => tracing::warn!("account {id}: quota sync failed: {e:#}"),
                        }
                    }
                }));
            }
            refresh_ids.clear();
            for handle in handles {
                let _ = handle.await;
            }
        }
    });
}

fn resolve_plugins_dir(dir: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    if let Some(dir) = dir {
        return Ok(dir);
    }
    std::env::var("CHAT2API_PLUGINS_DIR")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("plugins directory not specified (use --dir or set CHAT2API_PLUGINS_DIR)"))
}

fn handle_plugins(cmd: &PluginsCmd, dir_override: Option<PathBuf>) -> anyhow::Result<String> {
    let dir = resolve_plugins_dir(dir_override)?;
    let manager = plugins::PluginManager::new();
    match cmd {
        PluginsCmd::List => {
            manager.load_dir(&dir)?;
            let infos = manager.list();
            let mut out = String::new();
            for info in infos {
                let hooks = info
                    .hooks
                    .iter()
                    .map(|(h, p)| format!("{h}@{p}"))
                    .collect::<Vec<_>>()
                    .join(",");
                out.push_str(&format!(
                    "{} name={} version={} kind={} enabled={} fail_policy={} hooks={} permissions={}\n",
                    info.id,
                    info.name,
                    info.version,
                    info.kind,
                    info.enabled,
                    serde_json::to_string(&info.fail_policy)?,
                    hooks,
                    info.effective_permissions.join(",")
                ));
            }
            Ok(out)
        }
        PluginsCmd::Show { id } => {
            manager.load_dir(&dir)?;
            let info = manager
                .get(id)
                .ok_or_else(|| anyhow::anyhow!("plugin not found: {id}"))?;
            Ok(format!("{}\n", serde_json::to_string_pretty(&info)?))
        }
        PluginsCmd::Validate => {
            let ids = manager.load_dir(&dir)?;
            Ok(format!("valid=true plugins={} ids={}\n", ids.len(), ids.join(",")))
        }
        PluginsCmd::Reload => {
            manager.load_dir(&dir)?;
            let ids = manager.reload()?;
            Ok(format!("reloaded={} ids={}\n", ids.len(), ids.join(",")))
        }
        PluginsCmd::Enable { id } | PluginsCmd::Disable { id } => {
            let enabled = matches!(cmd, PluginsCmd::Enable { .. });
            manager.load_dir(&dir)?;
            if manager.get(id).is_none() {
                anyhow::bail!("plugin not found: {id}");
            }
            plugins::persist_plugin_enabled(&dir, id, enabled)?;
            let refreshed = plugins::PluginManager::new();
            refreshed.load_dir(&dir)?;
            let active = refreshed.is_enabled(id).unwrap_or(false);
            let verb = if enabled { "enabled" } else { "disabled" };
            Ok(format!("{verb}=true id={id} active={active}\n"))
        }
    }
}

/// Write an export payload to `out` with 0600 permissions via a temp file +
/// atomic rename. Refuses to overwrite unless `force`.
fn write_export_file(out: &std::path::Path, body: &[u8], force: bool) -> anyhow::Result<()> {
    use std::io::Write;
    if out.exists() && !force {
        anyhow::bail!("{} already exists (use --force to overwrite)", out.display());
    }
    let tmp = out.with_extension(format!("tmp-{}", std::process::id()));
    {
        let mut file = std::fs::File::create(&tmp)
            .with_context(|| format!("create {}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
        file.write_all(body).context("write export file")?;
        file.sync_all().ok();
    }
    std::fs::rename(&tmp, out)
        .with_context(|| format!("rename export to {}", out.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(out, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "chat2api_rs=info".into()),
        )
        .init();

    let cli = Cli::parse();
    let mut cfg = Config::load(cli.config.as_deref())?;

    match cli.cmd {
        Cmd::Fingerprint { url } => {
            let backend = ProtocolBackend::new(protocol_config(&cfg))?;
            let info = backend.fingerprint_probe(&url).await?;
            println!("emulation={} proxy={}", cfg.emulation,
                if cfg.proxy.is_some() { "set" } else { "none" });
            println!("{}", serde_json::to_string_pretty(&info)?);
            Ok(())
        }
        Cmd::Accounts { cmd } => {
            let data_dir = std::env::var("CHAT2API_DATA_DIR").map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("data"));
            let _ = std::fs::create_dir_all(&data_dir);
            let pool = accounts::AccountPool::open(data_dir.join("accounts.db"))?;
            match cmd {
                AccountsCmd::List { group, plan_type, source_type, status, keyword } => {
                    let filter = accounts::AccountFilter {
                        group, plan_type, source_type, status,
                        enabled: None, keyword,
                    };
                    for v in pool.list_filtered(&filter) {
                        println!("{} label={} email={} group={} plan={} source={} enabled={} status={:?} token={} quota_image={:?} quota_text={:?} fail={}",
                            v.id, v.label, v.email.as_deref().unwrap_or("-"), v.group_name,
                            v.plan_type, v.source_type, v.enabled, v.status,
                            v.token_hint.as_deref().unwrap_or("-"),
                            v.quota_image, v.quota_text, v.fail_count);
                    }
                    Ok(())
                }
                AccountsCmd::Show { id } => {
                    match pool.get_view(&id)? {
                        Some(v) => println!("{}", serde_json::to_string_pretty(&v)?),
                        None => anyhow::bail!("account not found"),
                    }
                    Ok(())
                }
                AccountsCmd::Add { label, group } | AccountsCmd::Import { label, group } => {
                    use std::io::Read;
                    let mut raw = String::new();
                    std::io::stdin().read_to_string(&mut raw)?;
                    let outcome = pool.import(raw.trim(), label.as_deref(), group.as_deref())?;
                    println!("added={} skipped_duplicates={}", outcome.added.len(), outcome.skipped_duplicates);
                    for v in &outcome.added { println!("{} label={} group={}", v.id, v.label, v.group_name); }
                    Ok(())
                }
                AccountsCmd::Delete { id } => {
                    println!("deleted={}", pool.delete(&id)?);
                    Ok(())
                }
                AccountsCmd::Enable { id } => {
                    let v = pool.update(&id, accounts::AccountUpdate { enabled: Some(true), ..Default::default() })?;
                    println!("enabled={}", v.is_some());
                    Ok(())
                }
                AccountsCmd::Disable { id } => {
                    let v = pool.update(&id, accounts::AccountUpdate { enabled: Some(false), ..Default::default() })?;
                    println!("disabled={}", v.is_some());
                    Ok(())
                }
                AccountsCmd::Update { id, label, group, proxy } => {
                    let v = pool.update(&id, accounts::AccountUpdate {
                        label, group_name: group, enabled: None, proxy,
                        ..Default::default()
                    })?;
                    match v {
                        Some(v) => println!("{}", serde_json::to_string_pretty(&v)?),
                        None => anyhow::bail!("account not found"),
                    }
                    Ok(())
                }
                AccountsCmd::Groups => {
                    for g in pool.list_groups_full() {
                        println!("{} name={} accounts={} enabled={} note={}",
                            g.id, g.name, g.accounts, g.enabled,
                            g.note.as_deref().unwrap_or("-"));
                    }
                    // Ungrouped accounts have no group row; show their count too.
                    for (name, count) in pool.groups()? {
                        if name.is_empty() && count > 0 {
                            println!("- name=(ungrouped) accounts={count}");
                        }
                    }
                    Ok(())
                }
                AccountsCmd::GroupsCreate { name, note, proxy } => {
                    let g = pool.create_group(&name, note.as_deref(), proxy.as_deref());
                    if g.id.is_empty() {
                        anyhow::bail!("could not create group");
                    }
                    println!("id={} name={} accounts={} enabled={}", g.id, g.name, g.accounts, g.enabled);
                    Ok(())
                }
                AccountsCmd::GroupsDelete { id, move_to } => {
                    let group_id = pool.list_groups_full().iter()
                        .find(|g| g.id == id || g.name == id)
                        .map(|g| g.id.clone()).unwrap_or_else(|| id.clone());
                    println!("deleted={}", pool.delete_group(&group_id, move_to.as_deref()));
                    Ok(())
                }
                AccountsCmd::Export { format, out, ids, force } => {
                    let data = pool.export_accounts(
                        if ids.is_empty() { None } else { Some(ids.as_slice()) }, &format)?;
                    let count = if ids.is_empty() { pool.list(None)?.len() } else { ids.len() };
                    let out = out.unwrap_or_else(|| PathBuf::from(&data.filename));
                    write_export_file(&out, &data.body, force)?;
                    println!("exported={} format={} out={} bytes={}",
                        count, format, out.display(), data.body.len());
                    if format != "masked" {
                        println!("warning: this file contains live credentials; keep it private (0600)");
                    }
                    Ok(())
                }
                AccountsCmd::Preview { mode, ids, excluded_ids, group, plan_type,
                                       source_type, status, keyword, capability } => {
                    let selection = accounts::Selection {
                        mode, ids, excluded_ids,
                        filter: accounts::AccountFilter {
                            group, plan_type, source_type, status,
                            enabled: None, keyword,
                        },
                        capability,
                    };
                    let preview = pool.selection_preview(&selection);
                    println!("{}", serde_json::to_string_pretty(
                        &full_api::selection_preview_json(&preview))?);
                    Ok(())
                }
                AccountsCmd::RefreshToken { id } => {
                    let result = full_api::refresh_account_token(
                        &pool, &protocol_config(&cfg), &id).await?;
                    println!("id={} refreshed=true token_expires_at={}",
                        id, result.get("token_expires_at")
                            .map(|v| v.to_string()).unwrap_or_else(|| "-".into()));
                    Ok(())
                }
                AccountsCmd::Sync { id } => {
                    let result = full_api::sync_account(
                        &pool, &protocol_config(&cfg), &id).await?;
                    println!("id={} ok=true refreshed={} quota_image={} quota_text={} plan_type={}",
                        id,
                        result.get("refreshed").and_then(|v| v.as_bool()).unwrap_or(false),
                        result.get("quota_image").map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
                        result.get("quota_text").map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
                        result.get("plan_type").and_then(|v| v.as_str()).unwrap_or("-"));
                    Ok(())
                }
                AccountsCmd::Test { id } => {
                    let ok = test_one_account(&cfg, &pool, &id).await;
                    println!("id={} ok={}", id, ok);
                    if ok { Ok(()) } else { anyhow::bail!("account test failed") }
                }
                AccountsCmd::Refresh => {
                    let mut ok = 0usize; let mut bad = 0usize;
                    for v in pool.list(None)? {
                        if !v.enabled { continue; }
                        if test_one_account(&cfg, &pool, &v.id).await { ok += 1; } else { bad += 1; }
                    }
                    println!("refreshed_ok={} failed={}", ok, bad);
                    Ok(())
                }
            }
        }
        Cmd::Chat { message, model, backend, group, web_search, extended_thinking, thinking_effort,
                    capability: cli_capability, study, deep_research, github_repo, github_all,
                    github_connector, history } => {
            use std::io::Write;
            let prompt = if message.is_empty() {
                use std::io::Read;
                let mut s = String::new();
                std::io::stdin().read_to_string(&mut s)?;
                s.trim().to_string()
            } else {
                message.join(" ")
            };
            if prompt.is_empty() {
                anyhow::bail!("usage: chat2api-rs chat \"your message\" [--model gpt-5-5] [--backend protocol|browser|mock]");
            }
            apply_backend_arg(&mut cfg, Some(backend), false)?;
            // Protocol: pick an account from the pool when available.
            let mut pool_and_id: Option<(accounts::AccountPool, String)> = None;
            let backend: Arc<dyn ChatBackend> = match cfg.backend {
                BackendKind::Mock => Arc::new(MockBackend),
                BackendKind::Protocol => {
                    let mut pcfg = protocol_config(&cfg);
                    let data_dir = std::env::var("CHAT2API_DATA_DIR").map(PathBuf::from)
                        .unwrap_or_else(|_| PathBuf::from("data"));
                    if let Ok(pool) = accounts::AccountPool::open(data_dir.join("accounts.db")) {
                        let pool_has_accounts = pool.list(None).map(|v| !v.is_empty()).unwrap_or(false);
                        match pool.pick(group.as_deref()) {
                            Ok(Some(account)) => {
                                pcfg = pcfg.for_account(account.access_token.clone(),
                                    account.cookie.clone(), account.proxy.clone());
                                pool_and_id = Some((pool, account.id));
                            }
                            Ok(None) if pool_has_accounts => {
                                anyhow::bail!("no usable account in pool (all cooling, disabled or auth-failed); template credential not used");
                            }
                            _ => {}
                        }
                    }
                    Arc::new(ProtocolBackendAdapter(Arc::new(ProtocolBackend::new(pcfg)?)))
                }
                BackendKind::Browser => {
                    let driver = BrowserDriver::connect(browser_config(&cfg))
                        .await
                        .context("connect browser driver")?;
                    Arc::new(BrowserBackend(Arc::new(driver)))
                }
            };
            let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(64);
            let thinking_effort = if extended_thinking { Some("extended".to_string()) }
                else { api::normalize_thinking_effort(thinking_effort.as_deref()) };
            if web_search && thinking_effort.is_some() {
                anyhow::bail!(api::SEARCH_THINKING_CONFLICT);
            }
            let (suffix_cap, model) = capability::strip_capability_model_suffix(&model);
            let mut resolved_cap = suffix_cap;
            if let Some(name) = cli_capability.as_deref() {
                let parsed = capability::Capability::parse_name(name)
                    .map_err(|e| anyhow::anyhow!(e))?;
                parsed.validate().map_err(|e| anyhow::anyhow!(e))?;
                resolved_cap = capability::merge_capabilities(resolved_cap, Some(parsed))
                    .map_err(|e| anyhow::anyhow!(e))?;
            }
            if deep_research {
                resolved_cap = capability::merge_capabilities(
                    resolved_cap,
                    Some(capability::Capability::DeepResearch { heavy: false }),
                )
                .map_err(|e| anyhow::anyhow!(e))?;
            }
            if study {
                resolved_cap = capability::merge_capabilities(
                    resolved_cap,
                    Some(capability::Capability::Study),
                )
                .map_err(|e| anyhow::anyhow!(e))?;
            }
            if !github_repo.is_empty() || github_all || github_connector.is_some() {
                let config = capability::GithubCapability {
                    repos: github_repo,
                    all: github_all,
                    connector_id: github_connector,
                };
                capability::validate_github(&config).map_err(|e| anyhow::anyhow!(e))?;
                resolved_cap = capability::merge_capabilities(
                    resolved_cap,
                    Some(capability::Capability::Github { config }),
                )
                .map_err(|e| anyhow::anyhow!(e))?;
            }
            if let Some(cap) = &resolved_cap {
                if let Some(msg) =
                    api::capability_conflict_message(cap, web_search, thinking_effort.as_deref())
                {
                    anyhow::bail!(msg);
                }
                if let Some(msg) = api::capability_history_conflict_message(cap, history) {
                    anyhow::bail!(msg);
                }
            }
            let chat_fut = backend.chat(
                prompt,
                model,
                web_search,
                thinking_effort,
                history,
                resolved_cap,
                group,
                tx,
            );
            tokio::pin!(chat_fut);
            let result = loop {
                tokio::select! {
                    chunk = rx.recv() => {
                        if let Some(chunk) = chunk {
                            let mut out = std::io::stdout().lock();
                            let _ = out.write_all(chunk.as_bytes());
                            let _ = out.flush();
                        }
                    }
                    r = &mut chat_fut => break r,
                }
            };
            while let Ok(chunk) = rx.try_recv() {
                let mut out = std::io::stdout().lock();
                let _ = out.write_all(chunk.as_bytes());
                let _ = out.flush();
            }
            println!();
            if let Some((pool, id)) = &pool_and_id {
                match &result {
                    Ok(_) => { let _ = pool.mark_success(id); }
                    Err(e) => {
                        let _ = pool.mark_failure(id, failure_kind(e));
                    }
                }
            }
            result.map(|_| ())
        }
        Cmd::LoginCheck { backend } => {
            apply_backend_arg(&mut cfg, backend, false)?;
            match cfg.backend {
                BackendKind::Mock => {
                    println!("mock backend: no login required");
                    Ok(())
                }
                BackendKind::Protocol => {
                    let backend = ProtocolBackend::new(protocol_config(&cfg))?;
                    backend.health().await.context("protocol login check")?;
                    println!("logged in: ChatGPT protocol session verified (profile {})", cfg.profile_dir.display());
                    Ok(())
                }
                BackendKind::Browser => {
                    let driver = BrowserDriver::connect(browser_config(&cfg))
                        .await
                        .context("connect browser driver")?;
                    let ok = driver.health().await.context("health check")?;
                    if ok {
                        println!("logged in: ChatGPT web UI reachable with profile {}", cfg.profile_dir.display());
                        Ok(())
                    } else {
                        anyhow::bail!(
                            "not logged in: open Firefox with profile {} and log in to chatgpt.com first",
                            cfg.profile_dir.display()
                        )
                    }
                }
            }
        }
        Cmd::Plugins { dir, cmd } => {
            print!("{}", handle_plugins(&cmd, dir)?);
            Ok(())
        }
        Cmd::Serve { bind, backend, mock, headed } => {
            if let Some(b) = bind {
                cfg.bind = b;
            }
            apply_backend_arg(&mut cfg, backend, mock)?;
            if headed && cfg.backend != BackendKind::Browser {
                anyhow::bail!("--headed only applies to the browser backend");
            }
            if headed {
                cfg.headless = false;
            }
            let data_dir = std::env::var("CHAT2API_DATA_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("data"));
            let _ = std::fs::create_dir_all(&data_dir);
            let pool = accounts::AccountPool::open(data_dir.join("accounts.db"))
                .map(Arc::new)
                .map_err(|e| tracing::warn!("account pool unavailable: {e:#}"))
                .ok();
            let default_group = std::env::var("CHAT2API_ACCOUNT_GROUP")
                .ok()
                .map(|g| g.trim().to_string())
                .filter(|g| !g.is_empty());
            let backend: Arc<dyn ChatBackend> = match cfg.backend {
                BackendKind::Mock => {
                    tracing::warn!("mock backend enabled: no browser will be used");
                    Arc::new(MockBackend)
                }
                BackendKind::Protocol => {
                    let backend = Arc::new(ProtocolBackend::new(protocol_config(&cfg))?);
                    if let Some(pool) = pool.clone() {
                        // Always pooled (even when empty at startup) so
                        // accounts imported at runtime take effect without
                        // restart. Template health is advisory only: a bad
                        // or absent template must not block admin import.
                        let pool_has_accounts = pool.list(None).map(|v| !v.is_empty()).unwrap_or(false);
                        if pool_has_accounts {
                            tracing::info!("account pool active: rotating accounts per request");
                        } else {
                            match backend.health().await {
                                Ok(_) => tracing::info!("ChatGPT protocol login verified (pool empty, template fallback)"),
                                Err(e) => tracing::warn!("template login check failed ({e:#}); serving anyway, import an account via /api/accounts/import"),
                            }
                        }
                        Arc::new(PooledProtocolBackend {
                            template: protocol_config(&cfg),
                            pool,
                            group: default_group.clone(),
                            fallback: backend,
                        })
                    } else {
                        backend.health().await.context("protocol login check")?;
                        tracing::info!("ChatGPT protocol login verified");
                        Arc::new(ProtocolBackendAdapter(backend))
                    }
                }
                BackendKind::Browser => {
                    let driver = BrowserDriver::connect(browser_config(&cfg))
                        .await
                        .context("connect browser driver")?;
                    match driver.health().await {
                        Ok(true) => tracing::info!("ChatGPT login verified"),
                        Ok(false) => tracing::warn!(
                            "ChatGPT profile does not look logged in; requests may fail until you log in"
                        ),
                        Err(e) => tracing::warn!("login health check failed: {e:#}"),
                    }
                    Arc::new(BrowserBackend(Arc::new(driver)))
                }
            };
            if let Some(pool) = &pool {
                spawn_account_sync(pool.clone(), protocol_config(&cfg),
                                   cfg.backend == BackendKind::Mock);
            }
            let plugin_manager = Arc::new(plugins::PluginManager::new());
            let plugin_dir = std::env::var("CHAT2API_PLUGINS_DIR")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty());
            if let Some(dir) = plugin_dir {
                match plugin_manager.load_dir(&dir) {
                    Ok(ids) => tracing::info!(
                        "loaded {} plugin(s) from {}: {:?}",
                        ids.len(),
                        dir,
                        ids
                    ),
                    Err(e) => {
                        tracing::error!(
                            "failed to load plugins from {dir}: {e}; continuing with an empty plugin manager"
                        );
                    }
                }
            }
            let full_state = full_api::FullState {
                chat: backend.clone(),
                api_key: cfg.api_key.clone(),
                admin_key: std::env::var("CHAT2API_ADMIN_KEY").ok()
                    .map(|v| v.trim().to_string()).filter(|v| !v.is_empty()),
                mock: cfg.backend == BackendKind::Mock,
                protocol_template: Some(protocol_config(&cfg)),
                pool: pool.clone(),
                data_dir,
                tasks: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
                plugins: plugin_manager.clone(),
            };
            let state = AppState {
                backend,
                api_key: cfg.api_key.clone(),
                plugins: plugin_manager,
                pool: pool.clone(),
                default_group: default_group.clone(),
            };
            let host = cfg.bind.trim();
            let host = if let Some(rest) = host.strip_prefix('[') {
                rest.split(']').next().unwrap_or("")
            } else if host.matches(':').count() >= 2 {
                host // bare IPv6 without port/brackets
            } else {
                host.rsplit_once(':').map_or(host, |(h, _)| h)
            };
            let is_loopback = host.eq_ignore_ascii_case("localhost")
                || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
            if !is_loopback && cfg.api_key.as_deref().is_none_or(|k| k.is_empty()) {
                anyhow::bail!("refusing non-loopback bind {} without an API key: set CHAT2API_API_KEY (and CHAT2API_ADMIN_KEY) or bind 127.0.0.1", cfg.bind);
            }
            let listener = tokio::net::TcpListener::bind(&cfg.bind)
                .await
                .with_context(|| format!("bind {}", cfg.bind))?;
            tracing::info!("chat2api-rs listening on http://{} (backend={})", cfg.bind, cfg.backend.as_str());
            axum::serve(listener, api::router(state).merge(full_api::router(full_state))).await?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_plugins_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "chat2api-cli-{name}-{}",
            uuid::Uuid::new_v4()
        ));
        let dir = root.join("guard");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("manifest.json"),
            serde_json::to_string(&serde_json::json!({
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
        std::fs::write(dir.join("rules.json"), "[]").unwrap();
        std::fs::write(
            root.join("grants.json"),
            r#"{"com.example.guard":["request.metadata.read"]}"#,
        )
        .unwrap();
        root
    }

    #[test]
    fn pool_attempt_limit_disables_capability_failover() {
        assert_eq!(pool_attempt_limit(false), 5);
        assert_eq!(pool_attempt_limit(true), 1);
    }

    #[test]
    fn plugins_cli_subcommands_parse_with_dir() {
        for args in [
            vec!["chat2api-rs", "plugins", "list", "--dir", "/tmp/p"],
            vec!["chat2api-rs", "plugins", "--dir", "/tmp/p", "list"],
            vec!["chat2api-rs", "plugins", "--dir", "/tmp/p", "show", "x"],
            vec!["chat2api-rs", "plugins", "--dir", "/tmp/p", "validate"],
            vec!["chat2api-rs", "plugins", "--dir", "/tmp/p", "reload"],
            vec!["chat2api-rs", "plugins", "--dir", "/tmp/p", "enable", "x"],
            vec!["chat2api-rs", "plugins", "--dir", "/tmp/p", "disable", "x"],
        ] {
            let cli = Cli::try_parse_from(&args).unwrap();
            match cli.cmd {
                Cmd::Plugins { dir, .. } => assert_eq!(dir, Some(PathBuf::from("/tmp/p"))),
                _ => panic!("expected plugins command for {args:?}"),
            }
        }
    }

    #[test]
    fn plugins_cli_list_show_validate_reload_enable_disable() {
        let root = temp_plugins_root("commands");
        let id = "com.example.guard";

        let list = handle_plugins(&PluginsCmd::List, Some(root.clone())).unwrap();
        assert!(list.contains(id), "{list}");
        assert!(list.contains("enabled=true"), "{list}");

        let shown = handle_plugins(&PluginsCmd::Show { id: id.to_string() }, Some(root.clone()))
            .unwrap();
        let shown_json: serde_json::Value = serde_json::from_str(&shown).unwrap();
        assert_eq!(shown_json["id"], serde_json::json!(id));
        assert_eq!(shown_json["enabled"], serde_json::json!(true));

        let validated = handle_plugins(&PluginsCmd::Validate, Some(root.clone())).unwrap();
        assert!(validated.contains("valid=true plugins=1"), "{validated}");
        let reloaded = handle_plugins(&PluginsCmd::Reload, Some(root.clone())).unwrap();
        assert!(reloaded.contains("reloaded=1"), "{reloaded}");

        let disabled = handle_plugins(
            &PluginsCmd::Disable { id: id.to_string() },
            Some(root.clone()),
        )
        .unwrap();
        assert!(disabled.contains("disabled=true"), "{disabled}");
        assert!(disabled.contains("active=false"), "{disabled}");
        let grants: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(root.join("grants.json")).unwrap())
                .unwrap();
        assert_eq!(grants[id]["enabled"], serde_json::json!(false));
        assert_eq!(
            grants[id]["permissions"],
            serde_json::json!(["request.metadata.read"])
        );
        let listed = handle_plugins(&PluginsCmd::List, Some(root.clone())).unwrap();
        assert!(listed.contains("enabled=false"), "{listed}");

        let enabled = handle_plugins(
            &PluginsCmd::Enable { id: id.to_string() },
            Some(root.clone()),
        )
        .unwrap();
        assert!(enabled.contains("enabled=true"), "{enabled}");
        assert!(enabled.contains("active=true"), "{enabled}");
        let listed = handle_plugins(&PluginsCmd::List, Some(root.clone())).unwrap();
        assert!(listed.contains("enabled=true"), "{listed}");

        assert!(handle_plugins(
            &PluginsCmd::Show { id: "missing".to_string() },
            Some(root.clone())
        )
        .is_err());
        assert!(handle_plugins(
            &PluginsCmd::Enable { id: "missing".to_string() },
            Some(root.clone())
        )
        .is_err());
        let _ = std::fs::remove_dir_all(&root);
    }
}
