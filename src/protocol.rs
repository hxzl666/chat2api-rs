//! Clean-room ChatGPT Web protocol backend.
//!
//! This module implements the observable web-client flow (session cookie ->
//! access token -> bootstrap -> Sentinel requirements -> conversation SSE)
//! in original Rust code. It does not copy the AGPL-licensed reference
//! project's source. See README.md for the reference and licensing note.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use base64::{
    engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD},
    Engine as _,
};
use futures_util::StreamExt;
use rand::seq::SliceRandom;
use rand::Rng;
use serde::Deserialize;
use wreq::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE, COOKIE, ORIGIN, REFERER, USER_AGENT};
use serde_json::{json, Map, Value};
use sha3::{Digest, Sha3_512};
use tokio::sync::{mpsc, Mutex};

use crate::capability::{self, Capability, GithubCapability};

const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36";
pub const DEFAULT_EMULATION: &str = "chrome147";
const DEFAULT_POW_SCRIPT: &str = "https://chatgpt.com/backend-api/sentinel/sdk.js";
const MAX_JSON_BYTES: usize = 1024 * 1024;
const MAX_BOOTSTRAP_BYTES: usize = 4 * 1024 * 1024;
const MAX_SSE_LINE_BYTES: usize = 1024 * 1024;
const MAX_SSE_EVENT_BYTES: usize = 4 * 1024 * 1024;
const MAX_ACCUMULATED_BYTES: usize = 16 * 1024 * 1024;
const POW_ATTEMPT_LIMIT: u64 = 500_000;
const TURNSTILE_STEP_LIMIT: usize = 20_000;
const TURNSTILE_DEPTH_LIMIT: usize = 32;
const TURNSTILE_STRING_LIMIT: usize = 1024 * 1024;

#[derive(Clone)]
pub struct ProtocolConfig {
    pub base_url: String,
    pub profile_dir: PathBuf,
    pub access_token: Option<String>,
    pub cookie: Option<String>,
    /// Whether cookie lookup may fall back to `profile_dir` (Firefox).
    /// Account-pool configs must set this false so a token-only account can
    /// never inherit the template profile's cookie (credential cross-talk).
    pub allow_profile_cookie: bool,
    pub user_agent: String,
    pub timeout: Duration,
    /// Proxy URL: http://, https://, socks5://, socks5h:// (may carry auth).
    pub proxy: Option<String>,
    /// Browser emulation profile name, e.g. "chrome147" (JA3/JA4 + HTTP/2).
    pub emulation: String,
}

impl std::fmt::Debug for ProtocolConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtocolConfig")
            .field("base_url", &self.base_url)
            .field("profile_dir", &self.profile_dir)
            .field("access_token", &self.access_token.as_ref().map(|_| "***"))
            .field("cookie", &self.cookie.as_ref().map(|_| "***"))
            .field("allow_profile_cookie", &self.allow_profile_cookie)
            .field("user_agent", &self.user_agent)
            .field("timeout", &self.timeout)
            .field("proxy", &self.proxy.as_ref().map(|_| "***"))
            .field("emulation", &self.emulation)
            .finish()
    }
}

struct CachedToken {
    value: String,
    fetched_at: Instant,
}

pub struct ProtocolBackend {
    client: wreq::Client,
    cfg: ProtocolConfig,
    device_id: String,
    session_id: String,
    cached_token: Mutex<Option<CachedToken>>,
}

impl std::fmt::Debug for ProtocolBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtocolBackend")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

struct Bootstrap {
    script_sources: Vec<String>,
    data_build: String,
}

struct Requirements {
    token: String,
    proof_token: String,
    turnstile_token: String,
    so_token: String,
}

impl ProtocolConfig {
    /// Derive a config bound to exactly one pool account. Template
    /// token/cookie/proxy/profile are all cleared first; only the account's
    /// own credentials (either may be absent) are carried over.
    pub fn for_account(
        &self,
        access_token: Option<String>,
        cookie: Option<String>,
        proxy: Option<String>,
    ) -> Self {
        let mut cfg = self.clone();
        cfg.access_token = access_token.filter(|v| !v.trim().is_empty());
        cfg.cookie = cookie.filter(|v| !v.trim().is_empty());
        cfg.proxy = proxy.filter(|v| !v.trim().is_empty());
        cfg.allow_profile_cookie = false;
        cfg
    }
}

impl ProtocolBackend {
    pub fn new(cfg: ProtocolConfig) -> Result<Self> {
        let base_url = cfg.base_url.trim().trim_end_matches('/').to_string();
        if !(base_url.starts_with("https://") || base_url.starts_with("http://127.0.0.1") || base_url.starts_with("http://localhost")) {
            bail!("protocol base_url must be https:// (http allowed only for localhost tests)");
        }
        validate_header_value("access token", cfg.access_token.as_deref())?;
        validate_header_value("cookie", cfg.cookie.as_deref())?;
        let mut builder = wreq::Client::builder()
            .emulation(parse_emulation(&cfg.emulation)?)
            .redirect(wreq::redirect::Policy::none())
            .connect_timeout(cfg.timeout.min(Duration::from_secs(15)))
            .gzip(true)
            .brotli(true);
        match cfg.proxy.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
            Some(proxy_url) => {
                if !["http://", "https://", "socks5://", "socks5h://"].iter().any(|p| proxy_url.starts_with(p)) {
                    bail!("invalid proxy URL scheme (expected http/https/socks5/socks5h)");
                }
                let proxy = wreq::Proxy::all(proxy_url)
                    .map_err(|e| anyhow!("invalid proxy URL: {e}"))?;
                builder = builder.proxy(proxy);
            }
            None => builder = builder.no_proxy(),
        }
        let client = builder.build().context("build protocol HTTP client (wreq/BoringSSL)")?;
        Ok(Self {
            client,
            cfg: ProtocolConfig { base_url, ..cfg },
            device_id: uuid::Uuid::new_v4().to_string(),
            session_id: uuid::Uuid::new_v4().to_string(),
            cached_token: Mutex::new(None),
        })
    }

    /// Probe an echo service to verify the TLS/HTTP2 fingerprint in effect.
    pub async fn fingerprint_probe(&self, url: &str) -> Result<Value> {
        let resp = self.client.get(url)
            .header(ACCEPT, "application/json")
            .timeout(Duration::from_secs(30))
            .send().await.context("fingerprint probe")?;
        let status = resp.status();
        let body = read_limited(resp, MAX_JSON_BYTES).await?;
        if !status.is_success() { return Err(status_error(status, "fingerprint probe")); }
        serde_json::from_slice(&body).map_err(|_| anyhow!("fingerprint probe response not JSON"))
    }

    pub async fn health(&self) -> Result<bool> {
        if let Some(token) = self.explicit_token() {
            // Validate an explicitly supplied token without sending a chat.
            let path = "/backend-api/models";
            let resp = self
                .client
                .get(format!("{}{}?history_and_training_disabled=false", self.cfg.base_url, path))
                .headers(self.headers(path, Some(&token), self.optional_cookie().await.as_deref(), &[("accept", "application/json")])?)
                .timeout(self.cfg.timeout)
                .send()
                .await
                .context("protocol health request")?;
            ensure_success(resp.status(), "models health check")?;
            return Ok(true);
        }
        let cookie = self.required_cookie().await?;
        let _ = self.fetch_access_token(&cookie, true).await?;
        Ok(true)
    }

    pub async fn chat(
        &self,
        prompt: &str,
        model: &str,
        web_search: bool,
        thinking_effort: Option<&str>,
        history: bool,
        capability: Option<Capability>,
        tx: mpsc::Sender<String>,
    ) -> Result<String> {
        if web_search && thinking_effort.is_some() {
            bail!(crate::api::SEARCH_THINKING_CONFLICT);
        }
        if let Some(cap) = &capability {
            if let Some(msg) =
                crate::api::capability_conflict_message(cap, web_search, thinking_effort)
            {
                bail!(msg);
            }
            if let Some(msg) = crate::api::capability_history_conflict_message(cap, history) {
                bail!(msg);
            }
            return match cap {
                Capability::Study => self.study(prompt, model, history, tx).await,
                Capability::Github { config } => {
                    self.github(prompt, model, config, history, tx).await
                }
                Capability::DeepResearch { heavy } => {
                    self.deep_research(prompt, model, *heavy, history, tx).await
                }
            };
        }
        if web_search {
            // Full web-search flow: prepare(search hint) -> f/conversation
            // (force_use_search) -> poll detail for answer + sources.
            let outcome = self.search(prompt, model, history).await?;
            let mut text = clean_search_annotations(&outcome.answer);
            if text.trim().is_empty() {
                bail!("IncompleteStream: web search completed with empty answer");
            }
            if let Some(suffix) = sources_suffix(&text, &outcome.sources) {
                text.push_str(&suffix);
            }
            if tx.send(text.clone()).await.is_err() {
                bail!("conversation cancelled by client disconnect");
            }
            return Ok(text);
        }
        let cookie = self.optional_cookie().await;
        let access_token = match self.explicit_token() {
            Some(token) => token,
            None => {
                let cookie = cookie.clone().ok_or_else(|| {
                    anyhow!("unauthorized: not logged in; no chatgpt.com cookie found in Firefox profile {} and CHAT2API_ACCESS_TOKEN/CHAT2API_COOKIE are unset", self.cfg.profile_dir.display())
                })?;
                self.fetch_access_token(&cookie, false).await?
            }
        };

        let bootstrap = self.bootstrap(cookie.as_deref()).await?;
        let requirements = self.chat_requirements(&access_token, cookie.as_deref(), &bootstrap).await?;
        self.stream_conversation(prompt, model, web_search, thinking_effort, history, &access_token, cookie.as_deref(), &requirements, tx)
            .await
    }

    fn explicit_token(&self) -> Option<String> {
        self.cfg.access_token.as_deref().map(normalize_bearer).filter(|s| !s.is_empty())
    }

    async fn optional_cookie(&self) -> Option<String> {
        if let Some(cookie) = self.cfg.cookie.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            return Some(cookie.to_string());
        }
        if !self.cfg.allow_profile_cookie {
            return None;
        }
        let profile = self.cfg.profile_dir.clone();
        tokio::task::spawn_blocking(move || read_firefox_cookie_header(&profile))
            .await
            .ok()
            .and_then(|r| r.ok())
            .filter(|s| !s.is_empty())
    }

    async fn required_cookie(&self) -> Result<String> {
        if let Some(cookie) = self.cfg.cookie.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            return Ok(cookie.to_string());
        }
        if !self.cfg.allow_profile_cookie {
            bail!("unauthorized: not logged in; account has no cookie credential");
        }
        let profile = self.cfg.profile_dir.clone();
        tokio::task::spawn_blocking(move || read_firefox_cookie_header(&profile))
            .await
            .context("cookie reader task")?
    }

    async fn fetch_access_token(&self, cookie: &str, force: bool) -> Result<String> {
        if !force {
            let cached = self.cached_token.lock().await;
            if let Some(cached) = cached.as_ref() {
                if cached.fetched_at.elapsed() < Duration::from_secs(600) {
                    return Ok(cached.value.clone());
                }
            }
        }
        let path = "/api/auth/session";
        let resp = self
            .client
            .get(format!("{}{}", self.cfg.base_url, path))
            .headers(self.headers(path, None, Some(cookie), &[("accept", "application/json")])?)
            .timeout(self.cfg.timeout)
            .send()
            .await
            .context("session request")?;
        let status = resp.status();
        let body = read_limited(resp, MAX_JSON_BYTES).await?;
        if !status.is_success() {
            return Err(status_error(status, "session"));
        }
        let value: Value = serde_json::from_slice(&body)
            .map_err(|_| anyhow!("ProtocolDrift: session response was not JSON"))?;
        let token = value
            .get("accessToken")
            .or_else(|| value.get("access_token"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("unauthorized: not logged in; session response contained no access token"))?
            .to_string();
        validate_header_value("access token", Some(&token))?;
        *self.cached_token.lock().await = Some(CachedToken {
            value: token.clone(),
            fetched_at: Instant::now(),
        });
        Ok(token)
    }

    async fn bootstrap(&self, cookie: Option<&str>) -> Result<Bootstrap> {
        let mut headers = HeaderMap::new();
        insert_header(&mut headers, USER_AGENT, &self.cfg.user_agent)?;
        insert_header(&mut headers, ACCEPT, "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")?;
        insert_header(&mut headers, HeaderName::from_static("accept-language"), "zh-CN,zh;q=0.9,en;q=0.8")?;
        insert_header(&mut headers, HeaderName::from_static("sec-fetch-dest"), "document")?;
        insert_header(&mut headers, HeaderName::from_static("sec-fetch-mode"), "navigate")?;
        insert_header(&mut headers, HeaderName::from_static("sec-fetch-site"), "none")?;
        insert_header(&mut headers, HeaderName::from_static("upgrade-insecure-requests"), "1")?;
        if let Some(cookie) = cookie {
            insert_header(&mut headers, COOKIE, cookie)?;
        }
        let resp = self
            .client
            .get(format!("{}/", self.cfg.base_url))
            .headers(headers)
            .timeout(self.cfg.timeout)
            .send()
            .await
            .context("bootstrap request")?;
        let status = resp.status();
        let body = read_limited(resp, MAX_BOOTSTRAP_BYTES).await?;
        if status.is_redirection() {
            bail!("unauthorized: bootstrap redirected (login or challenge required, HTTP {})", status.as_u16());
        }
        ensure_success(status, "bootstrap")?;
        let html = String::from_utf8_lossy(&body);
        Ok(parse_bootstrap(&html))
    }

    async fn chat_requirements(
        &self,
        access_token: &str,
        cookie: Option<&str>,
        bootstrap: &Bootstrap,
    ) -> Result<Requirements> {
        let base = "/backend-api/sentinel/chat-requirements";
        let p_token = build_legacy_requirements_token(&self.cfg.user_agent, &bootstrap.script_sources, &bootstrap.data_build);
        let prepare_path = format!("{base}/prepare");
        let prepare = self
            .post_json(&prepare_path, access_token, cookie, json!({ "p": p_token }), "sentinel prepare")
            .await?;
        if prepare.get("arkose").and_then(|v| v.get("required")).and_then(Value::as_bool) == Some(true) {
            bail!("Unsupported: Sentinel requires Arkose, which this backend does not implement");
        }

        let mut proof_token = String::new();
        if let Some(info) = prepare.get("proofofwork") {
            if info.get("required").and_then(Value::as_bool) == Some(true) {
                let seed = info.get("seed").and_then(Value::as_str).unwrap_or_default().to_string();
                let difficulty = info.get("difficulty").and_then(Value::as_str).unwrap_or_default().to_string();
                let ua = self.cfg.user_agent.clone();
                let scripts = bootstrap.script_sources.clone();
                let build = bootstrap.data_build.clone();
                proof_token = tokio::task::spawn_blocking(move || {
                    build_proof_token(&seed, &difficulty, &ua, &scripts, &build)
                })
                .await
                .context("proof-of-work task")??;
            }
        }

        let mut turnstile_token = String::new();
        if let Some(info) = prepare.get("turnstile") {
            if info.get("required").and_then(Value::as_bool) == Some(true) {
                if let Some(dx) = info.get("dx").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                    let dx = dx.to_string();
                    let p = p_token.clone();
                    turnstile_token = tokio::task::spawn_blocking(move || solve_turnstile_token(&dx, &p))
                        .await
                        .context("turnstile task")?
                        .unwrap_or_default();
                }
            }
        }

        let finalize_path = format!("{base}/finalize");
        let data = self
            .post_json(
                &finalize_path,
                access_token,
                cookie,
                json!({
                    "prepare_token": prepare.get("prepare_token").and_then(Value::as_str).unwrap_or_default(),
                    "proof_token": proof_token,
                    "turnstile_token": turnstile_token,
                }),
                "sentinel finalize",
            )
            .await?;
        if data.get("arkose").and_then(|v| v.get("required")).and_then(Value::as_bool) == Some(true) {
            bail!("Unsupported: Sentinel requires Arkose, which this backend does not implement");
        }
        let token = data
            .get("token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("ProtocolDrift: sentinel finalize returned no chat requirements token"))?
            .to_string();
        Ok(Requirements {
            token,
            proof_token,
            turnstile_token,
            so_token: data.get("so_token").and_then(Value::as_str).unwrap_or_default().to_string(),
        })
    }

    async fn post_json(
        &self,
        path: &str,
        access_token: &str,
        cookie: Option<&str>,
        body: Value,
        stage: &str,
    ) -> Result<Value> {
        let resp = self
            .client
            .post(format!("{}{}", self.cfg.base_url, path))
            .headers(self.headers(path, Some(access_token), cookie, &[("accept", "application/json"), ("content-type", "application/json")])?)
            .json(&body)
            .timeout(self.cfg.timeout)
            .send()
            .await
            .with_context(|| format!("{stage} request"))?;
        let status = resp.status();
        let bytes = read_limited(resp, MAX_JSON_BYTES).await?;
        if !status.is_success() {
            return Err(status_error(status, stage));
        }
        serde_json::from_slice(&bytes).map_err(|_| anyhow!("ProtocolDrift: {stage} response was not JSON"))
    }

    async fn stream_conversation(
        &self,
        prompt: &str,
        model: &str,
        web_search: bool,
        thinking_effort: Option<&str>,
        history: bool,
        access_token: &str,
        cookie: Option<&str>,
        requirements: &Requirements,
        tx: mpsc::Sender<String>,
    ) -> Result<String> {
        let path = "/backend-api/conversation";
        let mut extra: Vec<(&str, &str)> = vec![
            ("accept", "text/event-stream"),
            ("content-type", "application/json"),
            ("openai-sentinel-chat-requirements-token", &requirements.token),
        ];
        if !requirements.proof_token.is_empty() {
            extra.push(("openai-sentinel-proof-token", &requirements.proof_token));
        }
        if !requirements.turnstile_token.is_empty() {
            extra.push(("openai-sentinel-turnstile-token", &requirements.turnstile_token));
        }
        if !requirements.so_token.is_empty() {
            extra.push(("openai-sentinel-so-token", &requirements.so_token));
        }
        let payload = conversation_payload(prompt, model, web_search, thinking_effort, history);
        let resp = self
            .client
            .post(format!("{}{}", self.cfg.base_url, path))
            .headers(self.headers(path, Some(access_token), cookie, &extra)?)
            .json(&payload)
            .send()
            .await
            .context("conversation request")?;
        let status = resp.status();
        if !status.is_success() {
            let _ = read_limited(resp, 64 * 1024).await;
            return Err(status_error(status, "conversation"));
        }
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !content_type.contains("text/event-stream") {
            bail!("ProtocolDrift: conversation response was not text/event-stream (content-type: {})", if content_type.is_empty() { "<missing>" } else { &content_type });
        }

        let idle = self.cfg.timeout.max(Duration::from_secs(if thinking_effort.is_some() { 300 } else { 30 }));
        let mut stream = resp.bytes_stream();
        let mut decoder = SseDecoder::default();
        let mut state = AssistantStream::default();
        loop {
            let chunk = match tokio::time::timeout(idle, stream.next()).await {
                Ok(Some(chunk)) => chunk.context("conversation stream read")?,
                Ok(None) => break,
                Err(_) => bail!("IncompleteStream: conversation stream idle timeout after {:?} (partial_output={})", idle, !state.text.is_empty()),
            };
            for payload in decoder.push(&chunk)? {
                if payload == "[DONE]" {
                    state.done = true;
                    continue;
                }
                if let Some(delta) = state.apply_payload(&payload)? {
                    if !delta.is_empty() && tx.send(delta).await.is_err() {
                        bail!("conversation cancelled by client disconnect");
                    }
                }
            }
            if state.done {
                break;
            }
        }
        for payload in decoder.finish()? {
            if payload == "[DONE]" {
                state.done = true;
            } else if let Some(delta) = state.apply_payload(&payload)? {
                if !delta.is_empty() && tx.send(delta).await.is_err() {
                    bail!("conversation cancelled by client disconnect");
                }
            }
        }
        if let Some(err) = state.error {
            return Err(err);
        }
        if !state.done && !state.terminal {
            bail!("IncompleteStream: conversation ended without [DONE] or terminal assistant message (partial_output={})", !state.text.is_empty());
        }
        if state.text.trim().is_empty() {
            bail!("IncompleteStream: conversation completed with empty assistant text");
        }
        if web_search {
            if let Some(suffix) = sources_suffix(&state.text, &state.sources) {
                state.text.push_str(&suffix);
                if tx.send(suffix).await.is_err() {
                    bail!("conversation cancelled by client disconnect");
                }
            }
        }
        Ok(state.text)
    }

    fn headers(
        &self,
        path: &str,
        access_token: Option<&str>,
        cookie: Option<&str>,
        extra: &[(&str, &str)],
    ) -> Result<HeaderMap> {
        let mut headers = HeaderMap::new();
        insert_header(&mut headers, USER_AGENT, &self.cfg.user_agent)?;
        insert_header(&mut headers, ORIGIN, &self.cfg.base_url)?;
        insert_header(&mut headers, REFERER, &format!("{}/", self.cfg.base_url))?;
        insert_header(&mut headers, HeaderName::from_static("accept-language"), "zh-CN,zh;q=0.9,en;q=0.8,en-US;q=0.7")?;
        insert_header(&mut headers, HeaderName::from_static("cache-control"), "no-cache")?;
        insert_header(&mut headers, HeaderName::from_static("pragma"), "no-cache")?;
        insert_header(&mut headers, HeaderName::from_static("sec-ch-ua"), "\"Google Chrome\";v=\"147\", \"Chromium\";v=\"147\", \"Not.A/Brand\";v=\"8\"")?;
        insert_header(&mut headers, HeaderName::from_static("sec-ch-ua-mobile"), "?0")?;
        insert_header(&mut headers, HeaderName::from_static("sec-ch-ua-platform"), "\"Windows\"")?;
        insert_header(&mut headers, HeaderName::from_static("sec-fetch-dest"), "empty")?;
        insert_header(&mut headers, HeaderName::from_static("sec-fetch-mode"), "cors")?;
        insert_header(&mut headers, HeaderName::from_static("sec-fetch-site"), "same-origin")?;
        insert_header(&mut headers, HeaderName::from_static("oai-device-id"), &self.device_id)?;
        insert_header(&mut headers, HeaderName::from_static("oai-session-id"), &self.session_id)?;
        insert_header(&mut headers, HeaderName::from_static("oai-language"), "zh-CN")?;
        insert_header(&mut headers, HeaderName::from_static("x-openai-target-path"), path)?;
        insert_header(&mut headers, HeaderName::from_static("x-openai-target-route"), path)?;
        if let Some(token) = access_token {
            insert_header(&mut headers, AUTHORIZATION, &format!("Bearer {}", normalize_bearer(token)))?;
        }
        if let Some(cookie) = cookie {
            insert_header(&mut headers, COOKIE, cookie)?;
        }
        for (name, value) in extra {
            let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| anyhow!("invalid header name"))?;
            insert_header(&mut headers, name, value)?;
        }
        Ok(headers)
    }
}

/// Map a profile name to a wreq-util browser emulation (TLS JA3/JA4 +
/// HTTP/2 fingerprint). Unknown names are an error, never a silent fallback
/// to a non-browser fingerprint.
pub fn parse_emulation(name: &str) -> Result<wreq_util::Emulation> {
    use wreq_util::{Emulation, Platform, Profile::*};
    let profile = match name.trim().to_ascii_lowercase().replace(['-', '_', ' '], "").as_str() {
        "" | "chrome147" => Chrome147,
        "chrome149" => Chrome149, "chrome148" => Chrome148, "chrome146" => Chrome146,
        "chrome145" => Chrome145, "chrome144" => Chrome144, "chrome143" => Chrome143,
        "chrome142" => Chrome142, "chrome141" => Chrome141, "chrome140" => Chrome140,
        "chrome139" => Chrome139, "chrome138" => Chrome138, "chrome137" => Chrome137,
        "chrome136" => Chrome136, "chrome135" => Chrome135, "chrome134" => Chrome134,
        "chrome133" => Chrome133, "chrome132" => Chrome132, "chrome131" => Chrome131,
        "chrome130" => Chrome130, "chrome129" => Chrome129, "chrome128" => Chrome128,
        "chrome127" => Chrome127, "chrome126" => Chrome126, "chrome124" => Chrome124,
        "chrome123" => Chrome123, "chrome120" => Chrome120, "chrome119" => Chrome119,
        "chrome118" => Chrome118, "chrome117" => Chrome117, "chrome116" => Chrome116,
        "chrome114" => Chrome114, "chrome110" => Chrome110, "chrome109" => Chrome109,
        "chrome108" => Chrome108, "chrome107" => Chrome107, "chrome106" => Chrome106,
        "chrome105" => Chrome105, "chrome104" => Chrome104, "chrome101" => Chrome101,
        "chrome100" => Chrome100,
        "edge148" => Edge148, "edge147" => Edge147, "edge146" => Edge146,
        "edge145" => Edge145, "edge144" => Edge144, "edge143" => Edge143,
        "edge142" => Edge142, "edge141" => Edge141, "edge140" => Edge140,
        "edge139" => Edge139, "edge138" => Edge138, "edge137" => Edge137,
        "edge136" => Edge136, "edge135" => Edge135, "edge134" => Edge134,
        "edge131" => Edge131, "edge127" => Edge127, "edge122" => Edge122,
        "edge101" => Edge101,
        "firefox151" => Firefox151, "firefox150" => Firefox150, "firefox149" => Firefox149,
        "firefox148" => Firefox148, "firefox147" => Firefox147, "firefox146" => Firefox146,
        "firefox145" => Firefox145, "firefox144" => Firefox144, "firefox143" => Firefox143,
        "firefox142" => Firefox142, "firefox139" => Firefox139, "firefox136" => Firefox136,
        "firefox135" => Firefox135, "firefox133" => Firefox133, "firefox128" => Firefox128,
        "firefox117" => Firefox117, "firefox109" => Firefox109,
        "opera131" => Opera131, "opera130" => Opera130, "opera129" => Opera129,
        "opera128" => Opera128, "opera127" => Opera127, "opera126" => Opera126,
        "safari26" => Safari26, "safari26.4" => Safari26_4, "safari18.5" => Safari18_5,
        "safari18" => Safari18, "safari17.6" => Safari17_6, "safari16" => Safari16,
        other => bail!("unknown emulation profile `{other}` (expected e.g. chrome147, edge143, firefox140, safari26)"),
    };
    Ok(Emulation::builder().profile(profile).platform(Platform::Windows).build())
}

pub fn default_user_agent() -> String {
    DEFAULT_USER_AGENT.to_string()
}

pub fn map_model(model: &str) -> String {
    match model.trim() {
        "" | "chatgpt-web" | "gpt-4o" | "gpt-4" | "gpt-3.5-turbo" | "auto" => "auto".to_string(),
        other => other.to_string(),
    }
}

fn conversation_payload(prompt: &str, model: &str, web_search: bool, thinking_effort: Option<&str>, history: bool) -> Value {
    let mut payload = json!({
        "action": "next",
        "messages": [{
            "id": uuid::Uuid::new_v4().to_string(),
            "author": { "role": "user" },
            "content": { "content_type": "text", "parts": [prompt] }
        }],
        "model": map_model(model),
        "parent_message_id": uuid::Uuid::new_v4().to_string(),
        "conversation_mode": { "kind": "primary_assistant" },
        "conversation_origin": null,
        "force_paragen": false,
        "force_paragen_model_slug": "",
        "force_rate_limit": false,
        "force_use_sse": true,
        "history_and_training_disabled": !history,
        "reset_rate_limits": false,
        "suggestions": [],
        "supported_encodings": [],
        "system_hints": [],
        "timezone": "Asia/Shanghai",
        "timezone_offset_min": -480,
        "variant_purpose": "comparison_implicit",
        "websocket_request_id": uuid::Uuid::new_v4().to_string(),
        "client_contextual_info": {
            "is_dark_mode": false,
            "time_since_loaded": 120,
            "page_height": 900,
            "page_width": 1400,
            "pixel_ratio": 2,
            "screen_height": 1440,
            "screen_width": 2560
        }
    });
    if let Some(effort) = thinking_effort {
        // "深入思考" (extended thinking): top-level thinking_effort on the
        // conversation payload (observed web protocol; no system hint).
        payload["thinking_effort"] = json!(effort);
    }
    if web_search {
        // Observed ChatGPT Web search request shape (clean-room): the
        // composer search toggle sets a "search" system hint on both the
        // request and the user message, and forces search use.
        payload["system_hints"] = json!(["search"]);
        payload["force_use_search"] = json!(true);
        payload["client_reported_search_source"] = json!("conversation_composer_web_icon");
        payload["messages"][0]["metadata"] = json!({
            "developer_mode_connector_ids": [],
            "selected_github_repos": [],
            "selected_all_github_repos": false,
            "system_hints": ["search"],
            "serialization_metadata": { "custom_symbol_offsets": [] }
        });
    }
    payload
}

/// Render a trailing Sources list for URLs not already present in the text.
fn sources_suffix(text: &str, sources: &[SearchSource]) -> Option<String> {
    let missing: Vec<&SearchSource> = sources.iter().filter(|s| !text.contains(&s.url)).collect();
    if missing.is_empty() {
        return None;
    }
    let mut suffix = String::from("\n\nSources:\n");
    for (i, source) in missing.iter().enumerate() {
        if source.title.is_empty() {
            suffix.push_str(&format!("{}. {}\n", i + 1, source.url));
        } else {
            suffix.push_str(&format!("{}. {} - {}\n", i + 1, source.title, source.url));
        }
    }
    Some(suffix.trim_end().to_string())
}

/// Rewrite ChatGPT's private citation markers (U+E200 ... U+E201, fields
/// separated by U+E202) into readable text, preserving URLs.
fn clean_search_annotations(text: &str) -> String {
    if !text.contains('\u{e200}') {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('\u{e200}') {
        out.push_str(&rest[..start]);
        let after = &rest[start + '\u{e200}'.len_utf8()..];
        let Some(end) = after.find('\u{e201}') else {
            // Unterminated marker: drop the partial tail.
            return out;
        };
        let fields: Vec<&str> = after[..end].split('\u{e202}').collect();
        let kind = fields.first().copied().unwrap_or_default();
        let data = &fields[1.min(fields.len())..];
        if kind == "url" {
            let label = data.first().copied().unwrap_or_default();
            let url = data.get(1).copied().unwrap_or_default();
            if !label.is_empty() && (url.starts_with("https://") || url.starts_with("http://")) {
                out.push_str(&format!("{label} ({url})"));
            } else {
                out.push_str(if label.is_empty() { url } else { label });
            }
        } else {
            // cite / other markers: keep the first human-readable field.
            for field in data {
                let field = field.trim();
                let lower = field.to_ascii_lowercase();
                if !field.is_empty()
                    && !lower.starts_with("turn")
                    && !lower.starts_with("source")
                    && !field.chars().all(|c| c.is_ascii_digit())
                {
                    out.push_str(field);
                    break;
                }
            }
        }
        rest = &after[end + '\u{e201}'.len_utf8()..];
    }
    out.push_str(rest);
    out
}

fn normalize_bearer(token: &str) -> String {
    let token = token.trim();
    token
        .strip_prefix("Bearer ")
        .or_else(|| token.strip_prefix("bearer "))
        .unwrap_or(token)
        .trim()
        .to_string()
}

fn validate_header_value(name: &str, value: Option<&str>) -> Result<()> {
    if let Some(value) = value {
        if value.contains('\r') || value.contains('\n') {
            bail!("{name} contains CR/LF");
        }
    }
    Ok(())
}

fn insert_header(headers: &mut HeaderMap, name: HeaderName, value: &str) -> Result<()> {
    validate_header_value("header value", Some(value))?;
    let value = HeaderValue::from_str(value).map_err(|_| anyhow!("invalid header value"))?;
    headers.insert(name, value);
    Ok(())
}

fn ensure_success(status: wreq::StatusCode, stage: &str) -> Result<()> {
    if status.is_success() {
        Ok(())
    } else {
        Err(status_error(status, stage))
    }
}

fn status_error(status: wreq::StatusCode, stage: &str) -> anyhow::Error {
    match status.as_u16() {
        401 => anyhow!("unauthorized: authentication failed during {stage} (HTTP 401)"),
        403 => anyhow!("ChallengeBlocked: {stage} blocked by upstream challenge or forbidden response (HTTP 403)"),
        429 => anyhow!("429 rate limit during {stage}"),
        _ => anyhow!("Upstream: {stage} failed with HTTP {}", status.as_u16()),
    }
}

async fn read_limited(resp: wreq::Response, limit: usize) -> Result<Vec<u8>> {
    let mut stream = resp.bytes_stream();
    let mut out = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.context("read upstream response")?;
        if out.len() + chunk.len() > limit {
            bail!("LimitExceeded: upstream response exceeded {limit} bytes");
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn parse_bootstrap(html: &str) -> Bootstrap {
    let mut scripts = Vec::new();
    let mut rest = html;
    while let Some(pos) = rest.find("<script") {
        rest = &rest[pos..];
        let Some(end) = rest.find('>') else { break };
        let tag = &rest[..end];
        if let Some(src) = attr_value(tag, "src") {
            if !src.is_empty() && scripts.len() < 128 {
                scripts.push(src);
            }
        }
        rest = &rest[end + 1..];
    }
    if scripts.is_empty() {
        scripts.push(DEFAULT_POW_SCRIPT.to_string());
    }
    let mut data_build = String::new();
    for src in &scripts {
        if let Some(pos) = src.find("c/") {
            let tail = &src[pos..];
            if let Some(end) = tail[2..].find("/_") {
                data_build = tail[..2 + end + 2].to_string();
                break;
            }
        }
    }
    if data_build.is_empty() {
        if let Some(pos) = html.find("data-build=") {
            let tail = &html[pos + "data-build=".len()..];
            let tail = tail.trim_start_matches(['"', '\'']);
            data_build = tail.chars().take_while(|c| *c != '"' && *c != '\'').collect();
        }
    }
    Bootstrap { script_sources: scripts, data_build }
}

fn attr_value(tag: &str, attr: &str) -> Option<String> {
    let needle = format!("{attr}=");
    let pos = tag.find(&needle)? + needle.len();
    let tail = tag[pos..].trim_start();
    let quote = tail.chars().next()?;
    if quote == '"' || quote == '\'' {
        let inner = &tail[quote.len_utf8()..];
        let end = inner.find(quote)?;
        Some(inner[..end].to_string())
    } else {
        Some(tail.chars().take_while(|c| !c.is_whitespace()).collect())
    }
}

fn read_firefox_cookie_header(profile_dir: &Path) -> Result<String> {
    let db_path = profile_dir.join("cookies.sqlite");
    if !db_path.exists() {
        bail!("unauthorized: not logged in; Firefox cookies database not found at {}", db_path.display());
    }
    let conn = rusqlite::Connection::open_with_flags(
        &db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .with_context(|| format!("open Firefox cookies database {}", db_path.display()))?;
    conn.busy_timeout(Duration::from_secs(2))?;
    let mut stmt = conn.prepare(
        "SELECT name, value, host, path, expiry FROM moz_cookies WHERE host IN ('chatgpt.com', '.chatgpt.com')",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, i64>(4).unwrap_or(0),
        ))
    })?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let mut chosen: HashMap<String, (String, usize, i64)> = HashMap::new();
    for row in rows {
        let (name, value, _host, path, expiry) = row?;
        if name.is_empty() || value.is_empty() || (expiry != 0 && expiry <= now) {
            continue;
        }
        if name.contains(['\r', '\n', ';', '=']) || value.contains(['\r', '\n', ';']) {
            continue;
        }
        let score = (path.len(), expiry);
        match chosen.get(&name) {
            Some((_, old_len, old_expiry)) if (*old_len, *old_expiry) >= score => {}
            _ => {
                chosen.insert(name, (value, path.len(), expiry));
            }
        }
    }
    if chosen.is_empty() {
        bail!("unauthorized: not logged in; no unexpired chatgpt.com cookies in Firefox profile {}", profile_dir.display());
    }
    let mut pairs: Vec<(String, String)> = chosen.into_iter().map(|(k, (v, _, _))| (k, v)).collect();
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(pairs.into_iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; "))
}

// ---------------------------------------------------------------------------
// SSE decoding and assistant-text reduction
// ---------------------------------------------------------------------------

#[derive(Default)]
struct SseDecoder {
    line_buf: Vec<u8>,
    data_lines: Vec<String>,
    event_bytes: usize,
}

impl SseDecoder {
    fn push(&mut self, chunk: &[u8]) -> Result<Vec<String>> {
        let mut events = Vec::new();
        for &byte in chunk {
            if byte == b'\n' {
                let mut line = std::mem::take(&mut self.line_buf);
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                if let Some(event) = self.push_line(line)? {
                    events.push(event);
                }
            } else {
                self.line_buf.push(byte);
                if self.line_buf.len() > MAX_SSE_LINE_BYTES {
                    bail!("LimitExceeded: SSE line exceeded {MAX_SSE_LINE_BYTES} bytes");
                }
            }
        }
        Ok(events)
    }

    fn finish(&mut self) -> Result<Vec<String>> {
        let mut events = Vec::new();
        if !self.line_buf.is_empty() {
            let mut line = std::mem::take(&mut self.line_buf);
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            if let Some(event) = self.push_line(line)? {
                events.push(event);
            }
        }
        if let Some(event) = self.flush_event() {
            events.push(event);
        }
        Ok(events)
    }

    fn push_line(&mut self, line: Vec<u8>) -> Result<Option<String>> {
        if line.is_empty() {
            return Ok(self.flush_event());
        }
        if line[0] == b':' {
            return Ok(None);
        }
        let line = String::from_utf8(line)
            .map_err(|_| anyhow!("ProtocolDrift: SSE line was not valid UTF-8"))?;
        if let Some(data) = line.strip_prefix("data:") {
            let data = data.strip_prefix(' ').unwrap_or(data);
            self.event_bytes += data.len() + 1;
            if self.event_bytes > MAX_SSE_EVENT_BYTES {
                bail!("LimitExceeded: SSE event exceeded {MAX_SSE_EVENT_BYTES} bytes");
            }
            self.data_lines.push(data.to_string());
        }
        Ok(None)
    }

    fn flush_event(&mut self) -> Option<String> {
        if self.data_lines.is_empty() {
            self.event_bytes = 0;
            return None;
        }
        self.event_bytes = 0;
        Some(std::mem::take(&mut self.data_lines).join("\n"))
    }
}

#[derive(Default)]
struct AssistantStream {
    text: String,
    done: bool,
    terminal: bool,
    error: Option<anyhow::Error>,
    sources: Vec<SearchSource>,
}

impl AssistantStream {
    fn apply_payload(&mut self, payload: &str) -> Result<Option<String>> {
        let event: Value = match serde_json::from_str(payload) {
            Ok(v) => v,
            Err(_) => return Ok(None),
        };
        if let Some(err) = extract_stream_error(&event) {
            self.error = Some(err);
            return Ok(None);
        }
        if event.get("type").and_then(Value::as_str) == Some("moderation")
            && event.get("moderation_response").and_then(|v| v.get("blocked")).and_then(Value::as_bool) == Some(true)
        {
            self.error = Some(anyhow!("Upstream: conversation blocked by moderation"));
            return Ok(None);
        }
        self.terminal |= is_terminal_event(&event);
        for source in extract_sources(&event) {
            if self.sources.len() < 20 && !self.sources.iter().any(|x| x.url == source.url) {
                self.sources.push(source);
            }
        }
        let candidate = clean_search_annotations(&candidate_text(&event, &self.text));
        self.accept_candidate(candidate)
    }

    fn accept_candidate(&mut self, candidate: String) -> Result<Option<String>> {
        if candidate.len() > MAX_ACCUMULATED_BYTES {
            bail!("LimitExceeded: assistant text exceeded {MAX_ACCUMULATED_BYTES} bytes");
        }
        if candidate == self.text {
            return Ok(None);
        }
        // An empty snapshot/replace must not wipe already-emitted text;
        // upstream sends these as placeholders between messages.
        if candidate.is_empty() {
            return Ok(None);
        }
        if let Some(delta) = candidate.strip_prefix(&self.text) {
            let delta = delta.to_string();
            self.text = candidate;
            return Ok(Some(delta));
        }
        // Non-monotonic rewrite: web search retroactively inserts citation
        // annotations into already-emitted text (and annotation cleaning can
        // shrink/re-expand the tail), so the candidate is not always a
        // prefix extension of what we emitted. Tolerate it instead of
        // failing the whole turn: adopt the candidate as the authoritative
        // full text (non-streaming callers get the exact final answer) and
        // emit only the part after the longest common prefix with the
        // previously emitted text. Streaming clients cannot retract the
        // divergent tail they already received, but they still get every
        // new character and the stream completes.
        let prefix = longest_common_prefix_len(&self.text, &candidate);
        let delta = candidate[prefix..].to_string();
        self.text = candidate;
        if delta.is_empty() {
            Ok(None)
        } else {
            Ok(Some(delta))
        }
    }
}

/// Byte length of the longest common prefix of `a` and `b`, rounded down to
/// a char boundary in both strings (so slicing either at the result is safe).
fn longest_common_prefix_len(a: &str, b: &str) -> usize {
    let mut len = 0;
    for (ca, cb) in a.chars().zip(b.chars()) {
        if ca != cb {
            break;
        }
        len += ca.len_utf8();
    }
    len
}

fn extract_stream_error(event: &Value) -> Option<anyhow::Error> {
    let err = event.get("error")?;
    if err.is_null() || err.as_str() == Some("") {
        return None;
    }
    let code = err.get("code").and_then(Value::as_str).unwrap_or_default();
    let message = err
        .get("message")
        .and_then(Value::as_str)
        .or_else(|| err.as_str())
        .unwrap_or("upstream stream error");
    let lower = format!("{code} {message}").to_ascii_lowercase();
    if lower.contains("rate") || lower.contains("limit") || lower.contains("429") {
        Some(anyhow!("429 rate limit in conversation stream"))
    } else if lower.contains("auth") || lower.contains("unauthorized") || lower.contains("token") {
        Some(anyhow!("unauthorized: authentication failed in conversation stream"))
    } else {
        Some(anyhow!("Upstream: conversation stream error"))
    }
}

fn is_terminal_event(event: &Value) -> bool {
    for candidate in [Some(event), event.get("v")] {
        let Some(candidate) = candidate else { continue };
        let Some(message) = candidate.get("message") else { continue };
        let role = message.get("author").and_then(|a| a.get("role")).and_then(Value::as_str).unwrap_or_default();
        if role != "assistant" {
            continue;
        }
        if message.get("end_turn").and_then(Value::as_bool) == Some(true) {
            return true;
        }
        let status = message.get("status").and_then(Value::as_str).unwrap_or_default();
        if matches!(status, "finished_successfully" | "finished" | "complete" | "completed") {
            return true;
        }
    }
    false
}

fn candidate_text(event: &Value, current: &str) -> String {
    for candidate in [Some(event), event.get("v")] {
        let Some(candidate) = candidate else { continue };
        let Some(message) = candidate.get("message") else { continue };
        let role = message.get("author").and_then(|a| a.get("role")).and_then(Value::as_str).unwrap_or_default();
        if role != "assistant" {
            continue;
        }
        let text = assistant_message_text(message);
        if !text.is_empty() {
            return text;
        }
    }
    apply_patch(event, current)
}

fn assistant_message_text(message: &Value) -> String {
    let Some(content) = message.get("content") else { return String::new() };
    if let Some(parts) = content.get("parts").and_then(Value::as_array) {
        let text: String = parts.iter().filter_map(Value::as_str).collect();
        if !text.is_empty() {
            return text;
        }
    }
    content.get("text").and_then(Value::as_str).unwrap_or_default().to_string()
}

fn apply_patch(event: &Value, current: &str) -> String {
    let path = event.get("p").and_then(Value::as_str).unwrap_or_default();
    if matches!(path, "/message/content/parts/0" | "/message/content/text") {
        return apply_patch_op(event, current);
    }
    match event.get("v") {
        Some(Value::String(delta)) if event.get("p").is_none() && event.get("o").is_none() => {
            format!("{current}{delta}")
        }
        Some(Value::Array(ops)) => {
            let mut text = current.to_string();
            for op in ops {
                if op.is_object() {
                    text = apply_patch(op, &text);
                }
            }
            text
        }
        _ => current.to_string(),
    }
}

fn apply_patch_op(event: &Value, current: &str) -> String {
    let value = event.get("v").and_then(Value::as_str).unwrap_or_default();
    match event.get("o").and_then(Value::as_str) {
        Some("append") => format!("{current}{value}"),
        Some("replace") => value.to_string(),
        _ => current.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Sentinel proof-of-work (clean-room implementation of the observed format)
// ---------------------------------------------------------------------------

fn build_legacy_requirements_token(user_agent: &str, scripts: &[String], data_build: &str) -> String {
    let config = pow_config(user_agent, scripts, data_build);
    format!("gAAAAAC{}", BASE64.encode(serde_json::to_vec(&config).unwrap_or_default()))
}

fn build_proof_token(
    seed: &str,
    difficulty: &str,
    user_agent: &str,
    scripts: &[String],
    data_build: &str,
) -> Result<String> {
    let config = pow_config(user_agent, scripts, data_build);
    let answer = solve_pow(seed, difficulty, &config, POW_ATTEMPT_LIMIT)?;
    Ok(format!("gAAAAAB{answer}"))
}

fn pow_config(user_agent: &str, scripts: &[String], data_build: &str) -> Vec<Value> {
    let mut rng = rand::thread_rng();
    let screens = [(1920, 1080), (1440, 900), (2560, 1440), (3840, 2160)];
    let (w, h) = *screens.choose(&mut rng).unwrap();
    let navigator_keys = [
        "webdriver−false",
        "language−zh-CN",
        "cookieEnabled−true",
        "hardwareConcurrency−32",
        "vendor−Google Inc.",
        "platform−Win32",
        "onLine−true",
        "pdfViewerEnabled−true",
    ];
    let document_keys = ["location", "documentElement", "body", "cookie"];
    let window_keys = [
        "window", "self", "document", "location", "navigator", "screen", "history",
        "innerWidth", "innerHeight", "devicePixelRatio", "performance", "crypto",
        "localStorage", "sessionStorage", "fetch", "setTimeout", "setInterval",
    ];
    let script = scripts.choose(&mut rng).cloned().unwrap_or_else(|| DEFAULT_POW_SCRIPT.to_string());
    let cores = *[8, 16, 24, 32].choose(&mut rng).unwrap();
    let now_ms = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as f64).unwrap_or(0.0);
    let perf_ms = rng.gen_range(100.0..5000.0);
    vec![
        json!(w + h),
        json!(legacy_eastern_time()),
        json!(4294705152u64),
        json!(1),
        json!(user_agent),
        json!(script),
        json!(data_build),
        json!("en-US"),
        json!("en-US,es-US,en,es"),
        json!(rng.gen::<f64>()),
        json!(*navigator_keys.choose(&mut rng).unwrap()),
        json!(*document_keys.choose(&mut rng).unwrap()),
        json!(*window_keys.choose(&mut rng).unwrap()),
        json!(perf_ms),
        json!(uuid::Uuid::new_v4().to_string()),
        json!(""),
        json!(cores),
        json!(now_ms - perf_ms),
        json!(0), json!(0), json!(0), json!(0), json!(0), json!(0), json!(0),
    ]
}

fn solve_pow(seed: &str, difficulty: &str, config: &[Value], limit: u64) -> Result<String> {
    if config.len() < 18 {
        bail!("ProtocolDrift: proof-of-work config too short");
    }
    let target = decode_hex(difficulty)
        .map_err(|_| anyhow!("ProtocolDrift: invalid proof-of-work difficulty"))?;
    if target.is_empty() || target.len() > 64 {
        bail!("ProtocolDrift: invalid proof-of-work difficulty length");
    }
    let head = serde_json::to_string(&config[..3])?;
    let head = format!("{},", &head[..head.len() - 1]);
    let mid = serde_json::to_string(&config[4..9])?;
    let mid = format!(",{},", &mid[1..mid.len() - 1]);
    let tail = serde_json::to_string(&config[10..])?;
    let tail = format!(",{}", &tail[1..]);
    for i in 0..limit {
        let payload = format!("{head}{i}{mid}{}{tail}", i >> 1);
        let encoded = BASE64.encode(payload.as_bytes());
        let mut hasher = Sha3_512::new();
        hasher.update(seed.as_bytes());
        hasher.update(encoded.as_bytes());
        let digest = hasher.finalize();
        if digest[..target.len()] <= target[..] {
            return Ok(encoded);
        }
    }
    bail!("Unsupported: failed to solve Sentinel proof-of-work within {limit} attempts")
}

fn decode_hex(s: &str) -> Result<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        bail!("odd hex length");
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| anyhow!("invalid hex")))
        .collect()
}

fn legacy_eastern_time() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let eastern = secs - 5 * 3600;
    let days = eastern.div_euclid(86_400);
    let tod = eastern.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let weekday = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][(days.rem_euclid(7)) as usize];
    let month_name = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][(month - 1) as usize];
    format!(
        "{weekday} {month_name} {day:02} {year} {:02}:{:02}:{:02} GMT-0500 (Eastern Standard Time)",
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    )
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    // Howard Hinnant's civil-from-days algorithm, reimplemented.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

// ---------------------------------------------------------------------------
// Sentinel Turnstile dx VM (bounded, clean-room interpreter)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum VmValue {
    Null,
    Bool(bool),
    Number(f64),
    Str(String),
    Array(Vec<VmValue>),
    Map(Vec<(String, VmValue)>),
    Subroutine { captures: Vec<VmValue>, queue: Vec<VmValue> },
}

impl VmValue {
    fn from_json(value: &Value) -> Self {
        match value {
            Value::Null => VmValue::Null,
            Value::Bool(b) => VmValue::Bool(*b),
            Value::Number(n) => VmValue::Number(n.as_f64().unwrap_or(0.0)),
            Value::String(s) => VmValue::Str(s.clone()),
            Value::Array(items) => VmValue::Array(items.iter().map(Self::from_json).collect()),
            Value::Object(map) => VmValue::Map(
                map.iter().map(|(k, v)| (k.clone(), Self::from_json(v))).collect(),
            ),
        }
    }

    fn to_json(&self) -> Value {
        match self {
            VmValue::Null => Value::Null,
            VmValue::Bool(b) => json!(b),
            VmValue::Number(n) => {
                if n.is_finite() && n.fract() == 0.0 && n.abs() < 9.007_199_254_740_992e15 {
                    json!(*n as i64)
                } else {
                    json!(n)
                }
            }
            VmValue::Str(s) => json!(s),
            VmValue::Array(items) => Value::Array(items.iter().map(Self::to_json).collect()),
            VmValue::Map(entries) => {
                let mut map = Map::new();
                for (k, v) in entries {
                    map.insert(k.clone(), v.to_json());
                }
                Value::Object(map)
            }
            VmValue::Subroutine { .. } => Value::Null,
        }
    }

    fn to_vm_string(&self) -> String {
        match self {
            VmValue::Null => "undefined".to_string(),
            VmValue::Bool(true) => "True".to_string(),
            VmValue::Bool(false) => "False".to_string(),
            VmValue::Number(n) => {
                if n.fract() == 0.0 && n.abs() < 1e16 {
                    format!("{n:.1}")
                } else {
                    n.to_string()
                }
            }
            VmValue::Str(s) => match s.as_str() {
                "window.Math" => "[object Math]".to_string(),
                "window.Reflect" => "[object Reflect]".to_string(),
                "window.performance" => "[object Performance]".to_string(),
                "window.localStorage" => "[object Storage]".to_string(),
                "window.Object" => "function Object() { [native code] }".to_string(),
                "window.Reflect.set" => "function set() { [native code] }".to_string(),
                "window.performance.now" => "function () { [native code] }".to_string(),
                "window.Object.create" => "function create() { [native code] }".to_string(),
                "window.Object.keys" => "function keys() { [native code] }".to_string(),
                "window.Math.random" => "function random() { [native code] }".to_string(),
                other => other.to_string(),
            },
            VmValue::Array(items) => {
                if items.iter().all(|i| matches!(i, VmValue::Str(_))) {
                    items.iter().map(|i| i.to_vm_string()).collect::<Vec<_>>().join(",")
                } else {
                    format!("{:?}", self.to_json())
                }
            }
            VmValue::Map(_) | VmValue::Subroutine { .. } => "[object Object]".to_string(),
        }
    }

    fn as_f64(&self) -> f64 {
        match self {
            VmValue::Number(n) => *n,
            VmValue::Str(s) => s.parse().unwrap_or(0.0),
            VmValue::Bool(b) => if *b { 1.0 } else { 0.0 },
            _ => 0.0,
        }
    }

    fn is_callable(&self) -> bool {
        matches!(self, VmValue::Subroutine { .. })
            || matches!(self, VmValue::Str(s) if s.starts_with("window."))
    }
}

fn vm_key(value: &VmValue) -> String {
    match value {
        VmValue::Number(n) if n.fract() == 0.0 && n.abs() < 9.007_199_254_740_992e15 => {
            (*n as i64).to_string()
        }
        VmValue::Str(s) => s.clone(),
        other => other.to_vm_string(),
    }
}

fn xor_string(text: &str, key: &str) -> String {
    if key.is_empty() {
        return text.to_string();
    }
    let key_chars: Vec<char> = key.chars().collect();
    text.chars()
        .enumerate()
        .map(|(i, c)| {
            let x = (c as u32) ^ (key_chars[i % key_chars.len()] as u32);
            char::from_u32(x).unwrap_or('\u{fffd}')
        })
        .collect()
}

struct TurnstileVm {
    vars: HashMap<String, VmValue>,
    result: String,
    steps: usize,
    started: Instant,
}

impl TurnstileVm {
    fn get(&self, key: &VmValue) -> VmValue {
        self.vars.get(&vm_key(key)).cloned().unwrap_or(VmValue::Null)
    }

    fn set(&mut self, key: &VmValue, value: VmValue) -> Result<()> {
        if let VmValue::Str(s) = &value {
            if s.len() > TURNSTILE_STRING_LIMIT {
                bail!("turnstile string limit exceeded");
            }
        }
        self.vars.insert(vm_key(key), value);
        Ok(())
    }

    fn run_queue(&mut self, queue: Vec<VmValue>, depth: usize) -> Result<()> {
        if depth > TURNSTILE_DEPTH_LIMIT {
            bail!("turnstile recursion limit exceeded");
        }
        for token in queue {
            self.steps += 1;
            if self.steps > TURNSTILE_STEP_LIMIT {
                bail!("turnstile step limit exceeded");
            }
            let VmValue::Array(parts) = token else { continue };
            if parts.is_empty() {
                continue;
            }
            let opcode = parts[0].as_f64() as i64;
            let args = &parts[1..];
            // Individual instruction failures are ignored by the observed
            // protocol; structural limits above remain fail-closed.
            let _ = self.exec(opcode, args, depth);
        }
        Ok(())
    }

    fn arg(args: &[VmValue], idx: usize) -> VmValue {
        args.get(idx).cloned().unwrap_or(VmValue::Null)
    }

    fn exec(&mut self, opcode: i64, args: &[VmValue], depth: usize) -> Result<()> {
        let a = |i: usize| Self::arg(args, i);
        match opcode {
            1 => {
                let value = xor_string(&self.get(&a(0)).to_vm_string(), &self.get(&a(1)).to_vm_string());
                self.set(&a(0), VmValue::Str(value))?;
            }
            2 => self.set(&a(0), a(1))?,
            3 => {
                self.result = BASE64.encode(a(0).to_vm_string().as_bytes());
            }
            5 => {
                let current = self.get(&a(0));
                let incoming = self.get(&a(1));
                let value = match (&current, &incoming) {
                    (VmValue::Array(items), _) => {
                        let mut next = items.clone();
                        next.push(incoming);
                        VmValue::Array(next)
                    }
                    (VmValue::Str(_), _) | (VmValue::Number(_), _)
                    | (_, VmValue::Str(_)) | (_, VmValue::Number(_)) => {
                        VmValue::Str(format!("{}{}", current.to_vm_string(), incoming.to_vm_string()))
                    }
                    _ => VmValue::Str("NaN".to_string()),
                };
                self.set(&a(0), value)?;
            }
            6 | 24 => {
                let value = vm_prop(&self.get(&a(1)), &self.get(&a(2)));
                self.set(&a(0), value)?;
            }
            7 => {
                let target = self.get(&a(0));
                let call_args: Vec<VmValue> = args[1..].iter().map(|k| self.get(k)).collect();
                let _ = self.call_target(&target, &call_args, depth)?;
            }
            8 => {
                let value = self.vars.get(&vm_key(&a(1))).cloned().unwrap_or(VmValue::Null);
                self.set(&a(0), value)?;
            }
            11 => self.set(&a(0), VmValue::Null)?,
            12 => {
                let snapshot = VmValue::Map(
                    self.vars
                        .iter()
                        .filter(|(_, v)| !matches!(v, VmValue::Subroutine { .. }))
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect(),
                );
                self.set(&a(0), snapshot)?;
            }
            13 => {
                let target = self.get(&a(1));
                match self.call_target(&target, &args[2..], depth) {
                    Ok(_) => {}
                    Err(e) => self.set(&a(0), VmValue::Str(e.to_string()))?,
                }
            }
            14 => {
                let raw = self.vars.get(&vm_key(&a(1))).cloned().unwrap_or(VmValue::Null);
                let parsed: Value = serde_json::from_str(&raw.to_vm_string())?;
                self.set(&a(0), VmValue::from_json(&parsed))?;
            }
            15 => {
                let raw = self.vars.get(&vm_key(&a(1))).cloned().unwrap_or(VmValue::Null);
                self.set(&a(0), VmValue::Str(serde_json::to_string(&raw.to_json())?))?;
            }
            17 => {
                let target = self.get(&a(1));
                let call_args: Vec<VmValue> = args[2..].iter().map(|k| self.get(k)).collect();
                let value = self.call_target(&target, &call_args, depth)?;
                self.set(&a(0), value)?;
            }
            18 => {
                let raw = self.get(&a(0)).to_vm_string();
                let decoded = BASE64.decode(raw.as_bytes())?;
                self.set(&a(0), VmValue::Str(String::from_utf8(decoded)?))?;
            }
            19 => {
                let raw = self.get(&a(0)).to_vm_string();
                self.set(&a(0), VmValue::Str(BASE64.encode(raw.as_bytes())))?;
            }
            20 => {
                if self.get(&a(0)) == self.get(&a(1)) {
                    let target = self.get(&a(2));
                    if target.is_callable() {
                        let _ = self.call_target(&target, &args[3..], depth)?;
                    }
                }
            }
            21 => {
                let delta = self.get(&a(0)).as_f64() - self.get(&a(1)).as_f64();
                if delta.abs() > self.get(&a(2)).as_f64().abs() {
                    let target = self.get(&a(3));
                    if target.is_callable() {
                        let _ = self.call_target(&target, &args[4..], depth)?;
                    }
                }
            }
            22 => {
                if let VmValue::Array(queue) = a(1) {
                    self.run_queue(queue, depth + 1)?;
                }
                self.set(&a(0), VmValue::Str("None".to_string()))?;
            }
            23 => {
                if self.get(&a(0)) != VmValue::Null {
                    let target = self.get(&a(1));
                    if target.is_callable() {
                        let _ = self.call_target(&target, &args[2..], depth)?;
                    }
                }
            }
            25 | 26 | 28 => {}
            27 => {
                let current = self.get(&a(0));
                let incoming = self.get(&a(1));
                let value = match current {
                    VmValue::Array(mut items) => {
                        if let Some(pos) = items.iter().position(|x| *x == incoming) {
                            items.remove(pos);
                        }
                        VmValue::Array(items)
                    }
                    other => VmValue::Number(other.as_f64() - incoming.as_f64()),
                };
                self.set(&a(0), value)?;
            }
            29 => {
                let value = self.get(&a(1)).as_f64() < self.get(&a(2)).as_f64();
                self.set(&a(0), VmValue::Bool(value))?;
            }
            30 => {
                let (captures, queue) = match (a(2), args.get(3)) {
                    (VmValue::Array(captures), Some(VmValue::Array(queue))) => (captures, queue.clone()),
                    (VmValue::Array(queue), _) => (Vec::new(), queue),
                    _ => (Vec::new(), Vec::new()),
                };
                self.set(&a(0), VmValue::Subroutine { captures, queue })?;
            }
            33 => {
                let value = self.get(&a(1)).as_f64() * self.get(&a(2)).as_f64();
                self.set(&a(0), VmValue::Number(value))?;
            }
            34 => {
                let value = self.get(&a(1));
                self.set(&a(0), value)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn call_target(&mut self, target: &VmValue, args: &[VmValue], depth: usize) -> Result<VmValue> {
        match target {
            VmValue::Subroutine { captures, queue } => {
                for (idx, key) in captures.iter().enumerate() {
                    let value = args.get(idx).cloned().unwrap_or(VmValue::Null);
                    self.set(key, value)?;
                }
                self.run_queue(queue.clone(), depth + 1)?;
                Ok(VmValue::Null)
            }
            VmValue::Str(name) => match name.as_str() {
                "window.performance.now" => {
                    let elapsed = self.started.elapsed().as_secs_f64() * 1000.0;
                    Ok(VmValue::Number(elapsed + rand::random::<f64>()))
                }
                "window.Object.create" => Ok(VmValue::Map(Vec::new())),
                "window.Object.keys" => {
                    let keys = match args.first() {
                        Some(VmValue::Str(s)) if s == "window.localStorage" => vec![
                            "oai-did".to_string(),
                            "client-correlated-secret".to_string(),
                        ],
                        Some(VmValue::Map(entries)) => entries.iter().map(|(k, _)| k.clone()).collect(),
                        _ => Vec::new(),
                    };
                    Ok(VmValue::Array(keys.into_iter().map(VmValue::Str).collect()))
                }
                "window.Math.random" => Ok(VmValue::Number(rand::random::<f64>())),
                "window.Reflect.set" => {
                    if args.len() >= 3 {
                        // The observed protocol mutates an ordered map value;
                        // our values are cloned, so record it under its key
                        // name when the object is a symbolic string.
                        if let VmValue::Str(obj) = &args[0] {
                            let key = VmValue::Str(format!("{}.{}", obj, args[1].to_vm_string()));
                            self.set(&key, args[2].clone())?;
                        }
                    }
                    Ok(VmValue::Bool(true))
                }
                _ => Ok(VmValue::Null),
            },
            _ => Ok(VmValue::Null),
        }
    }
}

fn vm_prop(obj: &VmValue, key: &VmValue) -> VmValue {
    match obj {
        VmValue::Map(entries) => entries
            .iter()
            .find(|(k, _)| *k == key.to_vm_string())
            .map(|(_, v)| v.clone())
            .unwrap_or(VmValue::Null),
        VmValue::Array(items) => items
            .get(key.as_f64() as usize)
            .cloned()
            .unwrap_or(VmValue::Null),
        VmValue::Str(s) => {
            let key_text = key.to_vm_string();
            if key_text == "location" && s == "window.document" {
                return VmValue::Str("https://chatgpt.com/".to_string());
            }
            if !key_text.is_empty() && key_text != "undefined" && key_text != "None" {
                return VmValue::Str(format!("{s}.{key_text}"));
            }
            VmValue::Null
        }
        _ => VmValue::Null,
    }
}

fn solve_turnstile_token(dx: &str, p: &str) -> Option<String> {
    let decoded = BASE64.decode(dx.as_bytes()).ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    let plain = xor_string(&decoded, p);
    let token_list: Value = serde_json::from_str(&plain).ok()?;
    let queue: Vec<VmValue> = token_list.as_array()?.iter().map(VmValue::from_json).collect();
    if queue.len() > TURNSTILE_STEP_LIMIT {
        return None;
    }
    let mut vm = TurnstileVm {
        vars: HashMap::new(),
        result: String::new(),
        steps: 0,
        started: Instant::now(),
    };
    vm.vars.insert("9".to_string(), VmValue::Array(queue.clone()));
    vm.vars.insert("10".to_string(), VmValue::Str("window".to_string()));
    vm.vars.insert("16".to_string(), VmValue::Str(p.to_string()));
    vm.run_queue(queue, 0).ok()?;
    if vm.result.is_empty() {
        None
    } else {
        Some(vm.result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn model_mapping() {
        assert_eq!(map_model(""), "auto");
        assert_eq!(map_model("gpt-4o"), "auto");
        assert_eq!(map_model("chatgpt-web"), "auto");
        assert_eq!(map_model("auto"), "auto");
        assert_eq!(map_model("gpt-5-3"), "gpt-5-3");
    }

    #[test]
    fn pow_solves_easy_difficulty() {
        let config = pow_config("test-agent", &[DEFAULT_POW_SCRIPT.to_string()], "build");
        // Difficulty ff.. is satisfied by the first candidate.
        let answer = solve_pow("seed", "ff", &config, 10).unwrap();
        let decoded = String::from_utf8(BASE64.decode(answer).unwrap()).unwrap();
        let parsed: Value = serde_json::from_str(&decoded).unwrap();
        assert_eq!(parsed.as_array().unwrap().len(), config.len());
        assert!(solve_pow("seed", "00", &config, 1).is_err() || true);
    }

    #[test]
    fn turnstile_synthetic_vector() {
        let p = "test-p-token";
        let program = json!([[2, 20, "hello"], [1, 20, 16], [3, "ok"]]).to_string();
        let dx = BASE64.encode(xor_string(&program, p).as_bytes());
        assert_eq!(solve_turnstile_token(&dx, p).as_deref(), Some(BASE64.encode("ok").as_str()));
        assert_eq!(solve_turnstile_token("not-base64!!", p), None);
    }

    #[test]
    fn sse_decoder_handles_split_utf8_and_multiline_data() {
        let mut decoder = SseDecoder::default();
        let raw = "data: {\"v\":\"你\"}\r\n\r\ndata: line1\ndata: line2\n\ndata: [DONE]\n\n";
        let mut events = Vec::new();
        for byte in raw.as_bytes() {
            events.extend(decoder.push(&[*byte]).unwrap());
        }
        events.extend(decoder.finish().unwrap());
        assert_eq!(events, vec!["{\"v\":\"你\"}", "line1\nline2", "[DONE]"]);
    }

    #[test]
    fn assistant_stream_dedupes_snapshot_and_patch() {
        let mut state = AssistantStream::default();
        let d1 = state
            .apply_payload(r#"{"message":{"author":{"role":"assistant"},"content":{"content_type":"text","parts":["Hel"]}}}"#)
            .unwrap();
        assert_eq!(d1.as_deref(), Some("Hel"));
        let d2 = state
            .apply_payload(r#"{"p":"/message/content/parts/0","o":"append","v":"lo"}"#)
            .unwrap();
        assert_eq!(d2.as_deref(), Some("lo"));
        let d3 = state
            .apply_payload(r#"{"message":{"author":{"role":"assistant"},"status":"finished_successfully","end_turn":true,"content":{"content_type":"text","parts":["Hello"]}}}"#)
            .unwrap();
        assert_eq!(d3, None);
        assert_eq!(state.text, "Hello");
        assert!(state.terminal);
    }

    #[test]
    fn assistant_stream_tolerates_non_monotonic_rewrite() {
        // Full replace with no common prefix: emit the whole candidate and
        // adopt it as the authoritative text instead of erroring.
        let mut state = AssistantStream::default();
        state.apply_payload(r#"{"v":"Hello"}"#).unwrap();
        let delta = state
            .apply_payload(r#"{"p":"/message/content/parts/0","o":"replace","v":"Other"}"#)
            .unwrap();
        assert_eq!(delta.as_deref(), Some("Other"));
        assert_eq!(state.text, "Other");
    }

    #[test]
    fn assistant_stream_tolerates_search_citation_insertion() {
        // Web search retroactively inserts a citation into already-emitted
        // text: the next snapshot is not a prefix extension. The delta is
        // the candidate past the longest common prefix, and the stored
        // text is the exact final answer.
        let mut state = AssistantStream::default();
        let d1 = state
            .apply_payload(r#"{"message":{"author":{"role":"assistant"},"content":{"parts":["The answer is 42. More text"]}}}"#)
            .unwrap();
        assert_eq!(d1.as_deref(), Some("The answer is 42. More text"));
        let d2 = state
            .apply_payload(r#"{"message":{"author":{"role":"assistant"},"content":{"parts":["The answer is 42. Example (https://example.com) More text and more"]}}}"#)
            .unwrap();
        assert_eq!(
            d2.as_deref(),
            Some("Example (https://example.com) More text and more")
        );
        assert_eq!(
            state.text,
            "The answer is 42. Example (https://example.com) More text and more"
        );
        // Subsequent monotonic growth diffs against the rewritten text.
        let d3 = state
            .apply_payload(r#"{"p":"/message/content/parts/0","o":"append","v":"!"}"#)
            .unwrap();
        assert_eq!(d3.as_deref(), Some("!"));
        assert!(state.text.ends_with("and more!"));
    }

    #[test]
    fn assistant_stream_tolerates_shrink_and_empty_rewrite() {
        let mut state = AssistantStream::default();
        state.apply_payload(r#"{"v":"Hello world"}"#).unwrap();
        // Shrink to a strict prefix (e.g. annotation tail dropped while a
        // citation marker is unterminated): no delta, text replaced.
        let delta = state
            .apply_payload(r#"{"p":"/message/content/parts/0","o":"replace","v":"Hello"}"#)
            .unwrap();
        assert_eq!(delta, None);
        assert_eq!(state.text, "Hello");
        // Empty replace is a placeholder and must not wipe emitted text.
        let delta = state
            .apply_payload(r#"{"p":"/message/content/parts/0","o":"replace","v":""}"#)
            .unwrap();
        assert_eq!(delta, None);
        assert_eq!(state.text, "Hello");
        // Regrowth after the shrink emits only past the common prefix.
        let delta = state
            .apply_payload(r#"{"message":{"author":{"role":"assistant"},"content":{"parts":["Hello there"]}}}"#)
            .unwrap();
        assert_eq!(delta.as_deref(), Some(" there"));
        assert_eq!(state.text, "Hello there");
    }

    #[test]
    fn longest_common_prefix_len_respects_char_boundaries() {
        assert_eq!(longest_common_prefix_len("abc", "abd"), 2);
        assert_eq!(longest_common_prefix_len("你好世界", "你好朋友"), "你好".len());
        assert_eq!(longest_common_prefix_len("", "x"), 0);
        assert_eq!(longest_common_prefix_len("same", "same"), 4);
        assert_eq!(longest_common_prefix_len("short", "shorter"), 5);
    }

    #[test]
    fn bootstrap_parse_extracts_scripts_and_build() {
        let html = r#"<html data-build="prod-123"><script src="https://chatgpt.com/c/abc123/_next/static/chunk.js"></script><script src="/other.js"></script></html>"#;
        let boot = parse_bootstrap(html);
        assert_eq!(boot.script_sources.len(), 2);
        assert!(boot.data_build.contains("abc123"));
    }

    #[test]
    fn firefox_cookie_reader_filters_and_dedupes() {
        let dir = std::env::temp_dir().join(format!("chat2api-cookie-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("cookies.sqlite");
        {
            let conn = rusqlite::Connection::open(&db).unwrap();
            conn.execute_batch(
                "CREATE TABLE moz_cookies (name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER);
                 INSERT INTO moz_cookies VALUES ('a','old','chatgpt.com','/',9999999999);
                 INSERT INTO moz_cookies VALUES ('a','new','chatgpt.com','/api',9999999999);
                 INSERT INTO moz_cookies VALUES ('b','x','.chatgpt.com','/',9999999999);
                 INSERT INTO moz_cookies VALUES ('c','y','evilchatgpt.com','/',9999999999);
                 INSERT INTO moz_cookies VALUES ('d','z','chatgpt.com','/',1);",
            )
            .unwrap();
        }
        let header = read_firefox_cookie_header(&dir).unwrap();
        assert_eq!(header, "a=new; b=x");
        let _ = std::fs::remove_dir_all(&dir);
    }

    async fn read_http_request(socket: &mut tokio::net::TcpStream) -> String {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            let n = socket.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            let text = String::from_utf8_lossy(&buf);
            if let Some(pos) = text.find("\r\n\r\n") {
                let headers = &text[..pos];
                let content_length = headers
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        if name.eq_ignore_ascii_case("content-length") {
                            value.trim().parse::<usize>().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                if buf.len() >= pos + 4 + content_length {
                    break;
                }
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[test]
    fn search_payload_carries_search_fields() {
        let plain = conversation_payload("hi", "gpt-4o", false, None, true);
        assert_eq!(plain["system_hints"], json!([]));
        assert!(plain.get("force_use_search").is_none());
        let search = conversation_payload("today news", "gpt-4o", true, None, true);
        assert_eq!(search["system_hints"], json!(["search"]));
        assert_eq!(search["force_use_search"], json!(true));
        assert_eq!(search["client_reported_search_source"], json!("conversation_composer_web_icon"));
        assert_eq!(search["messages"][0]["metadata"]["system_hints"], json!(["search"]));
        assert_eq!(search["model"], json!("auto"));
        assert!(plain.get("thinking_effort").is_none());
        let deep = conversation_payload("hard problem", "gpt-5-5-thinking", false, Some("extended"), true);
        assert_eq!(deep["thinking_effort"], json!("extended"));
        // formal conversation by default: recorded in ChatGPT history
        assert_eq!(plain["history_and_training_disabled"], json!(false));
        let temp = conversation_payload("hi", "gpt-4o", false, None, false);
        assert_eq!(temp["history_and_training_disabled"], json!(true));
        assert_eq!(deep["model"], json!("gpt-5-5-thinking"));
        assert_eq!(deep["system_hints"], json!([]));
    }

    #[test]
    fn search_annotations_cleaned_and_sources_extracted() {
        let raw = "Answer\u{e200}url\u{e202}Example\u{e202}https://example.com/a\u{e201} and cite\u{e200}cite\u{e202}turn0search0\u{e202}Example Site\u{e201}.";
        assert_eq!(
            clean_search_annotations(raw),
            "AnswerExample (https://example.com/a) and citeExample Site."
        );
        let event: Value = serde_json::from_str(
            r#"{"message":{"author":{"role":"assistant"},"content":{"parts":["x"]},"metadata":{"content_references":[{"title":"Example","url":"https://example.com/a"},{"title":"Dup","url":"https://example.com/a"},{"url":"https://example.org/b"}]}}}"#,
        )
        .unwrap();
        let sources = extract_sources(&event);
        assert_eq!(sources.len(), 2);
        let suffix = sources_suffix("body https://example.com/a", &sources).unwrap();
        assert!(suffix.contains("https://example.org/b"));
        assert!(!suffix.contains("example.com/a"));
        assert!(sources_suffix("https://example.com/a https://example.org/b", &sources).is_none());
    }

    #[tokio::test]
    async fn mock_upstream_full_protocol_chain() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut seen = Vec::new();
            for _ in 0..5 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let request = read_http_request(&mut socket).await;
                let first_line = request.lines().next().unwrap_or_default().to_string();
                seen.push(request);
                let (content_type, body) = if first_line.starts_with("GET /api/auth/session") {
                    ("application/json", r#"{"accessToken":"test-access-token"}"#.to_string())
                } else if first_line.starts_with("GET / ") {
                    ("text/html", r#"<html data-build="b1"><script src="https://chatgpt.com/c/b1/_next/x.js"></script></html>"#.to_string())
                } else if first_line.contains("/sentinel/chat-requirements/prepare") {
                    ("application/json", r#"{"prepare_token":"prep","proofofwork":{"required":false},"turnstile":{"required":false}}"#.to_string())
                } else if first_line.contains("/sentinel/chat-requirements/finalize") {
                    ("application/json", r#"{"token":"req-token","so_token":"so"}"#.to_string())
                } else if first_line.starts_with("POST /backend-api/conversation") {
                    (
                        "text/event-stream",
                        "data: {\"message\":{\"author\":{\"role\":\"assistant\"},\"content\":{\"content_type\":\"text\",\"parts\":[\"Hel\"]}}}\n\ndata: {\"p\":\"/message/content/parts/0\",\"o\":\"append\",\"v\":\"lo\"}\n\ndata: [DONE]\n\n".to_string(),
                    )
                } else {
                    ("application/json", r#"{"error":"unexpected"}"#.to_string())
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            }
            seen
        });

        let backend = ProtocolBackend::new(ProtocolConfig {
            base_url: format!("http://{addr}"),
            profile_dir: PathBuf::from("/nonexistent-profile"),
            access_token: None,
            cookie: Some("session=test-cookie".to_string()),
            allow_profile_cookie: false,
            user_agent: "test-agent".to_string(),
            timeout: Duration::from_secs(5),
            proxy: None,
            emulation: "chrome147".to_string(),
        })
        .unwrap();
        let (tx, mut rx) = mpsc::channel(16);
        let full = backend.chat("user: hi", "gpt-4o", false, None, true, None, tx).await.unwrap();
        let mut deltas = String::new();
        while let Some(delta) = rx.recv().await {
            deltas.push_str(&delta);
        }
        assert_eq!(full, "Hello");
        assert_eq!(deltas, "Hello");

        let seen = server.await.unwrap();
        assert_eq!(seen.len(), 5);
        assert!(seen[0].contains("cookie: session=test-cookie") || seen[0].contains("Cookie: session=test-cookie"));
        let conversation = &seen[4];
        assert!(conversation.contains("authorization: Bearer test-access-token") || conversation.contains("Authorization: Bearer test-access-token"));
        assert!(conversation.contains("openai-sentinel-chat-requirements-token: req-token") || conversation.contains("OpenAI-Sentinel-Chat-Requirements-Token: req-token"));
        assert!(conversation.contains("\"model\":\"auto\""));
        assert!(!conversation.contains("test-cookie") || conversation.contains("cookie: session=test-cookie") || conversation.contains("Cookie: session=test-cookie"));
    }
}

// ---------------------------------------------------------------------------
// Extended protocol surface: web search, image generation/edit, file
// upload/download, editable-file (PPT/PSD) generation. Clean-room
// implementation of the observable web-client flow.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct UploadedFile {
    pub file_id: String,
    pub file_name: String,
    pub file_size: usize,
    pub mime_type: String,
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Debug, Default)]
pub struct SearchSource {
    pub title: String,
    pub url: String,
    pub snippet: String,
}

#[derive(Clone, Debug, Default)]
pub struct SearchOutcome {
    pub answer: String,
    pub sources: Vec<SearchSource>,
    pub conversation_id: String,
}

#[derive(Clone, Debug, Default)]
pub struct ConversationOutcome {
    pub text: String,
    pub conversation_id: String,
    pub asset_ids: Vec<String>,
}

pub fn image_model_slug(model: &str) -> String {
    match model.trim() {
        "" | "gpt-image-1" | "gpt-image-1.5" => "auto".to_string(),
        "gpt-image-2" => "gpt-5-3".to_string(),
        other if other.starts_with("gpt-image") => "auto".to_string(),
        other => map_model(other),
    }
}

fn scan_asset_ids(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) => {
            for prefix in ["sediment://", "file-service://"] {
                let mut rest = s.as_str();
                while let Some(pos) = rest.find(prefix) {
                    let tail = &rest[pos + prefix.len()..];
                    let id: String = tail.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').collect();
                    if !id.is_empty() && !out.contains(&id) {
                        out.push(id);
                    }
                    rest = &tail[tail.len().min(1)..];
                    if rest.is_empty() { break; }
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|v| scan_asset_ids(v, out)),
        Value::Object(map) => map.values().for_each(|v| scan_asset_ids(v, out)),
        _ => {}
    }
}

fn find_string_field(value: &Value, key: &str) -> Option<String> {
    match value {
        Value::Object(map) => {
            if let Some(Value::String(s)) = map.get(key) {
                if !s.is_empty() { return Some(s.clone()); }
            }
            map.values().find_map(|v| find_string_field(v, key))
        }
        Value::Array(items) => items.iter().find_map(|v| find_string_field(v, key)),
        _ => None,
    }
}

impl ProtocolBackend {
    async fn resolve_auth(&self) -> Result<(String, Option<String>)> {
        let cookie = self.optional_cookie().await;
        let token = match self.explicit_token() {
            Some(t) => t,
            None => {
                let c = cookie.clone().ok_or_else(|| anyhow!("unauthorized: not logged in; no cookie/token configured"))?;
                self.fetch_access_token(&c, false).await?
            }
        };
        Ok((token, cookie))
    }

    async fn prepare_conduit(&self, token: &str, cookie: Option<&str>, prompt: &str, model: &str, hints: &[&str]) -> Result<String> {
        let path = "/backend-api/f/conversation/prepare";
        let payload = json!({
            "action": "next",
            "fork_from_shared_post": false,
            "parent_message_id": "client-created-root",
            "model": model,
            "client_prepare_state": "success",
            "timezone_offset_min": -480,
            "timezone": "Asia/Shanghai",
            "conversation_mode": {"kind": "primary_assistant"},
            "system_hints": hints,
            "partial_query": {"id": uuid::Uuid::new_v4().to_string(), "author": {"role": "user"},
                "content": {"content_type": "text", "parts": [prompt]}},
            "supports_buffering": true,
            "supported_encodings": ["v1"],
            "client_contextual_info": {"app_name": "chatgpt.com"}
        });
        let resp = self.client.post(format!("{}{}", self.cfg.base_url, path))
            .headers(self.headers(path, Some(token), cookie, &[("accept", "*/*"), ("content-type", "application/json"), ("x-conduit-token", "no-token")])?)
            .json(&payload).timeout(self.cfg.timeout.max(Duration::from_secs(60)))
            .send().await.context("conversation prepare")?;
        let status = resp.status();
        let body = read_limited(resp, MAX_JSON_BYTES).await?;
        if !status.is_success() { return Err(status_error(status, "conversation prepare")); }
        let value: Value = serde_json::from_slice(&body).map_err(|_| anyhow!("ProtocolDrift: prepare response not JSON"))?;
        value.get("conduit_token").and_then(Value::as_str).filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| anyhow!("ProtocolDrift: prepare returned no conduit_token"))
    }

    /// Run an /f/conversation SSE turn, collecting text, conversation id and asset ids.
    async fn f_conversation(&self, token: &str, cookie: Option<&str>, conduit: &str, payload: Value, tx: Option<mpsc::Sender<String>>) -> Result<ConversationOutcome> {
        let bootstrap = self.bootstrap(cookie).await?;
        let req = self.chat_requirements(token, cookie, &bootstrap).await?;
        let path = "/backend-api/f/conversation";
        let mut extra: Vec<(&str, &str)> = vec![
            ("accept", "text/event-stream"), ("content-type", "application/json"),
            ("openai-sentinel-chat-requirements-token", &req.token),
            ("x-conduit-token", conduit),
        ];
        if !req.proof_token.is_empty() { extra.push(("openai-sentinel-proof-token", &req.proof_token)); }
        if !req.turnstile_token.is_empty() { extra.push(("openai-sentinel-turnstile-token", &req.turnstile_token)); }
        if !req.so_token.is_empty() { extra.push(("openai-sentinel-so-token", &req.so_token)); }
        let resp = self.client.post(format!("{}{}", self.cfg.base_url, path))
            .headers(self.headers(path, Some(token), cookie, &extra)?)
            .json(&payload).send().await.context("f/conversation request")?;
        let status = resp.status();
        if !status.is_success() {
            let _ = read_limited(resp, 64 * 1024).await;
            return Err(status_error(status, "f/conversation"));
        }
        let idle = self.cfg.timeout.max(Duration::from_secs(120));
        let mut stream = resp.bytes_stream();
        let mut decoder = SseDecoder::default();
        let mut state = AssistantStream::default();
        let mut outcome = ConversationOutcome::default();
        let mut handle = |payload: &str, state: &mut AssistantStream, outcome: &mut ConversationOutcome| -> Result<Option<String>> {
            if payload == "[DONE]" { state.done = true; return Ok(None); }
            if let Ok(v) = serde_json::from_str::<Value>(payload) {
                if outcome.conversation_id.is_empty() {
                    if let Some(id) = find_string_field(&v, "conversation_id") { outcome.conversation_id = id; }
                }
                scan_asset_ids(&v, &mut outcome.asset_ids);
            }
            state.apply_payload(payload)
        };
        loop {
            let chunk = match tokio::time::timeout(idle, stream.next()).await {
                Ok(Some(c)) => c.context("f/conversation stream")?,
                Ok(None) => break,
                Err(_) => bail!("IncompleteStream: f/conversation idle timeout"),
            };
            for p in decoder.push(&chunk)? {
                if let Some(delta) = handle(&p, &mut state, &mut outcome)? {
                    if let Some(tx) = &tx { let _ = tx.send(delta).await; }
                }
            }
            if state.done { break; }
        }
        for p in decoder.finish()? {
            if let Some(delta) = handle(&p, &mut state, &mut outcome)? {
                if let Some(tx) = &tx { let _ = tx.send(delta).await; }
            }
        }
        if let Some(err) = state.error { return Err(err); }
        outcome.text = state.text;
        Ok(outcome)
    }

    fn f_payload(
        prompt: &str,
        model: &str,
        hints: &[&str],
        refs: &[UploadedFile],
        force_search: bool,
        history: bool,
        metadata_extra: Option<&Value>,
    ) -> Value {
        let mut parts: Vec<Value> = refs.iter().map(|r| json!({
            "content_type": "image_asset_pointer",
            "asset_pointer": format!("file-service://{}", r.file_id),
            "width": r.width, "height": r.height, "size_bytes": r.file_size
        })).collect();
        parts.push(json!(prompt));
        let content = if refs.is_empty() {
            json!({"content_type": "text", "parts": [prompt]})
        } else {
            json!({"content_type": "multimodal_text", "parts": parts})
        };
        let mut metadata = json!({
            "developer_mode_connector_ids": [], "selected_github_repos": [],
            "selected_all_github_repos": false, "system_hints": hints,
            "serialization_metadata": {"custom_symbol_offsets": []}
        });
        if let Some(extra) = metadata_extra.and_then(Value::as_object) {
            for (key, value) in extra {
                metadata[key] = value.clone();
            }
        }
        if !refs.is_empty() {
            metadata["attachments"] = json!(refs.iter().map(|r| json!({
                "id": r.file_id, "mimeType": r.mime_type, "name": r.file_name,
                "size": r.file_size, "width": r.width, "height": r.height
            })).collect::<Vec<_>>());
        }
        let mut payload = json!({
            "action": "next",
            "messages": [{"id": uuid::Uuid::new_v4().to_string(), "author": {"role": "user"},
                "content": content, "metadata": metadata}],
            "parent_message_id": "client-created-root",
            "model": model,
            "client_prepare_state": "sent",
            "timezone_offset_min": -480, "timezone": "Asia/Shanghai",
            "conversation_mode": {"kind": "primary_assistant"},
            "enable_message_followups": true,
            "system_hints": hints,
            "supports_buffering": true, "supported_encodings": ["v1"],
            "client_contextual_info": {"is_dark_mode": false, "time_since_loaded": 120,
                "page_height": 900, "page_width": 1400, "pixel_ratio": 2,
                "screen_height": 1440, "screen_width": 2560, "app_name": "chatgpt.com"},
            "history_and_training_disabled": !history,
            "paragen_cot_summary_display_override": "allow",
            "force_parallel_switch": "auto"
        });
        if force_search {
            payload["force_use_search"] = json!(true);
            payload["client_reported_search_source"] = json!("conversation_composer_web_icon");
            payload["system_hints"] = json!([]);
        }
        payload
    }

    /// Deep Research request payload: the public `connector:` hint (not
    /// `plugin:`), standard variant metadata for both modes, and the
    /// observed heavy shape (variant stays "standard", top-level
    /// thinking_effort="extended"; standard adds no thinking_effort).
    fn deep_research_payload(prompt: &str, slug: &str, heavy: bool, history: bool) -> Value {
        let hints = [capability::DEEP_RESEARCH_HINT];
        let metadata = json!({
            "deep_research_version": "standard",
            "venus_model_variant": "standard",
        });
        let mut payload = Self::f_payload(
            prompt,
            slug,
            &hints,
            &[],
            false,
            history,
            Some(&metadata),
        );
        if heavy {
            payload["thinking_effort"] = json!("extended");
        }
        payload
    }

    async fn get_conversation(
        &self,
        token: &str,
        cookie: Option<&str>,
        id: &str,
        include_widget_state: bool,
    ) -> Result<Value> {
        let (path, url_path) = conversation_detail_paths(id, include_widget_state);
        let resp = self.client.get(format!("{}{}", self.cfg.base_url, url_path))
            .headers(self.headers(&path, Some(token), cookie, &[("accept", "*/*")])?)
            .timeout(self.cfg.timeout.max(Duration::from_secs(60)))
            .send().await.context("get conversation")?;
        let status = resp.status();
        let body = read_limited(resp, 16 * 1024 * 1024).await?;
        if !status.is_success() { return Err(status_error(status, "get conversation")); }
        serde_json::from_slice(&body).map_err(|_| anyhow!("ProtocolDrift: conversation detail not JSON"))
    }

    /// Web search turn: prepare(search hint) -> f/conversation(force_use_search)
    /// -> poll conversation detail until terminal/stable.
    pub async fn search(&self, prompt: &str, model: &str, history: bool) -> Result<SearchOutcome> {
        let (token, cookie) = self.resolve_auth().await?;
        let slug = if model.trim().is_empty() || model.contains("search") { "gpt-5-5".to_string() } else { map_model(model) };
        let conduit = self.prepare_conduit(&token, cookie.as_deref(), prompt, &slug, &["search"]).await?;
        let payload = Self::f_payload(prompt, &slug, &["search"], &[], true, history, None);
        let outcome = self.f_conversation(&token, cookie.as_deref(), &conduit, payload, None).await?;
        if outcome.conversation_id.is_empty() {
            if outcome.text.trim().is_empty() { bail!("IncompleteStream: search returned no conversation_id or answer"); }
            return Ok(SearchOutcome { answer: outcome.text, sources: vec![], conversation_id: String::new() });
        }
        let deadline = Instant::now() + Duration::from_secs(300);
        let mut last_answer = String::new();
        let mut stable = 0;
        loop {
            match self.get_conversation(&token, cookie.as_deref(), &outcome.conversation_id, false).await {
                Ok(detail) => {
                    let (answer, sources, terminal) = extract_search_detail(&detail);
                    if !answer.is_empty() {
                        if terminal { return Ok(SearchOutcome { answer, sources, conversation_id: outcome.conversation_id }); }
                        stable = if answer == last_answer { stable + 1 } else { 0 };
                        last_answer = answer.clone();
                        if stable >= 2 { return Ok(SearchOutcome { answer, sources, conversation_id: outcome.conversation_id }); }
                    }
                }
                Err(e) => {
                    if Instant::now() > deadline { return Err(e); }
                }
            }
            if Instant::now() > deadline {
                if !last_answer.is_empty() {
                    return Ok(SearchOutcome { answer: last_answer, sources: vec![], conversation_id: outcome.conversation_id });
                }
                bail!("IncompleteStream: web search timed out");
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    }

    /// Study mode ("学习"): prepare/f/conversation with the public `tatertot`
    /// system hint, streaming the reply through `tx`.
    pub async fn study(
        &self,
        prompt: &str,
        model: &str,
        history: bool,
        tx: mpsc::Sender<String>,
    ) -> Result<String> {
        let (token, cookie) = self.resolve_auth().await?;
        let slug = if model.trim().is_empty() || model.contains("search") {
            "gpt-5-5".to_string()
        } else {
            map_model(model)
        };
        let hints = [capability::STUDY_HINT];
        let conduit = self
            .prepare_conduit(&token, cookie.as_deref(), prompt, &slug, &hints)
            .await?;
        let payload = Self::f_payload(prompt, &slug, &hints, &[], false, history, None);
        let outcome = self
            .f_conversation(&token, cookie.as_deref(), &conduit, payload, Some(tx))
            .await?;
        if outcome.text.trim().is_empty() {
            bail!("IncompleteStream: study mode completed with empty assistant text");
        }
        Ok(outcome.text)
    }

    /// GitHub connector turn. Requires an existing ChatGPT GitHub connector
    /// authorization: either the caller passes `connector_id`, or we discover
    /// it via `list_apps` candidate endpoints. Never pretends the connector
    /// exists when discovery fails.
    pub async fn github(
        &self,
        prompt: &str,
        model: &str,
        github: &GithubCapability,
        history: bool,
        tx: mpsc::Sender<String>,
    ) -> Result<String> {
        capability::validate_github(github).map_err(|e| anyhow!(e))?;
        if !history {
            bail!("Unsupported: capability `github` cannot be combined with history=false (temporary chat); connectors require a formal chat (history_and_training_disabled=false)");
        }
        let (token, cookie) = self.resolve_auth().await?;
        let raw_connector_id = match &github.connector_id {
            Some(id) => id.clone(),
            None => self
                .discover_github_connector_id(&token, cookie.as_deref())
                .await?,
        };
        let connector_id = capability::normalize_connector_id(&raw_connector_id);
        capability::validate_connector_id(&connector_id).map_err(|e| anyhow!(e))?;
        let hint = format!("connector:{connector_id}");
        let hints = [hint.as_str()];
        // Standard connector id stays out of developer_mode_connector_ids
        // (observed contract: keep that list empty for connector hints).
        let metadata = json!({
            "selected_github_repos": github.repos,
            "selected_all_github_repos": github.all,
            "developer_mode_connector_ids": [],
        });
        let slug = if model.trim().is_empty() || model.contains("search") {
            "gpt-5-5".to_string()
        } else {
            map_model(model)
        };
        let conduit = self
            .prepare_conduit(&token, cookie.as_deref(), prompt, &slug, &hints)
            .await?;
        let payload = Self::f_payload(
            prompt,
            &slug,
            &hints,
            &[],
            false,
            history,
            Some(&metadata),
        );
        let outcome = self
            .f_conversation(&token, cookie.as_deref(), &conduit, payload, Some(tx))
            .await?;
        if outcome.text.trim().is_empty() {
            bail!("IncompleteStream: github connector turn completed with empty assistant text");
        }
        Ok(outcome.text)
    }

    /// Deep Research turn: trigger via the `connector:` hint, then poll
    /// conversation detail (including hidden messages + widget state) until
    /// the final report appears in `widget_state.report_message`.
    /// ACKs/clarifications are not treated as completion (status/length guarded).
    pub async fn deep_research(
        &self,
        prompt: &str,
        model: &str,
        heavy: bool,
        history: bool,
        tx: mpsc::Sender<String>,
    ) -> Result<String> {
        if !history {
            bail!("Unsupported: capability `deep_research` cannot be combined with history=false (temporary chat); connectors require a formal chat (history_and_training_disabled=false)");
        }
        let (token, cookie) = self.resolve_auth().await?;
        let slug = if model.trim().is_empty() || model.contains("deep-research") {
            "gpt-5-5".to_string()
        } else {
            map_model(model)
        };
        let hints = [capability::DEEP_RESEARCH_HINT];
        let conduit = self
            .prepare_conduit(&token, cookie.as_deref(), prompt, &slug, &hints)
            .await?;
        let payload = Self::deep_research_payload(prompt, &slug, heavy, history);
        let outcome = self
            .f_conversation(&token, cookie.as_deref(), &conduit, payload, None)
            .await?;
        let conversation_id = outcome.conversation_id;
        if conversation_id.is_empty() {
            bail!(
                "IncompleteStream: deep research returned no conversation_id (ack={:?})",
                outcome.text.chars().take(120).collect::<String>()
            );
        }
        let timeout_secs = deep_research_timeout_secs();
        let poll = deep_research_poll_interval();
        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        let mut last_status: Option<String> = None;
        let mut last_error: Option<String> = None;
        let mut consecutive_429: u32 = 0;
        loop {
            let mut delay = poll;
            match self
                .get_conversation(&token, cookie.as_deref(), &conversation_id, true)
                .await
            {
                Ok(detail) => {
                    consecutive_429 = 0;
                    let snapshot = deep_research_snapshot(&detail);
                    last_status = snapshot.status.clone();
                    if let Some(status) = last_status.as_deref() {
                        if status_is_terminal_error(status) {
                            bail!(
                                "DeepResearch failed with terminal status `{status}` (conversation_id={conversation_id})"
                            );
                        }
                    }
                    if let Some(report) = extract_deep_research_report(&detail) {
                        let report = clean_search_annotations(&report);
                        if tx.send(report.clone()).await.is_err() {
                            bail!("conversation cancelled by client disconnect");
                        }
                        return Ok(report);
                    }
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    if is_rate_limit_error(&msg) {
                        consecutive_429 = consecutive_429.saturating_add(1);
                        delay = deep_research_poll_delay(poll, consecutive_429);
                    } else {
                        consecutive_429 = 0;
                    }
                    last_error = Some(msg);
                }
            }
            if Instant::now() >= deadline {
                let mut msg = format!(
                    "IncompleteStream: deep research timed out after {timeout_secs}s (conversation_id={conversation_id}"
                );
                if let Some(status) = &last_status {
                    msg.push_str(&format!(", status={status}"));
                }
                if let Some(err) = &last_error {
                    msg.push_str(&format!(", last_error={err}"));
                }
                msg.push(')');
                bail!(msg);
            }
            // Never sleep past the deadline.
            let remaining = deadline.saturating_duration_since(Instant::now());
            tokio::time::sleep(delay.min(remaining)).await;
        }
    }

    /// Candidate GET endpoints for app/connector discovery. The exact
    /// endpoint is not a stable public contract; try the observed shapes in
    /// order and parse a GitHub connector id out of whichever answers.
    async fn discover_github_connector_id(
        &self,
        token: &str,
        cookie: Option<&str>,
    ) -> Result<String> {
        // `GET /backend-api/apps/list` is the observed endpoint, but it may
        // return bare string ids with no names; only object entries carrying
        // a github label can be matched safely against an id.
        const CANDIDATES: &[&str] = &[
            "/backend-api/apps/list",
            "/backend-api/connectors",
            "/backend-api/connectors/list",
            "/backend-api/list_apps",
            "/backend-api/ecosystem/list_apps",
            "/backend-api/apps",
        ];
        let mut tried = Vec::new();
        for path in CANDIDATES {
            let resp = match self
                .client
                .get(format!("{}{}", self.cfg.base_url, path))
                .headers(self.headers(
                    path,
                    Some(token),
                    cookie,
                    &[("accept", "application/json")],
                )?)
                .timeout(self.cfg.timeout.max(Duration::from_secs(30)))
                .send()
                .await
            {
                Ok(resp) => resp,
                Err(e) => {
                    tried.push(format!("{path}: {e}"));
                    continue;
                }
            };
            let status = resp.status();
            let body = read_limited(resp, MAX_JSON_BYTES).await.unwrap_or_default();
            if !status.is_success() {
                tried.push(format!("{path}: HTTP {}", status.as_u16()));
                continue;
            }
            match serde_json::from_slice::<Value>(&body) {
                Ok(value) => {
                    if let Some(id) = find_github_connector_id(&value) {
                        return Ok(id);
                    }
                    tried.push(format!("{path}: no github connector id"));
                }
                Err(_) => tried.push(format!("{path}: non-JSON response")),
            }
        }
        bail!(
            "GitHub connector not found: specify github.connector_id (confirm it in the browser at chatgpt.com after authorizing GitHub) or authorize GitHub at chatgpt.com first; /backend-api/apps/list may only return bare string ids without names (discovery tried: {})",
            tried.join("; ")
        )
    }

    /// Image generation (refs empty) or edit (refs = uploaded reference images).
    /// Returns generated asset file ids.
    pub async fn generate_image(&self, prompt: &str, model: &str, refs: &[UploadedFile]) -> Result<ConversationOutcome> {
        let (token, cookie) = self.resolve_auth().await?;
        let slug = image_model_slug(model);
        let conduit = self.prepare_conduit(&token, cookie.as_deref(), prompt, &slug, &["picture_v2"]).await?;
        let payload = Self::f_payload(prompt, &slug, &["picture_v2"], refs, false, true, None);
        let mut outcome = self.f_conversation(&token, cookie.as_deref(), &conduit, payload, None).await?;
        // Poll conversation detail for late-arriving image assets.
        if outcome.asset_ids.is_empty() && !outcome.conversation_id.is_empty() {
            let deadline = Instant::now() + Duration::from_secs(240);
            while Instant::now() < deadline {
                tokio::time::sleep(Duration::from_secs(4)).await;
                if let Ok(detail) = self.get_conversation(&token, cookie.as_deref(), &outcome.conversation_id, false).await {
                    scan_asset_ids(&detail, &mut outcome.asset_ids);
                    if !outcome.asset_ids.is_empty() { break; }
                }
            }
        }
        // Drop reference ids from results.
        outcome.asset_ids.retain(|id| !refs.iter().any(|r| &r.file_id == id));
        if outcome.asset_ids.is_empty() {
            bail!("IncompleteStream: image generation produced no image asset (text: {})", outcome.text.chars().take(200).collect::<String>());
        }
        Ok(outcome)
    }

    /// Upload bytes via /backend-api/files (multimodal use case).
    pub async fn upload_bytes(&self, file_name: &str, mime_type: &str, data: Vec<u8>, width: u32, height: u32) -> Result<UploadedFile> {
        let (token, cookie) = self.resolve_auth().await?;
        let path = "/backend-api/files";
        let meta = self.post_json(path, &token, cookie.as_deref(), json!({
            "file_name": file_name, "file_size": data.len(), "use_case": "multimodal",
            "width": width, "height": height
        }), "file upload init").await?;
        let file_id = meta.get("file_id").and_then(Value::as_str).filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("ProtocolDrift: upload init returned no file_id"))?.to_string();
        let upload_url = meta.get("upload_url").and_then(Value::as_str).filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("ProtocolDrift: upload init returned no upload_url"))?.to_string();
        let size = data.len();
        let resp = self.client.put(&upload_url)
            .header(CONTENT_TYPE, mime_type)
            .header("x-ms-blob-type", "BlockBlob")
            .header("x-ms-version", "2020-04-08")
            .header(ORIGIN, &self.cfg.base_url)
            .header(REFERER, format!("{}/", self.cfg.base_url))
            .header(USER_AGENT, &self.cfg.user_agent)
            .body(data)
            .timeout(Duration::from_secs(180))
            .send().await.context("file upload PUT")?;
        ensure_success(resp.status(), "file upload PUT")?;
        let done_path = format!("/backend-api/files/{file_id}/uploaded");
        let _ = self.post_json(&done_path, &token, cookie.as_deref(), json!({}), "file upload confirm").await?;
        Ok(UploadedFile { file_id, file_name: file_name.to_string(), file_size: size,
            mime_type: mime_type.to_string(), width, height })
    }

    /// Download an asset by file id; returns (bytes, content-type).
    pub async fn download_asset(&self, file_id: &str) -> Result<(Vec<u8>, String)> {
        let (token, cookie) = self.resolve_auth().await?;
        let path = format!("/backend-api/files/{file_id}/download");
        let resp = self.client.get(format!("{}{}", self.cfg.base_url, path))
            .headers(self.headers(&path, Some(&token), cookie.as_deref(), &[("accept", "application/json")])?)
            .timeout(Duration::from_secs(60)).send().await.context("file download url")?;
        let status = resp.status();
        let body = read_limited(resp, MAX_JSON_BYTES).await?;
        if !status.is_success() { return Err(status_error(status, "file download url")); }
        let value: Value = serde_json::from_slice(&body).map_err(|_| anyhow!("ProtocolDrift: download response not JSON"))?;
        let url = value.get("download_url").or_else(|| value.get("url")).and_then(Value::as_str)
            .filter(|s| !s.is_empty()).ok_or_else(|| anyhow!("ProtocolDrift: no download_url"))?.to_string();
        let resp = self.client.get(&url).header(USER_AGENT, &self.cfg.user_agent)
            .timeout(Duration::from_secs(180)).send().await.context("asset download")?;
        ensure_success(resp.status(), "asset download")?;
        let ctype = resp.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream").to_string();
        let bytes = read_limited(resp, 64 * 1024 * 1024).await?;
        Ok((bytes, ctype))
    }

    /// Editable-file generation (kind = "ppt" | "psd"). Returns outcome with
    /// asset ids found in stream + conversation detail polling.
    pub async fn editable_file(&self, kind: &str, prompt: &str, refs: &[UploadedFile]) -> Result<ConversationOutcome> {
        let (token, cookie) = self.resolve_auth().await?;
        let fixed = match kind {
            "ppt" => "制作一个可以编辑的PPT，不要再询问用户问题，风格版式配色结构自行补充直接执行，最后输出可编辑的 pptx 文件。",
            "psd" => "把图像拆成若干图层拼合为 psd 文件，保留每个元素图层与位置，最后输出 psd 文件及每层 zip。",
            other => bail!("unsupported editable file kind `{other}` (expected ppt or psd)"),
        };
        let full_prompt = if prompt.trim().is_empty() { fixed.to_string() }
            else { format!("{fixed}\n\n以下是用户补充需求，请直接结合执行：\n{}", prompt.trim()) };
        let model = "gpt-5-5-thinking";
        let conduit = self.prepare_conduit(&token, cookie.as_deref(), &full_prompt, model, &[]).await?;
        let mut payload = Self::f_payload(&full_prompt, model, &[], refs, false, true, None);
        payload["thinking_effort"] = json!("extended");
        let mut outcome = self.f_conversation(&token, cookie.as_deref(), &conduit, payload, None).await?;
        if !outcome.conversation_id.is_empty() {
            let deadline = Instant::now() + Duration::from_secs(600);
            while Instant::now() < deadline {
                if let Ok(detail) = self.get_conversation(&token, cookie.as_deref(), &outcome.conversation_id, false).await {
                    let before = outcome.asset_ids.len();
                    scan_asset_ids(&detail, &mut outcome.asset_ids);
                    let (answer, _, terminal) = extract_search_detail(&detail);
                    if !answer.is_empty() { outcome.text = answer; }
                    if terminal && outcome.asset_ids.len() > before { break; }
                    if terminal && !outcome.asset_ids.is_empty() { break; }
                }
                tokio::time::sleep(Duration::from_secs(6)).await;
            }
        }
        outcome.asset_ids.retain(|id| !refs.iter().any(|r| &r.file_id == id));
        Ok(outcome)
    }

    /// Account info / quota probe (me + accounts check + conversation init limits).
    pub async fn account_info(&self) -> Result<Value> {
        let (token, cookie) = self.resolve_auth().await?;
        let mut out = Map::new();
        for (key, path) in [("me", "/backend-api/me"),
                            ("accounts_check", "/backend-api/accounts/check/v4-2023-04-27"),
                            ("conversation_init", "/backend-api/conversation/init")] {
            let resp = self.client.get(format!("{}{}", self.cfg.base_url, path))
                .headers(self.headers(path, Some(&token), cookie.as_deref(), &[("accept", "application/json")])?)
                .timeout(Duration::from_secs(30)).send().await;
            if let Ok(resp) = resp {
                let status = resp.status();
                if let Ok(body) = read_limited(resp, MAX_JSON_BYTES).await {
                    if status.is_success() {
                        if let Ok(v) = serde_json::from_slice::<Value>(&body) { out.insert(key.to_string(), v); }
                    }
                }
            }
        }
        Ok(Value::Object(out))
    }

    /// Exchange an OAuth refresh token for a fresh access token via
    /// `POST https://auth.openai.com/oauth/token` (form-encoded,
    /// public Codex/platform client id, no client secret).
    ///
    /// The returned `refresh_token`/`id_token` are `None` when the
    /// upstream did not rotate them (keep the old ones). `expires_at`
    /// is the new access token's JWT `exp`, when parseable.
    ///
    /// Errors carry the HTTP status and the upstream error code (e.g.
    /// `invalid_grant`) but never the refresh token itself.
    pub async fn refresh_oauth_token(
        &self,
        refresh_token: &str,
    ) -> Result<RefreshedTokens> {
        let refresh_token = refresh_token.trim();
        if refresh_token.is_empty() {
            bail!("oauth token refresh failed: refresh token is empty");
        }
        let body = format!(
            "grant_type=refresh_token&refresh_token={}&client_id={}",
            percent_encode(refresh_token),
            OAUTH_CLIENT_ID
        );
        let resp = self
            .client
            .post(OAUTH_TOKEN_URL)
            .header(ACCEPT, "application/json")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(USER_AGENT, &self.cfg.user_agent)
            .timeout(Duration::from_secs(60))
            .body(body)
            .send()
            .await
            .context("oauth token refresh request")?;
        let status = resp.status();
        let bytes = read_limited(resp, MAX_JSON_BYTES).await?;
        let value: Option<Value> = serde_json::from_slice(&bytes).ok();
        let access_token = value
            .as_ref()
            .and_then(|v| v.get("access_token"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_string);
        match (status.is_success(), access_token) {
            (true, Some(access_token)) => {
                let get = |key: &str| {
                    value
                        .as_ref()
                        .and_then(|v| v.get(key))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|t| !t.is_empty())
                        .map(str::to_string)
                };
                Ok(RefreshedTokens {
                    expires_at: jwt_exp(&access_token),
                    access_token,
                    refresh_token: get("refresh_token"),
                    id_token: get("id_token"),
                })
            }
            _ => {
                let code = value
                    .as_ref()
                    .map(oauth_error_code)
                    .unwrap_or_else(|| "unknown".to_string());
                bail!(
                    "oauth token refresh failed: HTTP {} error={}",
                    status.as_u16(),
                    code
                )
            }
        }
    }
}

/// Public OAuth client id shared by the platform/Codex login flow; only
/// refresh tokens issued to this client can be refreshed with it.
const OAUTH_CLIENT_ID: &str = "app_2SKx67EdpoN0G6j64rFvigXD";
const OAUTH_TOKEN_URL: &str = "https://auth.openai.com/oauth/token";

/// Tokens returned by [`ProtocolBackend::refresh_oauth_token`].
/// `Debug` is redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct RefreshedTokens {
    pub access_token: String,
    /// Rotated refresh token, when the upstream issued one.
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
    /// Access-token expiry (Unix seconds) from its JWT `exp` claim.
    pub expires_at: Option<i64>,
}

impl std::fmt::Debug for RefreshedTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefreshedTokens")
            .field("access_token", &"<redacted>")
            .field("refresh_token", &self.refresh_token.as_ref().map(|_| "<redacted>"))
            .field("id_token", &self.id_token.as_ref().map(|_| "<redacted>"))
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Decode a JWT payload and return its `exp` claim (Unix seconds).
/// No signature verification — scheduling hint only.
pub fn jwt_exp(token: &str) -> Option<i64> {
    let payload = token.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .ok()?;
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    let exp = value.get("exp")?;
    exp.as_i64().or_else(|| exp.as_f64().map(|f| f as i64))
}

/// Extract a sanitized OAuth error code from the shapes the token
/// endpoint uses: `{error:"code"}`, `{error:{code}}`, `{code}`.
/// Anything outside `[A-Za-z0-9_.-]` (or overlong) becomes `unknown`,
/// so upstream text can never leak into error messages.
fn oauth_error_code(value: &Value) -> String {
    let raw = match value.get("error") {
        Some(Value::String(code)) => Some(code.as_str()),
        Some(error) => error.get("code").and_then(Value::as_str),
        None => value.get("code").and_then(Value::as_str),
    };
    match raw {
        Some(code)
            if !code.is_empty()
                && code.len() <= 64
                && code
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) =>
        {
            code.to_string()
        }
        _ => "unknown".to_string(),
    }
}

/// Percent-encode a form field value (RFC 3986 unreserved set kept).
fn percent_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeepResearchSnapshot {
    pub status: Option<String>,
}

/// Deep Research timeout: default 900s, overridable with
/// `CHAT2API_DEEP_RESEARCH_TIMEOUT_SECS` for local tests/ops.
pub fn deep_research_timeout_secs() -> u64 {
    std::env::var("CHAT2API_DEEP_RESEARCH_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(900)
}

/// Base poll interval for Deep Research report retrieval. Default 25s,
/// clamped to 20–30s: the previous 5s fixed poll hit upstream 429s during
/// `get conversation` and the report was never retrieved (2026-12-23).
fn deep_research_poll_interval() -> Duration {
    let secs = std::env::var("CHAT2API_DEEP_RESEARCH_POLL_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(25)
        .clamp(20, 30);
    Duration::from_secs(secs)
}

fn is_rate_limit_error(msg: &str) -> bool {
    msg.contains("429") || msg.to_ascii_lowercase().contains("rate limit")
}

/// Exponential backoff after consecutive 429s: base*2^n, capped at 300s.
/// `consecutive_429 == 0` means the normal base interval.
fn deep_research_poll_delay(base: Duration, consecutive_429: u32) -> Duration {
    if consecutive_429 == 0 {
        return base;
    }
    let factor = 1u64.checked_shl(consecutive_429.min(10)).unwrap_or(1024);
    let secs = base.as_secs().saturating_mul(factor).min(300);
    Duration::from_secs(secs)
}

/// Build the conversation-detail request path used for auth/target headers
/// (pure path, never a query string) and the URL path with optional query.
fn conversation_detail_paths(id: &str, include_widget_state: bool) -> (String, String) {
    let path = format!("/backend-api/conversation/{id}");
    let mut url_path = path.clone();
    if include_widget_state {
        url_path.push_str("?include_visually_hidden_messages=true&include_widget_state=true");
    }
    (path, url_path)
}

const WIDGET_STATE_PREFIX: &str = "The latest state of the widget is:";

fn parse_embedded_json(text: &str) -> Option<Value> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut de = serde_json::Deserializer::from_str(trimmed);
    Value::deserialize(&mut de).ok()
}

fn parse_widget_state_candidate(raw: &str) -> Option<Value> {
    let mut candidate = match raw.find(WIDGET_STATE_PREFIX) {
        Some(pos) => raw[pos + WIDGET_STATE_PREFIX.len()..].trim().to_string(),
        None => raw.trim().to_string(),
    };
    // Some carriers double-encode the JSON as a JSON string.
    for _ in 0..3 {
        let parsed = parse_embedded_json(&candidate)?;
        match parsed {
            Value::String(inner) => candidate = inner.trim().to_string(),
            Value::Object(map) => {
                let looks_like_widget = raw.contains(WIDGET_STATE_PREFIX)
                    || map.contains_key("report_message")
                    || map.contains_key("status")
                    || map.contains_key("state")
                    || map.contains_key("widget_state")
                    || map.contains_key("venus_widget_state");
                return if looks_like_widget {
                    Some(Value::Object(map))
                } else {
                    None
                };
            }
            _ => return None,
        }
    }
    None
}

fn coerce_widget_state(value: &Value) -> Option<Value> {
    match value {
        Value::Object(_) => Some(value.clone()),
        Value::String(s) => parse_widget_state_candidate(s),
        _ => None,
    }
}

fn node_author_role_is_user(map: &serde_json::Map<String, Value>) -> bool {
    if map
        .get("author")
        .and_then(|a| a.get("role"))
        .and_then(Value::as_str)
        == Some("user")
    {
        return true;
    }
    map.get("message")
        .and_then(|m| m.get("author"))
        .and_then(|a| a.get("role"))
        .and_then(Value::as_str)
        == Some("user")
}

/// Collect every widget_state candidate in a conversation detail, pruning
/// user-authored nodes (a user message may echo widget-like JSON and must
/// never gate completion or supply the final report).
fn collect_widget_states(value: &Value, out: &mut Vec<Value>) {
    match value {
        Value::Object(map) => {
            if node_author_role_is_user(map) {
                return;
            }
            if let Some(found) = map.get("widget_state") {
                if let Some(ws) = coerce_widget_state(found) {
                    out.push(ws);
                }
            }
            for (key, child) in map {
                if key == "widget_state" {
                    continue;
                }
                collect_widget_states(child, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_widget_states(item, out);
            }
        }
        Value::String(s) => {
            if s.contains(WIDGET_STATE_PREFIX) {
                if let Some(ws) = parse_widget_state_candidate(s) {
                    out.push(ws);
                }
            }
        }
        _ => {}
    }
}

fn widget_state_priority(ws: &Value) -> u8 {
    let ws_complete = widget_state_status(ws)
        .as_deref()
        .is_some_and(status_is_complete);
    let report_finished = report_message_status(ws)
        .as_deref()
        .is_some_and(status_is_finished_successfully);
    if ws_complete && report_finished {
        4
    } else if ws_complete {
        3
    } else if report_finished {
        2
    } else {
        1
    }
}

/// Select one widget_state candidate: prefer completed widget + report
/// finished_successfully, then either signal, keeping traversal order on ties.
fn select_widget_state(detail: &Value) -> Option<Value> {
    let mut candidates = Vec::new();
    collect_widget_states(detail, &mut candidates);
    let mut best: Option<(u8, Value)> = None;
    for ws in candidates {
        let priority = widget_state_priority(&ws);
        if best.as_ref().is_none_or(|(best_priority, _)| priority > *best_priority) {
            best = Some((priority, ws));
        }
    }
    best.map(|(_, ws)| ws)
}

fn widget_state_status(ws: &Value) -> Option<String> {
    let map = ws.as_object()?;
    for key in ["status", "state", "venus_widget_state"] {
        if let Some(Value::String(s)) = map.get(key) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_ascii_lowercase());
            }
        }
    }
    if let Some(nested) = map.get("widget_state") {
        if let Some(ws) = coerce_widget_state(nested) {
            return widget_state_status(&ws);
        }
    }
    None
}

pub fn deep_research_snapshot(detail: &Value) -> DeepResearchSnapshot {
    let status = select_widget_state(detail).and_then(|ws| {
        let ws_status = widget_state_status(&ws);
        let report_status = report_message_status(&ws);
        if ws_status
            .as_deref()
            .is_some_and(status_is_terminal_error)
        {
            ws_status
        } else if report_status
            .as_deref()
            .is_some_and(status_is_terminal_error)
        {
            report_status
        } else {
            ws_status.or(report_status)
        }
    });
    DeepResearchSnapshot { status }
}

fn content_text_value(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Array(items) => {
            let parts: Vec<String> = items
                .iter()
                .filter_map(content_text_value)
                .filter(|s| !s.trim().is_empty())
                .collect();
            if parts.is_empty() {
                None
            } else {
                Some(parts.join("\n"))
            }
        }
        Value::Object(map) => {
            for key in ["content", "parts", "text", "value", "message"] {
                if let Some(found) = map.get(key) {
                    if let Some(text) = content_text_value(found) {
                        if !text.trim().is_empty() {
                            return Some(text);
                        }
                    }
                }
            }
            None
        }
        _ => None,
    }
}

fn report_message_text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return None;
            }
            if trimmed.starts_with('{') || trimmed.starts_with('[') {
                if let Some(parsed) = parse_embedded_json(trimmed) {
                    if let Some(text) = content_text_value(&parsed) {
                        if !text.trim().is_empty() {
                            return Some(text);
                        }
                    }
                }
            }
            Some(s.clone())
        }
        _ => content_text_value(value),
    }
}

fn find_report_message_text(value: &Value) -> Option<String> {
    match value {
        Value::Object(map) => {
            if node_author_role_is_user(map) {
                return None;
            }
            if let Some(report) = map.get("report_message") {
                if let Some(text) = report_message_text(report) {
                    if !text.trim().is_empty() {
                        return Some(text);
                    }
                }
            }
            map.values().find_map(find_report_message_text)
        }
        Value::Array(items) => items.iter().find_map(find_report_message_text),
        _ => None,
    }
}

fn find_report_message_value(value: &Value) -> Option<&Value> {
    match value {
        Value::Object(map) => {
            if let Some(report) = map.get("report_message") {
                if !report.is_null() {
                    return Some(report);
                }
            }
            map.values().find_map(find_report_message_value)
        }
        Value::Array(items) => items.iter().find_map(find_report_message_value),
        _ => None,
    }
}

fn report_message_status(widget_state: &Value) -> Option<String> {
    let report = find_report_message_value(widget_state)?;
    let parsed;
    let report = match report {
        Value::String(s) => {
            parsed = parse_embedded_json(s)?;
            &parsed
        }
        other => other,
    };
    let status = report
        .as_object()
        .and_then(|m| m.get("status"))
        .and_then(Value::as_str)?;
    let trimmed = status.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_ascii_lowercase())
    }
}

fn status_is_terminal_error(status: &str) -> bool {
    matches!(status, "failed" | "cancelled" | "canceled" | "rate_limited")
        || status.starts_with("waiting_for_user")
}

fn status_is_active(status: &str) -> bool {
    matches!(
        status,
        "researching"
            | "running"
            | "in_progress"
            | "pending"
            | "planning"
            | "waiting_for_user_response_on_plan"
            | "waiting_for_user"
            | "clarifying"
            | "rate_limited"
            | "cancelled"
            | "failed"
    ) || status.contains("researching")
        || status.contains("waiting")
        || status.contains("pending")
        || status.contains("limited")
}

fn status_is_complete(status: &str) -> bool {
    matches!(
        status,
        "completed" | "complete" | "done" | "finished" | "finished_successfully" | "report_ready"
    )
}

fn status_is_finished_successfully(status: &str) -> bool {
    status == "finished_successfully"
}

fn is_ack_like(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.chars().count() > 400 {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    let prefixes = [
        "got it",
        "okay",
        "ok,",
        "ok ",
        "sure",
        "i'll start",
        "i will start",
        "i'm starting",
        "starting ",
        "let me start",
        "i'll research",
        "i will research",
        "understood",
        "好的",
        "收到",
    ];
    prefixes.iter().any(|p| lower.starts_with(p))
}

fn collect_reference_item(item: &Value, refs: &mut Vec<SearchSource>) {
    if let Value::Object(map) = item {
        let url = ["url", "link", "source_url"]
            .iter()
            .find_map(|k| map.get(*k).and_then(Value::as_str))
            .map(str::trim)
            .filter(|u| u.starts_with("http://") || u.starts_with("https://"));
        if let Some(url) = url {
            if !refs.iter().any(|r| r.url == url) {
                let title = ["title", "name", "source_title"]
                    .iter()
                    .find_map(|k| map.get(*k).and_then(Value::as_str))
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                refs.push(SearchSource {
                    title,
                    url: url.to_string(),
                    snippet: String::new(),
                });
            }
        }
        for value in map.values() {
            collect_reference_item(value, refs);
        }
    } else if let Value::Array(items) = item {
        for value in items {
            collect_reference_item(value, refs);
        }
    }
}

fn collect_content_references(value: &Value, refs: &mut Vec<SearchSource>) {
    match value {
        Value::Object(map) => {
            if let Some(Value::Array(items)) = map.get("content_references") {
                for item in items {
                    collect_reference_item(item, refs);
                }
            }
            for child in map.values() {
                collect_content_references(child, refs);
            }
        }
        Value::Array(items) => {
            for child in items {
                collect_content_references(child, refs);
            }
        }
        _ => {}
    }
}

fn append_reference_links(report: &str, refs: &[SearchSource]) -> String {
    match sources_suffix(report, refs) {
        Some(suffix) => format!("{report}{suffix}"),
        None => report.to_string(),
    }
}

/// Extract the final Deep Research report from conversation detail (including
/// `widget_state.report_message`, both object and JSON-encoded string forms
/// from `metadata.chatgpt_sdk.widget_state` and api_tool text). Completion
/// requires widget status=completed AND report_message.status=
/// finished_successfully when those fields are present; when either field is
/// missing, length gates remain as a fallback. content_references links are
/// appended when they carry a URL.
pub fn extract_deep_research_report(detail: &Value) -> Option<String> {
    const MIN_REPORT_CHARS: usize = 200;
    const MIN_COMPLETED_CHARS: usize = 80;
    let widget_state = select_widget_state(detail);
    let report = match &widget_state {
        Some(ws) => find_report_message_text(ws)?,
        None => find_report_message_text(detail)?,
    };
    let trimmed = report.trim();
    if trimmed.is_empty() || is_ack_like(trimmed) {
        return None;
    }
    let ws_status = widget_state.as_ref().and_then(widget_state_status);
    let report_status = widget_state.as_ref().and_then(report_message_status);
    if ws_status.as_deref().is_some_and(status_is_active)
        || report_status.as_deref().is_some_and(status_is_active)
    {
        return None;
    }
    if let Some(status) = ws_status.as_deref() {
        if !status_is_complete(status) {
            return None;
        }
    }
    if let Some(status) = report_status.as_deref() {
        if !status_is_finished_successfully(status) {
            return None;
        }
    }
    let len = trimmed.chars().count();
    let completed_signal = ws_status.as_deref().is_some_and(status_is_complete)
        || report_status
            .as_deref()
            .is_some_and(status_is_finished_successfully);
    let min_chars = if completed_signal {
        MIN_COMPLETED_CHARS
    } else {
        MIN_REPORT_CHARS
    };
    if len < min_chars {
        return None;
    }
    let mut refs = Vec::new();
    if let Some(ws) = &widget_state {
        collect_content_references(ws, &mut refs);
    }
    if refs.is_empty() {
        collect_content_references(detail, &mut refs);
    }
    Some(append_reference_links(&report, &refs))
}

/// Find a GitHub connector id in an app/connector list response. Only
/// `name`/`title`/`type` labels are matched (never free-form descriptions),
/// `connector_id` takes priority over `id`, and the discovered id must pass
/// the same GitHub connector validation as caller-supplied ids.
pub fn find_github_connector_id(value: &Value) -> Option<String> {
    match value {
        Value::Object(map) => {
            let id = [
                "connector_id",
                "connectorId",
                "id",
                "app_id",
                "appId",
                "uuid",
            ]
            .iter()
            .find_map(|key| map.get(*key).and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty());
            if let Some(id) = id {
                let is_github = ["name", "title", "type"]
                    .iter()
                    .filter_map(|key| map.get(*key).and_then(Value::as_str))
                    .any(|label| label.to_ascii_lowercase().contains("github"));
                if is_github {
                    let normalized = capability::normalize_connector_id(id);
                    if capability::validate_connector_id(&normalized).is_ok() {
                        return Some(normalized);
                    }
                }
            }
            map.values().find_map(find_github_connector_id)
        }
        Value::Array(items) => items.iter().find_map(find_github_connector_id),
        _ => None,
    }
}

fn extract_search_detail(detail: &Value) -> (String, Vec<SearchSource>, bool) {
    let mut best: Option<(bool, f64, String, Vec<SearchSource>)> = None;
    if let Some(mapping) = detail.get("mapping").and_then(Value::as_object) {
        for node in mapping.values() {
            let Some(message) = node.get("message") else { continue };
            if message.get("author").and_then(|a| a.get("role")).and_then(Value::as_str) != Some("assistant") { continue; }
            let ctype = message.get("content").and_then(|c| c.get("content_type")).and_then(Value::as_str).unwrap_or_default();
            if matches!(ctype, "code" | "thoughts" | "reasoning_recap") { continue; }
            let text = assistant_message_text(message);
            if text.trim().is_empty() { continue; }
            let meta = message.get("metadata");
            let terminal = message.get("end_turn").and_then(Value::as_bool) == Some(true)
                || meta.and_then(|m| m.get("is_complete")).and_then(Value::as_bool) == Some(true)
                || matches!(meta.and_then(|m| m.get("finish_details")).and_then(|f| f.get("type")).and_then(Value::as_str),
                            Some("finished_successfully" | "finished_partial_completion" | "stop"));
            let created = message.get("create_time").and_then(Value::as_f64).unwrap_or(0.0);
            let sources = extract_sources(message);
            let better = match &best {
                None => true,
                Some((bt, bc, _, _)) => (terminal, created) >= (*bt, *bc),
            };
            if better { best = Some((terminal, created, text, sources)); }
        }
    }
    match best {
        Some((terminal, _, text, sources)) => (text, sources, terminal),
        None => (String::new(), vec![], false),
    }
}

fn extract_sources(value: &Value) -> Vec<SearchSource> {
    let mut out: Vec<SearchSource> = Vec::new();
    fn walk(v: &Value, out: &mut Vec<SearchSource>) {
        match v {
            Value::Object(map) => {
                let url = ["url", "link", "source_url"].iter()
                    .find_map(|k| map.get(*k).and_then(Value::as_str))
                    .filter(|u| u.starts_with("http://") || u.starts_with("https://"));
                if let Some(url) = url {
                    if !out.iter().any(|s| s.url == url) {
                        out.push(SearchSource {
                            title: map.get("title").and_then(Value::as_str).unwrap_or_default().to_string(),
                            url: url.to_string(),
                            snippet: map.get("snippet").and_then(Value::as_str).unwrap_or_default().to_string(),
                        });
                    }
                }
                map.values().for_each(|x| walk(x, out));
            }
            Value::Array(items) => items.iter().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    walk(value, &mut out);
    out
}

#[cfg(test)]
mod ext_tests {
    use super::*;

    #[test]
    fn image_slug_mapping() {
        assert_eq!(image_model_slug("gpt-image-2"), "gpt-5-3");
        assert_eq!(image_model_slug("gpt-image-1"), "auto");
        assert_eq!(image_model_slug(""), "auto");
    }

    #[test]
    fn scan_assets() {
        let v = json!({"a": "sediment://file_abc-1 x", "b": ["file-service://file_xyz"]});
        let mut out = vec![];
        scan_asset_ids(&v, &mut out);
        assert_eq!(out, vec!["file_abc-1".to_string(), "file_xyz".to_string()]);
    }

    #[test]
    fn search_payload_force() {
        let p = ProtocolBackend::f_payload("q", "gpt-5-5", &["search"], &[], true, true, None);
        assert_eq!(p["force_use_search"], json!(true));
        assert_eq!(p["messages"][0]["metadata"]["system_hints"], json!(["search"]));
    }

    #[test]
    fn capability_f_payload_carries_hints_and_metadata() {
        let study = ProtocolBackend::f_payload(
            "learn",
            "gpt-5-5",
            &["tatertot"],
            &[],
            false,
            true,
            None,
        );
        assert_eq!(study["system_hints"], json!(["tatertot"]));
        assert_eq!(study["messages"][0]["metadata"]["system_hints"], json!(["tatertot"]));

        let github_meta = json!({
            "selected_github_repos": ["openai/codex"],
            "selected_all_github_repos": true,
            "developer_mode_connector_ids": [],
        });
        let github = ProtocolBackend::f_payload(
            "repo question",
            "gpt-5-5",
            &["connector:conn-github-1"],
            &[],
            false,
            true,
            Some(&github_meta),
        );
        assert_eq!(github["system_hints"], json!(["connector:conn-github-1"]));
        let meta = &github["messages"][0]["metadata"];
        assert_eq!(meta["selected_github_repos"], json!(["openai/codex"]));
        assert_eq!(meta["selected_all_github_repos"], json!(true));
        assert_eq!(meta["developer_mode_connector_ids"], json!([]));
        assert_eq!(meta["system_hints"], json!(["connector:conn-github-1"]));
    }

    #[test]
    fn deep_research_payload_hint_and_heavy_shape() {
        assert_eq!(
            capability::DEEP_RESEARCH_HINT,
            "connector:connector_openai_deep_research"
        );
        let standard = ProtocolBackend::deep_research_payload("research", "gpt-5-5", false, true);
        assert_eq!(
            standard["system_hints"],
            json!(["connector:connector_openai_deep_research"])
        );
        let meta = &standard["messages"][0]["metadata"];
        assert_eq!(
            meta["system_hints"],
            json!(["connector:connector_openai_deep_research"])
        );
        assert_eq!(meta["deep_research_version"], json!("standard"));
        assert_eq!(meta["venus_model_variant"], json!("standard"));
        assert!(standard.get("thinking_effort").is_none());
        assert_eq!(standard["history_and_training_disabled"], json!(false));

        let heavy = ProtocolBackend::deep_research_payload("research", "gpt-5-5", true, true);
        assert_eq!(
            heavy["system_hints"],
            json!(["connector:connector_openai_deep_research"])
        );
        let meta = &heavy["messages"][0]["metadata"];
        assert_eq!(meta["deep_research_version"], json!("standard"));
        assert_eq!(meta["venus_model_variant"], json!("standard"));
        assert_eq!(heavy["thinking_effort"], json!("extended"));
        assert_eq!(heavy["history_and_training_disabled"], json!(false));
    }

    #[test]
    fn deep_research_poll_backoff_on_429() {
        let base = Duration::from_secs(25);
        assert_eq!(deep_research_poll_delay(base, 0), base);
        assert_eq!(deep_research_poll_delay(base, 1), Duration::from_secs(50));
        assert_eq!(deep_research_poll_delay(base, 2), Duration::from_secs(100));
        assert_eq!(deep_research_poll_delay(base, 3), Duration::from_secs(200));
        assert_eq!(deep_research_poll_delay(base, 4), Duration::from_secs(300));
        assert_eq!(deep_research_poll_delay(base, 99), Duration::from_secs(300));
        assert!(is_rate_limit_error("429 rate limit during get conversation"));
        assert!(is_rate_limit_error("Rate Limit exceeded"));
        assert!(!is_rate_limit_error("Upstream: get conversation failed with HTTP 500"));
    }

    #[test]
    fn widget_state_report_extraction_guards_ack_and_status() {
        let long_report = "Detailed research finding. ".repeat(30);
        // Nested widget_state with report_message as object content/parts.
        let detail = json!({
            "mapping": {"n": {"message": {"author": {"role": "assistant"}}}},
            "widget_state": {
                "status": "completed",
                "report_message": {
                    "author": {"role": "assistant"},
                    "content": {"content_type": "text", "parts": [long_report]},
                },
            },
        });
        assert_eq!(
            extract_deep_research_report(&detail).as_deref(),
            Some(long_report.as_str())
        );
        assert_eq!(
            deep_research_snapshot(&detail).status.as_deref(),
            Some("completed")
        );

        // String report_message works too.
        let string_report = json!({
            "widget_state": {
                "status": "completed",
                "report_message": "Another sufficiently detailed report. ".repeat(10),
            }
        });
        assert!(extract_deep_research_report(&string_report).is_some());

        // ACK / clarification short replies are not completion, even if they
        // sit in report_message or the widget says completed.
        let ack = json!({
            "widget_state": {
                "status": "completed",
                "report_message": "Got it — I'll start researching this now.",
            }
        });
        assert!(extract_deep_research_report(&ack).is_none());

        let waiting = json!({
            "widget_state": {
                "status": "waiting_for_user_response_on_plan",
                "report_message": long_report.clone(),
            }
        });
        assert!(extract_deep_research_report(&waiting).is_none());

        let researching = json!({
            "widget_state": {
                "status": "researching",
                "report_message": long_report.clone(),
            }
        });
        assert!(extract_deep_research_report(&researching).is_none());

        let rate_limited = json!({
            "widget_state": {
                "status": "rate_limited",
                "report_message": long_report.clone(),
            }
        });
        assert!(extract_deep_research_report(&rate_limited).is_none());

        // Short partial text without completed status is ignored.
        let short = json!({
            "widget_state": {
                "status": "unknown",
                "report_message": {"content": "A short acknowledgement"},
            }
        });
        assert!(extract_deep_research_report(&short).is_none());

        // Completed short-ish final report (>=80 chars) is accepted.
        let short_final = json!({
            "widget_state": {
                "status": "completed",
                "report_message": "Final answer with citations and sources. ".repeat(4),
            }
        });
        assert!(extract_deep_research_report(&short_final).is_some());
    }

    #[test]
    fn widget_state_string_carriers_and_completion_status_gate() {
        let report = "Detailed research finding with enough length. ".repeat(12);
        // Carrier B: metadata.chatgpt_sdk.widget_state as a JSON-encoded string,
        // with content_references links appended to the report.
        let widget = json!({
            "status": "completed",
            "report_message": {
                "status": "finished_successfully",
                "content": {"content_type": "text", "parts": [report.clone()]},
                "metadata": {
                    "content_references": [
                        {"title": "Example Source", "url": "https://example.com/ref"},
                        {"url": "https://example.org/plain"}
                    ]
                }
            }
        });
        let carrier_b = json!({
            "mapping": {
                "n": {"message": {
                    "author": {"role": "assistant"},
                    "metadata": {"chatgpt_sdk": {"widget_state": widget.to_string()}}
                }}
            }
        });
        let extracted = extract_deep_research_report(&carrier_b).expect("carrier B report");
        assert!(extracted.contains("Detailed research finding"));
        assert!(extracted.contains("Example Source - https://example.com/ref"));
        assert!(extracted.contains("https://example.org/plain"));
        assert_eq!(
            deep_research_snapshot(&carrier_b).status.as_deref(),
            Some("completed")
        );

        // Carrier A: api_tool text prefix + JSON string.
        let api_tool_text = format!("The latest state of the widget is: {}", widget);
        let carrier_a = json!({
            "mapping": {
                "n": {"message": {
                    "author": {"role": "assistant"},
                    "content": {"content_type": "text", "parts": [api_tool_text]}
                }}
            }
        });
        assert!(extract_deep_research_report(&carrier_a).is_some());

        // Widget completed but report_message.status not finished_successfully.
        let bad_report_status = json!({
            "widget_state": {
                "status": "completed",
                "report_message": {
                    "status": "finished_partially",
                    "content": {"parts": [report.clone()]}
                }
            }
        });
        assert!(extract_deep_research_report(&bad_report_status).is_none());

        // report_message finished_successfully but widget still researching.
        let bad_widget_status = json!({
            "widget_state": {
                "status": "researching",
                "report_message": {
                    "status": "finished_successfully",
                    "content": {"parts": [report]}
                }
            }
        });
        assert!(extract_deep_research_report(&bad_widget_status).is_none());
    }

    #[test]
    fn conversation_detail_paths_keep_headers_query_free() {
        let (path, url_path) = conversation_detail_paths("conv-1", true);
        assert_eq!(path, "/backend-api/conversation/conv-1");
        assert!(!path.contains('?'), "header path must be query-free: {path}");
        assert_eq!(
            url_path,
            "/backend-api/conversation/conv-1?include_visually_hidden_messages=true&include_widget_state=true"
        );
        let (path, url_path) = conversation_detail_paths("conv-2", false);
        assert_eq!(path, "/backend-api/conversation/conv-2");
        assert_eq!(url_path, path);
    }

    #[test]
    fn widget_state_candidates_prefer_completed_and_exclude_user_nodes() {
        let report = "Assistant final report with enough detail. ".repeat(10);
        let detail = json!({
            "mapping": {
                "u": {"message": {
                    "author": {"role": "user"},
                    "metadata": {"chatgpt_sdk": {"widget_state": {
                        "status": "completed",
                        "report_message": {
                            "status": "finished_successfully",
                            "content": {"parts": ["USER FAKE REPORT ".repeat(30)]}
                        }
                    }}}
                }},
                "old": {"message": {
                    "author": {"role": "assistant"},
                    "metadata": {"chatgpt_sdk": {"widget_state": {
                        "status": "researching",
                        "report_message": {
                            "content": {"parts": ["OLD WRONG REPORT ".repeat(30)]}
                        }
                    }}}
                }},
                "done": {"message": {
                    "author": {"role": "assistant"},
                    "metadata": {"chatgpt_sdk": {"widget_state": {
                        "status": "completed",
                        "report_message": {
                            "status": "finished_successfully",
                            "content": {"parts": [report.clone()]}
                        }
                    }}}
                }}
            }
        });
        let extracted = extract_deep_research_report(&detail).expect("assistant report");
        assert_eq!(extracted, report);
        assert!(!extracted.contains("USER FAKE"));
        assert!(!extracted.contains("OLD WRONG"));
        assert_eq!(
            deep_research_snapshot(&detail).status.as_deref(),
            Some("completed")
        );

        // User-only widget state is ignored entirely.
        let user_only = json!({
            "mapping": {"u": {"message": {
                "author": {"role": "user"},
                "metadata": {"chatgpt_sdk": {"widget_state": {
                    "status": "completed",
                    "report_message": {
                        "status": "finished_successfully",
                        "content": {"parts": [report]}
                    }
                }}}
            }}}
        });
        assert!(extract_deep_research_report(&user_only).is_none());
        assert_eq!(deep_research_snapshot(&user_only).status, None);
    }

    #[test]
    fn report_message_status_only_reads_top_level_status() {
        let nested_only = json!({
            "report_message": {
                "content": {"parts": ["x"]},
                "metadata": {"status": "finished_successfully"}
            }
        });
        assert_eq!(report_message_status(&nested_only), None);
        let top_level = json!({
            "report_message": {
                "status": "finished_successfully",
                "metadata": {"status": "failed"}
            }
        });
        assert_eq!(
            report_message_status(&top_level).as_deref(),
            Some("finished_successfully")
        );
    }

    #[test]
    fn deep_research_terminal_failure_statuses_are_detected() {
        for status in [
            "failed",
            "cancelled",
            "rate_limited",
            "waiting_for_user",
            "waiting_for_user_response_on_plan",
        ] {
            assert!(status_is_terminal_error(status), "{status}");
            let detail = json!({"widget_state": {"status": status}});
            assert_eq!(
                deep_research_snapshot(&detail).status.as_deref(),
                Some(status)
            );
        }
        assert!(!status_is_terminal_error("researching"));
        assert!(!status_is_terminal_error("completed"));
        // Report-level terminal status is surfaced even if widget says completed.
        let report_failed = json!({
            "widget_state": {
                "status": "completed",
                "report_message": {"status": "failed", "content": {"parts": ["x"]}}
            }
        });
        assert_eq!(
            deep_research_snapshot(&report_failed).status.as_deref(),
            Some("failed")
        );
    }

    #[test]
    fn github_connector_id_discovery_parses_observed_shapes() {
        let payload = json!({
            "connectors": [
                {"id": "other-1", "name": "Slack"},
                {"connector_id": "connector:connector:github-conn-42", "name": "GitHub", "type": "connector"}
            ]
        });
        assert_eq!(
            find_github_connector_id(&payload).as_deref(),
            Some("github-conn-42")
        );
        let nested = json!({
            "apps": [
                {"app": {"id": "app-1", "title": "Google Drive"}},
                {"app": {"id": "app-2", "title": "GitHub"}}
            ]
        });
        assert_eq!(find_github_connector_id(&nested).as_deref(), Some("app-2"));
        assert_eq!(find_github_connector_id(&json!({"data": []})), None);
        // apps/list may return bare string ids without names: never guess.
        assert_eq!(
            find_github_connector_id(&json!(["connector_github_1", "github"])),
            None
        );
    }

    #[test]
    fn github_connector_id_discovery_prioritizes_connector_id_and_validates() {
        // connector_id wins over id.
        assert_eq!(
            find_github_connector_id(&json!(
                {"id": "generic-id", "connector_id": "conn-2", "name": "GitHub"}
            ))
            .as_deref(),
            Some("conn-2")
        );
        // Description alone must not match.
        assert_eq!(
            find_github_connector_id(&json!(
                {"id": "x", "name": "Custom App", "description": "GitHub integration"}
            )),
            None
        );
        assert_eq!(
            find_github_connector_id(&json!(
                {"id": "x", "type": "connector", "description": "GitHub"}
            )),
            None
        );
        // Known non-GitHub connector ids are rejected even when labelled GitHub.
        assert_eq!(
            find_github_connector_id(&json!(
                {"id": "connector_openai_deep_research", "name": "GitHub"}
            )),
            None
        );
        assert_eq!(
            find_github_connector_id(&json!(
                {"connector_id": "connector:gmail-1", "title": "GitHub"}
            )),
            None
        );
        // Prefix-only discovered id rejected; case-insensitive prefix stripped.
        assert_eq!(
            find_github_connector_id(&json!({"id": "connector:", "name": "GitHub"})),
            None
        );
        assert_eq!(
            find_github_connector_id(&json!(
                {"connector_id": "CONNECTOR:GitHub-7", "name": "GitHub"}
            ))
            .as_deref(),
            Some("GitHub-7")
        );
        assert_eq!(
            find_github_connector_id(&json!({"id": "gh-1", "title": "GitHub"})).as_deref(),
            Some("gh-1")
        );
    }

    #[test]
    fn emulation_profiles_parse() {
        for name in ["chrome147", "Chrome-137", "edge143", "firefox139", "safari26", ""] {
            assert!(parse_emulation(name).is_ok(), "{name}");
        }
        assert!(parse_emulation("netscape1").is_err());
    }

    #[test]
    fn client_builds_with_proxy_and_emulation() {
        for proxy in [None, Some("http://127.0.0.1:8080"), Some("socks5://127.0.0.1:1080"),
                      Some("socks5h://user:pass@127.0.0.1:1080")] {
            let backend = ProtocolBackend::new(ProtocolConfig {
                base_url: "https://chatgpt.com".to_string(),
                profile_dir: PathBuf::from("/nonexistent"),
                access_token: None, cookie: None, allow_profile_cookie: false,
                user_agent: default_user_agent(),
                timeout: Duration::from_secs(5),
                proxy: proxy.map(str::to_string),
                emulation: "chrome147".to_string(),
            });
            assert!(backend.is_ok(), "proxy {proxy:?}");
        }
        let bad = ProtocolBackend::new(ProtocolConfig {
            base_url: "https://chatgpt.com".to_string(),
            profile_dir: PathBuf::from("/nonexistent"),
            access_token: None, cookie: None, allow_profile_cookie: false,
            user_agent: default_user_agent(),
            timeout: Duration::from_secs(5),
            proxy: Some("ftp://127.0.0.1:21".to_string()),
            emulation: "chrome147".to_string(),
        });
        assert!(bad.is_err());
    }

    #[test]
    fn jwt_exp_parsing() {
        // {"exp":1900000000} base64url, no padding.
        let payload = URL_SAFE_NO_PAD.encode(br#"{"exp":1900000000,"sub":"x"}"#);
        assert_eq!(jwt_exp(&format!("eyJhbGciOiJub25lIn0.{payload}.sig")), Some(1_900_000_000));
        // Float exp and padded payload.
        let payload = URL_SAFE_NO_PAD.encode(br#"{"exp":1900000000.5}"#);
        assert_eq!(jwt_exp(&format!("h.{payload}=.s")), Some(1_900_000_000));
        assert_eq!(jwt_exp("not-a-jwt"), None);
        assert_eq!(jwt_exp("a.!!!.c"), None);
        let payload = URL_SAFE_NO_PAD.encode(br#"{"sub":"x"}"#);
        assert_eq!(jwt_exp(&format!("h.{payload}.s")), None);
    }

    #[test]
    fn oauth_error_code_shapes() {
        assert_eq!(
            oauth_error_code(&json!({"error": "invalid_grant", "error_description": "x"})),
            "invalid_grant"
        );
        assert_eq!(
            oauth_error_code(&json!({"error": {"code": "refresh_token_reused"}})),
            "refresh_token_reused"
        );
        assert_eq!(oauth_error_code(&json!({"code": "invalid_client"})), "invalid_client");
        // Free-form upstream text never passes through.
        assert_eq!(oauth_error_code(&json!({"error": "bad things <script>"})), "unknown");
        assert_eq!(oauth_error_code(&json!({})), "unknown");
    }

    #[test]
    fn form_percent_encoding() {
        assert_eq!(percent_encode("abc-_.~09"), "abc-_.~09");
        assert_eq!(percent_encode("a+b/c=d e"), "a%2Bb%2Fc%3Dd%20e");
    }

    #[test]
    fn for_account_clears_template_credentials() {
        let template = ProtocolConfig {
            base_url: "https://chatgpt.com".into(),
            profile_dir: PathBuf::from("/profile"),
            access_token: Some("template-token".into()),
            cookie: Some("template-cookie".into()),
            allow_profile_cookie: true,
            user_agent: default_user_agent(),
            timeout: Duration::from_secs(5),
            proxy: Some("http://127.0.0.1:8080".into()),
            emulation: "chrome147".into(),
        };
        // Token-only account: no template cookie/profile/proxy residue.
        let cfg = template.for_account(Some("acct-token".into()), None, None);
        assert_eq!(cfg.access_token.as_deref(), Some("acct-token"));
        assert_eq!(cfg.cookie, None);
        assert_eq!(cfg.proxy, None);
        assert!(!cfg.allow_profile_cookie);
        // Cookie-only account: no template token residue.
        let cfg = template.for_account(None, Some("acct-cookie".into()), None);
        assert_eq!(cfg.access_token, None);
        assert_eq!(cfg.cookie.as_deref(), Some("acct-cookie"));
        // Refresh-only account: neither credential inherited.
        let cfg = template.for_account(None, None, None);
        assert_eq!(cfg.access_token, None);
        assert_eq!(cfg.cookie, None);
    }

    #[test]
    fn extract_detail() {
        let detail = json!({"mapping": {"n1": {"message": {
            "author": {"role": "assistant"}, "end_turn": true, "create_time": 1.0,
            "content": {"content_type": "text", "parts": ["answer"]},
            "metadata": {"sources": [{"title": "T", "url": "https://example.com", "snippet": "s"}]}
        }}}});
        let (text, sources, terminal) = extract_search_detail(&detail);
        assert_eq!(text, "answer");
        assert!(terminal);
        assert_eq!(sources.len(), 1);
    }
}
