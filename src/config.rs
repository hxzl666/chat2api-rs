use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendKind {
    Browser,
    Protocol,
    Mock,
}

impl BackendKind {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "browser" => Ok(Self::Browser),
            "protocol" => Ok(Self::Protocol),
            "mock" => Ok(Self::Mock),
            other => bail!("invalid backend `{other}` (expected browser, protocol, or mock)"),
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Browser => "browser",
            Self::Protocol => "protocol",
            Self::Mock => "mock",
        }
    }
}

#[derive(Clone)]
pub struct Config {
    pub bind: String,
    pub api_key: Option<String>,
    pub firefox_binary: PathBuf,
    pub profile_dir: PathBuf,
    pub geckodriver: PathBuf,
    pub headless: bool,
    pub mock: bool,
    pub backend: BackendKind,
    pub access_token: Option<String>,
    pub cookie: Option<String>,
    pub protocol_base_url: String,
    pub protocol_timeout_ms: u64,
    pub user_agent: Option<String>,
    pub proxy: Option<String>,
    pub emulation: String,
}

impl Default for Config {
    fn default() -> Self {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        Self {
            bind: "127.0.0.1:8787".to_string(),
            api_key: None,
            firefox_binary: home.join(".local").join("firefox-app").join("firefox"),
            profile_dir: home
                .join(".mozilla")
                .join("firefox")
                .join("chatgpt.default"),
            geckodriver: home.join(".local").join("bin").join("geckodriver"),
            headless: true,
            mock: false,
            backend: BackendKind::Browser,
            access_token: None,
            cookie: None,
            protocol_base_url: "https://chatgpt.com".to_string(),
            protocol_timeout_ms: 30_000,
            user_agent: None,
            proxy: None,
            emulation: "chrome147".to_string(),
        }
    }
}

impl Config {
    /// Load configuration: defaults, optionally overridden by a simple TOML file,
    /// then overridden by environment variables.
    ///
    /// Supported TOML subset: `key = "value"`, `key = true/false`, `#` comments and
    /// `[section]` headers (ignored, keys are matched flat).
    pub fn load(path: Option<&Path>) -> Result<Config> {
        let mut cfg = Config::default();

        if let Some(path) = path {
            let text = fs::read_to_string(path)
                .with_context(|| format!("failed to read config file {}", path.display()))?;
            parse_toml(&mut cfg, &text)
                .with_context(|| format!("failed to parse config file {}", path.display()))?;
        }

        if let Ok(v) = std::env::var("CHAT2API_BIND") {
            let v = v.trim();
            if !v.is_empty() {
                cfg.bind = v.to_string();
            }
        }
        if let Ok(v) = std::env::var("CHAT2API_API_KEY") {
            let v = v.trim();
            cfg.api_key = if v.is_empty() {
                None
            } else {
                Some(v.to_string())
            };
        }
        if let Ok(v) = std::env::var("CHAT2API_MOCK") {
            let v = v.trim();
            if !v.is_empty() {
                cfg.mock = parse_bool(v, 0).context("invalid CHAT2API_MOCK value")?;
            }
        }
        if let Ok(v) = std::env::var("CHAT2API_BACKEND") {
            if !v.trim().is_empty() {
                cfg.backend = BackendKind::parse(&v).context("invalid CHAT2API_BACKEND value")?;
            }
        }
        if let Ok(v) = std::env::var("CHAT2API_ACCESS_TOKEN") {
            let v = v.trim();
            cfg.access_token = if v.is_empty() { None } else { Some(v.to_string()) };
        }
        if let Ok(v) = std::env::var("CHAT2API_COOKIE") {
            let v = v.trim();
            cfg.cookie = if v.is_empty() { None } else { Some(v.to_string()) };
        }
        if let Ok(v) = std::env::var("CHAT2API_PROTOCOL_BASE_URL") {
            let v = v.trim();
            if !v.is_empty() {
                cfg.protocol_base_url = v.to_string();
            }
        }
        if let Ok(v) = std::env::var("CHAT2API_PROTOCOL_TIMEOUT_MS") {
            let v = v.trim();
            if !v.is_empty() {
                cfg.protocol_timeout_ms = v.parse().context("invalid CHAT2API_PROTOCOL_TIMEOUT_MS value")?;
            }
        }
        if let Ok(v) = std::env::var("CHAT2API_PROXY") {
            let v = v.trim();
            cfg.proxy = if v.is_empty() { None } else { Some(v.to_string()) };
        }
        if let Ok(v) = std::env::var("CHAT2API_EMULATION") {
            if !v.trim().is_empty() { cfg.emulation = v.trim().to_string(); }
        }
        if cfg.mock {
            if cfg.backend != BackendKind::Browser && cfg.backend != BackendKind::Mock {
                bail!("conflicting configuration: mock=true with backend={}", cfg.backend.as_str());
            }
            cfg.backend = BackendKind::Mock;
        }

        Ok(cfg)
    }
}

fn parse_toml(cfg: &mut Config, text: &str) -> Result<()> {
    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_comment(raw).trim();
        if line.is_empty() || line.starts_with('[') {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| anyhow!("line {line_no}: expected `key = value`"))?;
        let key = key.trim().replace('-', "_");
        let value = value.trim();
        if key.is_empty() || value.is_empty() {
            bail!("line {line_no}: empty key or value");
        }

        match key.as_str() {
            "bind" => cfg.bind = parse_string(value, line_no)?,
            "api_key" => {
                let s = parse_string(value, line_no)?;
                cfg.api_key = if s.is_empty() { None } else { Some(s) };
            }
            "firefox_binary" => {
                cfg.firefox_binary = expand_tilde(&parse_string(value, line_no)?)
            }
            "profile_dir" => cfg.profile_dir = expand_tilde(&parse_string(value, line_no)?),
            "geckodriver" => cfg.geckodriver = expand_tilde(&parse_string(value, line_no)?),
            "headless" => cfg.headless = parse_bool(value, line_no)?,
            "mock" => cfg.mock = parse_bool(value, line_no)?,
            "backend" => cfg.backend = BackendKind::parse(&parse_string(value, line_no)?)?,
            "protocol_base_url" => cfg.protocol_base_url = parse_string(value, line_no)?,
            "protocol_timeout_ms" => {
                cfg.protocol_timeout_ms = parse_string(value, line_no)?
                    .parse()
                    .map_err(|_| anyhow!("line {line_no}: protocol_timeout_ms must be an integer"))?
            }
            "proxy" => {
                let s = parse_string(value, line_no)?;
                cfg.proxy = if s.is_empty() { None } else { Some(s) };
            }
            "emulation" => cfg.emulation = parse_string(value, line_no)?,
            "user_agent" => {
                let s = parse_string(value, line_no)?;
                cfg.user_agent = if s.is_empty() { None } else { Some(s) };
            }
            _ => {
                tracing::warn!(line = line_no, key = %key, "ignoring unknown config key");
            }
        }
    }
    Ok(())
}

fn strip_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (i, b) in line.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if in_double => escaped = true,
            b'"' if !in_single => in_double = !in_double,
            b'\'' if !in_double => in_single = !in_single,
            b'#' if !in_double && !in_single => return &line[..i],
            _ => {}
        }
    }
    line
}

fn parse_string(value: &str, line_no: usize) -> Result<String> {
    let v = value.trim();
    if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        let inner = &v[1..v.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('r') => out.push('\r'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => bail!("line {line_no}: trailing backslash in string"),
                }
            } else {
                out.push(c);
            }
        }
        Ok(out)
    } else if v.len() >= 2 && v.starts_with('\'') && v.ends_with('\'') {
        Ok(v[1..v.len() - 1].to_string())
    } else {
        Ok(v.to_string())
    }
}

fn parse_bool(value: &str, line_no: usize) -> Result<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => bail!("line {line_no}: expected boolean `true` or `false`, got `{other}`"),
    }
}

fn expand_tilde(value: &str) -> PathBuf {
    if value == "~" {
        return dirs::home_dir().unwrap_or_else(|| PathBuf::from("~"));
    }
    if let Some(rest) = value.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(value)
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("bind", &self.bind)
            .field("api_key", &self.api_key.as_ref().map(|_| "***"))
            .field("firefox_binary", &self.firefox_binary)
            .field("profile_dir", &self.profile_dir)
            .field("geckodriver", &self.geckodriver)
            .field("headless", &self.headless)
            .field("mock", &self.mock)
            .field("backend", &self.backend.as_str())
            .field("access_token", &self.access_token.as_ref().map(|_| "***"))
            .field("cookie", &self.cookie.as_ref().map(|_| "***"))
            .field("protocol_base_url", &self.protocol_base_url)
            .field("protocol_timeout_ms", &self.protocol_timeout_ms)
            .field("proxy", &self.proxy.as_ref().map(|_| "***"))
            .field("emulation", &self.emulation)
            .finish()
    }
}
