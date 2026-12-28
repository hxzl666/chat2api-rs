use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use fantoccini::key::Key;
use fantoccini::wd::{Capabilities, TimeoutConfiguration};
use fantoccini::{Client, ClientBuilder, Locator};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, Mutex};
use tokio::time::sleep;

const CHATGPT_URL: &str = "https://chatgpt.com/";
const GECKODRIVER_READY_TIMEOUT: Duration = Duration::from_secs(15);
const HEALTH_WAIT_TIMEOUT: Duration = Duration::from_secs(20);
const COMPOSER_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const SEND_BUTTON_WAIT_TIMEOUT: Duration = Duration::from_secs(3);
const REPLY_TIMEOUT: Duration = Duration::from_secs(300);
const POLL_INTERVAL: Duration = Duration::from_millis(200);
const STABLE_DURATION: Duration = Duration::from_millis(1500);
const EMPTY_AFTER_STREAM_GRACE: Duration = Duration::from_secs(10);
const NO_START_RETRY_DELAY: Duration = Duration::from_secs(5);
const NO_START_TIMEOUT: Duration = Duration::from_secs(45);

const COMPOSER_SELECTORS: &[&str] = &[
    "#prompt-textarea",
    "div.ProseMirror[contenteditable=\"true\"]",
    "textarea[data-id=\"root\"]",
    "div[contenteditable=\"true\"][role=\"textbox\"]",
];

const SEND_BUTTON_SELECTORS: &[&str] = &[
    "button[data-testid=\"send-button\"]",
    "button#composer-submit-button",
    "button[aria-label=\"Send prompt\"]",
    "button[aria-label=\"发送提示\"]",
    "form button[type=\"submit\"]",
];

const STOP_BUTTON_SELECTORS: &[&str] = &[
    "button[data-testid=\"stop-button\"]",
    "button[aria-label=\"Stop streaming\"]",
    "button[aria-label=\"Stop generating\"]",
    "button[aria-label=\"停止生成\"]",
];

const PAGE_STATUS_JS: &str = r#"
const isVisible = (el) => {
  if (!el) return false;
  const style = window.getComputedStyle(el);
  if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') {
    return false;
  }
  const rect = el.getBoundingClientRect();
  return rect.width > 0 && rect.height > 0;
};

const inputSelectors = [
  '#prompt-textarea',
  'div.ProseMirror[contenteditable="true"]',
  'textarea[data-id="root"]',
  'div[contenteditable="true"][role="textbox"]'
];
let hasInput = false;
for (const sel of inputSelectors) {
  for (const n of document.querySelectorAll(sel)) {
    if (isVisible(n)) {
      hasInput = true;
      break;
    }
  }
  if (hasInput) break;
}

const loginSelectors = [
  '[data-testid="login-button"]',
  '[data-testid="welcome-login-button"]',
  '[data-testid="signup-button"]',
  'a[href*="/auth/login"]'
];
let hasLogin = false;
for (const sel of loginSelectors) {
  for (const n of document.querySelectorAll(sel)) {
    if (isVisible(n)) {
      hasLogin = true;
      break;
    }
  }
  if (hasLogin) break;
}

if (!hasLogin) {
  const loginLabels = new Set([
    'log in',
    'login',
    'sign in',
    'sign up',
    'sign up for free',
    '登录',
    '注册'
  ]);
  const candidates = document.querySelectorAll(
    'button, a[role="button"], header a, nav a, [role="dialog"] a'
  );
  for (const el of candidates) {
    if (!isVisible(el)) continue;
    const t = (el.innerText || el.textContent || '')
      .trim()
      .toLowerCase()
      .replace(/\s+/g, ' ');
    if (loginLabels.has(t)) {
      hasLogin = true;
      break;
    }
  }
}

return {
  hasInput,
  hasLogin,
  readyState: document.readyState || '',
  href: window.location.href || ''
};
"#;

const DISMISS_POPUPS_JS: &str = r#"
const isVisible = (el) => {
  if (!el) return false;
  const style = window.getComputedStyle(el);
  if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') {
    return false;
  }
  const rect = el.getBoundingClientRect();
  return rect.width > 0 && rect.height > 0;
};

let clicked = 0;

const closeSelectors = [
  '[role="dialog"] button[aria-label="Close"]',
  '[role="dialog"] button[aria-label="Dismiss"]',
  '[role="dialog"] button[aria-label="关闭"]',
  '[role="dialog"] button[data-testid="close-button"]',
  '[role="alertdialog"] button[aria-label="Close"]',
  '[role="alertdialog"] button[aria-label="Dismiss"]',
  '[role="alertdialog"] button[data-testid="close-button"]',
  'button[data-testid="dismiss-button"]',
  '[data-testid*="modal"] button[aria-label="Close"]',
  '[data-testid*="toast"] button[aria-label="Close"]',
  '[data-testid*="banner"] button[aria-label="Close"]',
  '[data-testid*="banner"] button[aria-label="Dismiss"]'
];

for (const sel of closeSelectors) {
  for (const btn of document.querySelectorAll(sel)) {
    if (isVisible(btn) && !btn.disabled) {
      try { btn.click(); clicked++; } catch (_) {}
    }
  }
}

const safeLabels = new Set([
  'ok',
  'okay',
  "okay, let's go",
  'got it',
  'dismiss',
  'close',
  'not now',
  'maybe later',
  'no thanks',
  'skip',
  'done',
  'continue',
  'understood',
  'reject non-essential',
  'accept all',
  '知道了',
  '好的',
  '关闭',
  '稍后',
  '以后再说',
  '跳过',
  '继续'
]);

const containers = document.querySelectorAll(
  '[role="dialog"], [role="alertdialog"], [data-testid*="modal"], [data-testid*="banner"], [data-testid*="toast"]'
);
for (const container of containers) {
  if (!isVisible(container)) continue;
  for (const btn of container.querySelectorAll('button')) {
    if (!isVisible(btn) || btn.disabled) continue;
    const text = (btn.innerText || btn.textContent || '')
      .trim()
      .toLowerCase()
      .replace(/\s+/g, ' ');
    if (safeLabels.has(text) || text.startsWith('continue with ') || text.startsWith('okay,')) {
      try { btn.click(); clicked++; } catch (_) {}
    }
  }
}

return clicked;
"#;

const FILL_PROMPT_JS: &str = r#"
const text = arguments[0];
const isVisible = (el) => {
  if (!el) return false;
  const style = window.getComputedStyle(el);
  if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') {
    return false;
  }
  const rect = el.getBoundingClientRect();
  return rect.width > 0 && rect.height > 0;
};

const selectors = [
  '#prompt-textarea',
  'div.ProseMirror[contenteditable="true"]',
  'textarea[data-id="root"]',
  'div[contenteditable="true"][role="textbox"]'
];

let el = null;
for (const sel of selectors) {
  for (const n of document.querySelectorAll(sel)) {
    if (isVisible(n)) {
      el = n;
      break;
    }
  }
  if (el) break;
}

if (!el) return { ok: false, method: null, reason: 'input_not_found' };

el.focus();

if (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') {
  const proto = el.tagName === 'TEXTAREA'
    ? window.HTMLTextAreaElement.prototype
    : window.HTMLInputElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
  if (setter) {
    setter.call(el, text);
  } else {
    el.value = text;
  }
  el.dispatchEvent(new Event('input', { bubbles: true }));
  el.dispatchEvent(new Event('change', { bubbles: true }));
  const ok = (el.value || '').length > 0 || text.length === 0;
  return { ok, method: 'textarea', reason: ok ? null : 'textarea_empty_after_set' };
}

const clearEditable = () => {
  const sel = window.getSelection();
  const range = document.createRange();
  range.selectNodeContents(el);
  sel.removeAllRanges();
  sel.addRange(range);
  try { document.execCommand('delete', false, null); } catch (_) {}
};

// 1. Synthetic paste event (handled natively by ProseMirror, preserves newlines cleanly)
clearEditable();
try {
  const dt = new DataTransfer();
  dt.setData('text/plain', text);
  const pasteEvent = new ClipboardEvent('paste', {
    clipboardData: dt,
    bubbles: true,
    cancelable: true
  });
  el.dispatchEvent(pasteEvent);
} catch (_) {}

if ((el.innerText || '').trim().length > 0 || text.trim().length === 0) {
  return { ok: true, method: 'paste', reason: null };
}

// 2. Fallback: execCommand insertText
el.focus();
clearEditable();
try {
  document.execCommand('insertText', false, text);
} catch (_) {}

if ((el.innerText || '').trim().length > 0 || text.trim().length === 0) {
  return { ok: true, method: 'execCommand', reason: null };
}

// 3. Fallback: build ProseMirror paragraph nodes directly and fire InputEvent
el.focus();
el.innerHTML = '';
const lines = text.split('\n');
for (const line of lines) {
  const p = document.createElement('p');
  if (line.length === 0) {
    p.appendChild(document.createElement('br'));
  } else {
    p.textContent = line;
  }
  el.appendChild(p);
}
el.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertText', data: text }));

const ok = (el.innerText || '').trim().length > 0 || text.trim().length === 0;
return { ok, method: 'dom', reason: ok ? null : 'editable_empty_after_fill' };
"#;

const POLL_SNAPSHOT_JS: &str = r#"
const isVisible = (el) => {
  if (!el) return false;
  const style = window.getComputedStyle(el);
  if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') {
    return false;
  }
  const rect = el.getBoundingClientRect();
  return rect.width > 0 && rect.height > 0;
};

const assistants = Array.from(document.querySelectorAll('[data-message-author-role="assistant"]'));
const assistantCount = assistants.length;
let text = '';

if (assistantCount > 0) {
  const last = assistants[assistantCount - 1];
  const rawMarkdowns = Array.from(last.querySelectorAll('.markdown')).filter(isVisible);
  const markdowns = rawMarkdowns.filter(
    (m) => !rawMarkdowns.some((other) => other !== m && other.contains(m))
  );
  if (markdowns.length > 0) {
    text = markdowns
      .map((m) => (m.innerText || '').trimEnd())
      .filter((s) => s.length > 0)
      .join('\n\n');
  } else {
    text = (last.innerText || '').trimEnd();
  }
}

const stopSelectors = [
  'button[data-testid="stop-button"]',
  'button[aria-label="Stop streaming"]',
  'button[aria-label="Stop generating"]',
  'button[aria-label="停止生成"]'
];
let isStreaming = false;
for (const sel of stopSelectors) {
  for (const btn of document.querySelectorAll(sel)) {
    if (isVisible(btn)) {
      isStreaming = true;
      break;
    }
  }
  if (isStreaming) break;
}

let errorText = null;
const errorSelectors = [
  '[data-testid="error-message"]',
  '.text-token-text-error',
  'main [role="alert"]',
  'div.border-red-500'
];
for (const sel of errorSelectors) {
  for (const el of document.querySelectorAll(sel)) {
    if (!isVisible(el)) continue;
    const t = (el.innerText || el.textContent || '').trim();
    if (t.length > 0) {
      errorText = t;
      break;
    }
  }
  if (errorText) break;
}

const hasLogin = [
  '[data-testid="login-button"]',
  '[data-testid="welcome-login-button"]',
  'a[href*="/auth/login"]'
].some((sel) => Array.from(document.querySelectorAll(sel)).some(isVisible));

return {
  assistantCount,
  text,
  isStreaming,
  errorText,
  hasLogin
};
"#;

const JS_CLICK_SEND_JS: &str = r#"
const isVisible = (el) => {
  if (!el) return false;
  const style = window.getComputedStyle(el);
  if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') {
    return false;
  }
  const rect = el.getBoundingClientRect();
  return rect.width > 0 && rect.height > 0;
};

const selectors = [
  'button[data-testid="send-button"]',
  'button#composer-submit-button',
  'button[aria-label="Send prompt"]',
  'button[aria-label="发送提示"]',
  'form button[type="submit"]'
];
for (const sel of selectors) {
  for (const btn of document.querySelectorAll(sel)) {
    if (
      isVisible(btn) &&
      !btn.disabled &&
      btn.getAttribute('aria-disabled') !== 'true' &&
      btn.getAttribute('data-testid') !== 'stop-button'
    ) {
      btn.click();
      return true;
    }
  }
}
return false;
"#;

#[derive(Debug, Clone)]
pub struct BrowserConfig {
    pub firefox_binary: PathBuf,
    pub profile_dir: PathBuf,
    pub geckodriver: PathBuf,
    pub headless: bool,
}

struct DriverInner {
    client: Client,
    geckodriver: Child,
}

pub struct BrowserDriver {
    inner: Mutex<DriverInner>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PageStatus {
    has_input: bool,
    has_login: bool,
    ready_state: String,
    href: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FillResult {
    ok: bool,
    method: Option<String>,
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PollSnapshot {
    assistant_count: usize,
    text: String,
    is_streaming: bool,
    error_text: Option<String>,
    has_login: bool,
}

impl BrowserDriver {
    pub async fn connect(cfg: BrowserConfig) -> Result<Self> {
        if cfg.firefox_binary.components().count() > 1 && !cfg.firefox_binary.exists() {
            bail!(
                "Firefox binary not found at {}",
                cfg.firefox_binary.display()
            );
        }
        if !cfg.profile_dir.is_dir() {
            bail!(
                "Firefox profile directory does not exist: {}",
                cfg.profile_dir.display()
            );
        }
        if cfg.geckodriver.components().count() > 1 && !cfg.geckodriver.exists() {
            bail!(
                "geckodriver binary not found at {}",
                cfg.geckodriver.display()
            );
        }

        let port = pick_free_port()?;
        let webdriver_url = format!("http://127.0.0.1:{port}");

        tracing::info!(
            geckodriver = %cfg.geckodriver.display(),
            firefox = %cfg.firefox_binary.display(),
            profile = %cfg.profile_dir.display(),
            headless = cfg.headless,
            port,
            "starting geckodriver and Firefox WebDriver session"
        );

        let mut geckodriver = Command::new(&cfg.geckodriver)
            .arg("--host")
            .arg("127.0.0.1")
            .arg("--port")
            .arg(port.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .with_context(|| {
                format!(
                    "failed to spawn geckodriver ({})",
                    cfg.geckodriver.display()
                )
            })?;

        wait_for_geckodriver(&mut geckodriver, port).await?;

        let mut firefox_args = vec![
            "-profile".to_string(),
            cfg.profile_dir.to_string_lossy().into_owned(),
        ];
        if cfg.headless {
            firefox_args.push("-headless".to_string());
        }

        let mut caps = Capabilities::new();
        caps.insert(
            "moz:firefoxOptions".to_string(),
            json!({
                "binary": cfg.firefox_binary.to_string_lossy().into_owned(),
                "args": firefox_args,
            }),
        );

        let mut builder = ClientBuilder::rustls()?;
        builder.capabilities(caps);
        let client = builder
            .connect(&webdriver_url)
            .await
            .with_context(|| format!("failed to connect fantoccini to {webdriver_url}"))?;

        let timeouts = TimeoutConfiguration::new(
            Some(Duration::from_secs(30)),
            Some(Duration::from_secs(60)),
            Some(Duration::from_secs(0)),
        );
        if let Err(err) = client.update_timeouts(timeouts).await {
            tracing::warn!("failed to configure WebDriver timeouts: {err}");
        }
        if let Err(err) = client.set_window_size(1280, 900).await {
            tracing::debug!("failed to set browser window size: {err}");
        }

        Ok(Self {
            inner: Mutex::new(DriverInner {
                client,
                geckodriver,
            }),
        })
    }

    pub async fn health(&self) -> Result<bool> {
        let mut inner = self.inner.lock().await;
        ensure_driver_alive(&mut inner.geckodriver)?;

        let current_url = inner
            .client
            .current_url()
            .await
            .map(|u| u.to_string())
            .unwrap_or_default();

        if !current_url.contains("chatgpt.com") || is_auth_url(&current_url) {
            let _ = inner.client.dismiss_alert().await;
            inner
                .client
                .goto(CHATGPT_URL)
                .await
                .context("failed to navigate to chatgpt.com for health check")?;
        }

        let deadline = Instant::now() + HEALTH_WAIT_TIMEOUT;
        let mut saw_logged_in_once = false;

        while Instant::now() < deadline {
            let status = match read_page_status(&inner.client).await {
                Ok(s) => s,
                Err(err) => {
                    tracing::debug!("health page status probe failed: {err:#}");
                    sleep(Duration::from_millis(300)).await;
                    continue;
                }
            };

            if is_auth_url(&status.href) || status.has_login {
                return Ok(false);
            }

            if status.has_input && !status.has_login {
                if status.ready_state == "complete" || saw_logged_in_once {
                    // Re-verify once after a brief settle to avoid a hydration race with header buttons.
                    if !saw_logged_in_once {
                        saw_logged_in_once = true;
                        sleep(Duration::from_millis(400)).await;
                        continue;
                    }
                    return Ok(true);
                }
                saw_logged_in_once = true;
            } else {
                dismiss_popups(&inner.client).await;
            }

            sleep(Duration::from_millis(300)).await;
        }

        let final_status = read_page_status(&inner.client).await.ok();
        Ok(final_status
            .map(|s| s.has_input && !s.has_login && !is_auth_url(&s.href))
            .unwrap_or(false))
    }

    pub async fn chat_stream(&self, prompt: &str, tx: mpsc::Sender<String>) -> Result<String> {
        let mut inner = self.inner.lock().await;
        ensure_driver_alive(&mut inner.geckodriver)?;

        let turn_started = Instant::now();
        let _ = inner.client.dismiss_alert().await;
        inner
            .client
            .goto(CHATGPT_URL)
            .await
            .context("failed to open new chatgpt.com conversation")?;

        wait_for_composer(&inner.client).await?;
        dismiss_popups(&inner.client).await;

        let initial_snapshot = read_poll_snapshot(&inner.client)
            .await
            .unwrap_or(PollSnapshot {
                assistant_count: 0,
                text: String::new(),
                is_streaming: false,
                error_text: None,
                has_login: false,
            });
        let initial_assistant_count = initial_snapshot.assistant_count;

        fill_prompt(&inner.client, prompt).await?;
        dismiss_popups(&inner.client).await;
        submit_prompt(&inner.client).await?;

        tracing::debug!(
            prompt_chars = prompt.chars().count(),
            "prompt submitted to chatgpt.com; polling for assistant response"
        );

        let poll_started = Instant::now();
        let mut seen_streaming = false;
        let mut retried_send = false;
        let mut last_text = String::new();
        let mut last_sent = String::new();
        let mut stable_since: Option<Instant> = None;
        let mut empty_stopped_since: Option<Instant> = None;
        let mut last_popup_check = Instant::now();

        loop {
            if turn_started.elapsed() >= REPLY_TIMEOUT {
                let _ = click_stop_button(&inner.client).await;
                bail!(
                    "timed out after {}s waiting for ChatGPT reply",
                    REPLY_TIMEOUT.as_secs()
                );
            }

            if last_popup_check.elapsed() >= Duration::from_secs(2) {
                dismiss_popups(&inner.client).await;
                last_popup_check = Instant::now();
            }

            let snap = match read_poll_snapshot(&inner.client).await {
                Ok(s) => s,
                Err(err) => {
                    tracing::debug!("poll snapshot error (will retry): {err:#}");
                    sleep(POLL_INTERVAL).await;
                    continue;
                }
            };

            if snap.is_streaming {
                seen_streaming = true;
                stable_since = None;
                empty_stopped_since = None;
            }

            let has_new_assistant = snap.assistant_count > initial_assistant_count;
            let current_text = if has_new_assistant {
                snap.text
            } else {
                String::new()
            };

            if !current_text.is_empty() {
                seen_streaming = true;
                empty_stopped_since = None;

                if current_text != last_text {
                    if let Some(delta) = compute_delta(&last_sent, &current_text) {
                        let _ = tx.send(delta).await;
                        last_sent = current_text.clone();
                    }
                    last_text = current_text;
                    stable_since = None;
                } else if !snap.is_streaming {
                    let since = *stable_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= STABLE_DURATION {
                        if let Some(delta) = compute_delta(&last_sent, &last_text) {
                            let _ = tx.send(delta).await;
                        }
                        tracing::debug!(
                            reply_chars = last_text.chars().count(),
                            elapsed_ms = turn_started.elapsed().as_millis(),
                            "ChatGPT reply complete"
                        );
                        return Ok(last_text);
                    }
                }
            } else if !snap.is_streaming {
                if let Some(err_text) = snap.error_text.as_deref() {
                    // Dismiss any overlay once before treating the error as fatal.
                    let dismissed = dismiss_popups(&inner.client).await;
                    if dismissed == 0 && poll_started.elapsed() >= Duration::from_secs(2) {
                        bail!("ChatGPT error: {err_text}");
                    }
                }

                if seen_streaming {
                    let since = *empty_stopped_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= EMPTY_AFTER_STREAM_GRACE {
                        bail!("ChatGPT finished streaming without producing assistant text");
                    }
                } else {
                    if !retried_send && poll_started.elapsed() >= NO_START_RETRY_DELAY {
                        retried_send = true;
                        dismiss_popups(&inner.client).await;
                        let _ = try_click_send_once(&inner.client).await;
                    }
                    if poll_started.elapsed() >= NO_START_TIMEOUT {
                        if snap.has_login {
                            bail!("not logged in to ChatGPT");
                        }
                        bail!("timed out waiting for ChatGPT to start generating a reply");
                    }
                }
            }

            sleep(POLL_INTERVAL).await;
        }
    }
}

fn pick_free_port() -> Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .context("failed to bind ephemeral TCP port for geckodriver")?;
    let port = listener
        .local_addr()
        .context("failed to determine bound port for geckodriver")?
        .port();
    Ok(port)
}

async fn wait_for_geckodriver(child: &mut Child, port: u16) -> Result<()> {
    let deadline = Instant::now() + GECKODRIVER_READY_TIMEOUT;
    while Instant::now() < deadline {
        if let Some(status) = child
            .try_wait()
            .context("failed to check geckodriver process status")?
        {
            bail!("geckodriver exited prematurely with status {status}");
        }
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return Ok(());
        }
        sleep(Duration::from_millis(50)).await;
    }
    bail!(
        "timed out waiting {}s for geckodriver to listen on 127.0.0.1:{port}",
        GECKODRIVER_READY_TIMEOUT.as_secs()
    )
}

fn ensure_driver_alive(child: &mut Child) -> Result<()> {
    if let Some(status) = child
        .try_wait()
        .context("failed to check geckodriver process state")?
    {
        bail!("geckodriver process is no longer running (exit status: {status})");
    }
    Ok(())
}

fn is_auth_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.contains("/auth/login")
        || lower.contains("auth.openai.com")
        || lower.contains("auth0.openai.com")
}

async fn read_page_status(client: &Client) -> Result<PageStatus> {
    let val = client
        .execute(PAGE_STATUS_JS, Vec::new())
        .await
        .context("failed to evaluate ChatGPT page status script")?;
    serde_json::from_value(val).context("failed to decode page status JSON")
}

async fn read_poll_snapshot(client: &Client) -> Result<PollSnapshot> {
    let val = client
        .execute(POLL_SNAPSHOT_JS, Vec::new())
        .await
        .context("failed to evaluate ChatGPT poll script")?;
    serde_json::from_value(val).context("failed to decode poll snapshot JSON")
}

async fn dismiss_popups(client: &Client) -> u64 {
    match client.execute(DISMISS_POPUPS_JS, Vec::new()).await {
        Ok(val) => {
            let count = val.as_u64().unwrap_or(0);
            if count > 0 {
                tracing::debug!(count, "dismissed popup/modal element(s) on chatgpt.com");
            }
            count
        }
        Err(_) => 0,
    }
}

async fn wait_for_composer(client: &Client) -> Result<()> {
    let deadline = Instant::now() + COMPOSER_WAIT_TIMEOUT;
    let mut saw_login = false;

    while Instant::now() < deadline {
        dismiss_popups(client).await;

        if let Ok(status) = read_page_status(client).await {
            if is_auth_url(&status.href) {
                bail!("not logged in to ChatGPT (redirected to login page)");
            }
            if status.has_login {
                saw_login = true;
            }
            if status.has_input {
                return Ok(());
            }
        }
        sleep(Duration::from_millis(250)).await;
    }

    if saw_login {
        bail!("not logged in to ChatGPT (login required)");
    }
    bail!(
        "timed out waiting {}s for ChatGPT prompt input box",
        COMPOSER_WAIT_TIMEOUT.as_secs()
    )
}

async fn fill_prompt(client: &Client, prompt: &str) -> Result<()> {
    // Focus composer with a trusted WebDriver click when available.
    for sel in COMPOSER_SELECTORS {
        if let Ok(el) = client.find(Locator::Css(sel)).await {
            if el.is_displayed().await.unwrap_or(false) {
                let _ = el.click().await;
                break;
            }
        }
    }

    let val = client
        .execute(FILL_PROMPT_JS, vec![Value::String(prompt.to_string())])
        .await
        .context("failed to execute prompt fill script")?;
    let res: FillResult =
        serde_json::from_value(val).context("failed to decode prompt fill result")?;

    if res.ok {
        tracing::debug!(
            method = res.method.as_deref().unwrap_or("unknown"),
            "filled ChatGPT prompt input"
        );
        return Ok(());
    }

    tracing::warn!(
        method = res.method.as_deref().unwrap_or("none"),
        reason = res.reason.as_deref().unwrap_or("unknown"),
        "JS prompt fill reported failure; falling back to WebDriver send_keys"
    );

    // Fallback: send keys directly (replace newlines with spaces only if single-shot fallback is needed).
    for sel in COMPOSER_SELECTORS {
        if let Ok(el) = client.find(Locator::Css(sel)).await {
            if el.is_displayed().await.unwrap_or(false) {
                let safe_text = prompt.replace('\r', "").replace('\n', " ");
                el.send_keys(&safe_text)
                    .await
                    .context("fallback send_keys to prompt input failed")?;
                return Ok(());
            }
        }
    }

    Err(anyhow!(
        "failed to fill ChatGPT prompt input: {}",
        res.reason.unwrap_or_else(|| "input not found".to_string())
    ))
}

async fn try_click_send_once(client: &Client) -> bool {
    for sel in SEND_BUTTON_SELECTORS {
        let Ok(btn) = client.find(Locator::Css(sel)).await else {
            continue;
        };
        if !btn.is_displayed().await.unwrap_or(false) {
            continue;
        }
        if !btn.is_enabled().await.unwrap_or(false) {
            continue;
        }
        if btn
            .attr("aria-disabled")
            .await
            .ok()
            .flatten()
            .as_deref()
            == Some("true")
        {
            continue;
        }
        if btn
            .attr("data-testid")
            .await
            .ok()
            .flatten()
            .as_deref()
            == Some("stop-button")
        {
            continue;
        }
        if btn.click().await.is_ok() {
            return true;
        }
    }
    false
}

async fn submit_prompt(client: &Client) -> Result<()> {
    let deadline = Instant::now() + SEND_BUTTON_WAIT_TIMEOUT;
    while Instant::now() < deadline {
        if try_click_send_once(client).await {
            return Ok(());
        }
        dismiss_popups(client).await;
        sleep(Duration::from_millis(100)).await;
    }

    // Fallback 1: trusted Return key on the composer element.
    for sel in COMPOSER_SELECTORS {
        if let Ok(el) = client.find(Locator::Css(sel)).await {
            if el.is_displayed().await.unwrap_or(false) {
                if el.send_keys(&*Key::Return).await.is_ok() {
                    return Ok(());
                }
            }
        }
    }

    // Fallback 2: DOM click via JavaScript.
    if let Ok(Value::Bool(true)) = client.execute(JS_CLICK_SEND_JS, Vec::new()).await {
        return Ok(());
    }

    bail!("failed to submit prompt on chatgpt.com: send button unavailable")
}

async fn click_stop_button(client: &Client) -> bool {
    for sel in STOP_BUTTON_SELECTORS {
        if let Ok(btn) = client.find(Locator::Css(sel)).await {
            if btn.is_displayed().await.unwrap_or(false) && btn.click().await.is_ok() {
                return true;
            }
        }
    }
    false
}

fn compute_delta(last_sent: &str, current: &str) -> Option<String> {
    if current.is_empty() || current == last_sent {
        return None;
    }
    if let Some(delta) = current.strip_prefix(last_sent) {
        if !delta.is_empty() {
            return Some(delta.to_string());
        }
        return None;
    }

    // Handle minor mid-stream markdown formatting revisions without panicking on UTF-8 boundaries.
    let prev_chars = last_sent.chars().count();
    let curr_chars = current.chars().count();
    if curr_chars > prev_chars {
        if let Some((byte_idx, _)) = current.char_indices().nth(prev_chars) {
            let tail = &current[byte_idx..];
            if !tail.is_empty() {
                return Some(tail.to_string());
            }
        }
    }
    None
}
