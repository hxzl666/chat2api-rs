//! Core @-menu capability types and validation.
//!
//! These capabilities model ChatGPT's `@` plugin menu entries the core service
//! can execute itself: Deep Research, Study mode and GitHub connector. Plugins
//! may only propose an intent through whitelisted request patches; execution
//! (and all credential use) stays in the core backend.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const DEEP_RESEARCH_HINT: &str = "connector:connector_openai_deep_research";
pub const STUDY_HINT: &str = "tatertot";

pub const MAX_GITHUB_REPOS: usize = 50;
pub const MAX_GITHUB_REPO_LEN: usize = 200;
pub const MAX_CONNECTOR_ID_LEN: usize = 128;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubCapability {
    #[serde(default)]
    pub repos: Vec<String>,
    #[serde(default)]
    pub all: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connector_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Capability {
    DeepResearch {
        #[serde(default)]
        heavy: bool,
    },
    Study,
    Github {
        #[serde(flatten)]
        config: GithubCapability,
    },
}

impl Capability {
    /// Parse the API `capability` string field.
    pub fn parse_name(name: &str) -> Result<Self, String> {
        let normalized = name.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "deep_research" | "deep-research" => {
                Ok(Capability::DeepResearch { heavy: false })
            }
            "deep_research_heavy" | "deep-research-heavy" => {
                Ok(Capability::DeepResearch { heavy: true })
            }
            "study" => Ok(Capability::Study),
            "github" => Ok(Capability::Github {
                config: GithubCapability::default(),
            }),
            _ => Err(format!(
                "unknown capability `{name}` (expected deep_research, deep_research_heavy, study or github)"
            )),
        }
    }

    /// Canonical string name for API/plugin payloads.
    pub fn canonical_name(&self) -> &'static str {
        match self {
            Capability::DeepResearch { heavy: true } => "deep_research_heavy",
            Capability::DeepResearch { heavy: false } => "deep_research",
            Capability::Study => "study",
            Capability::Github { .. } => "github",
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        match self {
            Capability::Github { config } => validate_github(config),
            _ => Ok(()),
        }
    }

    pub fn github(&self) -> Option<&GithubCapability> {
        match self {
            Capability::Github { config } => Some(config),
            _ => None,
        }
    }
}

/// Parse the API `deep_research` field: bool or `{ "heavy": bool }`.
/// `false` means "not requested" and yields `Ok(None)`.
pub fn parse_deep_research_value(value: &Value) -> Result<Option<Capability>, String> {
    match value {
        Value::Bool(false) => Ok(None),
        Value::Bool(true) => Ok(Some(Capability::DeepResearch { heavy: false })),
        Value::Object(map) => {
            let mut heavy = false;
            for (key, val) in map {
                match key.as_str() {
                    "heavy" => {
                        heavy = val
                            .as_bool()
                            .ok_or_else(|| "deep_research.heavy must be a boolean".to_string())?;
                    }
                    other => {
                        return Err(format!("unsupported deep_research field: {other}"));
                    }
                }
            }
            Ok(Some(Capability::DeepResearch { heavy }))
        }
        _ => Err("deep_research must be a boolean or object {heavy: bool}".to_string()),
    }
}

/// Validate a GitHub `owner/repo` string.
pub fn validate_github_repo(repo: &str) -> Result<(), String> {
    if repo.is_empty() || repo.len() > MAX_GITHUB_REPO_LEN {
        return Err(format!(
            "github repo must be 1..={MAX_GITHUB_REPO_LEN} chars: {repo:?}"
        ));
    }
    if repo.trim() != repo || repo.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(format!("github repo contains whitespace/control chars: {repo:?}"));
    }
    let mut parts = repo.split('/');
    let owner = parts.next().unwrap_or("");
    let name = parts.next().unwrap_or("");
    if parts.next().is_some() || owner.is_empty() || name.is_empty() {
        return Err(format!("github repo must be owner/repo: {repo:?}"));
    }
    let valid_segment = |s: &str| {
        s != "."
            && s != ".."
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    if !valid_segment(owner) || !valid_segment(name) {
        return Err(format!(
            "github repo has invalid characters (allowed: letters, digits, . _ -): {repo:?}"
        ));
    }
    Ok(())
}

/// Normalize a connector id so callers may pass either a bare id or an
/// already-prefixed `connector:<id>` (never produce `connector:connector:`).
/// The `connector:` prefix is stripped case-insensitively.
pub fn normalize_connector_id(id: &str) -> String {
    let mut trimmed = id.trim();
    const PREFIX: &str = "connector:";
    loop {
        let Some(head) = trimmed.get(..PREFIX.len()) else {
            break;
        };
        if head.eq_ignore_ascii_case(PREFIX) {
            trimmed = trimmed[PREFIX.len()..].trim_start();
        } else {
            break;
        }
    }
    trimmed.to_string()
}

/// Known non-GitHub connector ids/keywords rejected as `github.connector_id`.
/// This is a denylist only: no id can be proven to belong to GitHub offline,
/// so callers must pass a GitHub connector id; the core rejects known
/// non-GitHub built-in/third-party connectors.
const NON_GITHUB_CONNECTOR_KEYWORDS: &[&str] = &[
    "connector_openai_",
    "deep_research",
    "drive",
    "gdrive",
    "gmail",
    "google",
    "notion",
    "slack",
    "dropbox",
    "onedrive",
    "sharepoint",
    "outlook",
    "microsoft",
    "salesforce",
    "jira",
    "confluence",
    "linear",
    "figma",
    "airtable",
    "asana",
    "trello",
    "zoom",
    "calendar",
    "email",
    "teams",
    "excel",
    "powerpoint",
    "canva",
    "miro",
    "hubspot",
    "zendesk",
    "intercom",
    "clickup",
    "monday",
    "todoist",
    "spotify",
    "youtube",
    "discord",
    "telegram",
    "whatsapp",
    "instagram",
    "facebook",
    "twitter",
];

fn looks_like_non_github_connector(normalized: &str) -> bool {
    let lower = normalized.to_ascii_lowercase();
    NON_GITHUB_CONNECTOR_KEYWORDS
        .iter()
        .any(|keyword| lower.contains(keyword))
}

/// Validate a GitHub connector id (safe identifier chars, not empty or
/// prefix-only after case-insensitive `connector:` stripping, and not a
/// known non-GitHub connector).
pub fn validate_connector_id(id: &str) -> Result<(), String> {
    if id.chars().any(|c| c.is_control()) {
        return Err("github connector_id contains control characters".to_string());
    }
    let normalized = normalize_connector_id(id);
    if normalized.is_empty() {
        return Err(
            "github connector_id is empty after stripping the `connector:` prefix".to_string(),
        );
    }
    if normalized.len() > MAX_CONNECTOR_ID_LEN {
        return Err(format!(
            "github connector_id must be 1..={MAX_CONNECTOR_ID_LEN} chars"
        ));
    }
    if !normalized
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
    {
        return Err(
            "github connector_id may only contain letters, digits, '-', '_', '.' and ':'"
                .to_string(),
        );
    }
    if looks_like_non_github_connector(&normalized) {
        return Err(
            "github connector_id looks like a non-GitHub connector; pass a GitHub connector id"
                .to_string(),
        );
    }
    Ok(())
}

pub fn validate_github(config: &GithubCapability) -> Result<(), String> {
    if config.repos.len() > MAX_GITHUB_REPOS {
        return Err(format!(
            "github.repos has too many items (max {MAX_GITHUB_REPOS})"
        ));
    }
    for repo in &config.repos {
        validate_github_repo(repo)?;
    }
    if let Some(id) = &config.connector_id {
        validate_connector_id(id)?;
    }
    Ok(())
}

/// Parse the API / plugin `github` field object.
pub fn parse_github_value(value: &Value) -> Result<Capability, String> {
    let map = value
        .as_object()
        .ok_or_else(|| "github must be an object {repos, all, connector_id}".to_string())?;
    let mut config = GithubCapability::default();
    for (key, val) in map {
        match key.as_str() {
            "repos" => {
                let arr = val
                    .as_array()
                    .ok_or_else(|| "github.repos must be an array of owner/repo strings".to_string())?;
                if arr.len() > MAX_GITHUB_REPOS {
                    return Err(format!(
                        "github.repos has too many items (max {MAX_GITHUB_REPOS})"
                    ));
                }
                for item in arr {
                    let repo = item
                        .as_str()
                        .ok_or_else(|| "github.repos items must be strings".to_string())?;
                    validate_github_repo(repo)?;
                    config.repos.push(repo.to_string());
                }
            }
            "all" => {
                config.all = val
                    .as_bool()
                    .ok_or_else(|| "github.all must be a boolean".to_string())?;
            }
            "connector_id" => {
                let id = val
                    .as_str()
                    .ok_or_else(|| "github.connector_id must be a string".to_string())?;
                let normalized = normalize_connector_id(id);
                validate_connector_id(&normalized)?;
                config.connector_id = Some(normalized);
            }
            other => return Err(format!("unsupported github field: {other}")),
        }
    }
    validate_github(&config)?;
    Ok(Capability::Github { config })
}

fn merge_github(a: GithubCapability, b: GithubCapability) -> GithubCapability {
    let mut repos = a.repos;
    for repo in b.repos {
        if !repos.contains(&repo) {
            repos.push(repo);
        }
    }
    GithubCapability {
        repos,
        all: a.all || b.all,
        connector_id: b.connector_id.or(a.connector_id),
    }
}

/// Merge two capability intents, rejecting conflicting kinds.
pub fn merge_capabilities(
    a: Option<Capability>,
    b: Option<Capability>,
) -> Result<Option<Capability>, String> {
    match (a, b) {
        (None, other) | (other, None) => Ok(other),
        (Some(Capability::DeepResearch { heavy: h1 }), Some(Capability::DeepResearch { heavy: h2 })) => {
            Ok(Some(Capability::DeepResearch {
                heavy: h1 || h2,
            }))
        }
        (Some(Capability::Study), Some(Capability::Study)) => Ok(Some(Capability::Study)),
        (
            Some(Capability::Github { config: c1 }),
            Some(Capability::Github { config: c2 }),
        ) => {
            let merged = merge_github(c1, c2);
            validate_github(&merged)?;
            Ok(Some(Capability::Github { config: merged }))
        }
        (Some(first), Some(second)) => Err(format!(
            "conflicting capability requests: {} and {}",
            first.canonical_name(),
            second.canonical_name()
        )),
    }
}

/// Resolve capability model-name aliases such as `gpt-5-5-deep-research`,
/// `gpt-5-5-study` or `gpt-5-5-github`, returning the stripped base model.
pub fn strip_capability_model_suffix(model: &str) -> (Option<Capability>, String) {
    let trimmed = model.trim();
    let candidates = [
        (
            "-deep-research-heavy",
            Capability::DeepResearch { heavy: true },
        ),
        ("-deep-research", Capability::DeepResearch { heavy: false }),
        ("-study", Capability::Study),
        (
            "-github",
            Capability::Github {
                config: GithubCapability::default(),
            },
        ),
    ];
    for (suffix, cap) in candidates {
        if let Some(base) = trimmed.strip_suffix(suffix) {
            if !base.is_empty() {
                return (Some(cap), base.to_string());
            }
        }
    }
    (None, model.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn capability_names_parse_and_serialize_roundtrip() {
        assert_eq!(
            Capability::parse_name("deep_research").unwrap(),
            Capability::DeepResearch { heavy: false }
        );
        assert_eq!(
            Capability::parse_name("deep_research_heavy").unwrap(),
            Capability::DeepResearch { heavy: true }
        );
        assert_eq!(Capability::parse_name("study").unwrap(), Capability::Study);
        assert!(matches!(
            Capability::parse_name("github").unwrap(),
            Capability::Github { .. }
        ));
        let err = Capability::parse_name("bogus").unwrap_err();
        assert!(err.contains("unknown capability"), "{err}");
        for (cap, name) in [
            (Capability::DeepResearch { heavy: false }, "deep_research"),
            (Capability::DeepResearch { heavy: true }, "deep_research_heavy"),
            (Capability::Study, "study"),
            (
                Capability::Github {
                    config: GithubCapability::default(),
                },
                "github",
            ),
        ] {
            assert_eq!(cap.canonical_name(), name);
            let value = serde_json::to_value(&cap).unwrap();
            let back: Capability = serde_json::from_value(value).unwrap();
            assert_eq!(back, cap);
        }
    }

    #[test]
    fn deep_research_field_forms() {
        assert_eq!(parse_deep_research_value(&json!(false)).unwrap(), None);
        assert_eq!(
            parse_deep_research_value(&json!(true)).unwrap(),
            Some(Capability::DeepResearch { heavy: false })
        );
        assert_eq!(
            parse_deep_research_value(&json!({"heavy": true})).unwrap(),
            Some(Capability::DeepResearch { heavy: true })
        );
        assert_eq!(
            parse_deep_research_value(&json!({})).unwrap(),
            Some(Capability::DeepResearch { heavy: false })
        );
        assert!(parse_deep_research_value(&json!({"heavy": "yes"})).is_err());
        assert!(parse_deep_research_value(&json!({"other": true})).is_err());
        assert!(parse_deep_research_value(&json!(1)).is_err());
    }

    #[test]
    fn model_aliases_strip_capability_suffix() {
        assert_eq!(
            strip_capability_model_suffix("gpt-5-5-deep-research"),
            (Some(Capability::DeepResearch { heavy: false }), "gpt-5-5".into())
        );
        assert_eq!(
            strip_capability_model_suffix("gpt-5-5-study"),
            (Some(Capability::Study), "gpt-5-5".into())
        );
        assert!(matches!(
            strip_capability_model_suffix("gpt-5-5-github").0,
            Some(Capability::Github { .. })
        ));
        assert_eq!(
            strip_capability_model_suffix("gpt-5-5-deep-research-heavy"),
            (Some(Capability::DeepResearch { heavy: true }), "gpt-5-5".into())
        );
        assert_eq!(
            strip_capability_model_suffix("gpt-5-5"),
            (None, "gpt-5-5".into())
        );
        // Never strip the whole model away.
        assert_eq!(
            strip_capability_model_suffix("-study"),
            (None, "-study".into())
        );
    }

    #[test]
    fn github_repo_and_connector_validation() {
        assert!(validate_github_repo("openai/codex").is_ok());
        assert!(validate_github_repo("owner-1/repo.name_2").is_ok());
        for bad in [
            "",
            "noslash",
            "a/b/c",
            "/repo",
            "owner/",
            "own er/repo",
            "owner/re po",
            "owner/../repo",
            "owner/repo\n",
        ] {
            assert!(validate_github_repo(bad).is_err(), "should reject {bad:?}");
        }
        let too_long = format!("{}/{}", "a".repeat(120), "b".repeat(120));
        assert!(validate_github_repo(&too_long).is_err());

        let many = (0..=MAX_GITHUB_REPOS)
            .map(|i| format!("owner/repo{i}"))
            .collect::<Vec<_>>();
        let err = parse_github_value(&json!({"repos": many})).unwrap_err();
        assert!(err.contains("too many"), "{err}");

        assert!(validate_connector_id("connector_abc-123.x:y").is_ok());
        for bad in [
            "",
            "connector:",
            "CONNECTOR:connector:",
            "connector_openai_deep_research",
            "Connector_OpenAI_Deep_Research",
            "connector_drive_123",
            "gmail-connector",
            "notion-1",
            "slack-connector",
            "has space",
            "id/evil",
            "id\n",
            &"a".repeat(129),
        ] {
            assert!(validate_connector_id(bad).is_err(), "should reject {bad:?}");
        }

        let normalized = normalize_connector_id("connector:connector:abc-123");
        assert_eq!(normalized, "abc-123");
        assert_eq!(normalize_connector_id("connector:xyz"), "xyz");
        assert_eq!(normalize_connector_id("CoNnEcToR:GitHub-1"), "GitHub-1");
        assert_eq!(
            normalize_connector_id("CONNECTOR: connector:abc"),
            "abc"
        );
        assert_eq!(normalize_connector_id("plain"), "plain");
        assert!(validate_connector_id("connector:connector:").is_err());
        assert!(parse_github_value(&json!({"connector_id": "CONNECTOR:"})).is_err());
        assert!(parse_github_value(&json!({
            "connector_id": "connector_openai_deep_research"
        }))
        .is_err());
        let cap = parse_github_value(&json!({
            "repos": ["openai/codex"],
            "all": true,
            "connector_id": "conn-1"
        }))
        .unwrap();
        let config = cap.github().unwrap();
        assert_eq!(config.repos, vec!["openai/codex"]);
        assert!(config.all);
        assert_eq!(config.connector_id.as_deref(), Some("conn-1"));
        let prefixed = parse_github_value(&json!({
            "connector_id": "connector:connector:github-42"
        }))
        .unwrap();
        assert_eq!(
            prefixed.github().unwrap().connector_id.as_deref(),
            Some("github-42")
        );
        let upper = parse_github_value(&json!({
            "connector_id": "CONNECTOR:GitHub-99"
        }))
        .unwrap();
        assert_eq!(
            upper.github().unwrap().connector_id.as_deref(),
            Some("GitHub-99")
        );
        assert!(parse_github_value(&json!({"connector_id": "connector:"})).is_err());

        assert!(parse_github_value(&json!(["owner/repo"])).is_err());
        assert!(parse_github_value(&json!({"repos": [1]})).is_err());
        assert!(parse_github_value(&json!({"all": "yes"})).is_err());
        assert!(parse_github_value(&json!({"extra": true})).is_err());
    }

    #[test]
    fn merging_capabilities_combines_or_rejects_conflicts() {
        let dr = Capability::DeepResearch { heavy: false };
        let heavy = Capability::DeepResearch { heavy: true };
        assert_eq!(
            merge_capabilities(Some(dr), Some(heavy)).unwrap(),
            Some(Capability::DeepResearch { heavy: true })
        );
        let gh_a = Capability::Github {
            config: GithubCapability {
                repos: vec!["a/b".into()],
                all: false,
                connector_id: None,
            },
        };
        let gh_b = Capability::Github {
            config: GithubCapability {
                repos: vec!["c/d".into()],
                all: true,
                connector_id: Some("conn".into()),
            },
        };
        let merged = merge_capabilities(Some(gh_a), Some(gh_b)).unwrap().unwrap();
        let cfg = merged.github().unwrap();
        assert_eq!(cfg.repos, vec!["a/b", "c/d"]);
        assert!(cfg.all);
        assert_eq!(cfg.connector_id.as_deref(), Some("conn"));

        let err = merge_capabilities(
            Some(Capability::Study),
            Some(Capability::DeepResearch { heavy: false }),
        )
        .unwrap_err();
        assert!(err.contains("conflicting capability"), "{err}");
    }
}
