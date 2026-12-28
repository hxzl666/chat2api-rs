# @ Capability example plugin

This rule plugin demonstrates how a plugin proposes an `@` menu capability
without holding credentials or executing the upstream call itself:

- `model.resolve` maps friendly model names to capability model aliases
  (`gpt-5-5-deep-research`, `gpt-5-5-study`, `gpt-5-5-github`). The core API
  strips the suffix, resolves the capability, and executes it with the core
  backend credentials.

Equivalent core request examples:

```json
{"model":"gpt-5-5-deep-research","messages":[{"role":"user","content":"..."}]}
{"model":"gpt-5-5","capability":"deep_research_heavy","messages":[{"role":"user","content":"..."}]}
{"model":"gpt-5-5","study_mode":true,"messages":[{"role":"user","content":"..."}]}
{"model":"gpt-5-5","github":{"repos":["openai/codex"],"connector_id":"..."},"messages":[{"role":"user","content":"..."}]}
```

Plugins may also patch whitelisted intent fields on `request.normalized` or
`upstream.before`:

```json
{"action":"continue","patch":{"capability":"study"}}
{"action":"continue","patch":{"github":{"repos":["openai/codex"],"all":false,"connector_id":"..."}}}
```

The host validates these fields with the same rules as the HTTP API (known
capability names, `owner/repo` repos, bounded repo list, safe connector id
characters). Tokens/cookies/passwords are rejected by redaction, and the core
service performs all upstream requests.
