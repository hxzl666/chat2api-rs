# Security

chat2api-rs drives your own logged-in ChatGPT web session. Treat every
credential it touches as a full account credential.

## Never commit

- Cookies, access tokens, refresh tokens, Firefox profiles
  (`cookies.sqlite`), account-pool databases (`data/`, `*.db`),
  exports (`accounts*.json` / `*.zip`), `.env`, `config.toml`,
  admin/API keys (`*.key`). The shipped `.gitignore` covers these;
  check `git status` before every push anyway.
- If a credential was ever committed or shared, rotate it: log the
  session out / change the account password and re-login. Deleting
  the commit is not enough once it has been pushed.

## Exposure

- Default bind is `127.0.0.1:8787`. Non-loopback binds are refused
  unless `CHAT2API_API_KEY` is set; still prefer loopback plus your
  own authenticated reverse proxy / tunnel.
- Set a distinct `CHAT2API_ADMIN_KEY` for `/admin` and management
  APIs; they must never be anonymous. Do not reuse the client API key.
- An optional outbound proxy (`CHAT2API_PROXY`, e.g. a local WARP
  SOCKS5 endpoint) only changes the upstream egress; it is not access
  control for inbound clients.

## Reporting

Open a GitHub issue for non-sensitive bugs. For anything involving
credentials or account data, do not paste secrets into the issue --
describe the behaviour and redact tokens, cookies, emails and IPs.
