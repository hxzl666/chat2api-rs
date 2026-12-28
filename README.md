# chat2api-rs

> Unofficial Rust CLI/server that exposes a local OpenAI-compatible API
> (`/v1/chat/completions`, `/v1/responses`, `/v1/messages`, ...) backed by
> your own logged-in ChatGPT web session. Not affiliated with OpenAI.
> Use only with your own account, at your own risk; automated access may
> violate the service terms and can get accounts restricted.
>
> Credentials are never bundled: cookies/tokens are read at runtime from
> your local Firefox profile or environment variables
> (`CHAT2API_ACCESS_TOKEN` / `CHAT2API_COOKIE`). Never commit
> `data/`, `*.db`, cookies or tokens to a repository.

Download prebuilt binaries from
[Releases](https://github.com/hxzl666/chat2api-rs/releases), or build:

```bash
# build deps (wreq/BoringSSL): cmake, nasm, go
# Debian/Ubuntu: sudo apt install cmake nasm golang-go
cargo build --release
./target/release/chat2api-rs --help
./target/release/chat2api-rs serve --backend protocol
./target/release/chat2api-rs chat "hello"
```

---

本地 OpenAI 兼容 API，背后驱动 ChatGPT 网页版。Rust 实现，技术栈复用现成组件：
axum（HTTP/SSE）、fantoccini + geckodriver（browser 后端）、wreq/BoringSSL（Chrome TLS/HTTP2 指纹）+ rusqlite
（protocol 后端：cookie session 直调 Web 内部接口，Sentinel PoW/Turnstile 本地求解）、
clap、serde、tokio、tracing、dirs。

## 用法

```bash
cargo build --release

# 检查浏览器 profile 是否已登录 ChatGPT
./target/release/chat2api-rs login-check

# 检查纯协议后端 session（只验证登录，不发送对话）
./target/release/chat2api-rs login-check --backend protocol

# 启动服务（默认 browser 后端，127.0.0.1:8787）
./target/release/chat2api-rs serve

# 纯协议后端（不启动浏览器）
./target/release/chat2api-rs serve --backend protocol

# 无浏览器 mock 模式（开发/测试）
./target/release/chat2api-rs serve --mock
```

调用：

```bash
curl http://127.0.0.1:8787/v1/models
curl http://127.0.0.1:8787/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"gpt-4o","messages":[{"role":"user","content":"你好"}]}'
# 流式：加 "stream": true，返回 SSE（chat.completion.chunk ... [DONE]）
# 联网搜索（protocol 后端）：加 "web_search": true，或用模型
# chatgpt-web-search / gpt-4o-search-preview / <model>-search，或
# OpenAI 风格 "web_search_options": {} / tools:[{"type":"web_search_preview"}]
# 深入思考（extended thinking）：加 "extended_thinking": true，或
# "thinking_effort"/"reasoning_effort": "low|medium|high|extended"，
# 或 "reasoning": {"effort": "extended"}；CLI: chat --extended-thinking
# 正式对话（默认）：对话进 ChatGPT 历史记录
# （history_and_training_disabled=false），调研默认走正式对话；
# 临时会话不留记录：加 "history": false（CLI: chat --history=false）。
# 三端通用：/v1/chat/completions、/v1/responses、/v1/messages、/v1/search
curl http://127.0.0.1:8787/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"chatgpt-web-search","messages":[{"role":"user","content":"今天有什么新闻"}]}'
```

端点见下方全功能表。
模型名（gpt-4o / gpt-4 / gpt-3.5-turbo / chatgpt-web）在 protocol 后端映射为 Web
`auto` slug，其他非空模型名原样作为 Web slug 透传；browser 后端使用网页端当前模型。
多轮 messages 会拍平成单个 prompt 在新对话发送。
联网搜索仅 protocol 后端生效：走 prepare（`system_hints:["search"]`）→
`/backend-api/f/conversation`（`force_use_search`）→ 轮询对话详情取答案与来源；
回答末尾附 `Sources:` 列表，私有引用标记会被改写为可读文本。browser 后端忽略该开关。

## 后端与登录方式

- `browser`（默认）：fantoccini 驱动已登录的 Firefox profile，Sentinel 由真实浏览器处理。
- `protocol`：读取同一 profile 的 `cookies.sqlite` 中 `chatgpt.com` cookie，调用
  `/api/auth/session` 换 access token，再走 bootstrap、Sentinel
  chat-requirements prepare/finalize 与 `/backend-api/conversation` SSE；不启动浏览器。
  凭据优先级：`CHAT2API_ACCESS_TOKEN` > `CHAT2API_COOKIE` > Firefox profile cookie。
  秘密只从环境变量注入，不写进配置文件示例，日志不打印 cookie/token。
- `mock`：离线回声后端（`--mock` 仍是 `--backend mock` 别名）。

程序不处理账号密码。browser/protocol 共用已登录 ChatGPT 的 Firefox profile：

- 默认 profile：`~/.mozilla/firefox/chatgpt.default`
- 默认 Firefox：`~/.local/firefox-app/firefox`，geckodriver：`~/.local/bin/geckodriver`
- 首次使用：用该 profile 打开 Firefox，手动登录 chatgpt.com，之后 cookie 持久化复用
- `serve --headed` 可显示浏览器窗口（需桌面/Xvfb）

配置：`--config file.toml`（简单 `key = "value"` 子集：bind、api_key、backend、
firefox_binary、profile_dir、geckodriver、headless、mock、protocol_base_url、
protocol_timeout_ms、user_agent），或环境变量 `CHAT2API_BIND` / `CHAT2API_API_KEY` /
`CHAT2API_BACKEND` / `CHAT2API_MOCK` / `CHAT2API_ACCESS_TOKEN` / `CHAT2API_COOKIE` /
`CHAT2API_PROTOCOL_BASE_URL` / `CHAT2API_PROTOCOL_TIMEOUT_MS`。设置 api_key 后
`/v1/*` 需 `Authorization: Bearer <key>`。示例见
[`.env.example`](.env.example) 与 [`config.example.toml`](config.example.toml)
（均为占位值）；账号/域名/代理等部署配置只从环境变量或本地 config 注入，
不进仓库。可选出口代理 `CHAT2API_PROXY`（如本地 WARP SOCKS5
`socks5://127.0.0.1:40000`）只改上游出口。安全须知见
[`SECURITY.md`](SECURITY.md)。

## 风险提示

- 自动化访问 ChatGPT 网页版违反 OpenAI 服务条款，账号可能被限速、验证或封禁；仅供个人学习研究，自担风险。
- Cloudflare 可能拦截机房 IP / 无头浏览器（"Just a moment..." 挑战页）。本机实测（2026-12-22）：
  VM 出口下 headless 与 Xvfb headed Firefox 均被 Cloudflare 挑战拦截。
  protocol 后端已实现 Sentinel PoW/Turnstile 求解，但 rustls 的 TLS 指纹与真实浏览器不同，
  仍可能被 Cloudflare/Sentinel/Arkose 拒绝；遇到挑战应停止并如实报错，不要高频重试硬绕。
- 不要高频/批量请求；不要把服务暴露到公网（默认只绑 127.0.0.1）。
- cookie/session 是完整账号凭据，profile 目录权限保持 600，不要外泄、不要提交到仓库。

## 结构

- `src/main.rs` — clap CLI（serve / login-check）、后端装配、mock 后端
- `src/api.rs` — OpenAI 类型、axum 路由、SSE 流式、鉴权、错误映射（Hermes 施工）
- `src/config.rs` — 配置加载（文件 + 环境变量）（Hermes 施工）
- `src/capability.rs` — @ 插件能力类型与校验（Deep Research / Study / GitHub）
- `src/browser.rs` — fantoccini 驱动：geckodriver 生命周期、发送、轮询流式读回、弹窗处理（agy/Gemini 施工）
- `src/protocol.rs` — 纯协议后端：session、bootstrap、Sentinel PoW/Turnstile、conversation SSE（clean-room 重写）
- `tests/smoke.rs` — mock 端点冒烟测试（models / completion / stream）

## 参考与许可证说明

protocol 后端的接口流程参考了公开项目
[yukkcat/chatgpt2api](https://github.com/yukkcat/chatgpt2api) 所呈现的 ChatGPT Web
协议行为；该项目为 AGPL-3.0-only（其部分上游代码另有 MIT notice）。本仓库的
protocol 实现为 clean-room Rust 重写，未逐行复制其源码。若未来分发包含受 AGPL
约束的衍生代码，必须按 AGPL-3.0 履行相应义务，不能仅以本仓库现有 MIT 声明覆盖。
ChatGPT Web 内部接口不是 OpenAI 官方 API，随时可能变化。

## 全功能端点（clean-room 移植 yukkcat/chatgpt2api）

| 功能 | 上游 | chat2api-rs |
|---|---|---|
| 文本对话 /v1/chat/completions（流式） | ✓ | ✓ |
| 联网搜索（web_search 开关/搜索模型） | ✓ | ✓ |
| /v1/responses（含 web_search_call、流式事件） | ✓ | ✓ |
| /v1/messages（Anthropic，含 XML tool_use） | ✓ | ✓ |
| /v1/search | ✓ | ✓ |
| /v1/images/generations（GPT-Image 生图） | ✓ | ✓ |
| /v1/images/edits（参考图改图） | ✓ | ✓ |
| 文件上传 /backend-api/files（内部） | ✓ | ✓ |
| /v1/ppt/generations、/v1/psd/generations（可编辑文件） | ✓ | ✓ |
| /v1/editable-file-tasks CRUD + /files 下载 | ✓ | ✓ |
| 多账号池（导入/轮换/冷却/额度/分组） | ✓ | ✓ SQLite |
| 管理 API /api/accounts CRUD、/test、/api/groups | ✓ 控制台 | ✓ API+CLI+/admin 轻量控制台 |
| TLS 指纹 | curl_cffi Chrome 指纹 | wreq/BoringSSL Chrome147 JA3/JA4+HTTP/2 |
| 代理出口 | 代理池 | 全局 + 账号级 http/https/socks5/socks5h |
| 注册机（批量注册维持号池） | ✓ | ✗ 不移植（假身份/批量注册红线） |
| 控制台前端、图库、日志、备份、在线更新 | ✓ | △ 账号管理控制台 ✓，图库/日志/在线更新不移植 |
| CPA/Sub2API 号池导入、OAuth 导入 | ✓ | ✓ 文件+远程导入、refresh_token 自动刷新、导出 json/txt/zip |

账号池：`data/accounts.db`（0600），`CHAT2API_DATA_DIR` 可改目录。
CLI：`chat2api-rs accounts list|show|add|import|delete|enable|disable|update|groups|groups-create|groups-delete|test|refresh|sync|refresh-token|export|preview`
（add/import 从 stdin 读 token/cookie/session JSON/cookie 导出数组，多行批量、自动去重）。
管理 API：`/api/accounts` CRUD（筛选 group/plan_type/source_type/status/enabled/keyword）、
`/api/accounts/import`（token/cookie/session/CPA/Sub2API 文件与远程）、
`/api/accounts/export`（json/txt/zip 须 confirm，masked 脱敏）、
`/api/accounts/selection-preview`、`/api/accounts/{id}/test|sync|refresh-token`、
`/api/accounts/refresh`、`/api/accounts/batch-delete|batch-update|group`、
`/api/account-groups` CRUD、`/api/groups`。控制台：`GET /admin`。
refresh_token 账号临期（≤24h）自动刷新（租约+CAS 防竞态，invalid_grant 标记失效）；
`CHAT2API_SYNC_INTERVAL_SECS`（默认 300，0 关）定时刷 token+同步文本/图片额度与 plan。
serve（protocol）且池中有账号时，主对话/responses/messages/search/生图都按请求
自动轮换账号（最久未用优先，跳过禁用/冷却/鉴权失败/图片额度耗尽），主对话失败
（未输出前）自动切换下一账号（最多 5 个），失败按 Auth/RateLimit/Other 冷却退避；
`CHAT2API_ACCOUNT_GROUP` 可限定分组。池空时回退模板凭据（profile/env）。
账号可单独配 `proxy`（管理 API/CLI update 字段）。
账号隔离：池账号只用自身 token/cookie/proxy，绝不继承模板凭据或 Firefox
profile cookie。serve 启动时池为空也走池后端，运行中导入即时生效；池中已有
账号但全部冷却/禁用/鉴权失败时直接报错，不回退模板。403（挑战/Forbidden）
只冷却不永久停用，401 才标记鉴权失败。`web_search` 与深入思考
（thinking_effort/extended_thinking）不可叠加，三端
（chat/responses/messages）统一返回 HTTP 400 且不切换账号。
管理 API（/api/accounts*、/api/account-groups*、/api/groups）永不匿名：
必须配置 `CHAT2API_ADMIN_KEY` 或 `CHAT2API_API_KEY` 并以 Bearer 传入，
两者都未配置时拒绝服务。

TLS 指纹与代理：protocol 后端用 wreq（BoringSSL）+ wreq-util 浏览器 emulation，
默认 `chrome147`（JA3/JA4 + HTTP/2 SETTINGS/伪头顺序），`CHAT2API_EMULATION`
可换 chrome/edge/firefox/safari 等 profile，未知 profile 直接报错不静默降级。
全局代理 `CHAT2API_PROXY=http://|socks5://|socks5h://...`，账号级 proxy 优先。

## @插件能力（Deep Research / 学习 / GitHub）

`/v1/chat/completions`（以及共用 `ChatRequest` 的入口）支持三种核心 capability，
插件只提意图、核心用账号凭据执行，不向插件暴露 token：

- 请求字段：
  - `"capability": "deep_research" | "deep_research_heavy" | "study" | "github"`
  - `"deep_research": true | false | {"heavy": true}`（也可直接用上述 capacity 名）
  - `"study_mode": true`
  - `"github": {"repos": ["owner/repo", ...], "all": false, "connector_id": "..."}`，
    repos 最多 50 个、格式 `owner/repo`（字母数字 `. _ -`），connector_id 仅限
    字母数字 `- _ . :` 且 ≤128 字节。`connector_id` 会大小写不敏感地剥离
    `connector:` 前缀，空串/仅前缀直接拒绝；核心做 denylist，拒绝已知非 GitHub
    connector（`connector_openai_*`、含 drive/gmail/notion/slack 等关键词），
    但无法离线证明 id 属于 GitHub，**调用方必须传入 GitHub connector id**。
- 模型名别名：`<model>-deep-research`、`<model>-deep-research-heavy`、
  `<model>-study`、`<model>-github` 会解析为对应 capability 并剥离后缀
  （与 `-search` 一致）。
- 冲突校验：capability 与 `web_search`/`thinking_effort`/`extended_thinking`
  互斥；Deep Research/GitHub 与 `history=false`（临时聊天）互斥；未知 capability、
  非法 GitHub 字段、互相冲突的 capability 字段均返回 HTTP 400 明确错误，且不切换账号。
- CLI：`chat2api-rs chat "..." --capability deep_research|study|github`，或
  `--study`、`--deep-research`、`--github-repo owner/repo`（可重复）、
  `--github-all`、`--github-connector <id>`。mock 后端会回显 `[capability=...]`；
  browser 后端不支持 capability，会明确报错，请用 protocol 后端。
- 插件 patch：`request.normalized` 与 `upstream.before` 白名单允许
  `capability`/`deep_research`/`study_mode`/`github`/`history`，校验规则与 API
  相同，且需要宿主授予 `capability.propose` 权限；令牌/cookie 等敏感字段被拒绝。
  `upstream.before` payload 携带当前 `capability`（及 `github` 配置）。示例见
  `examples/plugins/at-capability/`。
- 执行说明（protocol 后端）：
  - Study：`system_hints: ["tatertot"]`，走 `f/conversation/prepare` +
    `f/conversation`，回复流式回传。
  - GitHub：`system_hints: ["connector:<connector_id>"]`，message metadata 填真值
    `selected_github_repos` / `selected_all_github_repos`，且
    `developer_mode_connector_ids` 保持 `[]`（不填标准 connector id）；传入的
    `connector_id` 若已带 `connector:` 前缀会先剥离，避免双前缀。**前提：账号已在
    chatgpt.com 授权 GitHub connector**；未传 `connector_id` 时会尝试
    `GET /backend-api/apps/list`（及其他候选端点）找含 github 的对象，但该端点可能
    返回无名称的裸字符串数组，此时无法可靠匹配，会明确报错要求传 `connector_id`
    （授权后在浏览器确认）或先完成授权，不假装成功。
  - Deep Research：`system_hints: ["connector:connector_openai_deep_research"]`
    （`connector:` 前缀，不是 `plugin:`），message metadata 设置
    `deep_research_version` / `venus_model_variant` 为 `standard`；heavy 模式仍保持
    二者为 `standard`，并额外在顶层加 `thinking_effort: "extended"`，standard 不加
    thinking。Deep Research 与 GitHub 都强制
    `history_and_training_disabled=false`（正式对话）；`history=false` 临时聊天会明确
    返回 HTTP 400（连接器在临时聊天失效）。
    启动后轮询
    `GET /backend-api/conversation/{id}?include_visually_hidden_messages=true&include_widget_state=true`，
    从 `widget_state.report_message` 递归提取报告（兼容字符串与 content/parts
    对象；`widget_state` 本身也兼容 JSON 编码字符串形态，包括
    `metadata.chatgpt_sdk.widget_state` 与 api_tool 文本
    `The latest state of the widget is: {...}`）。完成门控要求 widget
    `status=completed` 且 `report_message.status=finished_successfully`（字段缺失时
    长度门控兜底），短 ACK/澄清不会误判完成；`content_references` 中带 url/title 的
    引用链接会在报告末尾追加。默认超时
    900s，可用 `CHAT2API_DEEP_RESEARCH_TIMEOUT_SECS` 调整；超时报错包含
    `conversation_id` 与最后状态。
- Deep Research 额度与长任务：官方不再公布固定次数；共享用量账号会消耗
  ChatGPT/Codex 共享额度，独立计数器账号按月重置。当前实现是同步等待报告并
  返回，**超时不会自动重新提交**（避免重复扣额）；生产化前仍需真实账号验证
  额度字段（`limits_progress` / usage receipt）、澄清/计划确认轮次和报告引用。

## 插件 (Plugin MVP)

- 规则插件 `kind=rules`：目录含 `manifest.json`+`rules.json`；WASM 插件 `kind=wasm`：目录含 `manifest.json`+`plugin.wasm`，需 `--features plugin-wasm` 构建（Wasmtime 零导入沙箱，fuel/epoch/内存限额）。
- 加载：`CHAT2API_PLUGINS_DIR=<dir> chat2api-rs serve`，目录下每子目录一个插件，根目录 `grants.json` 由宿主授予权限与 fail_policy（manifest 自声明无效）。示例见 `examples/plugins/`。
- 已接入 hook：request.normalized、model.resolve、prompt.before、response.final、error.handle。插件只见脱敏 payload、只能回白名单 patch；连续失败 5 次熔断 30 秒。详见 `docs/plugin-wasm.md`。
