# Easy-Codex 架构与进度看板 (BOARD)

## 1. 核心目标与优先级（铁律）

严格按以下优先级取舍，低优先级功能绝不牺牲高优先级底线：

1. **安全第一（绝对底线）**：像原生 `codex-cli` 一样克制、一致，最大限度降低 ChatGPT 账号风控与封号风险。
2. **尽量省额度**：上下文压缩默认路由到 `gpt-6-luna`；默认优先原生远程加密压缩，失败时默认继续由 `gpt-6-luna` 走明文摘要压缩（绝不偷偷烧 `gpt-6.3-astra` 主模型额度），并提供配置开关可选回退原模型或直接报错。普通对话完整保留 Prompt Cache。
3. **账号池（优先级最低，稳健优先于花哨）**：不强求高风险的“单轮中途强切号”；默认支持“零托管透传本机登录态”（避免双端抢刷 Refresh Token）与“多账号加密池”两种工作模式。

## 2. 八条安全铁律（对标 `magpie` / `CodexPlusPlus` / `codex-proxy-rs`）

| # | 安全防线 | 必须落实的实现细节 |
|---|---|---|
| 1 | **头体强一致** | 透传真实 `codex-cli` 的 `User-Agent`、`originator`、`version`；改写 `body.model`（如改 `gpt-6-luna`）时，**同步改写 `X-Codex-Routing-Hint`（`model=<m>;tier=<t>`）和 `X-Codex-Turn-Metadata`（含 `client_metadata.x-codex-turn-metadata`）**；HTTP 绝不发 WS 专属的 `OpenAI-Beta`。 |
| 2 | **缓存与会话指纹零篡改** | 透传 `session_id`、`turn_id`、`prompt_cache_key`、`x-codex-turn-state`、`x-openai-codex-luna-reserve`、`x-openai-account-routing-override`；仅在账号池托管模式下剥离入站 `Authorization`、`chatgpt-account-id`、`x-oai-attestation` 并注入选中账号凭据。 |
| 3 | **单号设备指纹隔离** | 账号池中每个账号在入库时生成并持久化绑定独立的 `x-codex-installation-id`，绝不让多号共享同一设备 ID。 |
| 4 | **OAuth Refresh 单号串行锁 + 严格退避** | 每个账号独立 `tokio::sync::Mutex` 串行刷新；遇 `invalid_grant` / `refresh_token_reused` / 账号封禁立即标为 `needs_reauth` 并停刷；瞬态错误采用指数退避 + 随机抖动（上限 1h），绝不狂打 `https://auth.openai.com/oauth/token`。 |
| 5 | **强会话粘性 + 克制切号** | 按 `session_id` / `prompt_cache_key` 绑定账号，默认全程粘住单号；一旦该会话产生原生远程加密块（`wrote_checkpoint`），永久锁定原号防跨号解密报错；仅新会话按余量选号，或未签密文会话在真 `429` 时切号；压缩报错绝不把健康账号拉进冷却。 |
| 6 | **WS 增量帧保护** | WebSocket 续接若带 `previous_response_id` 且无完整历史 `input`，原生模式不盲目跨连接改模型；降级明文摘要时从本地内存会话镜像补全上下文（仅驻内存、不落盘、会话结束即回收）。 |
| 7 | **最小暴露与静态加密** | 仅监听 `127.0.0.1`；SQLite 库与密钥文件权限严格 `0600`；OAuth access/refresh token 落盘使用 AES-256-GCM 加密；日志严格脱敏，绝不打印 Token、Cookie 或对话正文。 |
| 8 | **本机代理全协议兼容** | HTTP (`reqwest`) 与 WebSocket (`tokio-tungstenite`) 均支持读取 `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY`（含 HTTP CONNECT 隧道），确保 macOS 终端代理（如 FlClash）下全链路畅通。 |

## 3. 压缩路由开关设计 (`config.toml`)

```toml
[server]
listen = "127.0.0.1:18080"
upstream_base_url = "https://chatgpt.com/backend-api/codex"

[compact]
enabled = true
model = "gpt-6-luna"
# 可选: "low" | "medium" | "high" | "" (不改写)
reasoning_effort = ""
# 主模式: "native" (优先原生远程加密压缩) | "plaintext" (始终明文摘要)
mode = "native"
# native 失败时的兜底开关:
# - "plaintext"      (默认：仍由 compact.model 走明文摘要，绝不烧主模型额度)
# - "original_model" (回退原主模型走原生远程加密压缩)
# - "error"          (直接返回上游错误，不静默回退)
fallback = "plaintext"

[pool]
# "passthrough_if_empty" (默认：池空时直接透传 Codex 自带登录态，零冲突最安全)
# "pool_only"            (强制仅使用账号池)
mode = "passthrough_if_empty"
```

### 明文摘要封装规范（对标 `magpie` `codexsummary`）
- 自定义标记前缀：`easycodex1:` + `base64(summary_utf8)`，填入 `compaction` item 的 `encrypted_content`。
- 下行 SSE 帧序列：`response.created` → `response.output_item.added` → `response.output_item.done` → `response.completed`。
- 下一轮入站展开：遇到 `type ∈ {"compaction", "compaction_summary"}` 且 `encrypted_content` 以 `easycodex1:` 开头时，替换为标准 `user` message（Codex 官方 `summary_prefix` + `\n` + 原摘要文本）。
- 发送明文摘要请求给 `gpt-6-luna` 时：移除 `compaction_trigger` 与 `additional_tools`，置 `"tools": []`，追加 Codex 官方 `CONTEXT CHECKPOINT COMPACTION` 指令；剥离不兼容的外部加密推理项。

## 4. 目录与模块划分

```text
Easy-Codex/
├── BOARD.md
├── Cargo.toml
├── LICENSE
├── README.md
├── config.example.toml
├── install.sh             # 一键安装（编译 + 开机自启 + 崩溃保活 + 自动无损接入 Codex）
├── uninstall.sh           # 一键卸载（自动停服 + 回滚 ~/.codex/config.toml + 清理残留）
└── src/
    ├── main.rs            # CLI 入口 (serve / update / status / quota / doctor / service / uninstall / account / config)
    ├── config.rs          # TOML 配置加载与校验（默认 ~/.config/easy-codex/config.toml）
    ├── crypto.rs          # 本地 0600 密钥管理 + AES-256-GCM 加解密
    ├── logging.rs         # 轻量标准库按大小轮转日志 (5 MiB × 3, 0600)
    ├── net.rs             # 上游代理自动探测（环境变量 + macOS scutil 系统代理）
    ├── quota.rs           # 本机 A 号 + 账号池多号 5h / 7 天额度查询
    ├── safety.rs          # 请求头/体强一致同步、URL/错误脱敏日志、Codex 客户端标识保真
    ├── service.rs         # macOS launchd 开机自启/崩溃保活、升级自动回滚、软链配置保护与无损接入
    ├── update.rs          # 双轨增量自更新（GitHub Release 预编译 SHA-256 校验 / 源码增量编译 + 自动回滚）
    ├── compact/
    │   ├── mod.rs         # 压缩请求识别 (RemoteV2 / Inline / Unary) 与策略路由状态机
    │   ├── summary.rs     # easycodex1: 明文摘要打包/展开 + SSE/Unary 封装
    │   └── memory.rs      # 仅驻内存的活跃会话历史镜像 (WS 增量帧明文兜底)
    ├── pool/
    │   ├── mod.rs         # 选号、本机 Codex A 号零冲突透传协作、强会话粘性、429 冷却
    │   ├── store.rs       # 0600 加密 SQLite 账号存储与状态维护
    │   └── oauth.rs       # 官方 PKCE 浏览器 OAuth 登录、单号串行 Refresh 锁、指数退避
    └── proxy/
        ├── mod.rs         # Axum 路由 (/backend-api/codex/*, /healthz 运行指标)
        ├── http.rs        # GET /models, POST /responses (SSE), POST /responses/compact (Unary)
        └── ws.rs          # GET /responses WebSocket 全双工代理 + HTTP CONNECT 代理隧道
```

## 5. 实施进度

- [x] 精读 `yetone/magpie`、`BigPizzaV3/CodexPlusPlus`、`zyycn/codex-proxy-rs` 安全与压缩源码
- [x] Step 1：完成 Rust 工具链验证与工程骨架初始化
- [x] Step 2：实现核心代理底座（HTTP SSE + WebSocket + CONNECT 代理隧道 + macOS 系统代理自动探测 + 头体一致）
- [x] Step 3：实现低风控账号池与浏览器 OAuth 登录（AES-256-GCM 0600 SQLite、`account login` PKCE 浏览器授权、A 号本机透传 + B 号池内无冲突协作）
- [x] Step 4：实现全路径压缩路由器（WS/HTTP/Unary `/responses/compact` + 三档 `fallback` 一键切换 + 25 项自动化测试全绿）
- [x] Step 5：真机 `codex-cli 0.180.0` 全链路实测通过（`gpt-6.3-astra` 记忆暗号 → `/compact` 命中 `gpt-6-luna` → `gpt-6.3-astra` 精准回忆暗号；零环境变量下自动探测系统代理）
- [x] Step 6：一键安装/卸载与崩溃保活全流程演练通过（`kill -9` 自动拉起、`uninstall --purge` 字节级无损回滚 `~/.codex/config.toml`、全新 `./install.sh` 跑通、常驻内存 **7.9 MB ~ 11.1 MB RSS**）
- [x] Step 7（v0.1.1 稳定性与自更新）：修复 WS 增量压缩无缓存防误烧主模型、Unary 200 空体校验、代理 URL 与非 JSON 错误正文彻底脱敏、原生密文会话绑定永不过期；实现跨进程 OAuth 文件排他锁、WS 建连/握手超时、安装升级自动回滚与软链配置保护；新增双轨增量更新 `easy-codex update` 与 GitHub Release 自动构建 workflow；落地会话内存字节预算（2 MiB/会话、16 MiB 全局）、SQLite 元数据零解密选号、16 MiB 压缩响应上限与 5 MiB×3 日志自动轮转
