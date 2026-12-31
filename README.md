# Easy-Codex

极轻量、安全优先的纯 Rust 本地 Codex 代理守护进程（macOS 开机自启 + 崩溃自动拉起，常驻仅约 **7~10 MB RSS** 内存）：

1. **安全第一（绝对底线）**：仅监听 `127.0.0.1`、头体模型强一致同步（`X-Codex-Routing-Hint` / `X-Codex-Turn-Metadata`）、普通对话原字节零修改透传保 Prompt Cache、账号池单号独立 `x-codex-installation-id`、单号串行 OAuth Refresh 锁与指数退避、AES-256-GCM + `0600` 本地静态加密、全脱敏日志。
2. **自定义省额度压缩**：自动拦截 Codex 上下文压缩（WS `/responses`、HTTP `/responses`、Unary `/responses/compact`），默认改派到 **`gpt-6-luna`**；原生压缩失败时默认继续由 `gpt-6-luna` 走明文摘要（绝不偷偷烧主模型额度），也可一条命令切回原主模型或直接报错。
3. **无感多账号池（A 号零配置 + B 号浏览器 OAuth 登录）**：
   - 默认无感沿用本机 Codex 客户端已登录的 **A 账号**（由官方 Codex 自己维护刷新，零抢刷冲突）；
   - 需要多号时，终端一条命令拉起浏览器 OAuth 2.0 PKCE 登录 **B / C 账号**（绝不修改 `~/.codex/auth.json`），自动按会话粘性轮询与 429 冷却互补。
4. **全链路自动兼容代理 & T3 Code**：内置 `upstream_proxy = "auto"`（自动感知环境变量与 macOS 系统代理如 FlClash/Clash），完整支持 `codex-cli` 与 **T3 Code** 的 HTTP SSE 与 WebSocket 全双工隧道。

---

## 一键安装（开机自启 + 崩溃保活 + 无感接入 Codex）

> 适用环境：macOS（Apple Silicon / Intel），需已安装 Rust（`cargo`）。
> 你也可以直接把本仓库链接发给任意 AI 编程助手，让它运行 `./install.sh` 即可一步搞定。

```bash
git clone https://github.com/jhl880617/Easy-Codex.git
cd Easy-Codex
./install.sh
```

`./install.sh` 会自动完成全部闭环：
1. 编译 `--release` 优化单二进制（~5.5 MB）并安装到 `~/.local/bin/easy-codex`；
2. 生成默认配置 `~/.config/easy-codex/config.toml`（加密账号库位于 `~/.local/share/easy-codex`，权限 `0600`）；
3. 注册 macOS `launchd` 用户级服务 `com.easy-codex.proxy`（`RunAtLoad = true` 开机自启、`KeepAlive = true` 崩溃自动拉起）；
4. 备份并无损接入 `~/.codex/config.toml`（写入带 `# managed-by: easy-codex` 标记的 `openai_base_url`，卸载时自动还原）。

> 安装完成后，日常使用 Codex CLI / T3 Code **完全无感**，无需再开终端或手动起服务。

---

## 日常按需使用的 2 条命令

### 1. 添加 B 账号（浏览器 OAuth 登录）

A 账号默认自动沿用你本机 Codex 的登录态；如需扩容第二个账号：

```bash
# 终端自动拉起默认浏览器完成官方 OAuth 2.0 PKCE 授权
~/.local/bin/easy-codex account login --label b

# 推荐：多账号防串号模式（只打印链接，粘贴到 Chrome 无痕窗口或其他 Profile 登录）
~/.local/bin/easy-codex account login --label b --no-browser
```

其他账号管理命令：

```bash
~/.local/bin/easy-codex account list              # 查看账号列表（所有凭据脱敏）
~/.local/bin/easy-codex account check             # 检查/刷新池内账号健康状态
~/.local/bin/easy-codex account disable b         # 临时停用
~/.local/bin/easy-codex account enable b          # 重新启用
~/.local/bin/easy-codex account remove b          # 移除账号
```

### 2. 修改压缩失败兜底策略 / 压缩模型

当 `gpt-6-luna` 原生远程加密压缩失败时的兜底行为（修改后自动平滑重启服务生效）：

```bash
# 默认：继续由 gpt-6-luna 走明文摘要压缩（绝不烧主模型额度）
~/.local/bin/easy-codex config set-fallback plaintext

# 回退原主模型（如 gpt-6.3-astra）走原生远程加密压缩
~/.local/bin/easy-codex config set-fallback original-model

# 不兜底，直接返回上游错误
~/.local/bin/easy-codex config set-fallback error

# 自定义压缩模型
~/.local/bin/easy-codex config set-model gpt-6-luna
```

---

## 状态监控、增量更新与日志排查

```bash
~/.local/bin/easy-codex update            # 增量更新（优先 GitHub Release 免编译 + SHA-256 校验，自动平滑切换 & 失败回滚）
~/.local/bin/easy-codex update --check    # 仅检查是否有新版本，不下载不重启
~/.local/bin/easy-codex update --from-source # 开发者通道：从 GitHub 增量 git pull + Cargo 增量编译
~/.local/bin/easy-codex quota             # 查看本机 A 号与账号池 B/C 号实时 5h / 7天剩余额度（支持 --json）
~/.local/bin/easy-codex status            # 查看 PID、实测 RSS 内存、代理探测、压缩命中统计与内存会话镜像
~/.local/bin/easy-codex doctor            # 一键全面体检（二进制、配置、自启、代理、Codex 接入、账号池）
~/.local/bin/easy-codex service logs      # 查看最近 50 行脱敏轮转日志（5 MiB × 3 自动轮转，0600 权限）
~/.local/bin/easy-codex service restart   # 手动平滑重启后台服务（优雅等待进行中的压缩完成）
```

---

## 一键卸载（自动回滚 `~/.codex/config.toml` + 清理残留）

```bash
# 方式 A：直接用已安装命令卸载（加 --purge 连同配置与加密账号池彻底清零）
~/.local/bin/easy-codex uninstall --purge

# 方式 B：在仓库目录运行卸载脚本（即使二进制已删也能自动回滚）
./uninstall.sh --purge
```

卸载会自动：
1. 停止并注销 `com.easy-codex.proxy` LaunchAgent、删除 plist；
2. 精准移除 `~/.codex/config.toml` 中的 `# managed-by: easy-codex` 行（若安装前曾配置过自定义 `openai_base_url` 会自动恢复），完整保留你原有的其他 Codex / MCP / Hooks 配置；
3. 删除 `~/.local/bin/easy-codex` 与 `~/Library/Logs/EasyCodex/`（带 `--purge` 时同步清除 `~/.config/easy-codex` 与 `~/.local/share/easy-codex`）。

---

## 架构与安全说明

完整架构设计与 8 条低风控铁律见 [BOARD.md](./BOARD.md)，完整配置模板见 [config.example.toml](./config.example.toml)。
