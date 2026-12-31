# Easy-Codex 项目备忘

> **发版铁律**：每次打 tag / 发布新版本前，先读本文件（项目记忆），按下方流程与已知坑执行。

## 发版与更新流程（2026-12-31 起）

`easy-codex update` 走 GitHub Releases 通道：查最新 Release → 按架构下载预编译二进制（`easy-codex-aarch64-apple-darwin` / `easy-codex-x86_64-apple-darwin`）→ 校验 `SHA256SUMS.txt` → 替换并平滑重启。**Release 上有这两个产物即可，不强制由 GitHub Actions 编译。**

| 场景 | 做法 |
| --- | --- |
| 正常发版 | 改 `Cargo.toml`/`Cargo.lock` 版本号 → commit & push → 打 `v*` tag 推送触发 `release.yml`；两架构并行云端编译约 8 分钟 |
| runner 排队 / 上传超时 | **不要干等定时器**：本地 `cargo build --release` 后 `gh release create` 上传，或下载已成功的 artifact 手动建 Release |
| 发版后本机同步 | `easy-codex update` 拉预编译包，`easy-codex doctor` 验收（长期固定流程） |

## 已知坑（已修）

| 坑 | 说明 |
| --- | --- |
| runner 下线 | `macos-14` / `macos-13` 已被 GitHub 下线；workflow 已迁到 `macos-15-intel` 交叉编译 arm64（`CMAKE_OSX_ARCHITECTURES: arm64`） |
| ARM runner 排队 | 公共 `macos-15` ARM runner 会排队 15 分钟被超时取消，避开，统一用 `macos-15-intel` |
| `publish-release` 缺仓库上下文 | `publish-release` job 没 checkout，`gh release create --generate-notes` 报 `not a git repository`；已加 `GH_REPO: ${{ github.repository }}`（`b8cb3b4`） |
| 上传 artifact 超时 | GitHub API 偶发 5 次超时导致 job 失败，重跑失败 job 即可（已成功的 job 产物保留） |

## 编译缓存约定

- 本地 `cargo` 编译会生成 `target/`，**不自动清理**，用户明确让删才删。
