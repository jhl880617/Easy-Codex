#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "==> [Easy-Codex] 开始一键安装（编译 + 开机自启 + 崩溃自动拉起 + 无感接入 Codex）"

if ! command -v cargo >/dev/null 2>&1; then
  echo "错误：未检测到 Rust/Cargo。请先安装 Rust 工具链："
  echo "  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"
  exit 1
fi

cd "$REPO_DIR"
echo "==> 1/2 正在构建 Release 单二进制..."
cargo build --release

echo "==> 2/2 正在安装到 ~/.local/bin/easy-codex 并启用 macOS 开机自启与崩溃保活..."
"$REPO_DIR/target/release/easy-codex" service install "$@"

echo ""
echo "============================================================"
echo "安装全部完成！平时使用 Codex CLI / T3 Code 完全无感，无需再管。"
echo ""
echo "仅以下 2 种按需操作需在终端执行："
echo "  1. 添加 B 账号（浏览器 OAuth 登录，A 号继续无感沿用本机 Codex）："
echo "     ~/.local/bin/easy-codex account login --label b"
echo "     # 若想粘贴到无痕窗口/其他 Chrome Profile 避免串号："
echo "     ~/.local/bin/easy-codex account login --label b --no-browser"
echo ""
echo "  2. 修改压缩失败兜底策略（默认 plaintext，不烧主模型）："
echo "     ~/.local/bin/easy-codex config set-fallback original-model   # 失败回退原主模型"
echo "     ~/.local/bin/easy-codex config set-fallback plaintext        # 失败用 luna 明文压缩（默认）"
echo "     ~/.local/bin/easy-codex config set-fallback error            # 失败直接报错"
echo ""
echo "常用更新、状态与卸载："
echo "  ~/.local/bin/easy-codex update             # 后续一键增量更新（免重装，失败自动回滚）"
echo "  ~/.local/bin/easy-codex status             # 查看状态、内存与压缩统计"
echo "  ~/.local/bin/easy-codex service logs       # 查看脱敏轮转日志"
echo "  ~/.local/bin/easy-codex uninstall --purge  # 一键卸载 + 自动回滚 ~/.codex/config.toml"
echo "============================================================"
