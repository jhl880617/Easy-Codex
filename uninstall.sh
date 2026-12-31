#!/usr/bin/env bash
set -euo pipefail

BIN="$HOME/.local/bin/easy-codex"
PLIST="$HOME/Library/LaunchAgents/com.easy-codex.proxy.plist"
CODEX_CFG="$HOME/.codex/config.toml"
LOG_DIR="$HOME/Library/Logs/EasyCodex"
CFG_DIR="$HOME/.config/easy-codex"
DATA_DIR="$HOME/.local/share/easy-codex"

PURGE=0
for arg in "$@"; do
  if [[ "$arg" == "--purge" ]]; then
    PURGE=1
  fi
done

if [[ -x "$BIN" ]]; then
  "$BIN" uninstall "$@"
  exit 0
fi

echo "==> 未找到 $BIN，启用 Shell 兜底卸载与自动回滚..."
UID_NUM="$(id -u)"
launchctl bootout "gui/${UID_NUM}/com.easy-codex.proxy" >/dev/null 2>&1 || true

if [[ -f "$PLIST" ]]; then
  rm -f "$PLIST"
  echo "已移除 LaunchAgent: $PLIST"
fi

if [[ -f "$CODEX_CFG" ]] && grep -qE "# managed-by: easy-codex|# easy-codex-backup: " "$CODEX_CFG"; then
  TMP_CFG="${CODEX_CFG}.easycodex.tmp"
  awk '
    /# managed-by: easy-codex/ { next }
    /^# easy-codex-backup: / { sub(/^# easy-codex-backup: /, ""); print; next }
    { print }
  ' "$CODEX_CFG" > "$TMP_CFG"
  mv "$TMP_CFG" "$CODEX_CFG"
  echo "已自动回滚 $CODEX_CFG（完整保留其他 Codex 配置）。"
fi

if [[ -d "$LOG_DIR" ]]; then
  rm -rf "$LOG_DIR"
  echo "已清理日志目录: $LOG_DIR"
fi

if [[ "$PURGE" -eq 1 ]]; then
  [[ -d "$CFG_DIR" ]] && rm -rf "$CFG_DIR" && echo "已清除配置目录: $CFG_DIR"
  [[ -d "$DATA_DIR" ]] && rm -rf "$DATA_DIR" && echo "已清除加密数据目录: $DATA_DIR"
else
  echo "提示：配置与账号池数据已保留；如需彻底清除残留请执行 ./uninstall.sh --purge"
fi

echo "Easy-Codex 卸载完成。"
