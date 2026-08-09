#!/usr/bin/env bash
# skills/claude-guardrail/install.sh — установка/обновление/снятие барьера (macOS, user-level)
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
BUNDLE_SRC="$SRC/bundle"
REPO_SCAN="$SRC/../repo-scan"
CLAUDE_DIR="${HOME}/.claude"
DEST="${CLAUDE_DIR}/vnd-guardrail"
SETTINGS="${CLAUDE_DIR}/settings.json"
DENY="$BUNDLE_SRC/permissions-deny.json"
VERSION="1"

command -v python3 >/dev/null || { echo "нужен python3"; exit 1; }
[ -d "$CLAUDE_DIR" ] || { echo "не найден ~/.claude — установлен ли Claude Code?"; exit 1; }
[ -f "$SETTINGS" ] || echo "{}" > "$SETTINGS"

if [ "${1:-}" = "--uninstall" ]; then
  # Самодостаточность: используем УСТАНОВЛЕННУЮ копию merge_settings.py (и её
  # added_deny.json внутри $DEST), а не исходное дерево — оно может быть уже
  # удалено/перемещено к моменту --uninstall. Падаем обратно на исходник
  # только если установленной копии почему-то нет.
  MERGE="$DEST/merge_settings.py"
  [ -f "$MERGE" ] || MERGE="$BUNDLE_SRC/merge_settings.py"
  cp "$SETTINGS" "${SETTINGS}.bak-$(date +%Y%m%d%H%M%S)"
  python3 "$MERGE" "$SETTINGS" "$DEST" --uninstall
  rm -rf "$DEST"
  echo "барьер снят"
  exit 0
fi

cp "$SETTINGS" "${SETTINGS}.bak-$(date +%Y%m%d%H%M%S)"
mkdir -p "$DEST"
cp "$BUNDLE_SRC"/*.py "$BUNDLE_SRC"/*.json "$DEST"/
cp "$REPO_SCAN/scripts/ru_validators.py" "$DEST"/
cp "$REPO_SCAN/rules/baseline.json" "$DEST"/
echo "$VERSION" > "$DEST/VERSION"
python3 "$BUNDLE_SRC/merge_settings.py" "$SETTINGS" "$DEST" "$DENY"

echo "барьер установлен в $DEST"
python3 "$DEST/selftest.py" || true
