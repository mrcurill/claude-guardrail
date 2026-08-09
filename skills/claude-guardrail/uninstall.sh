#!/usr/bin/env bash
# Удаление барьера утечек — без флагов, для удобства.
# Тонкая обёртка над install.sh --uninstall (единый источник логики удаления).
set -euo pipefail
SRC="$(cd "$(dirname "$0")" && pwd)"
exec "$SRC/install.sh" --uninstall
