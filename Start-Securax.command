#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v node >/dev/null 2>&1; then
  echo "[SECURAX] Node.js v22+ is required. Install from https://nodejs.org/ and try again."
  read -r -p "Press Enter to close..."
  exit 1
fi

exec node ./start-securax.mjs "$@"
