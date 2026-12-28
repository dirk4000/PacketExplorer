#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
exec "$SCRIPT_DIR/run-chromium-tests.sh" --test mobile-dialogs --test reassembly-rc113 --timeout 300 "$@"
