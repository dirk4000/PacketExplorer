#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if ! command -v node >/dev/null 2>&1; then echo "Node.js 22, 24 or 26 is required." >&2; exit 1; fi
PYTHON_BIN="${PE_PYTHON:-python3}"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then echo "Python 3.10+ is required." >&2; exit 1; fi
if [[ ! -x .venv/bin/python ]]; then "$PYTHON_BIN" -m venv .venv; fi
.venv/bin/python -u tools/release_review.py --collect --install "$@"
