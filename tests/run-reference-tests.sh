#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if ! command -v node >/dev/null 2>&1; then echo "Node.js is required." >&2; exit 1; fi
PYTHON_BIN="${PE_PYTHON:-python3}"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then echo "Python 3.10+ is required." >&2; exit 1; fi
OUT="reports/reference-results-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p reports
"$PYTHON_BIN" tools/reference_corpus.py --out "$OUT" --archive "$OUT.zip" "$@"
echo "Reference output: $OUT.zip"
