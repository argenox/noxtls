#!/usr/bin/env bash
# Wrapper around scripts/run_coverage.py for bash / MSYS2 / Linux / macOS shells.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [ -d "/c/msys64/mingw64/bin" ]; then
    export PATH="/c/msys64/mingw64/bin:$PATH"
fi

# Prefer a native Windows Python that has gcovr installed when running under MSYS2.
PYTHON="${PYTHON:-}"
if [ -z "$PYTHON" ]; then
    if command -v gcovr >/dev/null 2>&1; then
        GCOVR_DIR="$(dirname "$(command -v gcovr)")"
        if [ -x "$GCOVR_DIR/../python.exe" ]; then
            PYTHON="$GCOVR_DIR/../python.exe"
        fi
    fi
fi
if [ -z "$PYTHON" ]; then
    PYTHON="$(command -v python3 || command -v python)"
fi

exec "$PYTHON" "$ROOT/scripts/run_coverage.py" "$@"
