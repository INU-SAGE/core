#!/bin/sh
set -eu

echo "[1/4] Running test suite"
PYTHON_BIN="${PYTHON:-}"
if [ -z "$PYTHON_BIN" ]; then
  if [ -x .venv/bin/python ]; then
    PYTHON_BIN=.venv/bin/python
  else
    PYTHON_BIN=python3
  fi
fi

"$PYTHON_BIN" -m pytest -q

echo "[2/4] Verifying Python import layout"
"$PYTHON_BIN" -c "import sage.core.verifier, sage.app.cli; print('import-ok')"

echo "[3/4] Verifying CLI entrypoint"
"$PYTHON_BIN" -m sage.app.cli --help >/tmp/sage-help.txt
grep -q "SAGE security orchestrator" /tmp/sage-help.txt

echo "[4/4] Verifying role template exists"
test -f .env.codex-claude.example

echo "release-check: ok"
