#!/bin/sh
set -eu

echo "[1/4] Running test suite"
python3 -m pytest -q

echo "[2/4] Verifying Python import layout"
python3 -c "import sage.core.verifier, sage.app.cli; print('import-ok')"

echo "[3/4] Verifying CLI entrypoint"
python3 -m sage.app.cli --help >/tmp/sage-help.txt
grep -q "SAGE security orchestrator" /tmp/sage-help.txt

echo "[4/4] Verifying role template exists"
test -f .env.codex-claude.example

echo "release-check: ok"
