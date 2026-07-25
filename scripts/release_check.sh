#!/bin/sh
set -eu

PYTHON_BIN="${PYTHON:-}"
if [ -z "$PYTHON_BIN" ]; then
  if [ -x .venv/bin/python ]; then
    PYTHON_BIN=.venv/bin/python
  else
    PYTHON_BIN=python3
  fi
fi

TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/sage-release.XXXXXX")
trap 'rm -rf "$TMP_DIR"' EXIT HUP INT TERM

echo "[1/6] Running test suite"
if [ "${SAGE_SKIP_TESTS:-0}" = "1" ]; then
  echo "test suite skipped (SAGE_SKIP_TESTS=1)"
else
  "$PYTHON_BIN" -m pytest -q
fi

echo "[2/6] Verifying Python import layout"
"$PYTHON_BIN" -c "import sage.core.verifier, sage.app.cli; print('import-ok')"

echo "[3/6] Verifying CLI entrypoint"
"$PYTHON_BIN" -m sage.app.cli --help >"$TMP_DIR/sage-help.txt"
grep -q "SAGE security orchestrator" "$TMP_DIR/sage-help.txt"

echo "[4/6] Verifying role template exists"
test -f .env.codex-claude.example

echo "[5/6] Building wheel"
mkdir -p "$TMP_DIR/dist"
"$PYTHON_BIN" -m pip wheel . \
  --no-build-isolation \
  --no-deps \
  --wheel-dir "$TMP_DIR/dist" >/dev/null
WHEEL_PATH=$(find "$TMP_DIR/dist" -maxdepth 1 -type f -name 'sage-*.whl' -print -quit)
test -n "$WHEEL_PATH"

echo "[6/6] Verifying fresh wheel install and package data"
"$PYTHON_BIN" -m venv "$TMP_DIR/venv"
SMOKE_PY="$TMP_DIR/venv/bin/python"
"$SMOKE_PY" -m pip install --quiet --no-deps "$WHEEL_PATH"
"$SMOKE_PY" -I - <<'PY'
from importlib.metadata import metadata
from pathlib import Path

import sage.evalkit.run_eval
import sage.evalkit.quality_gate
import sage.evalkit.labs.edge_https_suite
import sage.execution.egress
import sage.handoff
import sage.registry.loader

registry_dir = Path(sage.registry.loader.__file__).parent
tools_yaml = registry_dir / "tools.yaml"
scenarios_yaml = registry_dir / "scenarios.yaml"
assert tools_yaml.is_file() and "tools:" in tools_yaml.read_text(encoding="utf-8")
assert scenarios_yaml.is_file()

evalkit_dir = Path(sage.evalkit.run_eval.__file__).parent
assert (evalkit_dir / "targets.example.yaml").is_file()
assert (evalkit_dir / "external_targets.yaml").is_file()
assert (evalkit_dir / "labs" / "suite.py").is_file()
assert (evalkit_dir / "labs" / "negative_suite.py").is_file()
assert (evalkit_dir / "labs" / "edge_https_suite.py").is_file()

handoff_dir = Path(sage.handoff.__file__).parent
assert (handoff_dir / "templates" / "codex_to_claude_finding.md").is_file()
assert (handoff_dir / "examples" / "xss_candidate.example.md").is_file()

requirements = metadata("sage").get_all("Requires-Dist") or []
assert any("playwright" in item and "browser" in item for item in requirements)
print("wheel-smoke-ok")
PY

echo "release-check: ok"
