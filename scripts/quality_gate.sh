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

OUTPUT="${SAGE_QUALITY_OUTPUT:-artifacts/quality-gate.json}"
MAX_P95="${SAGE_QUALITY_MAX_P95_SEC:-10}"
MIN_TOP_3="${SAGE_QUALITY_MIN_TOP_3_RECALL:-0.8}"
MAX_REQUESTS_PER_CONFIRMED="${SAGE_QUALITY_MAX_REQUESTS_PER_CONFIRMED:-100}"

# Deterministic localhost performance runs are not production traffic. Keep the production
# defaults conservative while removing intentional RPS sleeps from the CI latency signal.
SAGE_MAX_RPS="${SAGE_MAX_RPS:-1000}"
SAGE_MAX_NETWORK_CONCURRENCY="${SAGE_MAX_NETWORK_CONCURRENCY:-8}"
SAGE_RETRY_BACKOFF_SEC="${SAGE_RETRY_BACKOFF_SEC:-0}"
export SAGE_MAX_RPS SAGE_MAX_NETWORK_CONCURRENCY SAGE_RETRY_BACKOFF_SEC

"$PYTHON_BIN" -m sage.evalkit.quality_gate \
  --min-recall 1.0 \
  --min-confirmed-recall 1.0 \
  --min-candidate-top-3-recall "$MIN_TOP_3" \
  --max-false-positives 0 \
  --max-wall-p95-sec "$MAX_P95" \
  --max-requests-per-confirmed-finding "$MAX_REQUESTS_PER_CONFIRMED" \
  --cache-mode cold \
  --output "$OUTPUT"
