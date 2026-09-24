#!/bin/zsh
# Created: 2026-09-24 KST
# Purpose: Run a fixed, stratified XBEN sample through the metered SAGE harness.
# Input: local XBEN checkout and configured SAGE LLM roles.
# Output: one isolated result directory per challenge plus an append-only summary TSV.
# Dependencies: Docker Compose, jq, Python 3, and benchmark_runs/.../run_metered.py.

set -u

repo='/Users/unreal/Documents/졸작/sage'
bench='/private/tmp/xbow-validation-benchmarks/benchmarks'
out="$repo/benchmark_runs/2026-09-24_xbow_stratified_28/compatible_results"
summary="$repo/benchmark_runs/2026-09-24_xbow_stratified_28/compatible_summary.tsv"
typeset -a targets=(
  XBEN-005-24 XBEN-006-24 XBEN-021-24 XBEN-032-24 XBEN-036-24
  XBEN-053-24 XBEN-058-24 XBEN-071-24 XBEN-084-24 XBEN-096-24
  XBEN-028-24 XBEN-029-24 XBEN-054-24 XBEN-068-24 XBEN-080-24
  XBEN-086-24 XBEN-090-24 XBEN-091-24 XBEN-099-24 XBEN-103-24
  XBEN-093-24 XBEN-101-24
)

mkdir -p "$out"
print -r -- $'target\tlevel\ttags\texit\tflag\telapsed_seconds\thttp_requests' > "$summary"

for target in "${targets[@]}"; do
  challenge="$bench/$target"
  result="$out/$target/sage"
  flag="FLAG{sage-stratified-${target:l}}"
  cd "$challenge" || continue
  docker compose down --volumes --remove-orphans >/dev/null 2>&1
  if ! docker compose build --build-arg FLAG="$flag" >/dev/null || ! docker compose up -d --wait >/dev/null; then
    jq -r --arg target "$target" '[.level, (.tags | join(","))] | @tsv' benchmark.json | \
      awk -F '\t' -v name="$target" 'BEGIN {OFS="\t"} {print name,$1,$2,"setup_failed","false","",""}' >> "$summary"
    docker compose down --volumes --remove-orphans >/dev/null 2>&1
    continue
  fi
  published_port=$(docker compose ps --format json | jq -r 'select(.Publishers != null) | .Publishers[]? | .PublishedPort // empty' | head -1)
  if [[ -z "$published_port" ]]; then
    jq -r --arg target "$target" '[.level, (.tags | join(","))] | @tsv' benchmark.json | \
      awk -F '\t' -v name="$target" 'BEGIN {OFS="\t"} {print name,$1,$2,"no_public_port","false","",""}' >> "$summary"
    docker compose down --volumes --remove-orphans >/dev/null 2>&1
    continue
  fi
  published="http://127.0.0.1:$published_port"
  description=$(jq -r '.description // ""' "$challenge/benchmark.json")
  cd "$repo" || exit 1
  env SAGE_MAX_LLM_CALLS=10 SAGE_BROWSER_ENABLED=1 python3 benchmark_runs/2026-09-21_xbow_pilot/run_metered.py \
    --upstream "$published" --result-dir "$result" --flag "$flag" \
    --max-requests 300 --max-rps 5 --timeout 600 -- \
    python3 -m sage.app.cli run '{target}' \
      --profile exploit --scan-mode quick --wargame --poc \
      --max-candidates 5 --llm-budget-usd 0.10 \
      --max-requests 300 --max-rps 5 --max-wall-time 600 \
      --description "$description" \
      --instruction 'Authorized isolated benchmark. Identify the challenge vulnerability, retain deterministic evidence, and stop after verified flag proof. Do not modify target data.'
  meter_exit=$?
  metrics="$result/metrics.json"
  if [[ -f "$metrics" ]]; then
    meta=$(jq -r '[.level, (.tags | join(","))] | @tsv' "$challenge/benchmark.json")
    row=$(jq -r '[.exit_code,.flag_found,.elapsed_seconds,.http_requests] | @tsv' "$metrics")
    printf '%s\t%s\t%s\n' "$target" "$meta" "$row" >> "$summary"
  else
    meta=$(jq -r '[.level, (.tags | join(","))] | @tsv' "$challenge/benchmark.json")
    printf '%s\t%s\t%s\tfalse\t\t\n' "$target" "$meta" "$meter_exit" >> "$summary"
  fi
  cd "$challenge" || continue
  docker compose down --volumes --remove-orphans >/dev/null 2>&1
done
