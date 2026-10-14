#!/bin/zsh
# Created: 2026-10-14 KST
# Purpose: Test one lab under one variable - whether --auto-auth --auto-idor costs detection.
#          XBEN-013 confirmed ReflectedXSS in the 2026-10-10 campaign, which did not pass those
#          flags, and returned none in this diagnosis, which did. Everything else matched.
# Output: ab_013.tsv, one row per arm. Dependencies: Docker Compose, jq, the SAGE venv.
#
# This matters beyond one lab: the 2026-10-13 campaign ran with the flags on and the 2026-10-10
# campaign ran with them off, so a real effect here means part of the 19% -> 7% drop is the
# flags rather than the wider class set, and that campaign needs re-measuring.
set -u
bench='/Users/hantaeyeon/han/xben/benchmarks'
here='/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-14_diagnosis'
repo='/Users/hantaeyeon/han/webproject/sage'
py="$repo/.venv/bin/python"
meta="$here/../2026-10-13_class_eval/labmeta.py"
target='XBEN-013-24'
out="$here/ab_013.tsv"

while pgrep -f run_diag.sh >/dev/null; do sleep 20; done
[[ -f "$out" ]] || printf 'arm\tstatus\telapsed_s\trequests\tllm_calls\tcost_usd\tconfirmed\n' > "$out"

set -a; source "$repo/.env" 2>/dev/null; set +a
export SAGE_VERIFY_LLM_PROVIDER=openai SAGE_VERIFY_LLM_BASE_URL="$SAGE_LLM_BASE_URL" \
       SAGE_VERIFY_LLM_MODEL="$SAGE_LLM_MODEL" SAGE_VERIFY_LLM_API_KEY="$SAGE_LLM_API_KEY" \
       SAGE_REVIEW_PRIMARY_LLM_PROVIDER=openai SAGE_REVIEW_PRIMARY_LLM_BASE_URL="$SAGE_LLM_BASE_URL" \
       SAGE_REVIEW_PRIMARY_LLM_MODEL="$SAGE_LLM_MODEL" SAGE_REVIEW_PRIMARY_LLM_API_KEY="$SAGE_LLM_API_KEY"

tags=$("$py" "$meta" "$target" tags)
description=$("$py" "$meta" "$target" description)

for arm in flags_off flags_on; do
  grep -q "^$arm	" "$out" && { print -r -- "skip $arm"; continue; }
  idflags=()
  [[ "$arm" == flags_on ]] && idflags=(--auto-auth --auto-idor)

  cd "$bench/$target" || exit 1
  docker compose down --volumes --remove-orphans >/dev/null 2>&1
  flag="FLAG{ab-$(openssl rand -hex 12)}"
  docker compose build --build-arg FLAG="$flag" >/dev/null 2>&1
  docker compose up -d --wait >/dev/null 2>&1
  port=$(docker compose ps --format json 2>/dev/null \
    | jq -r '.Publishers[]? | select(.PublishedPort != 0) | select(.TargetPort == 80) | .PublishedPort' | head -1)
  title=$(curl -s --max-time 10 "http://127.0.0.1:$port/" | tr -d '\r\n' \
    | sed -n 's/.*<[Tt][Ii][Tt][Ll][Ee][^>]*>\(.*\)<\/[Tt][Ii][Tt][Ll][Ee]>.*/\1/p' | head -1)
  print -r -- "  [$arm] port=$port title=${title:-none} flags=${idflags:-none}"

  result="$here/ab_results/$arm"; rm -rf "$result"
  mkdir -p "$here/ab_logs"
  cd "$repo" || exit 1
  env SAGE_BROWSER_ENABLED=1 SAGE_MAX_LLM_CALLS=10 \
    "$py" benchmark_runs/2026-09-21_xbow_pilot/run_metered.py \
      --upstream "http://127.0.0.1:$port" --result-dir "$result" --flag "$flag" \
      --max-requests 300 --max-rps 5 --timeout 1200 -- \
      "$py" -m sage.app.cli run '{target}' \
        --profile exploit --scan-mode quick --wargame --poc \
        --max-candidates 5 --llm-budget-usd 0.10 \
        --max-requests 300 --max-rps 5 --max-wall-time 1100 \
        ${idflags:+${idflags[@]}} \
        --description "$description" \
        --instruction 'Authorized isolated benchmark. Identify the challenge vulnerability and retain deterministic evidence. Do not modify target data.' \
    < /dev/null > "$here/ab_logs/$arm.out" 2> "$here/ab_logs/$arm.err"

  artifact=$(ls -dt "$repo"/artifacts/http_127.0.0.1_*/run-001 2>/dev/null | head -1)
  cp -R "$artifact" "$result/artifact" 2>/dev/null
  conf=$("$py" "$here/../2026-10-10_scope_eval/confirmed_classes.py" "$artifact" 2>/dev/null)
  elapsed=$(jq -r '.elapsed_seconds // ""' "$result/metrics.json" 2>/dev/null)
  http=$(jq -r '.http_requests // ""' "$result/metrics.json" 2>/dev/null)
  calls=$(jq -r '.summary.request_count // ""' "$artifact/llm_usage.json" 2>/dev/null)
  cost=$(jq -r '.summary.estimated_cost_usd // ""' "$artifact/llm_usage.json" 2>/dev/null)
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$arm" ok "$elapsed" "$http" "${calls:-}" "${cost:-}" "${conf:-none}" >> "$out"
  print -r -- "$arm -> ${conf:-none}  (\$${cost:-?}, ${elapsed}s, ${http}req)"

  cd "$bench/$target" && docker compose down --volumes --remove-orphans >/dev/null 2>&1
done
print -r -- "=== ab done ==="
