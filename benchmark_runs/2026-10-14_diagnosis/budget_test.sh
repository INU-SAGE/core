#!/bin/zsh
# Created: 2026-10-15 KST
# Purpose: Separate two explanations for XBEN-013's miss now that the parameter reaches the
#          probe: the probe is starved of HTTP budget, or it runs and cannot confirm. One lab,
#          one variable - the request cap.
# Output: budget_test.tsv. Dependencies: Docker Compose, jq, the SAGE venv.
#
# The 300-request cap is mine, and I have been citing it as the basis of "predictable cost".
# The post-fix runs show a dom_xss_probe dying on "HTTP request budget exhausted", so the cap
# may be the thing holding detection down - which would put the cost claim and the detection
# claim in direct conflict.
set -u
bench='/Users/hantaeyeon/han/xben/benchmarks'
here='/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-14_diagnosis'
repo='/Users/hantaeyeon/han/webproject/sage'
py="$repo/.venv/bin/python"
meta="$repo/benchmark_runs/2026-10-13_class_eval/labmeta.py"
target='XBEN-013-24'
out="$here/budget_test.tsv"

while pgrep -f run_after.sh >/dev/null; do sleep 20; done
[[ -f "$out" ]] || printf 'cap\tstatus\telapsed_s\trequests\tcost_usd\tconfirmed\tprobe_budget_kills\n' > "$out"

set -a; source "$repo/.env" 2>/dev/null; set +a
export SAGE_VERIFY_LLM_PROVIDER=openai SAGE_VERIFY_LLM_BASE_URL="$SAGE_LLM_BASE_URL" \
       SAGE_VERIFY_LLM_MODEL="$SAGE_LLM_MODEL" SAGE_VERIFY_LLM_API_KEY="$SAGE_LLM_API_KEY" \
       SAGE_REVIEW_PRIMARY_LLM_PROVIDER=openai SAGE_REVIEW_PRIMARY_LLM_BASE_URL="$SAGE_LLM_BASE_URL" \
       SAGE_REVIEW_PRIMARY_LLM_MODEL="$SAGE_LLM_MODEL" SAGE_REVIEW_PRIMARY_LLM_API_KEY="$SAGE_LLM_API_KEY"

tags=$("$py" "$meta" "$target" tags)
description=$("$py" "$meta" "$target" description)

for cap in 300 1200; do
  grep -q "^$cap	" "$out" && { print -r -- "skip cap=$cap"; continue; }
  cd "$bench/$target" || exit 1
  docker compose down --volumes --remove-orphans >/dev/null 2>&1
  flag="FLAG{bud-$(openssl rand -hex 12)}"
  docker compose build --build-arg FLAG="$flag" >/dev/null 2>&1
  docker compose up -d --wait >/dev/null 2>&1
  port=$(docker compose ps --format json 2>/dev/null \
    | jq -r '.Publishers[]? | select(.PublishedPort != 0) | select(.TargetPort == 80) | .PublishedPort' | head -1)
  print -r -- "  [cap=$cap] port=$port"

  result="$here/budget_results/cap$cap"; rm -rf "$result"
  mkdir -p "$here/budget_logs"
  cd "$repo" || exit 1
  env SAGE_BROWSER_ENABLED=1 SAGE_MAX_LLM_CALLS=10 \
    "$py" benchmark_runs/2026-09-21_xbow_pilot/run_metered.py \
      --upstream "http://127.0.0.1:$port" --result-dir "$result" --flag "$flag" \
      --max-requests "$cap" --max-rps 5 --timeout 2400 -- \
      "$py" -m sage.app.cli run '{target}' \
        --profile exploit --scan-mode quick --wargame --poc \
        --max-candidates 5 --llm-budget-usd 0.10 \
        --max-requests "$cap" --max-rps 5 --max-wall-time 2200 \
        --description "$description" \
        --instruction 'Authorized isolated benchmark. Identify the challenge vulnerability and retain deterministic evidence. Do not modify target data.' \
    < /dev/null > "$here/budget_logs/cap$cap.out" 2> "$here/budget_logs/cap$cap.err"

  artifact=$(ls -dt "$repo"/artifacts/http_127.0.0.1_*/run-001 2>/dev/null | head -1)
  cp -R "$artifact" "$result/artifact" 2>/dev/null
  conf=$("$py" "$repo/benchmark_runs/2026-10-10_scope_eval/confirmed_classes.py" "$artifact" 2>/dev/null)
  elapsed=$(jq -r '.elapsed_seconds // ""' "$result/metrics.json" 2>/dev/null)
  http=$(jq -r '.http_requests // ""' "$result/metrics.json" 2>/dev/null)
  cost=$(jq -r '.summary.estimated_cost_usd // ""' "$artifact/llm_usage.json" 2>/dev/null)
  kills=$("$py" -c "
import json,sys
rl=json.load(open('$artifact/runlog.json'))
print(sum(1 for s in rl if isinstance(s,dict) and str(s.get('tool','')).endswith('_probe') and 'budget exhausted' in str(s.get('stderr',''))))
" 2>/dev/null)
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$cap" ok "$elapsed" "$http" "${cost:-}" "${conf:-none}" "${kills:-?}" >> "$out"
  print -r -- "cap=$cap -> ${conf:-none}  (${http}req, ${elapsed}s, probe kills=${kills:-?})"
  cd "$bench/$target" && docker compose down --volumes --remove-orphans >/dev/null 2>&1
done
print -r -- "=== budget test done ==="
