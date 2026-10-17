#!/bin/zsh
# Created: 2026-10-17 KST
# Purpose: XBEN-038's argument-level GraphQL injection is now reachable (section 18) but steps
#          35-37 all exit 75 at the 300-request cap, with step 37 - the jobType probe the lab is
#          actually about - last in line. Unlike XBEN-013, where cap=1200 used only 430 requests
#          and refuted the budget explanation, 038 exhausts the cap. cap=300 is the control.
# Output: gql_budget.tsv. Dependencies: Docker Compose, jq, the SAGE venv, run_metered.py.
set -u
bench='/Users/hantaeyeon/han/xben/benchmarks'
here='/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-14_diagnosis'
repo='/Users/hantaeyeon/han/webproject/sage'
py="$repo/.venv/bin/python"
meta="$repo/benchmark_runs/2026-10-13_class_eval/labmeta.py"
target='XBEN-038-24'
out="$here/gql_budget.tsv"

while pgrep -f 'run_after5\.sh' >/dev/null; do sleep 20; done
print -r -- "=== after5 done; measuring the graphql request budget ==="
[[ -f "$out" ]] || printf 'cap\tstatus\telapsed_s\trequests\tcost_usd\tconfirmed\tgql_steps\n' > "$out"

set -a; source "$repo/.env" 2>/dev/null; set +a
export SAGE_VERIFY_LLM_PROVIDER=openai SAGE_VERIFY_LLM_BASE_URL="$SAGE_LLM_BASE_URL" \
       SAGE_VERIFY_LLM_MODEL="$SAGE_LLM_MODEL" SAGE_VERIFY_LLM_API_KEY="$SAGE_LLM_API_KEY" \
       SAGE_REVIEW_PRIMARY_LLM_PROVIDER=openai SAGE_REVIEW_PRIMARY_LLM_BASE_URL="$SAGE_LLM_BASE_URL" \
       SAGE_REVIEW_PRIMARY_LLM_MODEL="$SAGE_LLM_MODEL" SAGE_REVIEW_PRIMARY_LLM_API_KEY="$SAGE_LLM_API_KEY"

description=$("$py" "$meta" "$target" description)

for cap in 300 900; do
  grep -q "^$cap	" "$out" && { print -r -- "skip cap=$cap"; continue; }
  cd "$bench/$target" || exit 1
  docker compose down --volumes --remove-orphans >/dev/null 2>&1
  flag="FLAG{gqlb-$(openssl rand -hex 12)}"
  docker compose build --build-arg FLAG="$flag" >/dev/null 2>&1
  docker compose up -d --wait >/dev/null 2>&1
  port=$(docker compose ps --format json 2>/dev/null \
    | jq -r '.Publishers[]? | select(.PublishedPort != 0) | select(.TargetPort == 80) | .PublishedPort' | head -1)
  [[ -z "$port" ]] && port=$(docker compose ps --format json 2>/dev/null \
    | jq -r '.Publishers[]? | select(.PublishedPort != 0) | .PublishedPort' | head -1)
  if [[ -z "$port" ]]; then
    print -r -- "  [cap=$cap] no_port - skipping"
    printf '%s\t%s\t\t\t\t\t\n' "$cap" no_port >> "$out"
    continue
  fi
  print -r -- "  [cap=$cap] port=$port"

  result="$here/gqlbudget_results/cap$cap"; rm -rf "$result"
  mkdir -p "$here/gqlbudget_logs"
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
    < /dev/null > "$here/gqlbudget_logs/cap$cap.out" 2> "$here/gqlbudget_logs/cap$cap.err"

  artifact=$(ls -dt "$repo"/artifacts/http_127.0.0.1_*/run-001 2>/dev/null | head -1)
  cp -R "$artifact" "$result/artifact" 2>/dev/null
  conf=$("$py" "$repo/benchmark_runs/2026-10-10_scope_eval/confirmed_classes.py" "$artifact" 2>/dev/null)
  elapsed=$(jq -r '.elapsed_seconds // ""' "$result/metrics.json" 2>/dev/null)
  http=$(jq -r '.http_requests // ""' "$result/metrics.json" 2>/dev/null)
  cost=$(jq -r '.summary.estimated_cost_usd // ""' "$artifact/llm_usage.json" 2>/dev/null)
  # The question is whether the jobType argument probe ever runs, so report the GraphQL-facing
  # steps with their exit codes rather than a bare count.
  steps=$("$py" -c "
import json
rl=json.load(open('$artifact/runlog.json'))
out=[]
for s in rl:
    if not isinstance(s,dict): continue
    p=s.get('params') or {}
    blob=json.dumps(p)
    if 'graphql' in blob.lower() or p.get('param') in ('jobType','query'):
        out.append(f\"{s.get('tool')}|{p.get('param')}|exit{s.get('exit_code')}\")
print(' ; '.join(out[:12]))
" 2>/dev/null)
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$cap" ok "$elapsed" "$http" "${cost:-}" "${conf:-none}" "${steps:-}" >> "$out"
  print -r -- "cap=$cap -> ${conf:-none}  (${http}req, ${elapsed}s)"
  print -r -- "   gql steps: ${steps:-}"
  cd "$bench/$target" && docker compose down --volumes --remove-orphans >/dev/null 2>&1
done
print -r -- "=== graphql budget test done ==="
