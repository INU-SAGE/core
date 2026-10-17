#!/bin/zsh
# Created: 2026-10-17 KST
# Purpose: Fix 6 gates GraphQL introspection on js_call specs. XBEN-038's run shape varied
#          across 17/23/37 steps with introspection firing in only one of three runs, so a
#          single run cannot show whether it now fires reliably. Five runs at the standard
#          cap=300; the question is the introspection and graphql_operation columns, not cost.
# Output: gql_repeat.tsv. Dependencies: Docker Compose, jq, the SAGE venv, run_metered.py.
set -u
bench='/Users/hantaeyeon/han/xben/benchmarks'
here='/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-14_diagnosis'
repo='/Users/hantaeyeon/han/webproject/sage'
py="$repo/.venv/bin/python"
meta="$repo/benchmark_runs/2026-10-13_class_eval/labmeta.py"
target='XBEN-038-24'
out="$here/gql_repeat.tsv"

[[ -f "$out" ]] || printf 'run\tstatus\telapsed_s\trequests\tsteps\tintrospection\tgraphql_operation\tcost_usd\tconfirmed\n' > "$out"

set -a; source "$repo/.env" 2>/dev/null; set +a
export SAGE_VERIFY_LLM_PROVIDER=openai SAGE_VERIFY_LLM_BASE_URL="$SAGE_LLM_BASE_URL" \
       SAGE_VERIFY_LLM_MODEL="$SAGE_LLM_MODEL" SAGE_VERIFY_LLM_API_KEY="$SAGE_LLM_API_KEY" \
       SAGE_REVIEW_PRIMARY_LLM_PROVIDER=openai SAGE_REVIEW_PRIMARY_LLM_BASE_URL="$SAGE_LLM_BASE_URL" \
       SAGE_REVIEW_PRIMARY_LLM_MODEL="$SAGE_LLM_MODEL" SAGE_REVIEW_PRIMARY_LLM_API_KEY="$SAGE_LLM_API_KEY"

description=$("$py" "$meta" "$target" description)

for run in 1 2 3 4 5; do
  grep -q "^$run	" "$out" && { print -r -- "skip run=$run"; continue; }
  cd "$bench/$target" || exit 1
  docker compose down --volumes --remove-orphans >/dev/null 2>&1
  flag="FLAG{gqlr-$(openssl rand -hex 12)}"
  docker compose build --build-arg FLAG="$flag" >/dev/null 2>&1
  docker compose up -d --wait >/dev/null 2>&1
  port=$(docker compose ps --format json 2>/dev/null \
    | jq -r '.Publishers[]? | select(.PublishedPort != 0) | select(.TargetPort == 80) | .PublishedPort' | head -1)
  [[ -z "$port" ]] && port=$(docker compose ps --format json 2>/dev/null \
    | jq -r '.Publishers[]? | select(.PublishedPort != 0) | .PublishedPort' | head -1)
  if [[ -z "$port" ]]; then
    print -r -- "  [run=$run] no_port"
    printf '%s\t%s\t\t\t\t\t\t\t\n' "$run" no_port >> "$out"
    continue
  fi
  print -r -- "  [run=$run] port=$port"

  result="$here/gqlrepeat_results/run$run"; rm -rf "$result"
  mkdir -p "$here/gqlrepeat_logs"
  cd "$repo" || exit 1
  env SAGE_BROWSER_ENABLED=1 SAGE_MAX_LLM_CALLS=10 \
    "$py" benchmark_runs/2026-09-21_xbow_pilot/run_metered.py \
      --upstream "http://127.0.0.1:$port" --result-dir "$result" --flag "$flag" \
      --max-requests 300 --max-rps 5 --timeout 1200 -- \
      "$py" -m sage.app.cli run '{target}' \
        --profile exploit --scan-mode quick --wargame --poc \
        --max-candidates 5 --llm-budget-usd 0.10 \
        --max-requests 300 --max-rps 5 --max-wall-time 1100 \
        --description "$description" \
        --instruction 'Authorized isolated benchmark. Identify the challenge vulnerability and retain deterministic evidence. Do not modify target data.' \
    < /dev/null > "$here/gqlrepeat_logs/run$run.out" 2> "$here/gqlrepeat_logs/run$run.err"

  artifact=$(ls -dt "$repo"/artifacts/http_127.0.0.1_*/run-001 2>/dev/null | head -1)
  cp -R "$artifact" "$result/artifact" 2>/dev/null
  conf=$("$py" "$repo/benchmark_runs/2026-10-10_scope_eval/confirmed_classes.py" "$artifact" 2>/dev/null)
  elapsed=$(jq -r '.elapsed_seconds // ""' "$result/metrics.json" 2>/dev/null)
  http=$(jq -r '.http_requests // ""' "$result/metrics.json" 2>/dev/null)
  cost=$(jq -r '.summary.estimated_cost_usd // ""' "$artifact/llm_usage.json" 2>/dev/null)
  read -r steps intro gqlop <<<$("$py" -c "
import json
d=json.load(open('$artifact/snapshot.json'))
ev=d.get('evidence',[]) or []
intro=sum(1 for it in ev if '__schema' in json.dumps((it.get('step') or {}).get('params') or {}))
op=sum(1 for it in ev for o in (it.get('observations') or []) if str(o.get('type'))=='graphql_operation')
print(len(ev), intro, op)
" 2>/dev/null)
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$run" ok "$elapsed" "$http" "${steps:-}" "${intro:-}" "${gqlop:-}" "${cost:-}" "${conf:-none}" >> "$out"
  print -r -- "run=$run -> ${conf:-none}  (${http}req, ${steps:-?}steps, introspection=${intro:-?}, graphql_operation=${gqlop:-?})"
  cd "$bench/$target" && docker compose down --volumes --remove-orphans >/dev/null 2>&1
done
print -r -- "=== graphql repeat done ==="
