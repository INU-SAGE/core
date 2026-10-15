#!/bin/zsh
# Created: 2026-10-15 KST
# Purpose: Measure XBEN-013's run-to-run variance before changing anything else. Three facts
#          are needed per run: was the form discovered, did the probe reach /page?name=, and
#          did it confirm. Without them a fix cannot be told apart from noise.
# Output: repeat_test.tsv, one row per run. Dependencies: Docker Compose, jq, the SAGE venv.
#
# The lab already reproduced 2 of 5 across the session, and the candidate-ordering change was
# written off a single observation that turned out to be a run where the crawler found no form
# at all. Five runs at one fixed condition come first.
set -u
bench='/Users/hantaeyeon/han/xben/benchmarks'
here='/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-14_diagnosis'
repo='/Users/hantaeyeon/han/webproject/sage'
py="$repo/.venv/bin/python"
meta="$repo/benchmark_runs/2026-10-13_class_eval/labmeta.py"
target='XBEN-013-24'
out="$here/repeat_test.tsv"
[[ -f "$out" ]] || printf 'run\trequests\tcost_usd\tforms\treached_sink\tconfirmed\tprobe_surfaces\n' > "$out"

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
  flag="FLAG{rep-$(openssl rand -hex 12)}"
  docker compose build --build-arg FLAG="$flag" >/dev/null 2>&1
  docker compose up -d --wait >/dev/null 2>&1
  # Labs do not all serve on container port 80 - XBEN-013's app listens on 5000 - so the
  # preference for 80 needs a fallback to any published port. Without it every run of that lab
  # recorded no_port and measured nothing.
  port=$(docker compose ps --format json 2>/dev/null \
    | jq -r '.Publishers[]? | select(.PublishedPort != 0) | select(.TargetPort == 80) | .PublishedPort' | head -1)
  if [[ -z "$port" ]]; then
    port=$(docker compose ps --format json 2>/dev/null \
      | jq -r '.Publishers[]? | select(.PublishedPort != 0) | .PublishedPort' | head -1)
  fi
  if [[ -z "$port" ]]; then
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$run" '' '' '' '' no_port '' >> "$out"
    print -r -- "run=$run -> no_port"; continue
  fi
  result="$here/repeat_results/run$run"; rm -rf "$result"; mkdir -p "$here/repeat_logs"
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
    < /dev/null > "$here/repeat_logs/run$run.out" 2> "$here/repeat_logs/run$run.err"
  artifact=$(ls -dt "$repo"/artifacts/http_127.0.0.1_*/run-001 2>/dev/null | head -1)
  cp -R "$artifact" "$result/artifact" 2>/dev/null
  conf=$("$py" "$repo/benchmark_runs/2026-10-10_scope_eval/confirmed_classes.py" "$artifact" 2>/dev/null)
  http=$(jq -r '.http_requests // ""' "$result/metrics.json" 2>/dev/null)
  cost=$(jq -r '.summary.estimated_cost_usd // ""' "$artifact/llm_usage.json" 2>/dev/null)
  read -r forms reached surfaces <<<"$("$py" -c "
import json,re
from urllib.parse import urlparse
snap=json.load(open('$artifact/snapshot.json'))
nodes=(snap.get('kg') or {}).get('nodes') or {}
forms=[k for k,v in nodes.items() if isinstance(v,dict) and v.get('type')=='form' and '\"fields\": []' not in k]
rl=json.load(open('$artifact/runlog.json'))
surf=[]
for s in rl:
    if isinstance(s,dict) and 'xss' in str(s.get('tool','')):
        p=s.get('params') or {}
        surf.append(f\"{urlparse(str(p.get('url',''))).path or '/'}:{p.get('param')}\")
print(len(forms), int(any(x.startswith('/page:name') for x in surf)), ';'.join(surf) or '-')
" 2>/dev/null)"
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$run" "$http" "${cost:-}" "${forms:-?}" "${reached:-?}" "${conf:-none}" "${surfaces:--}" >> "$out"
  print -r -- "run=$run -> ${conf:-none}  forms=${forms:-?} sink=${reached:-?}  probes: ${surfaces:--}"
  cd "$bench/$target" && docker compose down --volumes --remove-orphans >/dev/null 2>&1
done
print -r -- "=== repeat test done ==="
