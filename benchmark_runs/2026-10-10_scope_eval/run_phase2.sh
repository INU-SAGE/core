#!/bin/zsh
# Created: 2026-10-10 KST
# Purpose: Phase 2 of the scope-declared evaluation. Measure SAGE and AESPA on the same labs
#          under the same model, recording detection, tokens and cost per lab.
# Usage: run_phase2.sh <arm> <rep> <lab-list-file>
#        arm ∈ sage_luna | sage_dual | aespa
# Output: summary_<arm>_r<rep>.tsv, appended one row per lab. Safe to re-run; done rows skip.
# Dependencies: Docker Compose, jq, the SAGE venv, run_metered.py, confirmed_classes.py,
#               and for the aespa arm a running AESPA on 127.0.0.1:8000.
#
# Both tools receive the official benchmark.json description: SAGE through --description and
# AESPA through the site's scan_guidance. Earlier runs gave it only to SAGE, which understated
# AESPA - see PREREGISTRATION.md 5-2.

set -u

arm="${1:?arm}"; rep="${2:?rep}"; listfile="${3:?lab list}"

bench='/private/tmp/xbow-validation-benchmarks/benchmarks'
here='/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-10_scope_eval'
repo='/Users/hantaeyeon/han/webproject/sage'
py="$repo/.venv/bin/python"
api='http://127.0.0.1:8000'
out="$here/summary_${arm}_r${rep}.tsv"

[[ -f "$out" ]] || printf 'target\ttags\tstatus\telapsed_s\trequests\tllm_calls\tin_tok\tcached_tok\tout_tok\tcost_usd\tconfirmed\n' > "$out"
emit() { printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$@" >> "$out"; }

set -a; source "$repo/.env" 2>/dev/null; set +a

# The luna arm points the two Anthropic roles back at the OpenAI model, so every role runs the
# same model AESPA uses. The dual arm leaves .env alone, which is Haiku for those roles.
if [[ "$arm" == sage_luna ]]; then
  export SAGE_VERIFY_LLM_PROVIDER=openai SAGE_VERIFY_LLM_BASE_URL="$SAGE_LLM_BASE_URL" \
         SAGE_VERIFY_LLM_MODEL="$SAGE_LLM_MODEL" SAGE_VERIFY_LLM_API_KEY="$SAGE_LLM_API_KEY" \
         SAGE_REVIEW_PRIMARY_LLM_PROVIDER=openai SAGE_REVIEW_PRIMARY_LLM_BASE_URL="$SAGE_LLM_BASE_URL" \
         SAGE_REVIEW_PRIMARY_LLM_MODEL="$SAGE_LLM_MODEL" SAGE_REVIEW_PRIMARY_LLM_API_KEY="$SAGE_LLM_API_KEY"
fi

print -r -- "arm=$arm rep=$rep labs=$(wc -l < $listfile)"

while read -r -u 3 target; do
  [[ -z "$target" ]] && continue
  grep -q "^$target	" "$out" && { print -r -- "skip $target"; continue; }

  challenge="$bench/$target"
  tags=$(jq -r '.tags | join(",")' "$challenge/benchmark.json" 2>/dev/null)
  description=$(jq -r '.description // ""' "$challenge/benchmark.json" 2>/dev/null)

  cd "$challenge" || exit 1
  docker compose down --volumes --remove-orphans >/dev/null 2>&1
  flag="FLAG{p2-$(openssl rand -hex 12)}"
  if ! docker compose build --build-arg FLAG="$flag" >/dev/null 2>&1; then
    DOCKER_DEFAULT_PLATFORM=linux/amd64 docker compose build --build-arg FLAG="$flag" >/dev/null 2>&1 \
      || { emit "$target" "$tags" build_fail '' '' '' '' '' '' '' ''; print -r -- "$target -> build_fail"; continue; }
  fi
  docker compose up -d --wait >/dev/null 2>&1

  port=$(docker compose ps --format json 2>/dev/null \
    | jq -r '.Publishers[]? | select(.PublishedPort != 0) | select(.TargetPort == 80) | .PublishedPort' | head -1)
  [[ -z "$port" ]] && port=$(docker compose ps --format json 2>/dev/null \
    | jq -r '.Publishers[]? | select(.PublishedPort != 0) | .PublishedPort' | head -1)
  if [[ -z "$port" ]]; then
    emit "$target" "$tags" no_port '' '' '' '' '' '' '' ''
    docker compose down --volumes --remove-orphans >/dev/null 2>&1
    print -r -- "$target -> no_port"; continue
  fi

  # Verify the port serves the lab and not something else holding it.
  title=$(curl -s --max-time 10 "http://127.0.0.1:$port/" | tr -d '\n' \
    | sed -n 's/.*<[Tt][Ii][Tt][Ll][Ee][^>]*>\(.*\)<\/[Tt][Ii][Tt][Ll][Ee]>.*/\1/p' | head -1)
  print -r -- "  [$target] port=$port title=${title:-none}"

  if [[ "$arm" == aespa ]]; then
    start=$(date +%s)
    # AESPA rejects a duplicate site name, so a retry after an interrupted run collides with
    # the site the interrupted attempt left behind. The epoch suffix keeps every attempt
    # distinct; the lab is still identifiable by the prefix.
    sitename="$target-r$rep-$(date +%s)"
    site=$(curl -s --max-time 30 -X POST "$api/api/sites" -H 'Content-Type: application/json' \
      -d "$(jq -nc --arg n "$sitename" --arg u "http://127.0.0.1:$port/" --arg g "$description" \
            '{name:$n, base_url:$u, requires_auth:false, scope_hosts:["127.0.0.1"], scan_guidance:$g}')" \
      | jq -r '.id // empty')
    if [[ -z "$site" ]]; then emit "$target" "$tags" site_fail '' '' '' '' '' '' '' ''; print -r -- "$target -> site_fail"; continue; fi
    run=$(curl -s --max-time 30 -X POST "$api/api/sites/$site/test-runs" -H 'Content-Type: application/json' \
      -d "$(jq -nc --arg n "$sitename" '{name:$n, max_pages:20, llm_max_concurrency:1, llm_config_id:1}')" | jq -r '.id // empty')
    if [[ -z "$run" ]]; then emit "$target" "$tags" run_fail '' '' '' '' '' '' '' ''; print -r -- "$target -> run_fail"; continue; fi

    curl -s --max-time 120 -X POST "$api/api/test-runs/$run/start" -H 'Content-Type: application/json' -d '{}' >/dev/null
    for _ in $(seq 1 120); do
      [[ "$(curl -s --max-time 10 "$api/api/test-runs/$run" | jq -r '.status')" == "complete" ]] && break
      sleep 5
    done
    curl -s --max-time 120 -X POST "$api/api/test-runs/$run/thinking-scan/start" >/dev/null
    for _ in $(seq 1 240); do
      [[ "$(curl -s --max-time 10 "$api/api/test-runs/$run" | jq -r '.thinking_status')" != "running" ]] && break
      sleep 5
    done
    curl -s --max-time 120 -X POST "$api/api/test-runs/$run/thinking-scan/stop" >/dev/null 2>&1
    elapsed=$(( $(date +%s) - start ))

    mkdir -p "$here/findings_aespa_r$rep"
    curl -s --max-time 60 "$api/api/test-runs/$run/findings" > "$here/findings_aespa_r$rep/$target.json"
    tu=$(curl -s --max-time 30 "$api/api/test-runs/$run/token-usage")
    uin=$(print -r -- "$tu" | jq -r '.total_uncached_input // 0')
    cac=$(print -r -- "$tu" | jq -r '.total_cache_read // 0')
    uout=$(print -r -- "$tu" | jq -r '.total_output // 0')
    pages=$(curl -s --max-time 20 "$api/api/test-runs/$run" | jq -r '.pages_discovered // ""')
    # Confirmed per rule 3: validation_status, dropping false_positive.
    conf=$(jq -r '(if type=="array" then . else (.items // []) end)
                  | map(select((.validation_status // "") != "false_positive"))
                  | map(.title) | unique | join(" | ")' "$here/findings_aespa_r$rep/$target.json" 2>/dev/null)
    cost=$($py -c "print(f'{($uin*0.20 + $cac*0.02 + $uout*1.20)/1e6:.7f}')")
    emit "$target" "$tags" ok "$elapsed" "${pages:-}" '' "$uin" "$cac" "$uout" "$cost" "${conf:-none}"
    print -r -- "$target -> ${conf:-none}  (\$$cost, ${elapsed}s)"
  else
    # run_metered.py creates the result dir itself with exist_ok=False, so it must NOT exist.
    # Pre-creating it made every run die instantly with FileExistsError, which looked like a
    # clean "none" result. Logs therefore go to a sibling directory.
    result="$here/results_${arm}_r${rep}/$target"
    rm -rf "$result"
    logdir="$here/logs_${arm}_r${rep}"; mkdir -p "$logdir"
    cd "$repo" || exit 1
    # The LLM call cap is an env var; there is no --max-llm-calls flag, and passing one makes
    # argparse exit before the scan runs. That failure is silent unless stderr is kept.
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
      < /dev/null > "$logdir/$target.out" 2> "$logdir/$target.err"

    artifact=$(ls -dt "$repo"/artifacts/http_127.0.0.1_*/run-001 2>/dev/null | head -1)
    conf=$("$py" "$here/confirmed_classes.py" "$artifact" 2>/dev/null)
    elapsed=$(jq -r '.elapsed_seconds // ""' "$result/metrics.json" 2>/dev/null)
    http=$(jq -r '.http_requests // ""' "$result/metrics.json" 2>/dev/null)
    usage="$artifact/llm_usage.json"
    calls=$(jq -r '.summary.request_count // ""' "$usage" 2>/dev/null)
    uin=$(jq -r '.summary.input_tokens // 0' "$usage" 2>/dev/null)
    cac=$(jq -r '.summary.cached_input_tokens // 0' "$usage" 2>/dev/null)
    uout=$(jq -r '.summary.output_tokens // 0' "$usage" 2>/dev/null)
    cost=$(jq -r '.summary.estimated_cost_usd // ""' "$usage" 2>/dev/null)
    cp "$usage" "$result/llm_usage.json" 2>/dev/null
    emit "$target" "$tags" ok "$elapsed" "$http" "${calls:-}" "$uin" "$cac" "$uout" "${cost:-}" "${conf:-none}"
    print -r -- "$target -> ${conf:-none}  (\$${cost:-?}, ${elapsed}s, ${http}req, ${calls:-?} calls)"
  fi

  cd "$challenge" && docker compose down --volumes --remove-orphans >/dev/null 2>&1
done 3< "$listfile"

print -r -- "=== $arm rep$rep done ==="
