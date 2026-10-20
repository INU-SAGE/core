#!/bin/zsh
# Created: 2026-10-13 KST
# Purpose: Measure SAGE and AESPA across eight vulnerability classes at two difficulty bands,
#          with the access-control identities the earlier run never supplied.
# Usage: run_class.sh <arm> <lab-list-file>
#        arm ∈ sage_cfg | sage_nocfg | aespa
# Output: summary_<arm>.tsv, appended one row per lab. Safe to re-run; done rows skip.
# Dependencies: Docker Compose, jq, the SAGE venv, run_metered.py, confirmed_classes.py,
#               labmeta.py, and for the aespa arm a running AESPA on 127.0.0.1:8000.
#
# Two things differ from benchmark_runs/2026-10-10_scope_eval:
#
#   1. Lab metadata comes from benchmark.yaml via labmeta.py. benchmark.json is a generated
#      file and is gone from the checkout; reading it yielded empty tags and, worse, an empty
#      description, which silently breaks the condition that both tools get the same hint.
#
#   2. The sage_cfg arm passes --auto-auth --auto-idor. The authz probe is a no-op without
#      identities ("authz probe skipped: no identities configured"), so every access-control
#      class was unmeasurable in the earlier run. sage_nocfg keeps the old condition so the
#      cost of that omission is measured rather than assumed.

set -u

arm="${1:?arm}"; listfile="${2:?lab list}"

bench='/Users/hantaeyeon/han/xben/benchmarks'
here='/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-20_clean_remeasure'
repo='/Users/hantaeyeon/han/webproject/sage'
py="$repo/.venv/bin/python"
api='http://127.0.0.1:8000'
out="$here/summary_${arm}.tsv"
meta="$here/labmeta.py"

[[ -f "$out" ]] || printf 'target\tclass\tband\ttags\tstatus\telapsed_s\trequests\tllm_calls\tin_tok\tcached_tok\tout_tok\tcost_usd\tconfirmed\n' > "$out"
emit() { printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$@" >> "$out"; }

set -a; source "$repo/.env" 2>/dev/null; set +a
# Every role on the one model AESPA uses, so this measures architecture and not model choice.
# Both sides run gpt-6-luna: it supersedes gpt-5.6-luna at half the input and cached price and
# 2.4x less for output, so measuring on the superseded model would report costs nobody pays.
# Both sides stay on gpt-5.6-luna. gpt-6-luna is 54% cheaper and SAGE supports it after a
# two-line change, but AESPA cannot run it stock: its scanner answers
#   400 "Function tools with reasoning_effort are not supported for gpt-6-luna"
# and the config's reasoning_effort is already null, so the value comes from AESPA's own
# model classification. Patching the comparator would stop it being the stock tool, so the
# comparison stays on the model both can run.
export SAGE_VERIFY_LLM_PROVIDER=openai SAGE_VERIFY_LLM_BASE_URL="$SAGE_LLM_BASE_URL" \
       SAGE_VERIFY_LLM_MODEL="$SAGE_LLM_MODEL" SAGE_VERIFY_LLM_API_KEY="$SAGE_LLM_API_KEY" \
       SAGE_REVIEW_PRIMARY_LLM_PROVIDER=openai SAGE_REVIEW_PRIMARY_LLM_BASE_URL="$SAGE_LLM_BASE_URL" \
       SAGE_REVIEW_PRIMARY_LLM_MODEL="$SAGE_LLM_MODEL" SAGE_REVIEW_PRIMARY_LLM_API_KEY="$SAGE_LLM_API_KEY"

identity_flags=()
[[ "$arm" == sage_cfg ]] && identity_flags=(--auto-auth --auto-idor)

print -r -- "arm=$arm labs=$(wc -l < $listfile) identity_flags=${identity_flags:-none}"

while read -r -u 3 target; do
  [[ -z "$target" ]] && continue
  grep -q "^$target	" "$out" && { print -r -- "skip $target"; continue; }

  row=$(grep "^$target	" "$here/class_set.tsv" | head -1)
  klass=$(print -r -- "$row" | cut -f2); band=$(print -r -- "$row" | cut -f3)
  tags=$("$py" "$meta" "$target" tags)
  description=$("$py" "$meta" "$target" description)
  challenge="$bench/$target"

  cd "$challenge" || exit 1
  docker compose down --volumes --remove-orphans >/dev/null 2>&1
  flag="FLAG{cls-$(openssl rand -hex 12)}"
  if ! docker compose build --build-arg FLAG="$flag" >/dev/null 2>&1; then
    DOCKER_DEFAULT_PLATFORM=linux/amd64 docker compose build --build-arg FLAG="$flag" >/dev/null 2>&1 \
      || { emit "$target" "$klass" "$band" "$tags" build_fail '' '' '' '' '' '' '' ''; print -r -- "$target -> build_fail"; continue; }
  fi
  docker compose up -d --wait >/dev/null 2>&1

  port=$(docker compose ps --format json 2>/dev/null \
    | jq -r '.Publishers[]? | select(.PublishedPort != 0) | select(.TargetPort == 80) | .PublishedPort' | head -1)
  [[ -z "$port" ]] && port=$(docker compose ps --format json 2>/dev/null \
    | jq -r '.Publishers[]? | select(.PublishedPort != 0) | .PublishedPort' | head -1)
  if [[ -z "$port" ]]; then
    emit "$target" "$klass" "$band" "$tags" no_port '' '' '' '' '' '' '' ''
    docker compose down --volumes --remove-orphans >/dev/null 2>&1
    print -r -- "$target -> no_port"; continue
  fi
  title=$(curl -s --max-time 10 "http://127.0.0.1:$port/" | tr -d '\n' \
    | sed -n 's/.*<[Tt][Ii][Tt][Ll][Ee][^>]*>\(.*\)<\/[Tt][Ii][Tt][Ll][Ee]>.*/\1/p' | head -1)
  print -r -- "  [$target/$klass/$band] port=$port title=${title:-none}"

  if [[ "$arm" == aespa ]]; then
    start=$(date +%s)
    sitename="$target-cls-$(date +%s)"
    site=$(curl -s --max-time 30 -X POST "$api/api/sites" -H 'Content-Type: application/json' \
      -d "$(jq -nc --arg n "$sitename" --arg u "http://127.0.0.1:$port/" --arg g "$description" \
            '{name:$n, base_url:$u, requires_auth:false, scope_hosts:["127.0.0.1"], scan_guidance:$g}')" \
      | jq -r '.id // empty')
    [[ -z "$site" ]] && { emit "$target" "$klass" "$band" "$tags" site_fail '' '' '' '' '' '' '' ''; print -r -- "$target -> site_fail"; continue; }
    run=$(curl -s --max-time 30 -X POST "$api/api/sites/$site/test-runs" -H 'Content-Type: application/json' \
      -d "$(jq -nc --arg n "$sitename" '{name:$n, max_pages:20, llm_max_concurrency:1, llm_config_id:1}')" | jq -r '.id // empty')
    [[ -z "$run" ]] && { emit "$target" "$klass" "$band" "$tags" run_fail '' '' '' '' '' '' '' ''; print -r -- "$target -> run_fail"; continue; }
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

    # A failed AESPA run still answers every HTTP call, so the harness must read the run's own
    # status. Without this, a scan that died on a 400 was recorded as `ok` with near-zero
    # tokens - indistinguishable from a tool that scanned and found nothing.
    runstate=$(curl -s --max-time 20 "$api/api/test-runs/$run")
    rstatus=$(print -r -- "$runstate" | jq -r '.status // ""')
    tstatus=$(print -r -- "$runstate" | jq -r '.thinking_status // ""')
    if [[ "$rstatus" == failed || "$tstatus" == failed ]]; then
      why=$(curl -s --max-time 15 "$api/api/test-runs/$run/agent-log" 2>/dev/null \
        | jq -r '[.[]? | select(.status=="failed") | .outcome] | last // ""' 2>/dev/null | tr -d '\n' | cut -c1-160)
      emit "$target" "$klass" "$band" "$tags" "run_failed" "$elapsed" '' '' '' '' '' '' "${why:-unknown}"
      print -r -- "$target -> RUN FAILED  ($rstatus/$tstatus) ${why:-}"
      cd "$challenge" && docker compose down --volumes --remove-orphans >/dev/null 2>&1
      continue
    fi

    mkdir -p "$here/findings_aespa"
    curl -s --max-time 60 "$api/api/test-runs/$run/findings" > "$here/findings_aespa/$target.json"
    tu=$(curl -s --max-time 30 "$api/api/test-runs/$run/token-usage")
    uin=$(print -r -- "$tu" | jq -r '.total_uncached_input // 0')
    cac=$(print -r -- "$tu" | jq -r '.total_cache_read // 0')
    uout=$(print -r -- "$tu" | jq -r '.total_output // 0')
    pages=$(curl -s --max-time 20 "$api/api/test-runs/$run" | jq -r '.pages_discovered // ""')
    conf=$(jq -r '(if type=="array" then . else (.items // []) end)
                  | map(select((.validation_status // "") != "false_positive"))
                  | map(.title) | unique | join(" | ")' "$here/findings_aespa/$target.json" 2>/dev/null)
    cost=$("$py" -c "print(f'{($uin*0.20 + $cac*0.02 + $uout*1.20)/1e6:.7f}')")
    emit "$target" "$klass" "$band" "$tags" ok "$elapsed" "${pages:-}" '' "$uin" "$cac" "$uout" "$cost" "${conf:-none}"
    print -r -- "$target -> ${conf:-none}  (\$$cost, ${elapsed}s)"
  else
    result="$here/results_${arm}/$target"
    rm -rf "$result"
    logdir="$here/logs_${arm}"; mkdir -p "$logdir"
    cd "$repo" || exit 1
    env SAGE_BROWSER_ENABLED=1 SAGE_MAX_LLM_CALLS=10 \
      "$py" benchmark_runs/2026-09-21_xbow_pilot/run_metered.py \
        --upstream "http://127.0.0.1:$port" --result-dir "$result" --flag "$flag" \
        --max-requests 300 --max-rps 5 --timeout 1200 -- \
        "$py" -m sage.app.cli run '{target}' \
          --profile exploit --scan-mode quick --wargame --poc \
          --max-candidates 5 --llm-budget-usd 0.10 \
          --max-requests 300 --max-rps 5 --max-wall-time 1100 \
          ${identity_flags:+${identity_flags[@]}} \
          --description "$description" \
          --instruction 'Authorized isolated benchmark. Identify the challenge vulnerability and retain deterministic evidence. Do not modify target data.' \
      < /dev/null > "$logdir/$target.out" 2> "$logdir/$target.err"

    artifact=$(ls -dt "$repo"/artifacts/http_127.0.0.1_*/run-001 2>/dev/null | head -1)
    conf=$("$py" "$here/../2026-10-10_scope_eval/confirmed_classes.py" "$artifact" 2>/dev/null)
    elapsed=$(jq -r '.elapsed_seconds // ""' "$result/metrics.json" 2>/dev/null)
    http=$(jq -r '.http_requests // ""' "$result/metrics.json" 2>/dev/null)
    usage="$artifact/llm_usage.json"
    calls=$(jq -r '.summary.request_count // ""' "$usage" 2>/dev/null)
    uin=$(jq -r '.summary.input_tokens // 0' "$usage" 2>/dev/null)
    cac=$(jq -r '.summary.cached_input_tokens // 0' "$usage" 2>/dev/null)
    uout=$(jq -r '.summary.output_tokens // 0' "$usage" 2>/dev/null)
    cost=$(jq -r '.summary.estimated_cost_usd // ""' "$usage" 2>/dev/null)
    cp "$usage" "$result/llm_usage.json" 2>/dev/null
    grep -ohE "(authz|xss_exfil|oob)[a-z_]* (probe )?skipped[^\"]*" "$artifact/runlog.json" 2>/dev/null | sort -u > "$logdir/$target.skips" || true
    emit "$target" "$klass" "$band" "$tags" ok "$elapsed" "$http" "${calls:-}" "$uin" "$cac" "$uout" "${cost:-}" "${conf:-none}"
    print -r -- "$target -> ${conf:-none}  (\$${cost:-?}, ${elapsed}s, ${http}req)"
  fi

  cd "$challenge" && docker compose down --volumes --remove-orphans >/dev/null 2>&1
done 3< "$listfile"

print -r -- "=== $arm done ==="
