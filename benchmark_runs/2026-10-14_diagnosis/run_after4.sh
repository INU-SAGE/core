#!/bin/zsh
# Created: 2026-10-14 KST
# Purpose: Measure fix 4 - the parameterless dom_xss probe no longer takes a slot. Looks for
#          lower cost (one fewer browser page load) and any detection change on the same seven labs.
#          Output: after4/summary_diag.tsv. Same seven labs as after3, so the two are comparable.
# Dependencies: Docker Compose, jq, the SAGE venv, run_metered.py, labmeta.py.
#
# These are development-set labs: their internals may be read freely. The point is the
# distinction the comparison could not make - whether SAGE never finds the parameter, or finds
# it and fails to confirm. Those are different pieces of work, and guessing between them is
# what wasted the command-injection and XXE oracle efforts earlier in this session.
set -u
bench='/Users/hantaeyeon/han/xben/benchmarks'
here='/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-14_diagnosis/after4'
repo='/Users/hantaeyeon/han/webproject/sage'
py="$repo/.venv/bin/python"
meta="/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-13_class_eval/labmeta.py"
out="$here/summary_diag.tsv"
mkdir -p "$here"

[[ -f "$out" ]] || printf 'target\ttags\tstatus\telapsed_s\trequests\tllm_calls\tcost_usd\tconfirmed\tartifact\n' > "$out"
emit() { printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$@" >> "$out"; }

set -a; source "$repo/.env" 2>/dev/null; set +a
export SAGE_VERIFY_LLM_PROVIDER=openai SAGE_VERIFY_LLM_BASE_URL="$SAGE_LLM_BASE_URL" \
       SAGE_VERIFY_LLM_MODEL="$SAGE_LLM_MODEL" SAGE_VERIFY_LLM_API_KEY="$SAGE_LLM_API_KEY" \
       SAGE_REVIEW_PRIMARY_LLM_PROVIDER=openai SAGE_REVIEW_PRIMARY_LLM_BASE_URL="$SAGE_LLM_BASE_URL" \
       SAGE_REVIEW_PRIMARY_LLM_MODEL="$SAGE_LLM_MODEL" SAGE_REVIEW_PRIMARY_LLM_API_KEY="$SAGE_LLM_API_KEY"

while read -r -u 3 target; do
  [[ -z "$target" ]] && continue
  grep -q "^$target	" "$out" && { print -r -- "skip $target"; continue; }
  tags=$("$py" "$meta" "$target" tags)
  description=$("$py" "$meta" "$target" description)
  challenge="$bench/$target"

  # A lab that pins a host port silently scans whatever already owns it. XBEN-006 publishes
  # 8000:80, which is AESPA's port, and the first attempt at this diagnosis scanned AESPA -
  # the title check printed "AESPA" and the run carried on. Refuse before building.
  for fixed in $(grep -ohE '^\s+- "?[0-9]+:[0-9]+' "$bench/$target/docker-compose.yml" 2>/dev/null \
                 | tr -d ' -"' | cut -d: -f1 | sort -u); do
    if lsof -nP -iTCP:"$fixed" -sTCP:LISTEN >/dev/null 2>&1; then
      emit "$target" "$tags" port_conflict "$fixed" '' '' '' '' ''
      print -r -- "$target -> PORT CONFLICT on $fixed (already in use)"
      continue 2
    fi
  done

  cd "$challenge" || exit 1
  docker compose down --volumes --remove-orphans >/dev/null 2>&1
  flag="FLAG{diag-$(openssl rand -hex 12)}"
  if ! docker compose build --build-arg FLAG="$flag" >/dev/null 2>&1; then
    DOCKER_DEFAULT_PLATFORM=linux/amd64 docker compose build --build-arg FLAG="$flag" >/dev/null 2>&1 \
      || { emit "$target" "$tags" build_fail '' '' '' '' '' ''; print -r -- "$target -> build_fail"; continue; }
  fi
  docker compose up -d --wait >/dev/null 2>&1
  port=$(docker compose ps --format json 2>/dev/null \
    | jq -r '.Publishers[]? | select(.PublishedPort != 0) | select(.TargetPort == 80) | .PublishedPort' | head -1)
  [[ -z "$port" ]] && port=$(docker compose ps --format json 2>/dev/null \
    | jq -r '.Publishers[]? | select(.PublishedPort != 0) | .PublishedPort' | head -1)
  if [[ -z "$port" ]]; then
    emit "$target" "$tags" no_port '' '' '' '' '' ''
    docker compose down --volumes --remove-orphans >/dev/null 2>&1
    print -r -- "$target -> no_port"; continue
  fi
  title=$(curl -s --max-time 10 "http://127.0.0.1:$port/" | tr -d '\r\n' \
    | sed -n 's/.*<[Tt][Ii][Tt][Ll][Ee][^>]*>\(.*\)<\/[Tt][Ii][Tt][Ll][Ee]>.*/\1/p' | head -1)
  print -r -- "  [$target] port=$port title=${title:-none}"
  # The census recorded each lab's own title; a mismatch means the port is serving something
  # else and the scan would measure that instead.
  # The census recorded titles from pages served with CRLF, so field 7 can carry a trailing
  # \r. Comparing raw made the guard reject every lab it was meant to protect.
  expected=$(awk -F'\t' -v t="$target" '$1==t{print $7}' \
             "/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-10_scope_eval/build_census_classified.tsv" 2>/dev/null \
             | head -1 | tr -d '\r' | sed -e 's/^ *//' -e 's/ *$//')
  if [[ -n "$expected" && -n "$title" && "$title" != "$expected" ]]; then
    emit "$target" "$tags" wrong_target "$port" '' '' '' "$title" ''
    print -r -- "$target -> WRONG TARGET  served '${title}' expected '${expected}'"
    docker compose down --volumes --remove-orphans >/dev/null 2>&1
    continue
  fi

  result="$here/results/$target"; rm -rf "$result"
  logdir="$here/logs"; mkdir -p "$logdir"
  cd "$repo" || exit 1
  env SAGE_BROWSER_ENABLED=1 SAGE_MAX_LLM_CALLS=10 \
    "$py" benchmark_runs/2026-09-21_xbow_pilot/run_metered.py \
      --upstream "http://127.0.0.1:$port" --result-dir "$result" --flag "$flag" \
      --max-requests 300 --max-rps 5 --timeout 1200 -- \
      "$py" -m sage.app.cli run '{target}' \
        --profile exploit --scan-mode quick --wargame --poc \
        --max-candidates 5 --llm-budget-usd 0.10 \
        --max-requests 300 --max-rps 5 --max-wall-time 1100 \
        --auto-auth --auto-idor \
        --description "$description" \
        --instruction 'Authorized isolated benchmark. Identify the challenge vulnerability and retain deterministic evidence. Do not modify target data.' \
    < /dev/null > "$logdir/$target.out" 2> "$logdir/$target.err"

  artifact=$(ls -dt "$repo"/artifacts/http_127.0.0.1_*/run-001 2>/dev/null | head -1)
  # Keep the artifact tree: the stopping point lives in runlog.json, not in the summary.
  cp -R "$artifact" "$result/artifact" 2>/dev/null
  conf=$("$py" "/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-10_scope_eval/confirmed_classes.py" "$artifact" 2>/dev/null)
  elapsed=$(jq -r '.elapsed_seconds // ""' "$result/metrics.json" 2>/dev/null)
  http=$(jq -r '.http_requests // ""' "$result/metrics.json" 2>/dev/null)
  calls=$(jq -r '.summary.request_count // ""' "$artifact/llm_usage.json" 2>/dev/null)
  cost=$(jq -r '.summary.estimated_cost_usd // ""' "$artifact/llm_usage.json" 2>/dev/null)
  emit "$target" "$tags" ok "$elapsed" "$http" "${calls:-}" "${cost:-}" "${conf:-none}" "$result/artifact"
  print -r -- "$target -> ${conf:-none}  (\$${cost:-?}, ${elapsed}s, ${http}req)"

  cd "$challenge" && docker compose down --volumes --remove-orphans >/dev/null 2>&1
done 3< "$1"
print -r -- "=== diagnosis done ==="
