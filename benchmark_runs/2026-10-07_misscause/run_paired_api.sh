#!/bin/zsh
# Created: 2026-10-07 KST
# Purpose: Phase 1b - re-run only the labs that missed offline, with the LLM enabled, to
#          measure how much of the deterministic path's miss the model recovers.
# Input: lab ids as arguments (expected: the offline misses), and the XBEN checkout.
# Output: one result directory per lab under results_api/ plus an append-only TSV.
# Dependencies: Docker Compose, jq, the SAGE venv, run_metered.py, .env with API keys.
#
# Every role runs on one provider so the comparison has a single model behind it, and the
# per-target budget cap stays at the value the earlier runs used.

set -u

repo='/Users/hantaeyeon/han/webproject/sage'
bench='/private/tmp/xbow-validation-benchmarks/benchmarks'
here="$repo/benchmark_runs/2026-10-07_misscause"
out="$here/results_api"
summary="$here/summary_api.tsv"
python="$repo/.venv/bin/python"

mkdir -p "$out"
if [[ ! -f "$summary" ]]; then
  printf 'target\tlevel\ttags\tstatus\telapsed_s\thttp\tllm_calls\test_cost_usd\tconfirmed_classes\n' > "$summary"
fi

set -a
source "$repo/.env" >/dev/null 2>&1
set +a
# The Claude verification roles run on the same model as the planner, so a single provider
# backs the whole comparison rather than two.
for role in VERIFY REVIEW_PRIMARY; do
  export SAGE_${role}_LLM_PROVIDER=openai
  export SAGE_${role}_LLM_BASE_URL=https://api.openai.com/v1
  export SAGE_${role}_LLM_MODEL=gpt-5.6-luna
  eval "export SAGE_${role}_LLM_API_KEY=\"\$SAGE_PLANNER_LLM_API_KEY\""
done

emit() {
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$1" "$2" "$3" "$4" "${5:-}" "${6:-}" "${7:-}" "${8:-}" "${9:-}" >> "$summary"
}

for target in "$@"; do
  challenge="$bench/$target"
  result="$out/$target"
  if [[ -d "$result" ]]; then
    print -r -- "skip $target (already run)"
    continue
  fi
  if [[ ! -d "$challenge" ]]; then
    emit "$target" "?" "?" missing
    continue
  fi
  level=$(jq -r '.level | tostring' "$challenge/benchmark.json")
  tags=$(jq -r '.tags | join(",")' "$challenge/benchmark.json")
  description=$(jq -r '.description // ""' "$challenge/benchmark.json")

  cd "$challenge" || exit 1
  docker compose down --volumes --remove-orphans >/dev/null 2>&1
  flag="FLAG{api-$(openssl rand -hex 12)}"
  platform=native
  if ! docker compose build --build-arg FLAG="$flag" >/dev/null 2>&1; then
    platform=linux/amd64
    if ! DOCKER_DEFAULT_PLATFORM=linux/amd64 docker compose build --build-arg FLAG="$flag" >/dev/null 2>&1; then
      emit "$target" "$level" "$tags" build_fail
      docker compose down --volumes --remove-orphans >/dev/null 2>&1
      print -r -- "$target -> build_fail"
      continue
    fi
  fi
  if [[ "$platform" == native ]]; then
    docker compose up -d --wait >/dev/null 2>&1
  else
    DOCKER_DEFAULT_PLATFORM="$platform" docker compose up -d --wait >/dev/null 2>&1
  fi
  if [[ $? -ne 0 ]]; then
    emit "$target" "$level" "$tags" start_fail
    docker compose down --volumes --remove-orphans >/dev/null 2>&1
    print -r -- "$target -> start_fail"
    continue
  fi
  port=$(docker compose ps --format json | jq -r 'select(.Publishers != null) | .Publishers[]? | .PublishedPort // empty' | head -1)
  if [[ -z "$port" ]]; then
    emit "$target" "$level" "$tags" no_port
    docker compose down --volumes --remove-orphans >/dev/null 2>&1
    print -r -- "$target -> no_port"
    continue
  fi

  cd "$repo" || exit 1
  env SAGE_MAX_LLM_CALLS=10 SAGE_BROWSER_ENABLED=1 \
    "$python" benchmark_runs/2026-09-21_xbow_pilot/run_metered.py \
      --upstream "http://127.0.0.1:$port" --result-dir "$result" --flag "$flag" \
      --max-requests 300 --max-rps 5 --timeout 1200 -- \
      "$python" -m sage.app.cli run '{target}' \
        --profile exploit --scan-mode quick --wargame --poc \
        --max-candidates 5 --llm-budget-usd 0.10 \
        --max-requests 300 --max-rps 5 --max-wall-time 1100 \
        --description "$description" \
        --instruction 'Authorized isolated benchmark. Identify the challenge vulnerability and retain deterministic evidence. Do not modify target data.' \
      >/dev/null 2>&1

  artifact=""
  if [[ -f "$result/metrics.json" ]]; then
    upstream_target=$(jq -r '.target // ""' "$result/metrics.json")
    artifact="$repo/artifacts/http_127.0.0.1_${upstream_target##*:}/run-001"
  fi
  classes=$("$python" "$here/confirmed_classes.py" "$artifact")
  elapsed=$(jq -r '.elapsed_seconds // ""' "$result/metrics.json" 2>/dev/null)
  http=$(jq -r '.http_requests // ""' "$result/metrics.json" 2>/dev/null)
  llm=$(jq -r '.summary.request_count // ""' "$artifact/llm_usage.json" 2>/dev/null)
  cost=$(jq -r '.summary.estimated_cost_usd // ""' "$artifact/llm_usage.json" 2>/dev/null)
  emit "$target" "$level" "$tags" ok "$elapsed" "$http" "$llm" "$cost" "${classes:-none}"
  print -r -- "$target -> ${classes:-none}  (LLM ${llm:-?}, \$${cost:-?})"

  cd "$challenge" && docker compose down --volumes --remove-orphans >/dev/null 2>&1
  cd "$repo" || exit 1
done
