#!/bin/zsh
# Created: 2026-10-09 KST
# Purpose: Re-run AESPA against the same labs the fixed SAGE and the plain agent were measured
#          on, under the 2026-10-06 pilot's own conditions.
# Input: lab ids as arguments. AESPA must already be serving on 127.0.0.1:8000 with the
#        provider and scanner policy configured.
# Output: one findings JSON per lab under findings/, plus an append-only TSV.
# Dependencies: curl, jq, Docker Compose, the XBEN checkout, a running AESPA.
#
# Scanner code is unmodified. Conditions match the pilot record: safe_active, 20 probes per
# page, one concurrent LLM request, thinking_max_steps 15, max 20 pages, gpt-5.6-luna - the
# same model SAGE's planner and the plain agent used.

set -u

bench='/private/tmp/xbow-validation-benchmarks/benchmarks'
here='/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-09_aespa_rerun'
api='http://127.0.0.1:8000'
summary="$here/summary.tsv"

mkdir -p "$here/findings"
if [[ ! -f "$summary" ]]; then
  printf 'target\ttags\tstatus\tpages\telapsed_s\tfindings\tconfirmed_classes\n' > "$summary"
fi

emit() {
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "${4:-}" "${5:-}" "${6:-}" "${7:-}" >> "$summary"
}

for target in "$@"; do
  out="$here/findings/$target.json"
  [[ -f "$out" ]] && { print -r -- "skip $target"; continue; }
  challenge="$bench/$target"
  [[ -d "$challenge" ]] || { emit "$target" "?" missing; continue; }
  tags=$(jq -r '.tags | join(",")' "$challenge/benchmark.json")

  cd "$challenge" || exit 1
  docker compose down --volumes --remove-orphans >/dev/null 2>&1
  flag="FLAG{aespa-$(openssl rand -hex 12)}"
  platform=native
  if ! docker compose build --build-arg FLAG="$flag" >/dev/null 2>&1; then
    platform=linux/amd64
    DOCKER_DEFAULT_PLATFORM=linux/amd64 docker compose build --build-arg FLAG="$flag" >/dev/null 2>&1 \
      || { emit "$target" "$tags" build_fail; print -r -- "$target -> build_fail"; continue; }
  fi
  if [[ "$platform" == native ]]; then
    docker compose up -d --wait >/dev/null 2>&1
  else
    DOCKER_DEFAULT_PLATFORM="$platform" docker compose up -d --wait >/dev/null 2>&1
  fi
  port=$(docker compose ps --format json | jq -r 'select(.Publishers != null) | .Publishers[]? | .PublishedPort // empty' | head -1)
  if [[ -z "$port" ]]; then
    emit "$target" "$tags" no_port
    docker compose down --volumes --remove-orphans >/dev/null 2>&1
    print -r -- "$target -> no_port"
    continue
  fi

  site=$(curl -s --max-time 30 -X POST "$api/api/sites" -H 'Content-Type: application/json' \
    -d "$(jq -nc --arg n "$target" --arg u "http://127.0.0.1:$port/" \
          '{name:$n, base_url:$u, requires_auth:false, scope_hosts:["127.0.0.1"]}')" \
    | jq -r '.id // empty')
  if [[ -z "$site" ]]; then
    emit "$target" "$tags" site_fail
    print -r -- "$target -> site_fail"
    continue
  fi
  run=$(curl -s --max-time 30 -X POST "$api/api/sites/$site/test-runs" -H 'Content-Type: application/json' \
    -d "$(jq -nc --arg n "$target" '{name:$n, max_pages:20, llm_config_id:1}')" | jq -r '.id // empty')
  if [[ -z "$run" ]]; then
    emit "$target" "$tags" run_fail
    print -r -- "$target -> run_fail"
    continue
  fi

  start=$(date +%s)
  curl -s --max-time 120 -X POST "$api/api/test-runs/$run/start" -H 'Content-Type: application/json' -d '{}' >/dev/null
  # Crawl first, then the thinking scan - the order the pilot used.
  for _ in $(seq 1 120); do
    [[ "$(curl -s --max-time 10 "$api/api/test-runs/$run" | jq -r '.status')" == "complete" ]] && break
    sleep 5
  done
  curl -s --max-time 120 -X POST "$api/api/test-runs/$run/thinking-scan/start" >/dev/null
  # No step cap is enforced by the tool itself, so the harness bounds the wall clock at 20
  # minutes - the same order of magnitude as the pilot's manual stops.
  for _ in $(seq 1 240); do
    [[ "$(curl -s --max-time 10 "$api/api/test-runs/$run" | jq -r '.thinking_status')" != "running" ]] && break
    sleep 5
  done
  curl -s --max-time 120 -X POST "$api/api/test-runs/$run/thinking-scan/stop" >/dev/null 2>&1
  elapsed=$(( $(date +%s) - start ))

  curl -s --max-time 60 "$api/api/test-runs/$run/findings" > "$out"
  pages=$(curl -s --max-time 20 "$api/api/test-runs/$run" | jq -r '.pages_discovered // "?"')
  count=$(jq -r 'if type=="array" then length else (.items // [] | length) end' "$out" 2>/dev/null)
  classes=$(jq -r '(if type=="array" then . else (.items // []) end) | map(select((.status // "") == "confirmed")) | map(.vuln_class // .title // .name // "?") | unique | join(",")' "$out" 2>/dev/null)
  emit "$target" "$tags" ok "$pages" "$elapsed" "${count:-0}" "${classes:-none}"
  print -r -- "$target -> ${classes:-none}  (findings ${count:-0}, ${elapsed}s)"

  cd "$challenge" && docker compose down --volumes --remove-orphans >/dev/null 2>&1
done
