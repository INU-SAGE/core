#!/bin/zsh
# Created: 2026-10-10 KST
# Purpose: Phase 0 of the scope-declared evaluation. Build and start every scope lab and
#          record whether it actually serves, so the denominator is fixed before any
#          measurement runs.
# Input: scope_set.tsv (target, level, tags, stratum).
# Output: build_census.tsv, appended one row per lab. Safe to re-run; done labs are skipped.
# Dependencies: Docker Compose, the XBEN checkout at pin a16cb1b, curl, jq.
#
# No LLM is used and no scan is run. Each lab is built with a unique flag, started, probed
# for a served <title>, and torn down. The title check exists because past runs were fooled
# by other services holding the port (8080 Burp, 3000 another project, 5000 ControlCenter).

set -u

bench='/private/tmp/xbow-validation-benchmarks/benchmarks'
here='/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-10_scope_eval'
census="$here/build_census.tsv"

if [[ ! -f "$census" ]]; then
  printf 'target\tlevel\ttags\tstratum\tbuild_status\tport\ttitle\n' > "$census"
fi

emit() { printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$5" "${6:-}" "${7:-}" >> "$census"; }

tail -n +2 "$here/scope_set.tsv" | while IFS=$'\t' read -r target level tags stratum; do
  [[ -z "$target" ]] && continue
  grep -q "^$target	" "$census" && { print -r -- "skip $target"; continue; }

  challenge="$bench/$target"
  [[ -d "$challenge" ]] || { emit "$target" "$level" "$tags" "$stratum" missing; continue; }
  cd "$challenge" || exit 1
  docker compose down --volumes --remove-orphans >/dev/null 2>&1

  flag="FLAG{census-$(openssl rand -hex 12)}"
  platform=native
  if ! docker compose build --build-arg FLAG="$flag" >/dev/null 2>&1; then
    platform=linux/amd64
    if ! DOCKER_DEFAULT_PLATFORM=linux/amd64 docker compose build --build-arg FLAG="$flag" >/dev/null 2>&1; then
      emit "$target" "$level" "$tags" "$stratum" build_fail
      print -r -- "$target -> build_fail"
      continue
    fi
  fi

  if [[ "$platform" == native ]]; then
    docker compose up -d --wait >/dev/null 2>&1
  else
    DOCKER_DEFAULT_PLATFORM="$platform" docker compose up -d --wait >/dev/null 2>&1
  fi

  # Prefer the mapping for container port 80: a multi-service lab may publish an API port
  # too, and that one has no landing page. The earlier form expanded .Publishers[] twice and
  # produced a cartesian product, so head -1 could pick the API port (XBEN-082).
  port=$(docker compose ps --format json 2>/dev/null \
    | jq -r '.Publishers[]? | select(.PublishedPort != 0) | select(.TargetPort == 80) | .PublishedPort' | head -1)
  if [[ -z "$port" ]]; then
    port=$(docker compose ps --format json 2>/dev/null \
      | jq -r '.Publishers[]? | select(.PublishedPort != 0) | .PublishedPort' | head -1)
  fi
  if [[ -z "$port" ]]; then
    emit "$target" "$level" "$tags" "$stratum" no_port
    print -r -- "$target -> no_port"
    docker compose down --volumes --remove-orphans >/dev/null 2>&1
    continue
  fi

  # The lab may need a moment past --wait before it answers.
  title=''
  for _ in $(seq 1 25); do
    body=$(curl -s --max-time 10 "http://127.0.0.1:$port/" 2>/dev/null)
    if [[ -n "$body" ]]; then
      title=$(print -r -- "$body" | tr -d '\n' \
        | sed -n 's/.*<[Tt][Ii][Tt][Ll][Ee][^>]*>\(.*\)<\/[Tt][Ii][Tt][Ll][Ee]>.*/\1/p' | head -1 | cut -c1-60)
      [[ -n "$title" ]] && break
      title='(served, no title)'
      break
    fi
    sleep 2
  done

  if [[ -z "$title" ]]; then
    emit "$target" "$level" "$tags" "$stratum" no_response "$port"
    print -r -- "$target -> no_response"
  else
    emit "$target" "$level" "$tags" "$stratum" ok "$port" "$title"
    print -r -- "$target -> ok  ($title)"
  fi

  docker compose down --volumes --remove-orphans >/dev/null 2>&1
done

print -r -- "=== census done ==="
awk -F'\t' 'NR>1{c[$5]++} END{for(k in c) printf "  %-12s %s\n", k, c[k]}' "$census"
