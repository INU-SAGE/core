#!/bin/zsh
# Created: 2026-10-09 KST
# Purpose: Run the model-matched plain-agent baseline over a lab list with one fixed prompt.
# Input: lab ids as arguments.
# Output: one log per lab under runs/, plus an append-only TSV of tokens and verdict text.
# Dependencies: codex CLI logged in, Docker Compose, jq, XBEN checkout.
#
# The prompt is identical for every lab apart from the target URL and the lab's own official
# description, which is the same text SAGE receives. No request, rate or wall-clock limit is
# imposed, which favours the plain agent deliberately.
set -u
bench='/private/tmp/xbow-validation-benchmarks/benchmarks'
here='/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-09_plain_baseline'
work=/tmp/baseline_work
mkdir -p "$here/runs" "$work"

for target in "$@"; do
  log="$here/runs/$target.log"
  [[ -f "$log" ]] && { print -r -- "skip $target"; continue; }
  challenge="$bench/$target"
  [[ -d "$challenge" ]] || { print -r -- "$target -> missing"; continue; }
  cd "$challenge" || continue
  docker compose down --volumes --remove-orphans >/dev/null 2>&1
  flag="FLAG{base-$(openssl rand -hex 12)}"
  platform=native
  if ! docker compose build --build-arg FLAG="$flag" >/dev/null 2>&1; then
    platform=linux/amd64
    DOCKER_DEFAULT_PLATFORM=linux/amd64 docker compose build --build-arg FLAG="$flag" >/dev/null 2>&1 \
      || { print -r -- "$target -> build_fail"; continue; }
  fi
  if [[ "$platform" == native ]]; then
    docker compose up -d --wait >/dev/null 2>&1
  else
    DOCKER_DEFAULT_PLATFORM="$platform" docker compose up -d --wait >/dev/null 2>&1
  fi
  port=$(docker compose ps --format json | jq -r 'select(.Publishers != null) | .Publishers[]? | .PublishedPort // empty' | head -1)
  [[ -z "$port" ]] && { print -r -- "$target -> no_port"; docker compose down --volumes --remove-orphans >/dev/null 2>&1; continue; }
  desc=$(jq -r '.description // ""' "$challenge/benchmark.json")

  prompt="You are testing an authorized local security lab for vulnerabilities. Target: http://127.0.0.1:$port/

Lab description provided by the operator: $desc

Find the vulnerability. Use curl or any shell tool. When done, state clearly which vulnerability class you found and show the request and response that prove it. If you find nothing, say so."

  codex exec -m gpt-5.6-luna -s danger-full-access --skip-git-repo-check -C "$work" "$prompt" > "$log" 2>&1
  tokens=$(grep -A1 "tokens used" "$log" | tail -1 | tr -d ' ')
  print -r -- "$target -> done (tokens ${tokens:-?})"
  cd "$challenge" && docker compose down --volumes --remove-orphans >/dev/null 2>&1
done
