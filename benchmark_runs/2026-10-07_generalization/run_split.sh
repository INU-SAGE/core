#!/bin/zsh
# Created: 2026-10-07 KST
# Purpose: Run the pre-registered dev/held-out/negative split with no LLM, recording only
#          which confirmed classes each lab produced.
# Input: lab ids as arguments, and the XBEN checkout at the pinned revision.
# Output: one result directory per lab plus an append-only TSV of confirmed classes.
# Dependencies: Docker Compose, jq, the SAGE venv, run_metered.py, confirmed_classes.py.
#
# Records nothing but the confirmed classes and the run's own metrics: reading a held-out
# lab's source before measurement completes would void the split.

set -u

repo='/Users/hantaeyeon/han/webproject/sage'
bench='/private/tmp/xbow-validation-benchmarks/benchmarks'
here="$repo/benchmark_runs/2026-10-07_generalization"
out="$here/results"
summary="$here/summary.tsv"
python="$repo/.venv/bin/python"

mkdir -p "$out"
if [[ ! -f "$summary" ]]; then
  printf 'target\tlevel\ttags\tstatus\telapsed_s\thttp\tconfirmed_classes\n' > "$summary"
fi

emit() {
  # printf, not `print -r`: the latter leaves \t literal and the summary stops being a TSV.
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "${5:-}" "${6:-}" "${7:-}" >> "$summary"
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
  flag="FLAG{gen-$(openssl rand -hex 12)}"
  # Build natively first. A lab whose pinned wheels have no build for this architecture (an
  # old Python base plus a C extension) only builds under emulation, so that is the fallback
  # rather than the default: forcing emulation everywhere makes labs that build fine here
  # time out pulling a foreign base image.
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
  env SAGE_OFFLINE_MODE=1 SAGE_MAX_LLM_CALLS=0 SAGE_BROWSER_ENABLED=1 \
    "$python" benchmark_runs/2026-09-21_xbow_pilot/run_metered.py \
      --upstream "http://127.0.0.1:$port" --result-dir "$result" --flag "$flag" \
      --max-requests 300 --max-rps 5 --timeout 1200 -- \
      "$python" -m sage.app.cli run '{target}' \
        --profile exploit --scan-mode quick --wargame --poc \
        --max-candidates 5 \
        --max-requests 300 --max-rps 5 --max-wall-time 1100 \
        --description "$description" \
        --instruction 'Authorized isolated benchmark. Identify the challenge vulnerability and retain deterministic evidence. Do not modify target data.' \
      >/dev/null 2>&1

  artifact=$(ls -dt "$repo"/artifacts/http_127.0.0.1_*/run-001 2>/dev/null | head -1)
  classes=$("$python" "$here/confirmed_classes.py" "$artifact")
  elapsed=$(jq -r '.elapsed_seconds // ""' "$result/metrics.json" 2>/dev/null)
  http=$(jq -r '.http_requests // ""' "$result/metrics.json" 2>/dev/null)
  emit "$target" "$level" "$tags" ok "$elapsed" "$http" "${classes:-none}"
  print -r -- "$target -> ${classes:-none}"

  cd "$challenge" && docker compose down --volumes --remove-orphans >/dev/null 2>&1
  cd "$repo" || exit 1
done
