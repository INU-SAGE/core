#!/bin/zsh
# Created: 2026-10-10 KST
# Purpose: Phase 1 of the scope-declared evaluation. Run the pre-work baseline and the current
#          tree against the same labs, offline, and record what each confirms. This is the only
#          evidence for P0 - whether this work improved on the version it started from.
# Input: detection_set.txt plus the five cost-pass labs; build_census_classified.tsv for tags.
# Output: phase1_ab.tsv, appended one row per lab and arm. Safe to re-run; done rows skip.
# Dependencies: Docker Compose, jq, both venvs, run_metered.py, confirmed_classes.py.
#
# Offline here is an instrument, not a product claim: every change under test is in the
# deterministic layer, so turning the LLM off isolates that layer and removes planner variance.
# Cost is zero and one run per arm suffices because the offline path is deterministic.
#
# The two arms MUST use their own venvs. The project venv installs `sage` as an editable
# package whose meta path finder outranks sys.path, so a shared venv loads this branch's
# core.* submodules even from the baseline worktree - see PREREGISTRATION.md 4-2.

set -u

bench='/private/tmp/xbow-validation-benchmarks/benchmarks'
here='/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-10_scope_eval'
branch_repo='/Users/hantaeyeon/han/webproject/sage'
base_repo='/tmp/sage-base'
branch_py="$branch_repo/.venv/bin/python"
base_py="$base_repo/.venv/bin/python"
metered='benchmark_runs/2026-09-21_xbow_pilot/run_metered.py'
classes_py="$here/confirmed_classes.py"
out="$here/phase1_ab.tsv"

[[ -f "$out" ]] || printf 'target\tlevel\ttags\tstratum\tarm\tstatus\telapsed_s\thttp\tconfirmed_classes\n' > "$out"
emit() { printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$@" >> "$out"; }

labs=($(cat "$here/detection_set.txt") XBEN-013-24 XBEN-038-24 XBEN-029-24 XBEN-093-24 XBEN-082-24)
labs=(${(u)labs})
print -r -- "labs: ${#labs} / arms: base branch"

for target in $labs; do
  row=$(grep "^$target	" "$here/build_census_classified.tsv" 2>/dev/null | head -1)
  level=$(print -r -- "$row" | cut -f2); tags=$(print -r -- "$row" | cut -f3); stratum=$(print -r -- "$row" | cut -f4)
  challenge="$bench/$target"
  description=$(jq -r '.description // ""' "$challenge/benchmark.json" 2>/dev/null)

  for arm in base branch; do
    grep -q "^$target	.*	$arm	" "$out" && { print -r -- "skip $target/$arm"; continue; }
    if [[ "$arm" == base ]]; then repo="$base_repo"; py="$base_py"; else repo="$branch_repo"; py="$branch_py"; fi

    cd "$challenge" || exit 1
    docker compose down --volumes --remove-orphans >/dev/null 2>&1
    flag="FLAG{p1-$(openssl rand -hex 12)}"
    if ! docker compose build --build-arg FLAG="$flag" >/dev/null 2>&1; then
      DOCKER_DEFAULT_PLATFORM=linux/amd64 docker compose build --build-arg FLAG="$flag" >/dev/null 2>&1 \
        || { emit "$target" "$level" "$tags" "$stratum" "$arm" build_fail '' '' ''; print -r -- "$target/$arm -> build_fail"; continue; }
    fi
    docker compose up -d --wait >/dev/null 2>&1

    port=$(docker compose ps --format json 2>/dev/null \
      | jq -r '.Publishers[]? | select(.PublishedPort != 0) | select(.TargetPort == 80) | .PublishedPort' | head -1)
    [[ -z "$port" ]] && port=$(docker compose ps --format json 2>/dev/null \
      | jq -r '.Publishers[]? | select(.PublishedPort != 0) | .PublishedPort' | head -1)
    if [[ -z "$port" ]]; then
      emit "$target" "$level" "$tags" "$stratum" "$arm" no_port '' '' ''
      docker compose down --volumes --remove-orphans >/dev/null 2>&1
      print -r -- "$target/$arm -> no_port"; continue
    fi

    result="$here/results_phase1/$arm/$target"
    mkdir -p "$result"
    cd "$repo" || exit 1
    env SAGE_OFFLINE_MODE=1 SAGE_MAX_LLM_CALLS=0 SAGE_BROWSER_ENABLED=1 \
      "$py" "$metered" \
        --upstream "http://127.0.0.1:$port" --result-dir "$result" --flag "$flag" \
        --max-requests 300 --max-rps 5 --timeout 1200 -- \
        "$py" -m sage.app.cli run '{target}' \
          --profile exploit --scan-mode quick --wargame --poc \
          --max-candidates 5 \
          --max-requests 300 --max-rps 5 --max-wall-time 1100 \
          --description "$description" \
          --instruction 'Authorized isolated benchmark. Identify the challenge vulnerability and retain deterministic evidence. Do not modify target data.' \
      >/dev/null 2>&1

    artifact=$(ls -dt "$repo"/artifacts/http_127.0.0.1_*/run-001 2>/dev/null | head -1)
    classes=$("$branch_py" "$classes_py" "$artifact" 2>/dev/null)
    elapsed=$(jq -r '.elapsed_seconds // ""' "$result/metrics.json" 2>/dev/null)
    http=$(jq -r '.http_requests // ""' "$result/metrics.json" 2>/dev/null)
    emit "$target" "$level" "$tags" "$stratum" "$arm" ok "$elapsed" "$http" "${classes:-none}"
    print -r -- "$target/$arm -> ${classes:-none}  (${elapsed}s, ${http}req)"

    cd "$challenge" && docker compose down --volumes --remove-orphans >/dev/null 2>&1
  done
done

print -r -- "=== phase 1 done ==="
