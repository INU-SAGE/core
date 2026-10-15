#!/bin/zsh
# Created: 2026-10-15 KST
# Purpose: Measure the GraphQL introspection gate change on XBEN-038 (the lab it was derived
#          from) and XBEN-006 (same app template, already confirms, so a regression would show).
# Output: after_gql/summary_diag.tsv. Dependencies: run_gql.sh.
set -u
here='/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-14_diagnosis'
cd "$here" || exit 1
while pgrep -f 'run_after3\.sh' >/dev/null || pgrep -f 'repeat_test\.sh' >/dev/null; do sleep 20; done
print -r -- "=== earlier runs done; measuring the graphql gate ==="
docker ps -q --filter name=xben | xargs -r docker rm -f >/dev/null 2>&1
./run_gql.sh gql_set.txt
print -r -- "=== graphql measurement done ==="
