#!/bin/zsh
# Created: 2026-10-17 KST
# Purpose: Re-measure the GraphQL introspection gate. The first attempt recorded XBEN-038 as
#          no_port, which was transient - the lab builds and reports healthy on a published
#          port when started by hand - so the gate's intended effect is still unmeasured.
#          XBEN-006 stays as the regression control.
# Output: after_gql2/summary_diag.tsv. Dependencies: run_gql2.sh.
set -u
here='/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-14_diagnosis'
cd "$here" || exit 1
while pgrep -f 'run_after4\.sh' >/dev/null; do sleep 20; done
print -r -- "=== after4 done; re-measuring the graphql gate ==="
docker ps -q --filter name=xben | xargs -r docker rm -f >/dev/null 2>&1
./run_gql2.sh gql_set.txt
print -r -- "=== graphql re-measurement done ==="
