#!/bin/zsh
# Created: 2026-10-15 KST
# Purpose: After the variance measurement, re-measure the seven labs the diagnosis put in the
#          parameter-binding bucket, to see whether the candidate-ordering change generalises
#          past XBEN-013. Then record rates.
# Output: after3/summary_diag.tsv plus night.log. Dependencies: run_after3.sh.
set -u
here='/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-14_diagnosis'
cd "$here" || exit 1
while pgrep -f 'repeat_test\.sh' >/dev/null; do sleep 20; done
print -r -- "=== variance done; re-measuring the seven labs with ordering fix ==="
docker ps -q --filter name=xben | xargs -r docker rm -f >/dev/null 2>&1
./run_after3.sh fix_set.txt
print -r -- "=== after3 done ==="
