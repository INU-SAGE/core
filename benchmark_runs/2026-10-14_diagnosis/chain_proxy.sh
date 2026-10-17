#!/bin/zsh
# Created: 2026-10-17 KST
# Purpose: Run the clean-set proxy diagnosis after the in-flight after19 measurement, so the two
#          campaigns do not contend for Docker ports.
# Output: proxy1/summary_diag.tsv. Dependencies: run_proxy.sh.
set -u
here='/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-14_diagnosis'
cd "$here" || exit 1
while pgrep -f 'run_after19\.sh' >/dev/null; do sleep 20; done
print -r -- "=== after19 done; diagnosing the clean set's untouched classes ==="
docker ps -q --filter name=xben | xargs -r docker rm -f >/dev/null 2>&1
./run_proxy.sh clean_proxy_set.txt
print -r -- "=== proxy diagnosis done ==="
