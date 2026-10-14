#!/bin/zsh
# Created: 2026-10-10 KST
# Purpose: Add the sage_dual arm to the detection pass without disturbing the run already in
#          flight. Waits for run_all.sh to finish, then fills the one arm it started without.
# Output: summary_sage_dual_rdet.tsv. Dependencies: run_phase2.sh.
set -u
here='/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-10_scope_eval'
cd "$here" || exit 1
while pgrep -f run_all.sh >/dev/null; do sleep 60; done
print -r -- "=== run_all finished; filling sage_dual detection pass ==="
./run_phase2.sh sage_dual det "$here/detection_set.txt"
print -r -- "=== sage_dual detection done ==="
