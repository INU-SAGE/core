#!/bin/zsh
# Created: 2026-10-10 KST
# Purpose: Finish Phase 2 after the AESPA site-name collision was fixed - the remaining AESPA
#          detection labs, then the single-repeat cost pass.
# Output: chain2.log plus the summary files. Dependencies: run_phase2.sh.
set -u
here='/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-10_scope_eval'
cd "$here" || exit 1
print -r -- "=== aespa detection: remaining labs ==="
./run_phase2.sh aespa det "$here/detection_set.txt"
print -r -- "=== cost pass: 5 labs x 3 arms x 1 repeat ==="
for arm in sage_luna sage_dual aespa; do
  print -r -- "--- $arm rep1 ---"
  ./run_phase2.sh "$arm" 1 "$here/cost_set.txt"
done
print -r -- "=== all done ==="
