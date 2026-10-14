#!/bin/zsh
# Created: 2026-10-10 KST
# Purpose: Drive the whole of Phase 2 unattended - the detection pass across both comparable
#          arms, then the cost pass across three arms and three repeats.
# Output: summary_<arm>_r<rep>.tsv per run, plus all.log. Safe to re-run; done rows skip.
# Dependencies: run_phase2.sh and everything it needs.
#
# Detection needs breadth and one repeat; cost and variance need depth and three. Running
# every arm three times over every lab would cost 13 hours for numbers this does not need.

set -u
here='/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-10_scope_eval'
cd "$here" || exit 1

# sage_dual is in the detection pass because it is the shipped default: without it there is
# no detection figure for the configuration that actually ships. It also decides prediction 8
# - whether the independent Claude review buys any detection over Luna alone - and five labs
# are too few to answer that.
print -r -- "=== detection pass: 16 labs, sage_luna + sage_dual + aespa, 1 repeat ==="
for arm in sage_luna sage_dual aespa; do
  print -r -- "--- $arm ---"
  ./run_phase2.sh "$arm" det "$here/detection_set.txt"
done

print -r -- "=== cost pass: 5 labs, 3 arms, 3 repeats ==="
for rep in 1 2 3; do
  for arm in sage_luna sage_dual aespa; do
    print -r -- "--- $arm rep$rep ---"
    ./run_phase2.sh "$arm" "$rep" "$here/cost_set.txt"
  done
done

print -r -- "=== all done ==="
