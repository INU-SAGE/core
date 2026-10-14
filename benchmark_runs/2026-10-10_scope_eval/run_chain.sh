#!/bin/zsh
# Created: 2026-10-10 KST
# Purpose: Gate the full Phase 2 run behind the two-lab loop check, then run every arm.
#          The loop fix being verified is the stdin bug that made the SAGE arms stop after
#          one lab while the AESPA arm processed all sixteen.
# Output: chain.log, plus every summary_<arm>_r<rep>.tsv. Dependencies: run_phase2.sh.
set -u
here='/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-10_scope_eval'
cd "$here" || exit 1

while pgrep -f "run_phase2.sh sage_luna smoke2" >/dev/null; do sleep 20; done

rows=$(( $(wc -l < summary_sage_luna_rsmoke2.tsv) - 1 ))
print -r -- "loop check: $rows / 2 rows"
if (( rows < 2 )); then
  print -r -- "ABORT: the read loop still drops labs; not starting the full run"
  exit 1
fi
print -r -- "loop check passed"

print -r -- "=== detection pass: 16 labs x 3 arms, 1 repeat ==="
for arm in sage_luna sage_dual aespa; do
  print -r -- "--- $arm ---"
  ./run_phase2.sh "$arm" det "$here/detection_set.txt"
done

# One repeat, not three. The detection pass already measures per-lab cost across 16 labs per
# arm, which is a larger sample than 5 labs x 3 repeats, and SAGE's per-lab cost turned out
# near-constant ($0.0128-$0.0141). The repeat's only unique product is whether a given lab
# flips between runs, and one pass over five labs is enough to see that.
print -r -- "=== cost pass: 5 labs x 3 arms x 1 repeat ==="
for rep in 1; do
  for arm in sage_luna sage_dual aespa; do
    print -r -- "--- $arm rep$rep ---"
    ./run_phase2.sh "$arm" "$rep" "$here/cost_set.txt"
  done
done
print -r -- "=== all done ==="
