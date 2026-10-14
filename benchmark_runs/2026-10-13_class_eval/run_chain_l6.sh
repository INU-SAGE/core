#!/bin/zsh
# Created: 2026-10-13 KST
# Purpose: Gate the full class-coverage run behind a two-lab Luna 6 check, then measure both
#          arms over all fifteen labs.
# Output: chain_l6.log plus summary_<arm>.tsv. Safe to re-run; done rows skip.
# Dependencies: run_class.sh.
#
# The gate exists because the model and the cost accounting both changed: gpt-6-luna is new to
# the rate card and new to AESPA's provider allowlist. A run whose cost column comes back empty
# is worse than no run, so the smoke must show a priced row on both sides first.
set -u
here='/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-13_class_eval'
cd "$here" || exit 1

while pgrep -f "run_class.sh (sage_cfg|aespa) /tmp/l6_smoke.txt" >/dev/null; do sleep 20; done

for arm in sage_cfg aespa; do
  f="summary_${arm}.tsv"
  rows=$(( $(wc -l < "$f" 2>/dev/null || echo 1) - 1 ))
  priced=$(awk -F'\t' 'NR>1 && $12 != "" && $12 != "0" {n++} END{print n+0}' "$f" 2>/dev/null)
  print -r -- "gate $arm: rows=$rows priced=$priced"
  if (( rows < 2 || priced < 2 )); then
    print -r -- "ABORT: $arm did not produce two priced rows; not starting the full run"
    exit 1
  fi
done
print -r -- "gate passed"

print -r -- "=== full run: 15 labs x 2 arms ==="
for arm in sage_cfg aespa; do
  print -r -- "--- $arm ---"
  ./run_class.sh "$arm" "$here/class_labs.txt"
done
print -r -- "=== all done ==="
