#!/bin/zsh
# Created: 2026-10-13 KST
# Purpose: Drive the class-coverage measurement - fifteen labs across eight vulnerability
#          classes, two arms, one repeat.
# Output: all_class.log plus summary_<arm>.tsv. Safe to re-run; done rows skip.
# Dependencies: run_class.sh and everything it needs.
set -u
here='/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-13_class_eval'
cd "$here" || exit 1
for arm in sage_cfg aespa; do
  print -r -- "=== $arm ==="
  ./run_class.sh "$arm" "$here/class_labs.txt"
done
print -r -- "=== all done ==="
