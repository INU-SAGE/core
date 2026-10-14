#!/bin/zsh
# Created: 2026-10-13 KST
# Purpose: The class-coverage measurement, both arms, on the model both tools can run.
# Output: final.log plus summary_<arm>.tsv. Completed rows are skipped on re-run.
# Dependencies: run_class.sh.
#
# This is the third start. The first ran on gpt-6-luna and every SAGE LLM call answered 400
# while the summary recorded zero tokens instead of an error. The second kept gpt-6-luna for
# AESPA, whose scanner then failed outright on reasoning_effort while the harness still wrote
# `ok`. Both faults are fixed: SAGE knows the gpt-6 parameter shape, the harness reads AESPA's
# run status, and both arms are back on gpt-5.6-luna.
set -u
here='/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-13_class_eval'
cd "$here" || exit 1
for arm in sage_cfg aespa; do
  print -r -- "=== $arm ==="
  ./run_class.sh "$arm" "$here/class_labs.txt"
done
print -r -- "=== all done ==="
