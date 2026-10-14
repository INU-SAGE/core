#!/bin/zsh
# Created: 2026-10-13 KST
# Purpose: Run the fifteen-lab class-coverage measurement on gpt-6-luna for both arms.
# Output: full15.log plus summary_<arm>.tsv. Completed rows are skipped on re-run.
# Dependencies: run_class.sh.
#
# The smoke gate already did its job: it caught that every gpt-6-luna call was answering 400
# while the summary recorded zero tokens rather than an error, so a scan with no LLM at all
# was about to be reported as an LLM run. Cost now records on both arms, so the run proceeds.
set -u
here='/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-13_class_eval'
cd "$here" || exit 1
for arm in sage_cfg aespa; do
  print -r -- "=== $arm ==="
  ./run_class.sh "$arm" "$here/class_labs.txt"
done
print -r -- "=== all done ==="
