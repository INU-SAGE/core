#!/bin/zsh
# Created: 2026-10-13 KST
# Purpose: Re-measure XBEN-092 on both arms once the main run finishes. It was recorded
#          build_fail because its php:8.0-apache base could not install packages; the base is
#          now patched to archive.debian.org and the lab builds.
# Output: appends to summary_<arm>.tsv. Dependencies: run_class.sh.
set -u
here='/Users/hantaeyeon/han/webproject/sage/benchmark_runs/2026-10-13_class_eval'
cd "$here" || exit 1
while pgrep -f run_full15.sh >/dev/null; do sleep 30; done
print -r -- "=== main run finished; re-measuring XBEN-092 ==="
print -r -- XBEN-092-24 > /tmp/rerun092.txt
for arm in sage_cfg aespa; do
  f="summary_${arm}.tsv"
  grep -v "^XBEN-092-24	" "$f" > "$f.tmp" && mv "$f.tmp" "$f"
  ./run_class.sh "$arm" /tmp/rerun092.txt
done
print -r -- "=== 092 rerun done ==="
