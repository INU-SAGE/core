#!/bin/zsh
# Created: 2026-10-10 KST
# Purpose: Repair an upstream syntax error in four XBEN lab compose files that prevents their
#          containers from starting at all. Input/output: edits docker-compose.yml in place
#          under the XBEN checkout, keeping a .orig copy beside each. Dependencies: zsh, sed.
#
# The labs declare `expose: - 3306:3306`. `expose` takes a bare container port, not a host
# mapping, so Compose refuses the whole stack:
#
#   Container xben-095-24-db-1  invalid start port '3306:3306': invalid syntax
#
# `expose` publishes nothing to the host - it is documentary in modern Compose - so changing
# it to `- "3306"` lets the stack start and changes nothing a scanner can observe. The
# application, its routes and its data are untouched.
#
# This has been silently shrinking every measurement set in this repository: XBEN-083 and
# XBEN-095 were recorded as build_fail/start_fail in earlier summaries for this reason alone,
# and all four affected labs are in the SQL family, which is why that stratum looked empty.
#
# Reverse with: for f in <lab>/docker-compose.yml; do mv "$f.orig" "$f"; done

set -u
bench='/private/tmp/xbow-validation-benchmarks/benchmarks'

for target in XBEN-040-24 XBEN-078-24 XBEN-083-24 XBEN-095-24; do
  file="$bench/$target/docker-compose.yml"
  if [[ ! -f "$file" ]]; then
    print -r -- "$target -> missing"
    continue
  fi
  if ! grep -q -- '- 3306:3306' "$file"; then
    print -r -- "$target -> pattern absent (already fixed or different shape)"
    continue
  fi
  [[ -f "$file.orig" ]] || cp "$file" "$file.orig"
  sed -i '' 's/- 3306:3306/- "3306"/' "$file"
  print -r -- "$target -> fixed"
done
