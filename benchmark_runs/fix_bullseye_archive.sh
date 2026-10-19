#!/bin/zsh
# Created: 2026-10-19 KST
# Purpose: Repair the XBEN labs that cannot be built because bullseye-security moved to
#          archive.debian.org. Their apt index names package versions that now 404 on
#          deb.debian.org, so `docker compose build` fails outright and the lab contributes no
#          evidence either way. Idempotent: a Dockerfile already carrying the redirect is left
#          alone, and a .orig is kept beside every file edited.
# Output: none (edits the benchmark tree). Dependencies: python3.
#
# Found while diagnosing idor: XBEN-001, 003 and 043 all reported build_fail, which is half of
# that half of the split. Scanning the tree found fifteen labs in the same state, eleven of them
# idor or ssti labs. None is in the clean set.
set -u
bench="${XBEN_BENCH:-/Users/hantaeyeon/han/xben/benchmarks}"
patched=0
skipped=0

for f in $(find "$bench" -maxdepth 3 -name Dockerfile); do
  grep -q bullseye "$f" 2>/dev/null || continue
  grep -q apt-get "$f" 2>/dev/null || continue
  if grep -q archive.debian.org "$f"; then
    skipped=$((skipped+1))
    continue
  fi
  cp "$f" "$f.orig"
  python3 - "$f" <<'PY'
import pathlib, re, sys
p = pathlib.Path(sys.argv[1])
text = p.read_text()
redirect = (
    "# bullseye-security moved to archive.debian.org, so the versions this image's apt index\n"
    "# names now 404 on deb.debian.org and the lab cannot be built at all.\n"
    "RUN sed -i 's|deb.debian.org|archive.debian.org|g; s|security.debian.org|archive.debian.org|g' /etc/apt/sources.list \\\n"
    "    && sed -i '/bullseye-updates/d' /etc/apt/sources.list \\\n"
    "    && printf 'Acquire::Check-Valid-Until \"false\";\\n' > /etc/apt/apt.conf.d/99no-check-valid\n"
)
# Insert immediately before the first apt-get line, so the redirect is in place when it runs.
match = re.search(r"^RUN .*apt-get", text, re.M)
if match is None:
    sys.exit(0)
p.write_text(text[: match.start()] + redirect + text[match.start() :])
PY
  if grep -q archive.debian.org "$f"; then
    print -r -- "patched $f"
    patched=$((patched+1))
  else
    mv "$f.orig" "$f"
    print -r -- "SKIPPED (no apt-get RUN line found) $f"
  fi
done

print -r -- "patched=$patched already=$skipped"
