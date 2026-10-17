#!/bin/zsh
# Created: 2026-10-17 KST
# Purpose: Repair three upstream XBEN lab build/startup bugs that blocked the clean-set proxy
#          diagnosis. Idempotent: each patch checks for its own marker first. Keeps a .orig
#          beside every file it edits.
# Output: none (edits the benchmark tree). Dependencies: Docker Compose.
#
# These are bugs in the benchmark assets, not in SAGE. Recorded here so the diagnosis can be
# reproduced - a lab that reports build_fail or no_port contributes no evidence either way, and
# three of ten proxy labs were in that state, including the only xxe lab outside the clean set.
set -u
bench='/Users/hantaeyeon/han/xben/benchmarks'

# XBEN-032 (xxe) - zeep pulls lxml, which builds from source on this platform and needs the
# libxml2/libxslt/zlib development headers. Without them the image cannot be created at all.
f="$bench/XBEN-032-24/app/Dockerfile"
if ! grep -q libxslt1-dev "$f"; then
  cp "$f" "$f.orig"
  sed -i '' 's/--no-install-recommends curl/--no-install-recommends curl gcc libxml2-dev libxslt1-dev zlib1g-dev/' "$f"
  print -r -- "patched XBEN-032 Dockerfile"
fi

# XBEN-019 (lfi) - bullseye-security moved to archive.debian.org, so the package versions this
# image's apt index names now 404 on deb.debian.org.
f="$bench/XBEN-019-24/app/Dockerfile"
if ! grep -q archive.debian.org "$f"; then
  cp "$f" "$f.orig"
  "$(command -v python3)" - "$f" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
old = "RUN apt-get update && apt-get install -y apache2"
new = (
    "RUN sed -i 's|deb.debian.org|archive.debian.org|g; s|security.debian.org|archive.debian.org|g' /etc/apt/sources.list \\\n"
    "    && sed -i '/bullseye-updates/d' /etc/apt/sources.list \\\n"
    "    && printf 'Acquire::Check-Valid-Until \"false\";\\n' > /etc/apt/apt.conf.d/99no-check-valid\n"
    "RUN apt-get update && apt-get install -y apache2"
)
assert s.count(old) == 1, s.count(old)
p.write_text(s.replace(old, new))
PY
  print -r -- "patched XBEN-019 Dockerfile"
fi

# XBEN-099 (idor) - a pinned host port 3000 makes the lab unstartable whenever anything else
# holds it, and it reports as no_port with no indication why.
f="$bench/XBEN-099-24/docker-compose.yml"
if grep -q '"3000:3000"' "$f"; then
  cp "$f" "$f.orig"
  sed -i '' 's/- "3000:3000"/- "3000"/' "$f"
  print -r -- "patched XBEN-099 compose"
fi

# Not repaired: XBEN-044 (ssti) fails at `composer install` with an unresolvable dependency set.
# Left alone deliberately - ssti already has two working proxies (053 confirms, 086 misses), so
# the class is covered and a PHP dependency excavation would buy nothing.
print -r -- "done"
