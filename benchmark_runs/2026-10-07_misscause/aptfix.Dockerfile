# Make apt work again on a base image whose Debian suite has moved to archive.debian.org.
#
# Only rewrites sources that are actually broken. An unconditional redirect is wrong and was
# tried first: python:3.8-slim is bookworm-based with working repositories, and pointing it at
# archive.debian.org - which holds only end-of-life suites - turned a working image into a 404.
# So the original sources are tried first and kept when they work.
#
# Built and tagged over the original tag locally, leaving the benchmark's own Dockerfiles
# untouched: their `FROM php:7.1-apache` resolves to this patched local image.
ARG BASE
FROM ${BASE}
RUN set -eux; \
    printf 'Acquire::Check-Valid-Until "false";\n' > /etc/apt/apt.conf.d/99archive; \
    if apt-get update >/dev/null 2>&1; then \
      echo "apt sources already work; left unchanged"; \
    else \
      if [ -f /etc/apt/sources.list ]; then \
        sed -i -e 's|deb.debian.org|archive.debian.org|g' \
               -e 's|security.debian.org|archive.debian.org|g' \
               -e '/-updates/d' /etc/apt/sources.list; \
      fi; \
      for f in /etc/apt/sources.list.d/*.sources; do \
        [ -e "$f" ] || continue; \
        sed -i -e 's|deb.debian.org|archive.debian.org|g' \
               -e 's|security.debian.org|archive.debian.org|g' "$f"; \
      done; \
      apt-get update >/dev/null 2>&1 || echo "apt still failing after rewrite"; \
    fi; \
    rm -rf /var/lib/apt/lists/*
