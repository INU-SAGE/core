# Repoint apt at archive.debian.org for a base image whose Debian suite is archived.
# Built and tagged over the original tag locally, so the benchmark's own Dockerfiles stay
# untouched: their `FROM debian:bullseye-slim` resolves to this patched local image.
#
# Handles both layouts: the classic /etc/apt/sources.list and the deb822
# /etc/apt/sources.list.d/*.sources that newer Debian images ship.
ARG BASE
FROM ${BASE}
RUN set -eux; \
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
    printf 'Acquire::Check-Valid-Until "false";\n' > /etc/apt/apt.conf.d/99archive
