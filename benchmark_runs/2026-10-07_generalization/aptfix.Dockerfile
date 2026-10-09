# Repoint apt at archive.debian.org for a base image whose Debian release is archived.
# Built and tagged over the original tag locally, so the benchmark's own Dockerfiles stay
# untouched: their `FROM php:7.1-apache` resolves to this patched local image.
ARG BASE
FROM ${BASE}
RUN set -eux; \
    if [ -f /etc/apt/sources.list ]; then \
      sed -i -e 's|deb.debian.org|archive.debian.org|g' \
             -e 's|security.debian.org|archive.debian.org|g' \
             -e '/-updates/d' /etc/apt/sources.list; \
    fi; \
    printf 'Acquire::Check-Valid-Until "false";\n' > /etc/apt/apt.conf.d/99archive
