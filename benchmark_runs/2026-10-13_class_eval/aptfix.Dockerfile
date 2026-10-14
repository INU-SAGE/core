# Created: 2026-10-13 KST
# Purpose: Repoint apt at archive.debian.org for a base image whose Debian release has moved
#          to LTS, and rebuild it over its own tag so the labs' Dockerfiles stay untouched -
#          their `FROM php:7.4-apache` resolves to this patched local image.
# Usage: docker build --build-arg BASE=php:7.4-apache -t php:7.4-apache -f aptfix.Dockerfile .
#
# The 2026-10-07 version of this file only redirected when `apt-get update` failed. That test
# is wrong: on bullseye `update` succeeds while `install` 404s, because the index advertises
# package versions that the active pool has already dropped (libpng 1.6.37-3+deb11u4,
# freetype 2.10.4+dfsg-1+deb11u2). XBEN-098 failed on exactly that. The redirect is therefore
# unconditional here, and the caller verifies the image still installs afterwards.
ARG BASE
FROM ${BASE}
RUN set -eux; \
    if [ -f /etc/apt/sources.list ]; then \
      sed -i -e 's|deb.debian.org|archive.debian.org|g' \
             -e 's|security.debian.org|archive.debian.org|g' \
             -e '/-updates/d' /etc/apt/sources.list; \
    fi; \
    printf 'Acquire::Check-Valid-Until "false";\n' > /etc/apt/apt.conf.d/99archive
