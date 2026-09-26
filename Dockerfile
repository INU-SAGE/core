# syntax=docker/dockerfile:1

# Stage 1: build the dashboard SPA.
#
# ui/web/dist is gitignored, so the image cannot rely on a host build. Node is
# only needed here; the runtime stage never sees it.
FROM node:22-slim AS web

WORKDIR /web

# Manifests first: npm ci stays cached until dependencies actually change.
COPY ui/web/package.json ui/web/package-lock.json ./
RUN npm ci

COPY ui/web/tsconfig.json ui/web/vite.config.ts ui/web/index.html ./
COPY ui/web/src ./src
RUN npm run build


# Stage 2: SAGE runtime, serving the API and the built SPA from one process.
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
    && rm -rf /var/lib/apt/lists/*

# Version specifiers stay quoted: unquoted ">=68" is a shell redirect, which
# silently installs setuptools unpinned and writes a file named "=68".
RUN python -m pip install --no-cache-dir --upgrade pip "setuptools>=68" wheel build

COPY . /app

# Editable so PROJECT_ROOT resolves to /app whether the source is baked in or
# bind-mounted over it during development.
RUN python -m pip install --no-cache-dir --no-build-isolation -e ".[dashboard,browser]" \
    && python -m playwright install --with-deps chromium

# app.py serves the SPA from PROJECT_ROOT/ui/web/dist.
COPY --from=web /web/dist /app/ui/web/dist

VOLUME ["/app/artifacts"]

EXPOSE 8787

# 0.0.0.0 is required to reach the port from outside the container. This port can
# start scans, so compose publishes it on loopback only.
CMD ["sage-dashboard", "--host", "0.0.0.0", "--port", "8787"]
