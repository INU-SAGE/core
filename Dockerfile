FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
    && rm -rf /var/lib/apt/lists/*

RUN python -m pip install --no-cache-dir --upgrade pip setuptools>=68 wheel build

COPY . /app

RUN python -m pip install --no-cache-dir --no-build-isolation ".[browser]" \
    && python -m playwright install --with-deps chromium

VOLUME ["/app/artifacts"]

CMD ["sage", "--help"]
