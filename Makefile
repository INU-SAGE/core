PYTHON ?= $(shell if [ -x .venv/bin/python ]; then echo .venv/bin/python; else echo python3; fi)

.PHONY: setup-dev test release-check docker-build docker-run-help

setup-dev:
	$(PYTHON) -m pip install -e ".[dev]" --no-build-isolation

test:
	$(PYTHON) -m pytest -q

release-check:
	./scripts/release_check.sh

docker-build:
	docker build -t sage:local .

docker-run-help:
	docker run --rm sage:local
