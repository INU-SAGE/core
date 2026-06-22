.PHONY: test release-check docker-build docker-run-help

test:
	python3 -m pytest -q

release-check:
	./scripts/release_check.sh

docker-build:
	docker build -t sage:local .

docker-run-help:
	docker run --rm sage:local
