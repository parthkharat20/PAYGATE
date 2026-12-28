PYTHON ?= python3
export PYTHONPATH := .
.PHONY: setup test run-ci run-live replay reproduce bench-latency

setup:
	python3 -m venv .venv
	.venv/bin/python -m pip install -e ".[dev]"

test:
	$(PYTHON) -m pytest -q

run-ci:
	$(PYTHON) scripts/run_ablation.py --ci

run-live:
	$(PYTHON) scripts/run_ablation.py --live

replay:
	$(PYTHON) scripts/paired_replay.py datasets/v2/proposals.jsonl

reproduce:
	$(PYTHON) scripts/reproduce.py
	$(PYTHON) scripts/plot_archive.py
	cmp build/reproduction/outcomes.svg docs/figures/outcomes.svg
	$(PYTHON) scripts/notification_study.py > build/reproduction/notifications.json
	cmp build/reproduction/notifications.json results/research/notifications.json
	$(PYTHON) scripts/banking_reference.py > build/reproduction/banking.json
	cmp build/reproduction/banking.json results/research/banking.json
	$(PYTHON) scripts/manifest.py

bench-latency:
	$(PYTHON) scripts/latency_bench.py

.PHONY: container
container:
	git archive HEAD | docker build --build-arg SOURCE_REVISION=$$(git rev-parse HEAD) -f Dockerfile.research -t study-$$(git rev-parse --short=12 HEAD) -
	docker run --rm --network=none study-$$(git rev-parse --short=12 HEAD)
