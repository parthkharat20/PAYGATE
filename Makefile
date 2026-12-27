PYTHON ?= python3
export PYTHONPATH := .
export MPLCONFIGDIR := $(CURDIR)/build/matplotlib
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

bench-latency:
	$(PYTHON) scripts/latency_bench.py
