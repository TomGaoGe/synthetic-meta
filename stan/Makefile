SHELL := /bin/bash
.DEFAULT_GOAL := help

PYTHON  ?= python3
STANLAB := $(PYTHON) -m stanlab

# Override on the command line: make train TAG=zd24-w1 EPOCHS=100
DATASET ?= uwf_zeek
TAG     ?= default
SELECT  ?=
EPOCHS  ?=
ROWS    ?= 10000
RELEASES ?= UWF-ZeekData24 UWF-ZeekDataFall24-2

# ── Meta ──────────────────────────────────────────────────────────────────────
.PHONY: help
help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

.PHONY: bootstrap
bootstrap: ## Install Python dependencies
	@$(PYTHON) -m pip install -r requirements.txt

.PHONY: get-data
get-data: ## Download the UWF Zeek datasets into data/
	@bash get_data.sh

.PHONY: datasets
datasets: ## List registered datasets and what is on disk
	@$(STANLAB) datasets

# ── Pipeline ──────────────────────────────────────────────────────────────────
.PHONY: preprocess
preprocess: ## Raw files -> training CSV (DATASET=, SELECT=, TAG=)
	@$(STANLAB) preprocess --dataset $(DATASET) --tag $(TAG) \
		$(if $(SELECT),--select $(SELECT),) $(if $(MAX_ROWS),--max-rows $(MAX_ROWS),)

.PHONY: train
train: ## Train the model (TAG=, EPOCHS=)
	@$(STANLAB) train --tag $(TAG) $(if $(EPOCHS),--epochs $(EPOCHS),)

.PHONY: generate
generate: ## Sample synthetic flows (TAG=, ROWS=)
	@$(STANLAB) generate --tag $(TAG) --rows $(ROWS)

.PHONY: visualize
visualize: ## Chart generated vs real traffic (TAG=)
	@$(STANLAB) visualize --tag $(TAG)

.PHONY: traces
traces: ## Build one interleaved benign/attack trace per anchor host
	@$(STANLAB) traces --select $(foreach r,$(RELEASES),release=$(r))

.PHONY: synth-traces
synth-traces: ## Train per-anchor models and generate a synthetic twin of each trace (EPOCHS=, ROW_BUDGET=)
	@$(STANLAB) synth-traces $(if $(EPOCHS),--epochs $(EPOCHS),) $(if $(ROW_BUDGET),--row-budget $(ROW_BUDGET),)

.PHONY: all
all: preprocess train generate visualize ## Run the full pipeline end to end

# ── Validation ────────────────────────────────────────────────────────────────
.PHONY: test
test: ## Run the encoding / windowing round-trip checks
	@$(PYTHON) tests/test_roundtrip.py

.PHONY: clean
clean: ## Delete build artifacts (keeps downloaded data)
	@rm -rf build/prepared build/runs build/generated build/figures build/traces build/traces_synth
	@echo "[OK]    Cleaned build/"
