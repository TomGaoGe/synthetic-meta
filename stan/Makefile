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

# ── NetShare baseline ─────────────────────────────────────────────────────────
# Export and import run in STAN's env; training runs in NetShare's own conda env.
NETSHARE_ENV ?= netshare
NS_WINDOW    ?= 20
NS_STEPS     ?= 10000

.PHONY: netshare-env
netshare-env: ## Create NetShare's conda env (NETSHARE_ENV=); Linux x86_64 recommended
	@NETSHARE_ENV=$(NETSHARE_ENV) bash baselines/setup_netshare_env.sh

.PHONY: netshare-export
netshare-export: ## Traces -> NetShare inputs in build/netshare (NS_WINDOW=, NS_STEPS=)
	@$(STANLAB) netshare-export --window $(NS_WINDOW) --steps $(NS_STEPS)

.PHONY: netshare-bundle
netshare-bundle: ## Pack baselines/ + build/netshare for a remote box (-> build/netshare-bundle.tgz)
	@tar czf build/netshare-bundle.tgz --exclude='*/work' --exclude='config.resolved.json' \
		-C .. stan/baselines stan/build/netshare
	@echo "[OK]    build/netshare-bundle.tgz ($$(du -h build/netshare-bundle.tgz | cut -f1)); on the box: tar xzf ... && cd stan && bash baselines/aws_run.sh"

.PHONY: netshare-train
netshare-train: ## Train + generate every exported trace in NetShare's env
	@conda run -n $(NETSHARE_ENV) --no-capture-output python baselines/netshare_driver.py --all build/netshare

.PHONY: netshare-import
netshare-import: ## NetShare output -> canonical twins in build/traces_netshare
	@$(STANLAB) netshare-import

.PHONY: all
all: preprocess train generate visualize ## Run the full pipeline end to end

# ── Validation ────────────────────────────────────────────────────────────────
.PHONY: test
test: ## Run the encoding / windowing round-trip checks
	@$(PYTHON) tests/test_roundtrip.py

.PHONY: clean
clean: ## Delete build artifacts (keeps downloaded data)
	@rm -rf build/prepared build/runs build/generated build/figures build/traces build/traces_synth build/netshare build/traces_netshare
	@echo "[OK]    Cleaned build/"
