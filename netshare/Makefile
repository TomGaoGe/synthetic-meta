SHELL := /bin/bash
.DEFAULT_GOAL := help

# bridge.py needs only pandas/numpy/pyarrow — STAN's env works.
# driver.py runs in NetShare's own conda env (make env).
PYTHON       ?= python3
NETSHARE_ENV ?= netshare
WINDOW       ?= 20
STEPS        ?= 10000
TRACES       ?= ../stan/build/traces

# ── Meta ──────────────────────────────────────────────────────────────────────
.PHONY: help
help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-10s\033[0m %s\n", $$1, $$2}'

.PHONY: env
env: ## Create NetShare's conda env (NETSHARE_ENV=); clones into build/vendor
	@NETSHARE_ENV=$(NETSHARE_ENV) bash setup_env.sh

# ── Pipeline ──────────────────────────────────────────────────────────────────
.PHONY: export
export: ## STAN traces -> build/inputs/<anchor> (WINDOW=, STEPS=, TRACES=)
	@$(PYTHON) bridge.py export --traces $(TRACES) --window $(WINDOW) --steps $(STEPS)

.PHONY: train
train: ## Train + generate every exported trace, locally, in NetShare's env
	@conda run -n $(NETSHARE_ENV) --no-capture-output python driver.py --all build/inputs

.PHONY: import
import: ## NetShare output -> build/twins/<anchor>.parquet (TRACES=)
	@$(PYTHON) bridge.py import --traces $(TRACES)

# ── Remote (EC2) ──────────────────────────────────────────────────────────────
.PHONY: bundle
bundle: ## Pack scripts + build/inputs for a remote box -> build/bundle.tgz
	@tar czf build/bundle.tgz --exclude='*/work' --exclude='config.resolved.json' \
		--exclude='build/inputs/logs' \
		-C .. netshare/driver.py netshare/setup_env.sh netshare/aws_run.sh netshare/build/inputs
	@echo "[OK]    build/bundle.tgz ($$(du -h build/bundle.tgz | cut -f1)); on the box: tar xzf bundle.tgz && cd netshare && bash aws_run.sh"

# ── Validation ────────────────────────────────────────────────────────────────
.PHONY: test
test: ## Bridge round-trip and config checks (no NetShare needed)
	@$(PYTHON) tests/test_bridge.py

.PHONY: clean
clean: ## Delete inputs, results and twins (keeps build/vendor)
	@rm -rf build/inputs build/twins build/figures build/bundle.tgz build/results.tgz
	@echo "[OK]    Cleaned build/"
