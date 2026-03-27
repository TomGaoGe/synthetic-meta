SHELL := /bin/bash
.DEFAULT_GOAL := help

SCRIPTS  := scripts
VMS      := router client server

# ── Meta ──────────────────────────────────────────────────────────────────────
.PHONY: help
help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

# ── Bootstrap ─────────────────────────────────────────────────────────────────
.PHONY: bootstrap
bootstrap: ## Install dependencies, download cloud image, symlink utmctl
	@bash bootstrap.sh

.PHONY: validate
validate: ## Validate host environment
	@bash $(SCRIPTS)/validate_host_env.sh

# ── VM lifecycle ──────────────────────────────────────────────────────────────
.PHONY: create
create: ssh-config ## Create all VMs (idempotent)
	@for vm in $(VMS); do \
		bash $(SCRIPTS)/create_vm.sh $$vm; \
	done

.PHONY: start
start: ## Start all VMs (router first for TCP socket listeners)
	@bash $(SCRIPTS)/start_vm.sh router
	@echo "[INFO] Waiting for router socket listeners (ports 10001, 10002)..."
	@for port in 10001 10002; do \
		elapsed=0; \
		while ! lsof -nP -iTCP:$$port -sTCP:LISTEN >/dev/null 2>&1; do \
			if [ $$elapsed -ge 60 ]; then \
				echo "[ERROR] Router listener on port $$port not ready after 60s"; \
				exit 1; \
			fi; \
			sleep 1; \
			elapsed=$$((elapsed + 1)); \
		done; \
		echo "[OK]    Router listening on port $$port ($${elapsed}s)"; \
	done
	@bash $(SCRIPTS)/start_vm.sh client
	@bash $(SCRIPTS)/start_vm.sh server

.PHONY: stop
stop: ## Stop all VMs
	@for vm in $(VMS); do \
		bash $(SCRIPTS)/stop_vm.sh $$vm; \
	done

.PHONY: wait-ssh
wait-ssh: ## Wait until SSH is reachable on all VMs
	@for vm in $(VMS); do \
		bash $(SCRIPTS)/wait_for_ssh.sh $$vm; \
	done

.PHONY: up
up: create start wait-ssh ## Create, start, and wait for SSH on all VMs
	@echo ""
	@echo "All VMs are up and reachable via SSH."
	@echo "  make ssh-client   make ssh-router   make ssh-server"

.PHONY: down
down: stop ## Stop all VMs

.PHONY: destroy
destroy: ## Delete all VMs and build artifacts
	@for vm in $(VMS); do \
		bash $(SCRIPTS)/delete_vm.sh $$vm; \
	done

.PHONY: rebuild
rebuild: destroy up ## Destroy and recreate all VMs

# ── SSH ───────────────────────────────────────────────────────────────────────
.PHONY: ssh-config
ssh-config: ## (Re)generate host SSH config
	@bash $(SCRIPTS)/generate_ssh_config.sh

.PHONY: ssh-client
ssh-client: ## SSH into client VM
	@bash $(SCRIPTS)/ssh_vm.sh client

.PHONY: ssh-router
ssh-router: ## SSH into router VM
	@bash $(SCRIPTS)/ssh_vm.sh router

.PHONY: ssh-server
ssh-server: ## SSH into server VM
	@bash $(SCRIPTS)/ssh_vm.sh server

# ── Testing ───────────────────────────────────────────────────────────────────
.PHONY: test
test: ## Run connectivity and configuration tests
	@bash $(SCRIPTS)/run_tests.sh

# ── Status ────────────────────────────────────────────────────────────────────
.PHONY: status
status: ## Show VM statuses
	@printf '%-12s %s\n' "VM" "STATUS"
	@printf '%-12s %s\n' "---" "------"
	@for vm in $(VMS); do \
		st=$$(/Applications/UTM.app/Contents/MacOS/utmctl status "$$vm" 2>/dev/null | awk '{print $$NF}' || echo "not found"); \
		printf '%-12s %s\n' "$$vm" "$$st"; \
	done
