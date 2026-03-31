#!/usr/bin/env bash
# Verify that the router VM is running on x86_64 (required for Zeek).
# Usage: check_architecture.sh

set -euo pipefail
source "$(dirname "$0")/lib.sh"

log_info "Checking router architecture..."
ARCH="$(bash "${SCRIPTS_DIR}/ssh_vm.sh" router uname -m 2>/dev/null)" || die "Cannot SSH into router"

if [[ "$ARCH" == "x86_64" ]]; then
    log_ok "Router architecture: ${ARCH}"
else
    die "Router architecture is '${ARCH}', expected 'x86_64'. Zeek requires an AMD64/x86_64 VM."
fi
