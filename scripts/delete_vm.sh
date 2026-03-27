#!/usr/bin/env bash
# Delete a single VM and its build artifacts.  Usage: delete_vm.sh <vm_name>

set -euo pipefail
source "$(dirname "$0")/lib.sh"

VM_NAME="${1:?Usage: delete_vm.sh <vm_name>}"

ensure_utm_running

if vm_exists "$VM_NAME"; then
    STATUS="$(vm_status "$VM_NAME")"
    if [[ "$STATUS" != "stopped" ]]; then
        log_info "Stopping VM '${VM_NAME}' before deletion..."
        utmctl_cmd stop "$VM_NAME" --force 2>/dev/null || true
        sleep 3
    fi

    log_info "Deleting VM '${VM_NAME}'..."
    utmctl_cmd delete "$VM_NAME"
    log_ok "VM '${VM_NAME}' deleted from UTM"
else
    log_info "VM '${VM_NAME}' does not exist in UTM. Skipping."
fi

VM_BUILD="${BUILD_DIR}/${VM_NAME}"
if [[ -d "$VM_BUILD" ]]; then
    log_info "Removing build artifacts: ${VM_BUILD}"
    rm -rf "$VM_BUILD"
fi

log_ok "Cleanup complete for '${VM_NAME}'"
