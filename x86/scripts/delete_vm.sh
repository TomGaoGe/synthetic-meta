#!/usr/bin/env bash
# Delete a VirtualBox VM and its build artifacts. Usage: delete_vm.sh <vm_name>

set -euo pipefail
source "$(dirname "$0")/lib.sh"

VM_NAME="${1:?Usage: delete_vm.sh <vm_name>}"

if vm_exists "$VM_NAME"; then
    STATUS="$(vm_status "$VM_NAME")"
    if [[ "$STATUS" == "running" || "$STATUS" == "paused" ]]; then
        log_info "Powering off VM '${VM_NAME}' before deletion..."
        VBoxManage controlvm "$VM_NAME" poweroff 2>/dev/null || true
        sleep 2
    fi

    log_info "Unregistering and deleting VM '${VM_NAME}'..."
    VBoxManage unregistervm "$VM_NAME" --delete
    log_ok "VM '${VM_NAME}' deleted from VirtualBox"
else
    log_info "VM '${VM_NAME}' does not exist in VirtualBox. Skipping."
fi

# Clean up cloud-init render dir and VM build dir
for d in "${BUILD_DIR}/${VM_NAME}" "${BUILD_DIR}/vms/${VM_NAME}"; do
    if [[ -d "$d" ]]; then
        log_info "Removing build artifacts: ${d}"
        rm -rf "$d"
    fi
done

log_ok "Cleanup complete for '${VM_NAME}'"
