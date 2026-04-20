#!/usr/bin/env bash
# Stop a single VirtualBox VM. Usage: stop_vm.sh <vm_name>

set -euo pipefail
source "$(dirname "$0")/lib.sh"

VM_NAME="${1:?Usage: stop_vm.sh <vm_name>}"

if ! vm_exists "$VM_NAME"; then
    log_info "VM '${VM_NAME}' does not exist. Nothing to stop."
    exit 0
fi

STATUS="$(vm_status "$VM_NAME")"
case "$STATUS" in
    poweroff|aborted|saved)
        log_info "VM '${VM_NAME}' is already stopped (state: ${STATUS})."
        exit 0
        ;;
    running|paused)
        log_info "Stopping VM '${VM_NAME}' (ACPI shutdown)..."
        VBoxManage controlvm "$VM_NAME" acpipowerbutton || true
        for i in $(seq 1 30); do
            sleep 1
            st="$(vm_status "$VM_NAME")"
            if [[ "$st" == "poweroff" || "$st" == "aborted" || "$st" == "saved" ]]; then
                log_ok "VM '${VM_NAME}' stopped (state: ${st})"
                exit 0
            fi
        done
        log_warn "VM '${VM_NAME}' did not shut down cleanly. Forcing poweroff..."
        VBoxManage controlvm "$VM_NAME" poweroff 2>/dev/null || true
        log_ok "VM '${VM_NAME}' powered off"
        ;;
    *)
        log_warn "VM '${VM_NAME}' in state '${STATUS}'. Attempting poweroff..."
        VBoxManage controlvm "$VM_NAME" poweroff 2>/dev/null || true
        ;;
esac
