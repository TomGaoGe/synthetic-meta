#!/usr/bin/env bash
# Start a single VirtualBox VM headless. Usage: start_vm.sh <vm_name>

set -euo pipefail
source "$(dirname "$0")/lib.sh"

VM_NAME="${1:?Usage: start_vm.sh <vm_name>}"

if ! vm_exists "$VM_NAME"; then
    die "VM '${VM_NAME}' does not exist. Run 'make create' first."
fi

STATUS="$(vm_status "$VM_NAME")"
case "$STATUS" in
    running)
        log_info "VM '${VM_NAME}' is already running."
        exit 0
        ;;
    paused)
        log_info "Resuming VM '${VM_NAME}'..."
        VBoxManage controlvm "$VM_NAME" resume
        log_ok "Resumed '${VM_NAME}'"
        ;;
    *)
        log_info "Starting VM '${VM_NAME}' (headless)..."
        VBoxManage startvm "$VM_NAME" --type headless
        log_ok "Start command sent for '${VM_NAME}'"
        ;;
esac
