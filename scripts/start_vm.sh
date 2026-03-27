#!/usr/bin/env bash
# Start a single VM.  Usage: start_vm.sh <vm_name>

set -euo pipefail
source "$(dirname "$0")/lib.sh"

VM_NAME="${1:?Usage: start_vm.sh <vm_name>}"

ensure_utm_running

STATUS="$(vm_status "$VM_NAME")"
case "$STATUS" in
    started)
        log_info "VM '${VM_NAME}' is already running."
        exit 0
        ;;
    stopped)
        log_info "Starting VM '${VM_NAME}'..."
        utmctl_cmd start "$VM_NAME"
        log_ok "Start command sent for '${VM_NAME}'"
        ;;
    *)
        log_warn "VM '${VM_NAME}' is in state '${STATUS}'. Attempting start..."
        utmctl_cmd start "$VM_NAME" || die "Failed to start '${VM_NAME}' (was in state ${STATUS})"
        ;;
esac
