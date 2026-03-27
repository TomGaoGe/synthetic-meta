#!/usr/bin/env bash
# Stop a single VM.  Usage: stop_vm.sh <vm_name>

set -euo pipefail
source "$(dirname "$0")/lib.sh"

VM_NAME="${1:?Usage: stop_vm.sh <vm_name>}"

ensure_utm_running

STATUS="$(vm_status "$VM_NAME")"
case "$STATUS" in
    stopped)
        log_info "VM '${VM_NAME}' is already stopped."
        exit 0
        ;;
    started)
        log_info "Stopping VM '${VM_NAME}'..."
        utmctl_cmd stop "$VM_NAME" || true
        # Wait briefly for clean shutdown
        for i in $(seq 1 15); do
            sleep 2
            if [[ "$(vm_status "$VM_NAME")" == "stopped" ]]; then
                log_ok "VM '${VM_NAME}' stopped."
                exit 0
            fi
        done
        log_warn "VM '${VM_NAME}' did not stop cleanly. Force-stopping..."
        utmctl_cmd stop "$VM_NAME" --force 2>/dev/null || true
        ;;
    *)
        log_warn "VM '${VM_NAME}' in state '${STATUS}'. Attempting force stop..."
        utmctl_cmd stop "$VM_NAME" --force 2>/dev/null || true
        ;;
esac
