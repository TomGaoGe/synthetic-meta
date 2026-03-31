#!/usr/bin/env bash
# Stop Zeek on the router VM and wait for logs to flush.
# Usage: stop_zeek_router.sh

set -euo pipefail
source "$(dirname "$0")/lib.sh"

SSH_CMD="bash ${SCRIPTS_DIR}/ssh_vm.sh router"
ZEEK_PID_FILE="/var/run/zeek-demo.pid"

if ! $SSH_CMD "test -f ${ZEEK_PID_FILE}" 2>/dev/null; then
    log_warn "No Zeek PID file found on router — Zeek may not be running."
    # Try to kill any stray zeek process
    $SSH_CMD "sudo pkill -x zeek 2>/dev/null" || true
    exit 0
fi

PID="$($SSH_CMD "cat ${ZEEK_PID_FILE}")"
log_info "Stopping Zeek on router (PID: ${PID})..."

$SSH_CMD "sudo kill ${PID} 2>/dev/null || true"

# Wait for Zeek to exit and flush logs
for i in $(seq 1 15); do
    if ! $SSH_CMD "sudo kill -0 ${PID} 2>/dev/null"; then
        break
    fi
    sleep 1
done

$SSH_CMD "sudo rm -f ${ZEEK_PID_FILE}"
log_ok "Zeek stopped on router."
