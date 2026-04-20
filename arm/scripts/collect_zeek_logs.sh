#!/usr/bin/env bash
# Collect Zeek logs from the router VM to the host.
# Usage: collect_zeek_logs.sh

set -euo pipefail
source "$(dirname "$0")/lib.sh"

SSH_CMD="bash ${SCRIPTS_DIR}/ssh_vm.sh router"
SSH_CONFIG="${HOST_SSH_DIR}/config.generated"
ZEEK_LOG_DIR="/opt/zeek-demo/logs"
LOCAL_LOG_DIR="${BUILD_DIR}/zeek-logs"

mkdir -p "$LOCAL_LOG_DIR"

# ── List available logs ───────────────────────────────────────────────────────
log_info "Collecting Zeek logs from router:${ZEEK_LOG_DIR} ..."
REMOTE_FILES="$($SSH_CMD "ls ${ZEEK_LOG_DIR}/*.log 2>/dev/null" || true)"

if [[ -z "$REMOTE_FILES" ]]; then
    die "No Zeek log files found on router at ${ZEEK_LOG_DIR}/"
fi

# ── Copy logs ─────────────────────────────────────────────────────────────────
scp -F "$SSH_CONFIG" "router:${ZEEK_LOG_DIR}/*.log" "$LOCAL_LOG_DIR/"

# ── Report ────────────────────────────────────────────────────────────────────
log_ok "Logs collected to ${LOCAL_LOG_DIR}/"
for f in "$LOCAL_LOG_DIR"/*.log; do
    lines="$(wc -l < "$f" | tr -d ' ')"
    printf "  %-30s %s lines\n" "$(basename "$f")" "$lines"
done
