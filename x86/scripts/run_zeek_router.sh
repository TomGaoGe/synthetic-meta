#!/usr/bin/env bash
# Start Zeek on the router VM in live-capture mode.
# Captures on all interfaces (-i any) with JSON logging.
# Usage: run_zeek_router.sh

set -euo pipefail
source "$(dirname "$0")/lib.sh"

SSH_CMD="bash ${SCRIPTS_DIR}/ssh_vm.sh router"
ZEEK_LOG_DIR="/opt/zeek-demo/logs"
ZEEK_POLICY_DIR="/opt/zeek-demo/policy"
ZEEK_PID_FILE="/var/run/zeek-demo.pid"

# ── Check Zeek is installed ───────────────────────────────────────────────────
$SSH_CMD "command -v /opt/zeek/bin/zeek" &>/dev/null \
    || die "Zeek not found on router. Run: make install-zeek"

# ── Stop any previous Zeek instance ──────────────────────────────────────────
if $SSH_CMD "test -f ${ZEEK_PID_FILE}" 2>/dev/null; then
    log_info "Stopping previous Zeek instance..."
    $SSH_CMD "sudo kill \$(cat ${ZEEK_PID_FILE}) 2>/dev/null || true; sudo rm -f ${ZEEK_PID_FILE}"
    sleep 1
fi

# ── Deploy policy ─────────────────────────────────────────────────────────────
log_info "Deploying Zeek policy to router..."
$SSH_CMD "sudo mkdir -p ${ZEEK_POLICY_DIR} ${ZEEK_LOG_DIR}"

# SCP the policy file
SSH_CONFIG="${HOST_SSH_DIR}/config.generated"
scp -F "$SSH_CONFIG" "${REPO_ROOT}/zeek/policy/json-logs.zeek" "router:~/json-logs.zeek"
$SSH_CMD "sudo mv ~/json-logs.zeek ${ZEEK_POLICY_DIR}/json-logs.zeek"

# ── Start Zeek ────────────────────────────────────────────────────────────────
# Optional BPF capture filter. Set ZEEK_FILTER to restrict capture to the lab
# segments (e.g. 'net 10.10.0.0/16') so management-plane SSH over the NAT NIC
# never lands in the dataset. Empty = capture everything (original behaviour).
ZEEK_FILTER="${ZEEK_FILTER:-}"
FILTER_ARG=""
if [[ -n "$ZEEK_FILTER" ]]; then
    FILTER_ARG="-f \"${ZEEK_FILTER}\""
    log_info "Capture filter: ${ZEEK_FILTER}"
fi

# Brace group: plain `cd && nohup zeek ... &` backgrounds `(cd && nohup zeek)`, so SSH blocks.
log_info "Starting Zeek on router (interface: any)..."
$SSH_CMD "sudo bash -c 'cd ${ZEEK_LOG_DIR} && { nohup /opt/zeek/bin/zeek -i any -C ${FILTER_ARG} ${ZEEK_POLICY_DIR}/json-logs.zeek > /tmp/zeek-stdout.log 2>&1 & echo \$! > ${ZEEK_PID_FILE}; }'"

# ── Verify ────────────────────────────────────────────────────────────────────
sleep 2
if $SSH_CMD "test -f ${ZEEK_PID_FILE} && sudo kill -0 \$(cat ${ZEEK_PID_FILE}) 2>/dev/null"; then
    PID="$($SSH_CMD "cat ${ZEEK_PID_FILE}")"
    log_ok "Zeek running on router (PID: ${PID})"
else
    log_error "Zeek stderr:"
    $SSH_CMD "cat /tmp/zeek-stdout.log 2>/dev/null" || true
    die "Zeek failed to start on router"
fi
