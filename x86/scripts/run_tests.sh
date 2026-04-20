#!/usr/bin/env bash
# Run connectivity and configuration tests against the UTM lab VMs.
# Assumes VMs are running and SSH is reachable.

set -euo pipefail
source "$(dirname "$0")/lib.sh"

PASS=0
FAIL=0
RESULTS=()

record() {
    local name="$1" result="$2"
    if [[ "$result" == "PASS" ]]; then
        PASS=$((PASS + 1))
        RESULTS+=("$(printf '  \033[32mPASS\033[0m  %s' "$name")")
    else
        FAIL=$((FAIL + 1))
        RESULTS+=("$(printf '  \033[31mFAIL\033[0m  %s' "$name")")
    fi
}

# Helper: run a command on a VM via SSH, return its exit code
ssh_run() {
    local vm="$1"; shift
    bash "${SCRIPTS_DIR}/ssh_vm.sh" "$vm" "$@" 2>/dev/null
}

SSH_TIMEOUT=10

log_info "=== Running lab tests ==="

# ── 1. SSH reachability ───────────────────────────────────────────────────────
log_info "Testing SSH reachability..."
for vm in client router server; do
    if ssh_run "$vm" "echo ok" >/dev/null 2>&1; then
        record "SSH reachable: ${vm}" "PASS"
    else
        record "SSH reachable: ${vm}" "FAIL"
    fi
done

# ── 2. Hostname verification ─────────────────────────────────────────────────
log_info "Verifying hostnames..."
for vm in client router server; do
    ACTUAL="$(ssh_run "$vm" "hostname" 2>/dev/null | tr -d '[:space:]')"
    if [[ "$ACTUAL" == "$vm" ]]; then
        record "Hostname: ${vm} == ${ACTUAL}" "PASS"
    else
        record "Hostname: ${vm} (got '${ACTUAL}')" "FAIL"
    fi
done

# ── 3. Ping tests ────────────────────────────────────────────────────────────
log_info "Running ping tests..."

run_ping() {
    local from="$1" to_ip="$2" label="$3"
    if ssh_run "$from" "ping -c 3 -W 3 ${to_ip}" >/dev/null 2>&1; then
        record "Ping: ${label}" "PASS"
    else
        record "Ping: ${label}" "FAIL"
    fi
}

run_ping client "10.10.1.1" "client → router (10.10.1.1)"
run_ping router "10.10.1.2" "router → client (10.10.1.2)"
run_ping router "10.10.2.2" "router → server (10.10.2.2)"
run_ping server "10.10.2.1" "server → router (10.10.2.1)"
run_ping client "10.10.2.2" "client → server (10.10.2.2) via router"
run_ping server "10.10.1.2" "server → client (10.10.1.2) via router"

# ── 4. Route table verification ──────────────────────────────────────────────
log_info "Verifying route tables..."

check_route() {
    local vm="$1" dest="$2" via="$3"
    if ssh_run "$vm" "ip route show ${dest}" 2>/dev/null | grep -q "${via}"; then
        record "Route: ${vm} ${dest} via ${via}" "PASS"
    else
        record "Route: ${vm} ${dest} via ${via}" "FAIL"
    fi
}

check_route client "10.10.2.0/24"  "10.10.1.1"
check_route server "10.10.1.0/24"  "10.10.2.1"

# ── 5. IP forwarding on router ───────────────────────────────────────────────
log_info "Verifying IP forwarding on router..."
FWD_VAL="$(ssh_run router "sysctl -n net.ipv4.ip_forward" 2>/dev/null | tr -d '[:space:]')"
if [[ "$FWD_VAL" == "1" ]]; then
    record "Router: net.ipv4.ip_forward = 1" "PASS"
else
    record "Router: net.ipv4.ip_forward = ${FWD_VAL:-unknown}" "FAIL"
fi

# ── Summary ───────────────────────────────────────────────────────────────────
echo ""
echo "  ════════════════════════════════════════"
echo "  Test Results"
echo "  ════════════════════════════════════════"
for r in "${RESULTS[@]}"; do
    echo "$r"
done
echo "  ────────────────────────────────────────"
printf '  Total: %d passed, %d failed\n' "$PASS" "$FAIL"
echo "  ════════════════════════════════════════"
echo ""

if [[ $FAIL -gt 0 ]]; then
    exit 1
fi
