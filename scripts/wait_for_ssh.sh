#!/usr/bin/env bash
# Wait until SSH is reachable on a VM and cloud-init has finished (avoids a
# pre-reboot race when reboot_after_provision is enabled, and avoids using SSH
# while packages are still installing).
# Usage: wait_for_ssh.sh <vm_name> [timeout_seconds]

set -euo pipefail
source "$(dirname "$0")/lib.sh"

VM_NAME="${1:?Usage: wait_for_ssh.sh <vm_name> [timeout_seconds]}"
TIMEOUT="${2:-600}"

SSH_PORT="$(yaml_get "$CONFIG_FILE" ".lab.vms.${VM_NAME}.ssh_port_forward")"
SSH_USER="$(yaml_get "$CONFIG_FILE" '.lab.defaults.user.name')"
SSH_KEY_PATH="$(yaml_get "$CONFIG_FILE" '.lab.defaults.user.ssh_public_key_path')"
SSH_KEY_PATH="${SSH_KEY_PATH%.pub}"
SSH_KEY_PATH="${SSH_KEY_PATH/#\~/$HOME}"

SSH_BASE=(
    ssh -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null
    -o ConnectTimeout=10
    -o BatchMode=yes
    -o LogLevel=ERROR
    -i "$SSH_KEY_PATH"
    -p "$SSH_PORT"
    "${SSH_USER}@localhost"
)

deadline() {
    local start="$1" limit="$2"
    echo $((start + limit))
}

STARTED_AT=$(date +%s)
END_AT="$(deadline "$STARTED_AT" "$TIMEOUT")"
INTERVAL=5
ATTEMPT=0

log_info "Waiting for SSH on '${VM_NAME}' (localhost:${SSH_PORT}, timeout ${TIMEOUT}s)..."

# ── Phase 1: TCP + sshd accepting connections ─────────────────────────────────
while true; do
    ATTEMPT=$((ATTEMPT + 1))
    NOW=$(date +%s)
    if [[ $NOW -ge $END_AT ]]; then
        die "Timed out after ${TIMEOUT}s waiting for SSH on '${VM_NAME}'"
    fi

    if "${SSH_BASE[@]}" "echo ok" 2>/dev/null; then
        log_ok "SSH accepting connections on '${VM_NAME}' (attempt ${ATTEMPT}, $((NOW - STARTED_AT))s elapsed)"
        break
    fi

    printf '\r  SSH attempt %d (%ds elapsed)...' "$ATTEMPT" "$((NOW - STARTED_AT))" >&2
    sleep "$INTERVAL"
done

# ── Phase 2: cloud-init finished (stable login, packages/users applied) ─────
log_info "Waiting for cloud-init to finish on '${VM_NAME}'..."
CI_ATTEMPT=0
while true; do
    NOW=$(date +%s)
    if [[ $NOW -ge $END_AT ]]; then
        die "Timed out waiting for cloud-init on '${VM_NAME}' (SSH was up but status never reached done)"
    fi
    CI_ATTEMPT=$((CI_ATTEMPT + 1))

    CI_OUT=""
    CI_OUT="$("${SSH_BASE[@]}" "cloud-init status 2>/dev/null || true" 2>/dev/null)" || true
    if [[ -n "$CI_OUT" ]]; then
        if echo "$CI_OUT" | grep -q '^status: done'; then
            log_ok "cloud-init done on '${VM_NAME}' (${CI_ATTEMPT} check(s), $((NOW - STARTED_AT))s total)"
            break
        fi
        if echo "$CI_OUT" | grep -q '^status: error'; then
            log_error "cloud-init reported error on '${VM_NAME}':"
            echo "$CI_OUT" >&2
            die "cloud-init failed on '${VM_NAME}' — see guest /var/log/cloud-init-output.log"
        fi
    fi

    printf '\r  cloud-init check %d (%ds elapsed)...' "$CI_ATTEMPT" "$((NOW - STARTED_AT))" >&2
    sleep "$INTERVAL"
done

# ── Phase 3: quick stability check (catches rare flaps) ──────────────────────
sleep 3
if ! "${SSH_BASE[@]}" "echo ok" 2>/dev/null; then
    die "SSH on '${VM_NAME}' was flaky after cloud-init finished — retry or check VM console"
fi

log_ok "'${VM_NAME}' is ready for SSH."
