#!/usr/bin/env bash
# Generate host-ssh/config.generated with per-VM SSH entries.
# Usage: generate_ssh_config.sh

set -euo pipefail
source "$(dirname "$0")/lib.sh"

SSH_USER="$(yaml_get "$CONFIG_FILE" '.lab.defaults.user.name')"
SSH_KEY_PATH="$(yaml_get "$CONFIG_FILE" '.lab.defaults.user.ssh_public_key_path')"
SSH_KEY_PATH="${SSH_KEY_PATH%.pub}"
SSH_KEY_PATH="${SSH_KEY_PATH/#\~/$HOME}"

OUTPUT="${HOST_SSH_DIR}/config.generated"
mkdir -p "${HOST_SSH_DIR}"

log_info "Generating SSH config → ${OUTPUT}"

cat > "$OUTPUT" <<HEADER
# Auto-generated SSH config for the UTM capstone lab.
# Usage: ssh -F host-ssh/config.generated <vm_name>
# Regenerate: make ssh-config

HEADER

for vm_name in $(lab_vm_names); do
    port="$(yaml_get "$CONFIG_FILE" ".lab.vms.${vm_name}.ssh_port_forward")"
    cat >> "$OUTPUT" <<ENTRY
Host ${vm_name}
    HostName 127.0.0.1
    Port ${port}
    User ${SSH_USER}
    IdentityFile ${SSH_KEY_PATH}
    StrictHostKeyChecking no
    UserKnownHostsFile /dev/null
    LogLevel ERROR
    ServerAliveInterval 30
    ServerAliveCountMax 6
    ConnectTimeout 15

ENTRY
    log_info "  ${vm_name} → localhost:${port}"
done

log_ok "SSH config written: ${OUTPUT}"
