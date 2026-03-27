#!/usr/bin/env bash
# SSH into a VM.  Usage: ssh_vm.sh <vm_name> [extra ssh args...]

set -euo pipefail
source "$(dirname "$0")/lib.sh"

VM_NAME="${1:?Usage: ssh_vm.sh <vm_name>}"
shift

SSH_PORT="$(yaml_get "$CONFIG_FILE" ".lab.vms.${VM_NAME}.ssh_port_forward")"
SSH_USER="$(yaml_get "$CONFIG_FILE" '.lab.defaults.user.name')"
SSH_KEY_PATH="$(yaml_get "$CONFIG_FILE" '.lab.defaults.user.ssh_public_key_path')"
SSH_KEY_PATH="${SSH_KEY_PATH%.pub}"
SSH_KEY_PATH="${SSH_KEY_PATH/#\~/$HOME}"

SSH_CONFIG="${HOST_SSH_DIR}/config.generated"

if [[ -f "$SSH_CONFIG" ]]; then
    exec ssh -F "$SSH_CONFIG" "$VM_NAME" "$@"
else
    exec ssh -o StrictHostKeyChecking=no \
             -o UserKnownHostsFile=/dev/null \
             -o LogLevel=ERROR \
             -o ServerAliveInterval=30 \
             -o ServerAliveCountMax=6 \
             -o ConnectTimeout=15 \
             -i "$SSH_KEY_PATH" \
             -p "$SSH_PORT" \
             "${SSH_USER}@localhost" "$@"
fi
