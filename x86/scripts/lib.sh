#!/usr/bin/env bash
# Shared library for the VirtualBox virtual network framework (x86 Linux).
# Source this file from other scripts: source "$(dirname "$0")/lib.sh"

set -euo pipefail

# ── Paths ──────────────────────────────────────────────────────────────────────
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG_FILE="${REPO_ROOT}/config/lab.yaml"
BUILD_DIR="${REPO_ROOT}/build"
SCRIPTS_DIR="${REPO_ROOT}/scripts"
TEMPLATES_DIR="${REPO_ROOT}/cloud-init/templates"
HOST_SSH_DIR="${REPO_ROOT}/host-ssh"

VBOXMANAGE="${VBOXMANAGE:-VBoxManage}"

# ── Logging ────────────────────────────────────────────────────────────────────
_log() {
    local level="$1"; shift
    local ts
    ts="$(date '+%H:%M:%S')"
    printf '[%s] %-5s %s\n' "$ts" "$level" "$*" >&2
}

log_info()  { _log INFO  "$@"; }
log_warn()  { _log WARN  "$@"; }
log_error() { _log ERROR "$@"; }
log_ok()    { _log OK    "$@"; }

die() {
    log_error "$@"
    exit 1
}

# ── YAML parsing helper ───────────────────────────────────────────────────────
yaml_get() {
    local file="$1" query="$2"
    python3 -c "
import yaml, sys, functools, operator
with open('${file}') as f:
    data = yaml.safe_load(f)
keys = '${query}'.lstrip('.').split('.')
try:
    val = functools.reduce(operator.getitem, keys, data)
    if isinstance(val, (dict, list)):
        yaml.dump(val, sys.stdout, default_flow_style=False)
    else:
        print(val)
except (KeyError, TypeError):
    sys.exit(1)
"
}

# Return all VM names defined in lab.yaml
lab_vm_names() {
    yaml_get "$CONFIG_FILE" '.lab.vms' | python3 -c "
import yaml, sys
data = yaml.safe_load(sys.stdin)
for k in data:
    print(k)
"
}

# ── VirtualBox helpers ─────────────────────────────────────────────────────────
vbox_cmd() {
    "$VBOXMANAGE" "$@"
}

vm_exists() {
    vbox_cmd list vms 2>/dev/null | grep -q "\"$1\""
}

# Prints one of: running | poweroff | paused | saved | aborted | unknown
vm_status() {
    local name="$1"
    vbox_cmd showvminfo --machinereadable "$name" 2>/dev/null \
        | awk -F= '/^VMState=/{gsub(/"/,"",$2); print $2; exit}' \
        || echo unknown
}

vm_running() {
    [[ "$(vm_status "$1")" == "running" ]]
}

# ── Port / network helpers ─────────────────────────────────────────────────────
check_port_free() {
    local port="$1"
    if ss -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]${port}$"; then
        return 1
    fi
    if lsof -iTCP:"$port" -sTCP:LISTEN -t >/dev/null 2>&1; then
        return 1
    fi
    return 0
}

# ── Idempotency helpers ───────────────────────────────────────────────────────
require_command() {
    local cmd="$1" hint="${2:-}"
    if ! command -v "$cmd" &>/dev/null; then
        if [[ -n "$hint" ]]; then
            die "'$cmd' not found. $hint"
        else
            die "'$cmd' not found."
        fi
    fi
}

require_file() {
    local path="$1" desc="${2:-file}"
    [[ -f "$path" ]] || die "$desc not found at $path"
}

# ── MAC helpers ────────────────────────────────────────────────────────────────
# VBoxManage --macaddress<N> expects 12 hex chars, no separators.
mac_to_vbox() {
    echo "$1" | tr -d ':-' | tr '[:lower:]' '[:upper:]'
}
