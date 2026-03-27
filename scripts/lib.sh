#!/usr/bin/env bash
# Shared library for the UTM virtual network framework.
# Source this file from other scripts: source "$(dirname "$0")/lib.sh"

set -euo pipefail

# ── Paths ──────────────────────────────────────────────────────────────────────
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG_FILE="${REPO_ROOT}/config/lab.yaml"
BUILD_DIR="${REPO_ROOT}/build"
SCRIPTS_DIR="${REPO_ROOT}/scripts"
TEMPLATES_DIR="${REPO_ROOT}/cloud-init/templates"
HOST_SSH_DIR="${REPO_ROOT}/host-ssh"

UTMCTL="${UTMCTL:-/Applications/UTM.app/Contents/MacOS/utmctl}"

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
# Lightweight: delegates to a tiny Python one-liner so we don't need a
# full-blown parser in bash.  Usage:
#   yaml_get config/lab.yaml '.lab.defaults.cpu'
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

# ── UTM helpers ────────────────────────────────────────────────────────────────
ensure_utm_running() {
    if ! pgrep -xq UTM; then
        log_info "Starting UTM.app..."
        open -g -a UTM
        sleep 3
    fi
}

utmctl_cmd() {
    ensure_utm_running
    "$UTMCTL" "$@"
}

vm_status() {
    local name="$1"
    utmctl_cmd status "$name" 2>/dev/null | awk '{print $NF}' || echo "unknown"
}

vm_exists() {
    utmctl_cmd list 2>/dev/null | grep -qw "$1"
}

# ── Port / network helpers ─────────────────────────────────────────────────────
check_port_free() {
    local port="$1"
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
