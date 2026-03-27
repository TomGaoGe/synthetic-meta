#!/usr/bin/env bash
# Validate that the host has all required dependencies for the UTM lab.
# Returns 0 if everything is ready, non-zero otherwise.

set -euo pipefail
source "$(dirname "$0")/lib.sh"

ERRORS=0
WARNINGS=0

pass() { log_ok   "  $1"; }
fail() { log_error "  $1"; ERRORS=$((ERRORS + 1)); }
warn() { log_warn  "  $1"; WARNINGS=$((WARNINGS + 1)); }

log_info "Validating host environment..."

# ── Architecture ───────────────────────────────────────────────────────────────
log_info "Checking architecture..."
HOST_ARCH="$(uname -m)"
if [[ "$HOST_ARCH" == "arm64" ]]; then
    pass "Host architecture: ${HOST_ARCH} (Apple Silicon)"
else
    fail "Host architecture: ${HOST_ARCH} — ARM64 Apple Silicon required"
fi

# ── UTM ────────────────────────────────────────────────────────────────────────
log_info "Checking UTM..."
if [[ -d /Applications/UTM.app ]]; then
    pass "UTM.app found"
else
    fail "UTM.app not found in /Applications. Install from https://mac.getutm.app"
fi

if [[ -x /Applications/UTM.app/Contents/MacOS/utmctl ]]; then
    UTM_VER="$(/Applications/UTM.app/Contents/MacOS/utmctl version 2>/dev/null || echo unknown)"
    pass "utmctl found (v${UTM_VER})"
else
    fail "utmctl not found inside UTM.app bundle"
fi

if command -v utmctl &>/dev/null; then
    pass "utmctl is in PATH"
else
    warn "utmctl not in PATH. Run: sudo ln -sf /Applications/UTM.app/Contents/MacOS/utmctl /usr/local/bin/utmctl"
fi

# ── QEMU tools ─────────────────────────────────────────────────────────────────
log_info "Checking QEMU tools..."
if command -v qemu-img &>/dev/null; then
    pass "qemu-img found"
else
    fail "qemu-img not found. Run: brew install qemu"
fi

# ── ISO creation ───────────────────────────────────────────────────────────────
log_info "Checking ISO creation tools..."
if command -v mkisofs &>/dev/null; then
    pass "mkisofs found"
elif command -v xorriso &>/dev/null; then
    pass "xorriso found (mkisofs fallback)"
elif command -v hdiutil &>/dev/null; then
    warn "Only hdiutil available for ISO creation (less reliable). Consider: brew install cdrtools"
else
    fail "No ISO creation tool found. Run: brew install cdrtools"
fi

# ── Python ─────────────────────────────────────────────────────────────────────
log_info "Checking Python..."
if command -v python3 &>/dev/null; then
    PY_VER="$(python3 --version 2>&1)"
    pass "python3 found (${PY_VER})"
else
    fail "python3 not found"
fi

python3 -c "import yaml" 2>/dev/null && pass "PyYAML installed" || fail "PyYAML missing. Run: pip3 install pyyaml"
python3 -c "import jinja2" 2>/dev/null && pass "Jinja2 installed" || fail "Jinja2 missing. Run: pip3 install jinja2"

# ── SSH key ────────────────────────────────────────────────────────────────────
log_info "Checking SSH key..."
SSH_KEY_PATH="$(yaml_get "${CONFIG_FILE}" '.lab.defaults.user.ssh_public_key_path')"
SSH_KEY_PATH="${SSH_KEY_PATH/#\~/$HOME}"
if [[ -f "$SSH_KEY_PATH" ]]; then
    pass "SSH public key found: ${SSH_KEY_PATH}"
else
    fail "SSH public key not found at ${SSH_KEY_PATH}. Run: ssh-keygen -t ed25519"
fi

# ── Cloud image ────────────────────────────────────────────────────────────────
log_info "Checking cloud image..."
IMAGE_FILE="$(yaml_get "${CONFIG_FILE}" '.lab.defaults.os.cloud_image_file')"
IMAGE_PATH="${BUILD_DIR}/images/${IMAGE_FILE}"
if [[ -f "$IMAGE_PATH" ]]; then
    pass "Cloud image found: ${IMAGE_PATH}"
else
    warn "Cloud image not found at ${IMAGE_PATH}. Run: make bootstrap"
fi

# ── SSH port availability ──────────────────────────────────────────────────────
log_info "Checking SSH port availability..."
for vm_name in $(lab_vm_names); do
    port="$(yaml_get "${CONFIG_FILE}" ".lab.vms.${vm_name}.ssh_port_forward")"
    if check_port_free "$port"; then
        pass "Port ${port} (${vm_name}) is free"
    else
        warn "Port ${port} (${vm_name}) is already in use"
    fi
done

# ── Summary ────────────────────────────────────────────────────────────────────
echo ""
if [[ $ERRORS -gt 0 ]]; then
    log_error "Validation failed: ${ERRORS} error(s), ${WARNINGS} warning(s)"
    exit 1
elif [[ $WARNINGS -gt 0 ]]; then
    log_warn "Validation passed with ${WARNINGS} warning(s)"
    exit 0
else
    log_ok "All checks passed"
    exit 0
fi
