#!/usr/bin/env bash
# Validate that the host has all required dependencies for the VirtualBox lab.
# Returns 0 if everything is ready, non-zero otherwise.

set -euo pipefail
source "$(dirname "$0")/lib.sh"

ERRORS=0
WARNINGS=0

pass() { log_ok    "  $1"; }
fail() { log_error "  $1"; ERRORS=$((ERRORS + 1)); }
warn() { log_warn  "  $1"; WARNINGS=$((WARNINGS + 1)); }

log_info "Validating host environment..."

# ── Architecture ───────────────────────────────────────────────────────────────
log_info "Checking architecture..."
HOST_ARCH="$(uname -m)"
if [[ "$HOST_ARCH" == "x86_64" ]]; then
    pass "Host architecture: ${HOST_ARCH}"
else
    fail "Host architecture: ${HOST_ARCH} — x86_64 required"
fi

# ── VT-x / AMD-V ───────────────────────────────────────────────────────────────
log_info "Checking CPU virtualization extensions..."
if grep -Eq '(vmx|svm)' /proc/cpuinfo 2>/dev/null; then
    pass "CPU virtualization (VT-x/AMD-V) available"
else
    fail "No VT-x/AMD-V detected in /proc/cpuinfo. On AWS use a bare-metal instance (*.metal)."
fi

# ── VirtualBox ─────────────────────────────────────────────────────────────────
log_info "Checking VirtualBox..."
if command -v VBoxManage &>/dev/null; then
    VBOX_VER="$(VBoxManage --version 2>/dev/null || echo unknown)"
    pass "VBoxManage found (v${VBOX_VER})"
else
    fail "VBoxManage not found. Install VirtualBox (apt-get install -y virtualbox)."
fi

if lsmod 2>/dev/null | grep -q '^vboxdrv'; then
    pass "vboxdrv kernel module loaded"
else
    fail "vboxdrv module not loaded. Try: sudo /sbin/vboxconfig  (or: sudo modprobe vboxdrv)"
fi

if lsmod 2>/dev/null | grep -Eq '^kvm_(intel|amd)'; then
    fail "KVM module loaded — VirtualBox will fail with VERR_VMX_IN_VMX_ROOT_MODE. Run: sudo modprobe -r kvm_intel kvm_amd kvm"
else
    pass "KVM module not loaded (no VT-x conflict)"
fi

# ── qemu-img (for qcow2 → VDI conversion) ─────────────────────────────────────
log_info "Checking qemu-img..."
if command -v qemu-img &>/dev/null; then
    pass "qemu-img found"
else
    fail "qemu-img not found. Run: sudo apt-get install -y qemu-utils"
fi

# ── ISO creation ───────────────────────────────────────────────────────────────
log_info "Checking ISO creation tools..."
if command -v genisoimage &>/dev/null; then
    pass "genisoimage found"
elif command -v mkisofs &>/dev/null; then
    pass "mkisofs found"
elif command -v xorriso &>/dev/null; then
    pass "xorriso found (mkisofs fallback)"
else
    fail "No ISO creation tool found. Run: sudo apt-get install -y genisoimage"
fi

# ── Python ─────────────────────────────────────────────────────────────────────
log_info "Checking Python..."
if command -v python3 &>/dev/null; then
    PY_VER="$(python3 --version 2>&1)"
    pass "python3 found (${PY_VER})"
else
    fail "python3 not found"
fi

python3 -c "import yaml"   2>/dev/null && pass "PyYAML installed" || fail "PyYAML missing. Run: sudo apt-get install -y python3-yaml"
python3 -c "import jinja2" 2>/dev/null && pass "Jinja2 installed" || fail "Jinja2 missing. Run: sudo apt-get install -y python3-jinja2"

# ── SSH key ────────────────────────────────────────────────────────────────────
log_info "Checking SSH key..."
SSH_KEY_PATH="$(yaml_get "${CONFIG_FILE}" '.lab.defaults.user.ssh_public_key_path')"
SSH_KEY_PATH="${SSH_KEY_PATH/#\~/$HOME}"
if [[ -f "$SSH_KEY_PATH" ]]; then
    pass "SSH public key found: ${SSH_KEY_PATH}"
else
    fail "SSH public key not found at ${SSH_KEY_PATH}. Run: ssh-keygen -t ed25519"
fi

# ── Cloud image / base VDI ─────────────────────────────────────────────────────
log_info "Checking base disk image..."
IMAGE_FILE="$(yaml_get "${CONFIG_FILE}" '.lab.defaults.os.cloud_image_file')"
IMAGE_PATH="${BUILD_DIR}/images/${IMAGE_FILE}"
BASE_VDI="${BUILD_DIR}/images/${IMAGE_FILE%.img}.vdi"
if [[ -f "$BASE_VDI" ]]; then
    pass "Base VDI found: ${BASE_VDI}"
elif [[ -f "$IMAGE_PATH" ]]; then
    warn "Cloud image present but VDI not built yet. Run: make bootstrap"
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
