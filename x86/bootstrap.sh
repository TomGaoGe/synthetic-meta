#!/usr/bin/env bash
# Bootstrap the host environment for the VirtualBox lab: install dependencies,
# download the Ubuntu cloud image, convert it to a base VDI, and generate an
# SSH key. Idempotent — safe to re-run.

set -euo pipefail
source "$(dirname "$0")/scripts/lib.sh"

log_info "=== VirtualBox Lab Bootstrap (x86 Linux) ==="

# ── Pre-checks ─────────────────────────────────────────────────────────────────
if [[ "$(uname -m)" != "x86_64" ]]; then
    die "This lab requires an x86_64 Linux host. Detected: $(uname -m)"
fi

if ! grep -Eq '(vmx|svm)' /proc/cpuinfo 2>/dev/null; then
    die "No VT-x/AMD-V in /proc/cpuinfo. VirtualBox needs hardware virtualization. On AWS use a bare-metal instance family (c5.metal, m5.metal, i3.metal, ...)."
fi

if ! command -v apt-get &>/dev/null; then
    die "apt-get not found. This bootstrap assumes Debian/Ubuntu. Install virtualbox, qemu-utils, genisoimage, python3-yaml, python3-jinja2 manually on your distro."
fi

SUDO=""
if [[ $EUID -ne 0 ]]; then
    SUDO="sudo"
fi

# ── APT packages ───────────────────────────────────────────────────────────────
log_info "Installing APT packages..."
PKGS=(virtualbox qemu-utils genisoimage python3-yaml python3-jinja2 openssh-client curl ca-certificates lsof iproute2)
MISSING=()
for p in "${PKGS[@]}"; do
    if ! dpkg -s "$p" &>/dev/null; then
        MISSING+=("$p")
    fi
done
if ((${#MISSING[@]})); then
    log_info "Missing packages: ${MISSING[*]}"
    $SUDO apt-get update -qq
    $SUDO apt-get install -y "${MISSING[@]}"
else
    log_ok "All APT packages already installed"
fi

# ── vboxdrv kernel module ──────────────────────────────────────────────────────
if ! lsmod | grep -q '^vboxdrv'; then
    log_info "Loading vboxdrv kernel module..."
    if ! $SUDO modprobe vboxdrv 2>/dev/null; then
        log_warn "modprobe vboxdrv failed; running /sbin/vboxconfig to rebuild kernel modules..."
        $SUDO /sbin/vboxconfig || die "Failed to build VirtualBox kernel modules. Ensure linux-headers-$(uname -r) and dkms are installed."
    fi
fi
lsmod | grep -q '^vboxdrv' && log_ok "vboxdrv module loaded" || die "vboxdrv still not loaded"

# ── SSH key ────────────────────────────────────────────────────────────────────
SSH_KEY_PATH="$(yaml_get "${CONFIG_FILE}" '.lab.defaults.user.ssh_public_key_path')"
SSH_KEY_PATH="${SSH_KEY_PATH/#\~/$HOME}"
if [[ ! -f "$SSH_KEY_PATH" ]]; then
    log_info "Generating ed25519 SSH key pair..."
    ssh-keygen -t ed25519 -f "${SSH_KEY_PATH%.pub}" -N "" -C "labuser@capstone-lab"
    log_ok "SSH key generated: ${SSH_KEY_PATH}"
else
    log_ok "SSH public key exists: ${SSH_KEY_PATH}"
fi

# ── Download cloud image ───────────────────────────────────────────────────────
IMAGE_DIR="${BUILD_DIR}/images"
mkdir -p "${IMAGE_DIR}"

IMAGE_FILE="$(yaml_get "${CONFIG_FILE}" '.lab.defaults.os.cloud_image_file')"
IMAGE_URL="$(yaml_get "${CONFIG_FILE}" '.lab.defaults.os.cloud_image_url')"
IMAGE_PATH="${IMAGE_DIR}/${IMAGE_FILE}"

if [[ -f "$IMAGE_PATH" ]]; then
    log_ok "Cloud image already downloaded: ${IMAGE_PATH}"
else
    log_info "Downloading cloud image: ${IMAGE_FILE}"
    log_info "  URL: ${IMAGE_URL}"
    curl -L --progress-bar -o "${IMAGE_PATH}" "${IMAGE_URL}"
    log_ok "Cloud image downloaded: ${IMAGE_PATH} ($(du -h "${IMAGE_PATH}" | cut -f1))"
fi

# ── Convert qcow2 → VDI and resize ─────────────────────────────────────────────
BASE_VDI="${IMAGE_DIR}/${IMAGE_FILE%.img}.vdi"
DISK_MB="$(yaml_get "${CONFIG_FILE}" '.lab.defaults.disk')"
if [[ -f "$BASE_VDI" ]]; then
    log_ok "Base VDI already built: ${BASE_VDI}"
else
    log_info "Converting ${IMAGE_FILE} → VDI (this may take a minute)..."
    qemu-img convert -p -O vdi "$IMAGE_PATH" "$BASE_VDI"
    log_info "Resizing base VDI to ${DISK_MB} MiB..."
    VBoxManage modifymedium --resize "$DISK_MB" "$BASE_VDI"
    log_ok "Base VDI ready: ${BASE_VDI}"
fi

# ── Validate ───────────────────────────────────────────────────────────────────
log_info "Running environment validation..."
bash "${SCRIPTS_DIR}/validate_host_env.sh" || true

echo ""
log_ok "=== Bootstrap complete ==="
log_info "Next step: make up"
