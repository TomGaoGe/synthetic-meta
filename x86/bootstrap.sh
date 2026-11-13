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

APT=(apt-get -o DPkg::Lock::Timeout=600)

# ── Kernel compatibility ───────────────────────────────────────────────────────
# Ubuntu 24.04 cloud images now track the rolling kernel (7.x on AWS). Ubuntu's
# VirtualBox 7.0.16 DKMS module fails to link against it (modpost: vboxdrv uses
# KVM-namespaced symbols). Pin the host to the 24.04 GA kernel (6.8), which that
# VirtualBox supports, and exit with REBOOT_REQUIRED so the caller reboots and
# re-runs bootstrap. aws/ec2_lab.sh does this automatically.
REBOOT_REQUIRED=3
KVER="$(uname -r)"
if [[ "$(printf '%s\n' "$(cut -d. -f1-2 <<<"$KVER")" 6.8 | sort -V | tail -1)" != "6.8" ]]; then
    FLAVOR="${KVER##*-}"
    LTS_META="linux-${FLAVOR}-lts-24.04"
    if [[ "$FLAVOR" == "generic" ]] || ! apt-cache show "$LTS_META" &>/dev/null; then
        die "Kernel ${KVER} is too new for Ubuntu's VirtualBox 7.0 and no ${LTS_META} package exists. Boot a 6.8 kernel, or install VirtualBox 7.2+ from Oracle's apt repo."
    fi
    log_warn "Kernel ${KVER} is too new for Ubuntu's VirtualBox 7.0 — switching to the 24.04 GA kernel (${LTS_META})..."
    # Drop the rolling-kernel metapackages (so apt stops pulling 7.x), the 7.x
    # headers (so DKMS stops targeting it), and any half-configured VirtualBox
    # from an earlier failed attempt. Do this before installing anything: apt
    # exits non-zero while broken packages are pending. The running 7.x image
    # stays until reboot.
    REMOVE=()
    for p in "linux-${FLAVOR}" "linux-image-${FLAVOR}" "linux-headers-${FLAVOR}" "linux-headers-${KVER}" \
             virtualbox-qt virtualbox virtualbox-dkms; do
        dpkg -s "$p" &>/dev/null && REMOVE+=("$p")
    done
    if ((${#REMOVE[@]})); then
        $SUDO DEBIAN_FRONTEND=noninteractive "${APT[@]}" remove -y "${REMOVE[@]}"
    fi
    $SUDO "${APT[@]}" update -qq
    $SUDO DEBIAN_FRONTEND=noninteractive "${APT[@]}" install -y "$LTS_META"

    GA_KVER="$(ls /boot/vmlinuz-6.8.*-"${FLAVOR}" 2>/dev/null | sed 's|^/boot/vmlinuz-||' | sort -V | tail -1)"
    [[ -n "$GA_KVER" ]] || die "Installed ${LTS_META} but found no /boot/vmlinuz-6.8.*-${FLAVOR}"
    echo "GRUB_DEFAULT=\"Advanced options for Ubuntu>Ubuntu, with Linux ${GA_KVER}\"" \
        | $SUDO tee /etc/default/grub.d/99-lab-kernel.cfg >/dev/null
    $SUDO update-grub 2>/dev/null
    $SUDO grep -q "menuentry 'Ubuntu, with Linux ${GA_KVER}'" /boot/grub/grub.cfg \
        || die "GRUB has no entry for ${GA_KVER}; check /etc/default/grub.d/99-lab-kernel.cfg"

    log_warn "Host pinned to kernel ${GA_KVER}. REBOOT REQUIRED: sudo reboot, then re-run 'make bootstrap'."
    exit "$REBOOT_REQUIRED"
fi

# ── APT packages ───────────────────────────────────────────────────────────────
log_info "Installing APT packages..."
PKGS=(virtualbox dkms "linux-headers-$(uname -r)" qemu-utils genisoimage python3-yaml python3-jinja2 openssh-client curl ca-certificates lsof iproute2)
MISSING=()
# dpkg -s also succeeds for removed packages that left config files ("rc"),
# so check the full status.
pkg_installed() {
    [[ "$(dpkg-query -W -f='${Status}' "$1" 2>/dev/null)" == "install ok installed" ]]
}
for p in "${PKGS[@]}"; do
    if ! pkg_installed "$p"; then
        MISSING+=("$p")
    fi
done
if ((${#MISSING[@]})); then
    log_info "Missing packages: ${MISSING[*]}"
    # Lock timeout: on a fresh cloud host unattended-upgrades often holds the apt lock
    $SUDO "${APT[@]}" update -qq
    $SUDO DEBIAN_FRONTEND=noninteractive "${APT[@]}" install -y "${MISSING[@]}"
else
    log_ok "All APT packages already installed"
fi

# ── vboxdrv kernel module ──────────────────────────────────────────────────────
if ! lsmod | grep -q '^vboxdrv'; then
    log_info "Loading vboxdrv kernel module..."
    if ! $SUDO modprobe vboxdrv 2>/dev/null; then
        log_warn "modprobe vboxdrv failed; running /sbin/vboxconfig to rebuild kernel modules..."
        # /sbin/vboxconfig ships only with Oracle's packages; Ubuntu's uses DKMS.
        if [[ -x /sbin/vboxconfig ]]; then
            $SUDO /sbin/vboxconfig
        else
            $SUDO dkms autoinstall -k "$(uname -r)" && $SUDO modprobe vboxdrv
        fi || die "Failed to build VirtualBox kernel modules. Ensure linux-headers-$(uname -r) and dkms are installed."
    fi
fi
lsmod | grep -q '^vboxdrv' && log_ok "vboxdrv module loaded" || die "vboxdrv still not loaded"

# ── KVM conflict ───────────────────────────────────────────────────────────────
# Kernels >= 6.12 make KVM enable VT-x as soon as kvm_intel/kvm_amd loads, and
# VirtualBox then fails with VERR_VMX_IN_VMX_ROOT_MODE. AWS Ubuntu kernels
# autoload kvm on .metal hosts, so unload it now and blacklist it for reboots.
if lsmod | grep -Eq '^kvm_(intel|amd)'; then
    log_warn "KVM module loaded — unloading it so VirtualBox can use VT-x/AMD-V..."
    $SUDO modprobe -r kvm_intel kvm_amd kvm 2>/dev/null \
        || die "Could not unload KVM (something is using it). Stop other VMs/libvirt and re-run."
fi
if [[ ! -f /etc/modprobe.d/blacklist-kvm-for-vbox.conf ]]; then
    printf 'blacklist kvm_intel\nblacklist kvm_amd\n' \
        | $SUDO tee /etc/modprobe.d/blacklist-kvm-for-vbox.conf >/dev/null
    log_ok "Blacklisted kvm_intel/kvm_amd (/etc/modprobe.d/blacklist-kvm-for-vbox.conf)"
fi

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
