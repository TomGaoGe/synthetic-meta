#!/usr/bin/env bash
# Bootstrap the host environment: install dependencies, download the cloud
# image, and symlink utmctl.  Designed to be idempotent.

set -euo pipefail
source "$(dirname "$0")/scripts/lib.sh"

log_info "=== UTM Lab Bootstrap ==="

# ── Pre-checks ─────────────────────────────────────────────────────────────────
if [[ "$(uname -m)" != "arm64" ]]; then
    die "This project requires Apple Silicon (ARM64). Detected: $(uname -m)"
fi

if [[ ! -d /Applications/UTM.app ]]; then
    die "UTM.app not found. Install from https://mac.getutm.app before running bootstrap."
fi

# ── Homebrew ───────────────────────────────────────────────────────────────────
if ! command -v brew &>/dev/null; then
    die "Homebrew not found. Install from https://brew.sh"
fi

install_brew_pkg() {
    local pkg="$1"
    if brew list --formula "$pkg" &>/dev/null; then
        log_ok "$pkg already installed"
    else
        log_info "Installing $pkg via Homebrew..."
        brew install "$pkg"
    fi
}

install_brew_pkg cdrtools   # provides mkisofs
install_brew_pkg qemu       # provides qemu-img

# ── Python dependencies ───────────────────────────────────────────────────────
log_info "Checking Python dependencies..."
require_command python3 "Install Python 3 via Homebrew or Xcode CLT"

for pkg in pyyaml jinja2; do
    mod="${pkg//-/_}"
    if python3 -c "import ${mod}" 2>/dev/null; then
        log_ok "Python package ${pkg} installed"
    else
        log_info "Installing ${pkg}..."
        pip3 install --user "$pkg"
    fi
done

# ── utmctl symlink ─────────────────────────────────────────────────────────────
UTMCTL_SRC="/Applications/UTM.app/Contents/MacOS/utmctl"
UTMCTL_DST="/usr/local/bin/utmctl"
if command -v utmctl &>/dev/null; then
    log_ok "utmctl already in PATH"
elif [[ -x "$UTMCTL_SRC" ]]; then
    log_info "Creating utmctl symlink at ${UTMCTL_DST} (requires sudo)..."
    sudo ln -sf "$UTMCTL_SRC" "$UTMCTL_DST"
    log_ok "utmctl symlinked"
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

# ── Download cloud images ─────────────────────────────────────────────────────
# Gather all unique cloud images (defaults + per-VM overrides)
IMAGE_DIR="${BUILD_DIR}/images"
mkdir -p "${IMAGE_DIR}"

python3 -c "
import yaml
with open('${CONFIG_FILE}') as f:
    lab = yaml.safe_load(f)['lab']
images = {}
d = lab['defaults']['os']
images[d['cloud_image_file']] = d['cloud_image_url']
for vm in lab.get('vms', {}).values():
    if 'os' in vm:
        vos = vm['os']
        if 'cloud_image_file' in vos and 'cloud_image_url' in vos:
            images[vos['cloud_image_file']] = vos['cloud_image_url']
for f, u in images.items():
    print(f'{f} {u}')
" | while read -r img_file img_url; do
    img_path="${IMAGE_DIR}/${img_file}"
    if [[ -f "$img_path" ]]; then
        log_ok "Cloud image already downloaded: ${img_path}"
    else
        log_info "Downloading cloud image: ${img_file}..."
        log_info "  URL: ${img_url}"
        curl -L --progress-bar -o "${img_path}" "${img_url}"
        log_ok "Cloud image downloaded: ${img_path} ($(du -h "${img_path}" | cut -f1))"
    fi
done

# ── Validate ───────────────────────────────────────────────────────────────────
log_info "Running environment validation..."
bash "${SCRIPTS_DIR}/validate_host_env.sh" || true

echo ""
log_ok "=== Bootstrap complete ==="
log_info "Next step: make create   (or: make up)"
