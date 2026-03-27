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

# ── Download cloud image ──────────────────────────────────────────────────────
IMAGE_URL="$(yaml_get "${CONFIG_FILE}" '.lab.defaults.os.cloud_image_url')"
IMAGE_FILE="$(yaml_get "${CONFIG_FILE}" '.lab.defaults.os.cloud_image_file')"
IMAGE_DIR="${BUILD_DIR}/images"
IMAGE_PATH="${IMAGE_DIR}/${IMAGE_FILE}"

mkdir -p "${IMAGE_DIR}"

if [[ -f "$IMAGE_PATH" ]]; then
    log_ok "Cloud image already downloaded: ${IMAGE_PATH}"
else
    log_info "Downloading cloud image (this may take a few minutes)..."
    log_info "  URL: ${IMAGE_URL}"
    curl -L --progress-bar -o "${IMAGE_PATH}" "${IMAGE_URL}"
    log_ok "Cloud image downloaded: ${IMAGE_PATH} ($(du -h "${IMAGE_PATH}" | cut -f1))"
fi

# ── Validate ───────────────────────────────────────────────────────────────────
log_info "Running environment validation..."
bash "${SCRIPTS_DIR}/validate_host_env.sh" || true

echo ""
log_ok "=== Bootstrap complete ==="
log_info "Next step: make create   (or: make up)"
