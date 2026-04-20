#!/usr/bin/env bash
# Install Zeek on the router VM from the official OBS repository.
# Idempotent: skips installation if Zeek is already present.
# Usage: install_zeek_router.sh

set -euo pipefail
source "$(dirname "$0")/lib.sh"

SSH_CMD="bash ${SCRIPTS_DIR}/ssh_vm.sh router"

# ── Check if already installed ────────────────────────────────────────────────
if $SSH_CMD "command -v /opt/zeek/bin/zeek" &>/dev/null; then
    ZEEK_VER="$($SSH_CMD /opt/zeek/bin/zeek --version 2>/dev/null || true)"
    log_ok "Zeek already installed on router: ${ZEEK_VER}"
    exit 0
fi

log_info "Installing Zeek on router (this may take several minutes on an emulated VM)..."

# ── Add Zeek OBS repository ──────────────────────────────────────────────────
log_info "Adding Zeek APT repository..."
$SSH_CMD "sudo bash -s" <<'REMOTE_SCRIPT'
set -euo pipefail

# Install prerequisites
apt-get update -qq
apt-get install -y -qq curl gnupg2 lsb-release

# Detect Ubuntu codename
CODENAME="$(lsb_release -cs)"

# Add Zeek OBS GPG key
mkdir -p /etc/apt/keyrings
curl -fsSL "https://download.opensuse.org/repositories/security:zeek/xUbuntu_24.04/Release.key" \
    | gpg --dearmor -o /etc/apt/keyrings/zeek-archive-keyring.gpg

# Add APT source
cat > /etc/apt/sources.list.d/zeek.list <<EOF
deb [signed-by=/etc/apt/keyrings/zeek-archive-keyring.gpg] https://download.opensuse.org/repositories/security:zeek/xUbuntu_24.04/ /
EOF

# Install Zeek
apt-get update -qq
apt-get install -y zeek

# Add Zeek to system PATH
cat > /etc/profile.d/zeek.sh <<'PROFILE'
export PATH="/opt/zeek/bin:$PATH"
PROFILE

echo "Zeek installation complete."
REMOTE_SCRIPT

# ── Verify ────────────────────────────────────────────────────────────────────
ZEEK_VER="$($SSH_CMD /opt/zeek/bin/zeek --version 2>/dev/null)" \
    || die "Zeek installation verification failed"
log_ok "Zeek installed on router: ${ZEEK_VER}"
