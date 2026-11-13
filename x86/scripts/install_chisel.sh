#!/usr/bin/env bash
# Install a pinned chisel binary on a lab VM (attacker or endpoint).
# Usage: install_chisel.sh <vm_name>
#
# chisel (https://github.com/jpillora/chisel) is an open-source TCP/UDP-over-
# HTTP tunnel. It is installed only on the VMs a scenario needs, never baked
# into the base image, so a tool's mere presence never correlates with a label.

set -euo pipefail
source "$(dirname "$0")/lib.sh"

VM_NAME="${1:?Usage: install_chisel.sh <vm_name>}"
CHISEL_VERSION="${CHISEL_VERSION:-1.10.1}"
ARCH="amd64"
SSH_CMD="bash ${SCRIPTS_DIR}/ssh_vm.sh ${VM_NAME}"

if $SSH_CMD "command -v chisel" &>/dev/null; then
    log_ok "chisel already installed on ${VM_NAME} ($($SSH_CMD chisel --version 2>/dev/null))"
    exit 0
fi

log_info "Installing chisel ${CHISEL_VERSION} on ${VM_NAME} (downloaded via its management NAT)..."

# Download the release tarball and the checksums file, verify, then install.
$SSH_CMD "sudo bash -s" <<REMOTE
set -euo pipefail
ver="${CHISEL_VERSION}"
arch="${ARCH}"
base="https://github.com/jpillora/chisel/releases/download/v\${ver}"
tarball="chisel_\${ver}_linux_\${arch}.gz"
tmp="\$(mktemp -d)"
cd "\$tmp"
curl -fsSL -o "\$tarball" "\$base/\$tarball"
curl -fsSL -o checksums.txt "\$base/chisel_\${ver}_checksums.txt"
# The checksums file lists "<sha256>  <filename>"; verify just our tarball.
grep " \$tarball\$" checksums.txt | sha256sum -c -
gunzip -c "\$tarball" > chisel
install -m 0755 chisel /usr/local/bin/chisel
cd / && rm -rf "\$tmp"
REMOTE

VER="$($SSH_CMD chisel --version 2>/dev/null)" || die "chisel install verification failed on ${VM_NAME}"
log_ok "chisel installed on ${VM_NAME}: ${VER}"
