#!/usr/bin/env bash
# Install the GHOSTS Lite client (CMU SEI) on a lab VM to generate realistic
# benign user traffic. Usage: install_ghosts.sh <vm_name>
#
# GHOSTS ships no prebuilt Lite binary, so we build from source: .NET 8 SDK +
# `dotnet publish` of src/Ghosts.Client.Lite (net8.0, linux-x64, framework-
# dependent), per the project's own scripts/build.sh. The build pulls NuGet
# packages over the VM's management NAT. Idempotent: skips if already built.
#
# GHOSTS Lite runs standalone from a local config/timeline.json — no API server
# needed. scripts/run_tunneling.sh (GHOSTS mode) generates that timeline so the
# client browses INTERNAL content targets, i.e. traffic that crosses the sensor.

set -euo pipefail
source "$(dirname "$0")/lib.sh"

VM_NAME="${1:?Usage: install_ghosts.sh <vm_name>}"
GHOSTS_VERSION="${GHOSTS_VERSION:-9.3.0}"
INSTALL_DIR="ghosts-lite"            # relative to the VM user's home
SSH_CMD="bash ${SCRIPTS_DIR}/ssh_vm.sh ${VM_NAME}"

if $SSH_CMD "test -f ~/${INSTALL_DIR}/Ghosts.Client.Lite.dll" 2>/dev/null; then
    log_ok "GHOSTS Lite already built on ${VM_NAME} (~/${INSTALL_DIR})"
    exit 0
fi

log_info "Installing .NET 8 SDK on ${VM_NAME} (via apt / management NAT)..."
$SSH_CMD "sudo bash -s" <<'REMOTE'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
if ! command -v dotnet >/dev/null || ! dotnet --list-sdks 2>/dev/null | grep -q '^8\.'; then
    apt-get -o DPkg::Lock::Timeout=600 update -qq
    apt-get -o DPkg::Lock::Timeout=600 install -y -qq dotnet-sdk-8.0 curl tar
fi
dotnet --version
REMOTE

log_info "Building GHOSTS Lite ${GHOSTS_VERSION} from source on ${VM_NAME} (a few minutes)..."
$SSH_CMD "GHOSTS_VERSION=${GHOSTS_VERSION} INSTALL_DIR=${INSTALL_DIR} bash -s" <<'REMOTE'
set -euo pipefail
ver="${GHOSTS_VERSION}"
src="$HOME/ghosts-src"
rm -rf "$src"; mkdir -p "$src"
# Framework-dependent publish of the Lite client, matching scripts/build.sh.
curl -fsSL "https://github.com/cmu-sei/GHOSTS/archive/refs/tags/v${ver}.tar.gz" \
    | tar -xz -C "$src" --strip-components=1
csproj="$src/src/Ghosts.Client.Lite/src/Ghosts.Client.Lite.csproj"
test -f "$csproj" || { echo "csproj not found at $csproj"; exit 1; }
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
dotnet publish "$csproj" -c Release -r linux-x64 --self-contained false \
    -o "$HOME/${INSTALL_DIR}"
mkdir -p "$HOME/${INSTALL_DIR}/config" "$HOME/${INSTALL_DIR}/logs"
rm -rf "$src"
test -f "$HOME/${INSTALL_DIR}/Ghosts.Client.Lite.dll"
echo "built: $HOME/${INSTALL_DIR}/Ghosts.Client.Lite.dll"
REMOTE

log_ok "GHOSTS Lite built on ${VM_NAME}: ~/${INSTALL_DIR}/Ghosts.Client.Lite.dll"
