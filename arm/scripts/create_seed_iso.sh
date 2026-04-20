#!/usr/bin/env bash
# Build a cloud-init NoCloud seed ISO for a given VM.
# Usage: create_seed_iso.sh <vm_name>

set -euo pipefail
source "$(dirname "$0")/lib.sh"

VM_NAME="${1:?Usage: create_seed_iso.sh <vm_name>}"
VM_BUILD_DIR="${BUILD_DIR}/${VM_NAME}"

require_file "${VM_BUILD_DIR}/user-data"    "Rendered user-data"
require_file "${VM_BUILD_DIR}/meta-data"    "Rendered meta-data"
require_file "${VM_BUILD_DIR}/network-config" "Rendered network-config"

ISO_OUT="${VM_BUILD_DIR}/seed.iso"

log_info "Creating seed ISO for ${VM_NAME} → ${ISO_OUT}"

if command -v mkisofs &>/dev/null; then
    mkisofs -output "${ISO_OUT}" \
        -volid cidata \
        -joliet -rock \
        "${VM_BUILD_DIR}/user-data" \
        "${VM_BUILD_DIR}/meta-data" \
        "${VM_BUILD_DIR}/network-config"
elif command -v xorriso &>/dev/null; then
    xorriso -as mkisofs -output "${ISO_OUT}" \
        -volid cidata \
        -joliet -rock \
        "${VM_BUILD_DIR}/user-data" \
        "${VM_BUILD_DIR}/meta-data" \
        "${VM_BUILD_DIR}/network-config"
elif command -v hdiutil &>/dev/null; then
    # Fallback: use macOS hdiutil
    STAGING="${VM_BUILD_DIR}/cidata_staging"
    rm -rf "${STAGING}"
    mkdir -p "${STAGING}"
    cp "${VM_BUILD_DIR}/user-data"       "${STAGING}/"
    cp "${VM_BUILD_DIR}/meta-data"       "${STAGING}/"
    cp "${VM_BUILD_DIR}/network-config"  "${STAGING}/"
    rm -f "${ISO_OUT}"
    hdiutil makehybrid -o "${ISO_OUT}" "${STAGING}" \
        -iso -joliet \
        -default-volume-name cidata
    rm -rf "${STAGING}"
else
    die "No ISO creation tool found. Install cdrtools (brew install cdrtools) or xorriso."
fi

log_ok "Seed ISO created: ${ISO_OUT} ($(du -h "${ISO_OUT}" | cut -f1))"
