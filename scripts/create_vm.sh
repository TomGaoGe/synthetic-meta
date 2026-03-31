#!/usr/bin/env bash
# Create a single UTM VM via AppleScript.
# Usage: create_vm.sh <vm_name>
#
# Strategy:
#   1. Prepare disk image (copy + resize base cloud image)
#   2. Render cloud-init configs and build seed ISO
#   3. Create VM via AppleScript: boot disk + seed ISO as UTM drives (required for
#      sandbox access; raw -drive to a copied bundle file causes EPERM on macOS)
#   4. Update configuration: CPU, RAM, hypervisor, UEFI
#   5. Remove default UTM networking; add ALL NICs via QEMU additional args
#      (works around UTM AppleScript port-forward coercion bug -1700)
#   6. Verify VM appears in utmctl list

set -euo pipefail
source "$(dirname "$0")/lib.sh"

VM_NAME="${1:?Usage: create_vm.sh <vm_name>}"
VM_BUILD="${BUILD_DIR}/${VM_NAME}"

# ── Guard: already exists? ────────────────────────────────────────────────────
if vm_exists "$VM_NAME"; then
    log_warn "VM '${VM_NAME}' already exists. Skipping creation."
    exit 0
fi

# ── Read config ────────────────────────────────────────────────────────────────
IMAGE_FILE="$(yaml_get "$CONFIG_FILE" ".lab.vms.${VM_NAME}.os.cloud_image_file" 2>/dev/null || yaml_get "$CONFIG_FILE" '.lab.defaults.os.cloud_image_file')"
BASE_IMAGE="${BUILD_DIR}/images/${IMAGE_FILE}"
require_file "$BASE_IMAGE" "Base cloud image"

CPU="$(yaml_get  "$CONFIG_FILE" ".lab.vms.${VM_NAME}.cpu"  2>/dev/null || yaml_get "$CONFIG_FILE" '.lab.defaults.cpu')"
MEM="$(yaml_get  "$CONFIG_FILE" ".lab.vms.${VM_NAME}.memory" 2>/dev/null || yaml_get "$CONFIG_FILE" '.lab.defaults.memory')"
DISK="$(yaml_get "$CONFIG_FILE" ".lab.vms.${VM_NAME}.disk"   2>/dev/null || yaml_get "$CONFIG_FILE" '.lab.defaults.disk')"
SSH_PORT="$(yaml_get "$CONFIG_FILE" ".lab.vms.${VM_NAME}.ssh_port_forward")"

# ── Per-VM architecture ───────────────────────────────────────────────────────
VM_ARCH="$(yaml_get "$CONFIG_FILE" ".lab.vms.${VM_NAME}.os.arch" 2>/dev/null || yaml_get "$CONFIG_FILE" '.lab.defaults.os.arch')"
case "$VM_ARCH" in
    arm64)  UTM_ARCH="aarch64" ;;
    amd64)  UTM_ARCH="x86_64"  ;;
    *)      die "Unsupported architecture: $VM_ARCH" ;;
esac
HOST_ARCH="$(uname -m)"   # arm64 on Apple Silicon
if [[ "$VM_ARCH" == "arm64" && "$HOST_ARCH" == "arm64" ]]; then
    USE_HYPERVISOR="true"
else
    USE_HYPERVISOR="false"
    log_info "Cross-architecture VM (${VM_ARCH} on ${HOST_ARCH}): using QEMU TCG emulation"
fi

# ── Prepare disk ───────────────────────────────────────────────────────────────
mkdir -p "$VM_BUILD"
DISK_IMG="${VM_BUILD}/disk.qcow2"

if [[ -f "$DISK_IMG" ]]; then
    log_info "Disk image already exists, reusing: ${DISK_IMG}"
else
    log_info "Copying base image → ${DISK_IMG}"
    cp "$BASE_IMAGE" "$DISK_IMG"
    log_info "Resizing disk to ${DISK}M..."
    qemu-img resize "$DISK_IMG" "${DISK}M"
fi

# ── Render cloud-init & build seed ISO ─────────────────────────────────────────
log_info "Rendering cloud-init templates for ${VM_NAME}..."
python3 "${SCRIPTS_DIR}/render_cloud_init.py" "$VM_NAME" --repo-root "$REPO_ROOT"

log_info "Building seed ISO..."
bash "${SCRIPTS_DIR}/create_seed_iso.sh" "$VM_NAME"

SEED_ISO="${VM_BUILD}/seed.iso"
require_file "$SEED_ISO" "Seed ISO"

# ── Build all QEMU network arguments ──────────────────────────────────────────
# Generate the QEMU additional arguments for ALL networking:
#   - Management NIC: -netdev user with hostfwd for SSH port forwarding
#   - Lab NICs: -netdev socket (TCP listen/connect on localhost lab ports)
QEMU_NET_ARGS="$(python3 -c "
import yaml
with open('${CONFIG_FILE}') as f:
    lab = yaml.safe_load(f)['lab']
vm = lab['vms']['${VM_NAME}']
networks = lab['networks']
ssh_port = vm['ssh_port_forward']
lines = []
for iface in vm['interfaces']:
    net_name = iface['network']
    net = networks[net_name]
    mac = iface['mac']
    ntype = net.get('type', '')
    if net_name == 'mgmt' or ntype == 'emulated':
        lines.append(f'-netdev')
        lines.append(f'user,id=mgmt,hostfwd=tcp::{ssh_port}-:22')
        lines.append(f'-device')
        lines.append(f'virtio-net-pci,netdev=mgmt,mac={mac}')
    elif ntype == 'socket_tcp':
        port = net['listen_port']
        listener = net.get('listener', '')
        lines.append(f'-netdev')
        if listener == '${VM_NAME}':
            lines.append(f'socket,id={net_name},listen=:{port}')
        else:
            lines.append(f'socket,id={net_name},connect=127.0.0.1:{port}')
        lines.append(f'-device')
        lines.append(f'virtio-net-pci,netdev={net_name},mac={mac}')
for l in lines:
    print(l)
")"

# ── Generate AppleScript ──────────────────────────────────────────────────────
DISK_IMG_ABS="$(cd "$(dirname "$DISK_IMG")" && pwd)/$(basename "$DISK_IMG")"
SEED_ISO_ABS="$(cd "$(dirname "$SEED_ISO")" && pwd)/$(basename "$SEED_ISO")"

# Seed ISO must be a UTM-configured drive (not only a raw -drive in QEMU args).
# UTM’s sandbox only reliably allows QEMU to open files registered as VM drives;
# a file copied into *.utm/Data/ and passed via extra QEMU args often fails with
# "Operation not permitted" on macOS.

# Build the QEMU-additional-arguments lines for the AppleScript
QEMU_ARGS_AS=""
while IFS= read -r arg_line; do
    [[ -z "$arg_line" ]] && continue
    QEMU_ARGS_AS+="    set qemuAddArgs to qemuAddArgs & {{argument string:\"${arg_line}\"}}"$'\n'
done <<< "$QEMU_NET_ARGS"

APPLESCRIPT=$(cat <<APPLESCRIPT_EOF
tell application "UTM"
    set cloudImg to POSIX file "${DISK_IMG_ABS}"
    set seedIso to POSIX file "${SEED_ISO_ABS}"

    -- Boot disk first, then NoCloud seed (UTM bookmarks both for the sandbox)
    set vm to make new virtual machine with properties {backend:qemu, configuration:{name:"${VM_NAME}", architecture:"${UTM_ARCH}", drives:{{source:cloudImg}, {source:seedIso}}}}

    set config to configuration of vm
    set memory of config to ${MEM}
    set cpu cores of config to ${CPU}
    set hypervisor of config to ${USE_HYPERVISOR}
    set uefi of config to true

    -- Remove UTM-managed networking; we handle it entirely via QEMU args
    set network interfaces of config to {}

    set qemuAddArgs to qemu additional arguments of config
${QEMU_ARGS_AS}
    set qemu additional arguments of config to qemuAddArgs

    update configuration of vm with config
end tell
APPLESCRIPT_EOF
)

log_info "Creating VM '${VM_NAME}' via AppleScript..."
ensure_utm_running
sleep 2

SCRIPT_FILE="${VM_BUILD}/create_vm.applescript"
printf '%s\n' "$APPLESCRIPT" > "$SCRIPT_FILE"

if ! osascript "$SCRIPT_FILE" 2>"${VM_BUILD}/create_vm_err.log"; then
    log_error "AppleScript failed. Error output:"
    cat "${VM_BUILD}/create_vm_err.log" >&2
    die "Failed to create VM '${VM_NAME}'"
fi

# ── Verify ────────────────────────────────────────────────────────────────────
if vm_exists "$VM_NAME"; then
    log_ok "VM '${VM_NAME}' created successfully"
else
    log_warn "VM '${VM_NAME}' not yet visible in utmctl list — it may take a moment for UTM to register it"
fi
