#!/usr/bin/env bash
# Create a single VirtualBox VM from lab.yaml.
# Usage: create_vm.sh <vm_name>
#
# Sequence:
#   1. Render cloud-init configs and build NoCloud seed ISO
#   2. Clone the base VDI (built by bootstrap.sh) into the VM build dir
#   3. VBoxManage createvm / modifyvm (CPU, RAM, EFI, NICs, port-forwards)
#   4. Attach VDI + seed ISO via a SATA controller

set -euo pipefail
source "$(dirname "$0")/lib.sh"

VM_NAME="${1:?Usage: create_vm.sh <vm_name>}"
VM_BUILD="${BUILD_DIR}/vms/${VM_NAME}"

# ── Guard: already exists? ────────────────────────────────────────────────────
if vm_exists "$VM_NAME"; then
    log_warn "VM '${VM_NAME}' already exists. Skipping creation (use 'make destroy' first to recreate)."
    exit 0
fi

# ── Read config ───────────────────────────────────────────────────────────────
IMAGE_FILE="$(yaml_get "$CONFIG_FILE" '.lab.defaults.os.cloud_image_file')"
BASE_VDI="${BUILD_DIR}/images/${IMAGE_FILE%.img}.vdi"
require_file "$BASE_VDI" "Base VDI (run 'make bootstrap' first)"

CPU="$(yaml_get  "$CONFIG_FILE" ".lab.vms.${VM_NAME}.cpu"    2>/dev/null || yaml_get "$CONFIG_FILE" '.lab.defaults.cpu')"
MEM="$(yaml_get  "$CONFIG_FILE" ".lab.vms.${VM_NAME}.memory" 2>/dev/null || yaml_get "$CONFIG_FILE" '.lab.defaults.memory')"
SSH_PORT="$(yaml_get "$CONFIG_FILE" ".lab.vms.${VM_NAME}.ssh_port_forward")"

# ── Render cloud-init & build seed ISO ────────────────────────────────────────
CI_BUILD="${BUILD_DIR}/${VM_NAME}"
mkdir -p "$CI_BUILD"
log_info "Rendering cloud-init templates for ${VM_NAME}..."
python3 "${SCRIPTS_DIR}/render_cloud_init.py" "$VM_NAME" --repo-root "$REPO_ROOT"

log_info "Building seed ISO..."
bash "${SCRIPTS_DIR}/create_seed_iso.sh" "$VM_NAME"
SEED_ISO="${CI_BUILD}/seed.iso"
require_file "$SEED_ISO" "Seed ISO"

# ── Create VM ─────────────────────────────────────────────────────────────────
mkdir -p "${BUILD_DIR}/vms"
log_info "Creating VM '${VM_NAME}' (${CPU} CPU, ${MEM} MiB)..."
VBoxManage createvm --name "$VM_NAME" --ostype Ubuntu_64 --register \
    --basefolder "${BUILD_DIR}/vms" >/dev/null

# ── Clone base VDI into the VM's folder (created by createvm) ────────────────
VM_VDI="${VM_BUILD}/${VM_NAME}.vdi"
if [[ -f "$VM_VDI" ]]; then
    log_info "Stale VDI present — removing: ${VM_VDI}"
    VBoxManage closemedium disk "$VM_VDI" --delete 2>/dev/null || rm -f "$VM_VDI"
fi
log_info "Cloning base VDI → ${VM_VDI}"
VBoxManage clonemedium disk "$BASE_VDI" "$VM_VDI" --format VDI >/dev/null

VBoxManage modifyvm "$VM_NAME" \
    --cpus "$CPU" \
    --memory "$MEM" \
    --ioapic on \
    --firmware efi \
    --rtcuseutc on \
    --graphicscontroller vmsvga \
    --vram 16 \
    --audio-driver none \
    --usb off

# Serial console → file. Ubuntu cloud images log to ttyS0; on a headless host
# this is the only way to see boot/cloud-init output when SSH never comes up.
VBoxManage modifyvm "$VM_NAME" --uart1 0x3F8 4 --uartmode1 file "${VM_BUILD}/console.log"

# ── Configure NICs from lab.yaml ──────────────────────────────────────────────
# NIC1 is always the management NAT with SSH port-forward.
# Subsequent NICs are VirtualBox internal networks (intnet) for lab segments.
NIC_SCRIPT="$(python3 - "$CONFIG_FILE" "$VM_NAME" "$SSH_PORT" <<'PY'
import sys, shlex, yaml
config_path, vm_name, ssh_port = sys.argv[1], sys.argv[2], sys.argv[3]
with open(config_path) as f:
    lab = yaml.safe_load(f)["lab"]
vm = lab["vms"][vm_name]
networks = lab["networks"]

def mac_hex(s):
    return s.replace(":", "").replace("-", "").upper()

def q(s):
    return shlex.quote(str(s))

lines = []
for i, iface in enumerate(vm["interfaces"], start=1):
    net_name = iface["network"]
    net = networks[net_name]
    mac = mac_hex(iface["mac"])
    if net_name == "mgmt" or net.get("type") == "nat":
        lines.append(f'VBoxManage modifyvm {q(vm_name)} --nic{i} nat --nictype{i} virtio --macaddress{i} {mac} --cableconnected{i} on')
        lines.append(f'VBoxManage modifyvm {q(vm_name)} --natpf{i} {q(f"ssh,tcp,127.0.0.1,{ssh_port},,22")}')
    elif net.get("type") == "intnet":
        intnet = net["intnet_name"]
        lines.append(f'VBoxManage modifyvm {q(vm_name)} --nic{i} intnet --intnet{i} {q(intnet)} --nictype{i} virtio --macaddress{i} {mac} --cableconnected{i} on')
    else:
        sys.stderr.write(f'unknown network type for {net_name}\n')
        sys.exit(1)

# Disable any unused NIC slots (VirtualBox VMs have 8 NICs total)
for i in range(len(vm["interfaces"]) + 1, 9):
    lines.append(f'VBoxManage modifyvm {q(vm_name)} --nic{i} none')

print("\n".join(lines))
PY
)"
eval "$NIC_SCRIPT"

# ── Attach storage ────────────────────────────────────────────────────────────
log_info "Attaching disk and seed ISO..."
VBoxManage storagectl "$VM_NAME" --name SATA --add sata --controller IntelAhci --portcount 2 --bootable on

VBoxManage storageattach "$VM_NAME" --storagectl SATA --port 0 --device 0 \
    --type hdd --medium "$VM_VDI"

VBoxManage storageattach "$VM_NAME" --storagectl SATA --port 1 --device 0 \
    --type dvddrive --medium "$SEED_ISO"

# ── Verify ────────────────────────────────────────────────────────────────────
if vm_exists "$VM_NAME"; then
    log_ok "VM '${VM_NAME}' created successfully"
else
    die "VM '${VM_NAME}' not visible in VBoxManage list vms"
fi
