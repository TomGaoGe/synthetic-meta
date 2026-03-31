#!/usr/bin/env bash
# Detect which Linux interface names on the router correspond to the lab
# networks (netA, netB) by matching MAC addresses from the configuration.
# Usage: detect_router_iface.sh
#
# Output: two lines of the form "netA <iface_name>" and "netB <iface_name>"

set -euo pipefail
source "$(dirname "$0")/lib.sh"

SSH_CMD="bash ${SCRIPTS_DIR}/ssh_vm.sh router"

# Read expected MACs from config
NETA_MAC="$(python3 -c "
import yaml
with open('${CONFIG_FILE}') as f:
    lab = yaml.safe_load(f)['lab']
for iface in lab['vms']['router']['interfaces']:
    if iface['network'] == 'netA':
        print(iface['mac'].lower())
        break
")"

NETB_MAC="$(python3 -c "
import yaml
with open('${CONFIG_FILE}') as f:
    lab = yaml.safe_load(f)['lab']
for iface in lab['vms']['router']['interfaces']:
    if iface['network'] == 'netB':
        print(iface['mac'].lower())
        break
")"

# Query the router for interface-to-MAC mappings
IFACE_MAP="$($SSH_CMD "ip -o link show | awk -F': ' '{print \$2}' | while read -r iface; do mac=\$(cat /sys/class/net/\$iface/address 2>/dev/null || echo none); echo \$iface \$mac; done")"

NETA_IFACE=""
NETB_IFACE=""
while read -r iface mac; do
    if [[ "$mac" == "$NETA_MAC" ]]; then
        NETA_IFACE="$iface"
    elif [[ "$mac" == "$NETB_MAC" ]]; then
        NETB_IFACE="$iface"
    fi
done <<< "$IFACE_MAP"

if [[ -z "$NETA_IFACE" || -z "$NETB_IFACE" ]]; then
    log_warn "Could not detect all lab interfaces on router."
    log_warn "  netA MAC=${NETA_MAC} → iface=${NETA_IFACE:-NOT FOUND}"
    log_warn "  netB MAC=${NETB_MAC} → iface=${NETB_IFACE:-NOT FOUND}"
    exit 1
fi

log_ok "netA → ${NETA_IFACE}  (MAC: ${NETA_MAC})"
log_ok "netB → ${NETB_IFACE}  (MAC: ${NETB_MAC})"
echo "netA ${NETA_IFACE}"
echo "netB ${NETB_IFACE}"
