#!/usr/bin/env bash
# Runs ON the server VM. Builds / tears down the TARGET POOL for the recon and
# lateral-movement scenarios: one network namespace per target host on the server
# segment (10.10.2.0/24), each running a tiny listener on its "open" ports.
#
# Mirror of scripts/episode_netns.sh (which hosts the ATTACKER population on the
# client): same L3-routing + proxy-ARP trick, here on the server's netB NIC. A
# compromised client host (10.10.1.x) reaching a target (10.10.2.x) therefore
# crosses the router, so the Zeek sensor observes every peer-to-peer flow —
# intra-segment traffic would be invisible to a router-based sensor.
#
# Usage (plan.json is produced by scripts/plan_episode.py; needs a "targets" list):
#   server_netns.sh setup    <plan.json>
#   server_netns.sh teardown <plan.json>

set -uo pipefail

CMD="${1:?setup|teardown}"; PLAN="${2:?plan.json}"
LISTENER="${HOME}/target_listener.py"
RESOLVER="${HOME}/dns_resolver.py"      # UDP DNS responder for the kind=dns target

# lab NIC = the interface holding the server's lab-segment address (10.10.2.2).
NETB="$(ip -o -4 addr show | awk '/ 10\.10\.2\.2\//{print $2; exit}')"
[[ -n "$NETB" ]] || { echo "could not find lab NIC (10.10.2.2)"; exit 1; }

# Emit "id ip open_ports_csv" per VISIBLE (server-segment) target ("-" = no open
# ports). Targets placed on the client segment (segment=="client") are the Phase-2
# "invisible" ones; the client VM hosts those via episode_netns.sh instead, so a
# hop to them never crosses the router. (Default segment "server" keeps older
# plans, which have no segment field, fully supported here.)
targets() {
    python3 - "$PLAN" <<'PY'
import json, sys
plan=json.load(open(sys.argv[1]))
for t in plan.get("targets", []):
    if t.get("segment", "server") != "server":
        continue
    ports=",".join(str(p) for p in t.get("open_ports", [])) or "-"
    print(t["id"], t["ip"], ports, t.get("kind", "target"))
PY
}

ns_of() { echo "tns-$1"; }     # netns name from target id
vh_of() { echo "th-$1"; }      # root-side veth (<=15 chars: th-t00)
vn_of() { echo "tn-$1"; }      # ns-side veth

setup() {
    sudo sysctl -qw net.ipv4.ip_forward=1
    sudo sysctl -qw net.ipv4.conf.all.proxy_arp=1
    sudo sysctl -qw "net.ipv4.conf.${NETB}.proxy_arp=1"
    sudo sysctl -qw net.ipv4.conf.all.rp_filter=2
    local n=0
    while read -r id ip ports kind; do
        local ns vh vn; ns="$(ns_of "$id")"; vh="$(vh_of "$id")"; vn="$(vn_of "$id")"
        sudo ip netns del "$ns" 2>/dev/null || true
        sudo ip link del "$vh" 2>/dev/null || true
        sudo ip netns add "$ns"
        sudo ip link add "$vh" type veth peer name "$vn"
        sudo ip link set "$vn" netns "$ns"
        sudo ip link set "$vh" up
        sudo sysctl -qw "net.ipv4.conf.${vh}.proxy_arp=1"
        sudo ip route replace "${ip}/32" dev "$vh"
        sudo ip netns exec "$ns" ip link set lo up
        sudo ip netns exec "$ns" ip link set "$vn" up
        sudo ip netns exec "$ns" ip addr add "${ip}/32" dev "$vn"
        sudo ip netns exec "$ns" ip route add default dev "$vn"
        # Start a listener per open port (closed ports answer RST -> REJ). The DNS
        # resolver target runs the UDP responder instead of the TCP listener.
        if [[ "$ports" != "-" ]]; then
            IFS=',' read -ra plist <<< "$ports"
            for p in "${plist[@]}"; do
                if [[ "$kind" == "dns" ]]; then
                    sudo ip netns exec "$ns" python3 "$RESOLVER" "$p" >/dev/null 2>&1 &
                else
                    sudo ip netns exec "$ns" python3 "$LISTENER" "$p" >/dev/null 2>&1 &
                fi
            done
        fi
        n=$((n+1))
    done < <(targets)
    echo "setup: ${n} target namespaces on ${NETB}"
}

teardown() {
    while read -r id ip ports kind; do
        local ns vh; ns="$(ns_of "$id")"; vh="$(vh_of "$id")"
        sudo ip netns exec "$ns" pkill -f target_listener.py 2>/dev/null || true
        sudo ip netns exec "$ns" pkill -f dns_resolver.py 2>/dev/null || true
        sudo ip netns del "$ns" 2>/dev/null || true
        sudo ip link del "$vh" 2>/dev/null || true
        sudo ip route del "${ip}/32" dev "$vh" 2>/dev/null || true
    done < <(targets)
    echo "teardown: removed target namespaces"
}

case "$CMD" in
    setup)    setup ;;
    teardown) teardown ;;
    *)        echo "Usage: $0 setup|teardown <plan.json>"; exit 1 ;;
esac
