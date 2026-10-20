#!/usr/bin/env bash
# Runs ON the client VM. Builds / tears down one network namespace per simulated
# host and launches a host_agent in each. Each namespace reaches the lab segment
# by L3 ROUTING + proxy-ARP (not bridging): frames egress the client's lab NIC
# with the NIC's own MAC (VirtualBox internal networks drop foreign source MACs),
# while the host keeps its own source IP. That is what lets curl AND chisel inside
# the namespace source from the per-host IP. See docs/episodes.md.
#
# Usage (plan.json is produced by scripts/plan_episode.py):
#   episode_netns.sh setup    <plan.json>
#   episode_netns.sh launch   <plan.json> <total_s> <warmup_s> <attack_s> <stop_file> <log_dir>
#   episode_netns.sh teardown <plan.json> <stop_file>

set -uo pipefail

CMD="${1:?setup|launch|teardown}"; PLAN="${2:?plan.json}"
AGENT="${HOME}/host_agent.sh"

# lab NIC = the interface holding the client's lab-segment address (10.10.1.2).
NETA="$(ip -o -4 addr show | awk '/ 10\.10\.1\.2\//{print $2; exit}')"
[[ -n "$NETA" ]] || { echo "could not find lab NIC (10.10.1.2)"; exit 1; }
GW="10.10.1.1"

# Emit "id ip role tunnel_port rpm jit ci cj pb rpc" per host from the plan.
hosts() {
    python3 - "$PLAN" <<'PY'
import json, sys
plan=json.load(open(sys.argv[1]))
for h in plan["hosts"]:
    k=h["knobs"]
    print(h["id"], h["ip"], h["role"], h["tunnel_port"],
          k.get("requests_per_min",12), k.get("jitter_pct",40),
          k.get("check_in_interval_s",30), k.get("c2_jitter_pct",20),
          k.get("payload_bytes",512), k.get("requests_per_checkin",3),
          1 if k.get("service_port_match") else 0)
PY
}

ns_of() { echo "ns-$1"; }      # netns name from host id
vh_of() { echo "vh-$1"; }      # root-side veth (<=15 chars: vh-h00)
vn_of() { echo "vn-$1"; }      # ns-side veth

setup() {
    sudo sysctl -qw net.ipv4.ip_forward=1
    sudo sysctl -qw net.ipv4.conf.all.proxy_arp=1
    sudo sysctl -qw "net.ipv4.conf.${NETA}.proxy_arp=1"
    sudo sysctl -qw net.ipv4.conf.all.rp_filter=2
    while read -r id ip role tport rpm jit ci cj pb rpc spm; do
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
    done < <(hosts)
    echo "setup: $(hosts | wc -l | tr -d ' ') namespaces on ${NETA}"
}

launch() {
    local total="$3" warmup="$4" attack="$5" stop="$6" logdir="$7"
    rm -f "$stop"; mkdir -p "$logdir"
    while read -r id ip role tport rpm jit ci cj pb rpc spm; do
        local ns; ns="$(ns_of "$id")"
        sudo ip netns exec "$ns" env \
            REQUESTS_PER_MIN="$rpm" JITTER_PCT="$jit" \
            CHECK_IN_INTERVAL_S="$ci" C2_JITTER_PCT="$cj" \
            PAYLOAD_BYTES="$pb" REQUESTS_PER_CHECKIN="$rpc" \
            SERVICE_PORT_MATCH="$spm" \
            bash "$AGENT" "$role" "$ENDPOINT_IP" "$BENIGN_PORT" "$tport" \
                "$total" "$warmup" "$attack" "$stop" "${logdir}/${id}" \
            >/dev/null 2>&1 &
    done < <(hosts)
    echo "launch: started $(hosts | wc -l | tr -d ' ') host agents"
}

teardown() {
    local stop="$3"
    [[ -n "${stop:-}" ]] && touch "$stop"
    sudo pkill -f host_agent.sh 2>/dev/null || true
    while read -r id ip role tport rpm jit ci cj pb rpc spm; do
        local ns vh; ns="$(ns_of "$id")"; vh="$(vh_of "$id")"
        sudo ip netns exec "$ns" pkill -x chisel 2>/dev/null || true
        sudo ip netns del "$ns" 2>/dev/null || true
        sudo ip link del "$vh" 2>/dev/null || true
        sudo ip route del "${ip}/32" dev "$vh" 2>/dev/null || true
    done < <(hosts)
    echo "teardown: removed namespaces"
}

case "$CMD" in
    setup)    setup ;;
    launch)   : "${ENDPOINT_IP:?}" "${BENIGN_PORT:?}"; launch "$@" ;;
    teardown) teardown "$@" ;;
    *)        echo "Usage: $0 setup|launch|teardown <plan.json> ..."; exit 1 ;;
esac
