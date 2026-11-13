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

# Emit one host per line:
#   id ip role tport rpm jit ci cj pb rpc spm aclass \
#   uo ui uj xo xi xj umode ubb ubc xmode xbb xbc pt pp pint ppass
# (tport = labeled attack port; aclass = attack class; u* = benign-twin upload
#  knobs; x* = exfil upload knobs; *mode = drip|bulk; *bb/*bc = bulk bytes/count;
#  pt = peer targets csv ("-"=none); pp = peer ports csv; pint = probe gap ms;
#  ppass = sweep passes, 0 = loop for the whole duration [recon/lateral];
#  ppush = tool-push bytes, 0 = connect-only [lateral/admin-twin push])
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
          1 if k.get("service_port_match") else 0,
          h.get("attack_class","benign"),
          k.get("upload_object_bytes",500000), k.get("upload_interval_s",45),
          k.get("upload_jitter_pct",50),
          k.get("exfil_object_bytes",500000), k.get("exfil_interval_s",45),
          k.get("exfil_jitter_pct",50),
          k.get("upload_mode","drip"), k.get("upload_bulk_bytes",50000000),
          k.get("upload_bulk_count",2),
          k.get("exfil_mode","drip"), k.get("exfil_bulk_bytes",50000000),
          k.get("exfil_bulk_count",2),
          k.get("peer_targets") or "-", k.get("peer_ports") or "-",
          k.get("peer_interval_ms",6000), k.get("peer_passes",0),
          k.get("peer_push_bytes",0))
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
    while read -r id ip role tport rpm jit ci cj pb rpc spm aclass uo ui uj xo xi xj umode ubb ubc xmode xbb xbc pt pp pint ppass ppush; do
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
    while read -r id ip role tport rpm jit ci cj pb rpc spm aclass uo ui uj xo xi xj umode ubb ubc xmode xbb xbc pt pp pint ppass ppush; do
        local ns; ns="$(ns_of "$id")"
        sudo ip netns exec "$ns" env \
            REQUESTS_PER_MIN="$rpm" JITTER_PCT="$jit" \
            CHECK_IN_INTERVAL_S="$ci" C2_JITTER_PCT="$cj" \
            PAYLOAD_BYTES="$pb" REQUESTS_PER_CHECKIN="$rpc" \
            SERVICE_PORT_MATCH="$spm" \
            ATTACK_CLASS="$aclass" \
            CLOUD_UPLOAD_PORT="${CLOUD_UPLOAD_PORT:-0}" CLOUD_EXFIL_PORT="${CLOUD_EXFIL_PORT:-0}" \
            UPLOAD_MODE="$umode" UPLOAD_OBJECT_BYTES="$uo" UPLOAD_INTERVAL_S="$ui" \
            UPLOAD_JITTER_PCT="$uj" UPLOAD_BULK_BYTES="$ubb" UPLOAD_BULK_COUNT="$ubc" \
            EXFIL_MODE="$xmode" EXFIL_OBJECT_BYTES="$xo" EXFIL_INTERVAL_S="$xi" \
            EXFIL_JITTER_PCT="$xj" EXFIL_BULK_BYTES="$xbb" EXFIL_BULK_COUNT="$xbc" \
            PEER_TARGETS="$pt" PEER_PORTS="$pp" PEER_INTERVAL_MS="$pint" PEER_PASSES="$ppass" \
            PEER_PUSH_BYTES="$ppush" \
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
    while read -r id ip role tport rpm jit ci cj pb rpc spm aclass uo ui uj xo xi xj umode ubb ubc xmode xbb xbc pt pp pint ppass ppush; do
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
