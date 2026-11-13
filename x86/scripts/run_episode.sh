#!/usr/bin/env bash
# Orchestrate one EPISODE: a population of simulated hosts (many benign, a few
# compromised) on the client's lab segment, each a routed network namespace with
# its own source IP. Produces a per-flow labeled dataset plus per-host labels, so
# the ML task can be per-IP ("is this origin malicious") with grouped splits.
# Runs on the lab host; drives the VMs over SSH. Output: build/datasets/<ep-id>/.
#
#   1. plan the episode (seeded) -> plan.json (hosts, roles, per-host knobs)
#   2. build one netns per host on the client (routed + proxy-ARP)
#   3. start c2 (content server + chisel) and Zeek on the router
#   4. launch a host_agent in each netns; benign browse throughout, compromised
#      hosts beacon during the attack window
#   5. record the attack window (router clock), tear down, collect logs
#   6. label: per-flow (benign / protocol_tunneling) + per-host (role)
#
# Usage: run_episode.sh [episode_config.yaml] [--seed N]

set -euo pipefail
source "$(dirname "$0")/lib.sh"

EPISODE_FILE="${1:-${REPO_ROOT}/config/episodes/default.yaml}"
[[ "${1:-}" == --* ]] && EPISODE_FILE="${REPO_ROOT}/config/episodes/default.yaml"
require_file "$EPISODE_FILE" "Episode file"
SEED_ARG=()
[[ "${1:-}" == "--seed" ]] && SEED_ARG=(--seed "${2:?seed value}")
[[ "${2:-}" == "--seed" ]] && SEED_ARG=(--seed "${3:?seed value}")

SSH_CONFIG="${HOST_SSH_DIR}/config.generated"
ssh_do() { bash "${SCRIPTS_DIR}/ssh_vm.sh" "$1" "$2"; }
router_now() { ssh_do router "date +%s.%N" 2>/dev/null | tr -d '[:space:]'; }

vm_lab_ip() {
    python3 - "$CONFIG_FILE" "$1" <<'PY'
import sys, yaml
lab=yaml.safe_load(open(sys.argv[1]))["lab"]
for iface in lab["vms"][sys.argv[2]]["interfaces"]:
    if iface["network"]!="mgmt" and iface.get("ip"):
        print(iface["ip"].split("/")[0]); break
PY
}
pget() { python3 -c "import json,sys;print(json.load(open('$1'))$2)"; }

# ── Plan ─────────────────────────────────────────────────────────────────────────
ENDPOINT="$(python3 -c "import sys;sys.path.insert(0,'${SCRIPTS_DIR}');import plan_episode as pe;print(pe.load_config('$EPISODE_FILE')['episode']['endpoint'])")"
ENDPOINT_IP="$(vm_lab_ip "$ENDPOINT")"
[[ -n "$ENDPOINT_IP" ]] || die "Could not resolve endpoint IP for '$ENDPOINT'"

TMP_PLAN="$(mktemp)"
python3 "${SCRIPTS_DIR}/plan_episode.py" --config "$EPISODE_FILE" \
    --endpoint-ip "$ENDPOINT_IP" --out "$TMP_PLAN" "${SEED_ARG[@]+"${SEED_ARG[@]}"}"

EPISODE_ID="$(pget "$TMP_PLAN" "['episode_id']")"
BENIGN_PORT="$(pget "$TMP_PLAN" "['ports']['benign']")"
TUNNEL_PORT="$(pget "$TMP_PLAN" "['ports']['tunnel_mismatch']")"
TUNNEL_MATCH_PORT="$(pget "$TMP_PLAN" "['ports'].get('tunnel_match',8081)")"
CLOUD_UPLOAD_PORT="$(pget "$TMP_PLAN" "['ports'].get('cloud_upload',0)")"
CLOUD_EXFIL_PORT="$(pget "$TMP_PLAN" "['ports'].get('cloud_exfil',0)")"
PAYLOAD_PORT="$(pget "$TMP_PLAN" "['ports'].get('payload',0)")"
MAIL_IP="$(python3 -c "import json;m=json.load(open('$TMP_PLAN')).get('mail');print(m['ip'] if m else '-')")"
MAIL_PORT="$(python3 -c "import json;m=json.load(open('$TMP_PLAN')).get('mail');print(m['poll_port'] if m else 143)")"
DNS_RESOLVER_IP="$(python3 -c "import json;d=json.load(open('$TMP_PLAN')).get('dns');print(d['ip'] if d else '-')")"
DNS_PORT="$(python3 -c "import json;d=json.load(open('$TMP_PLAN')).get('dns');print(d['port'] if d else 53)")"
DNS_DOMAINS="$(python3 -c "import json;d=json.load(open('$TMP_PLAN')).get('dns');print(','.join(d['domains']) if d else 'www.example.com')")"
N_TARGETS="$(python3 -c "import json;print(len(json.load(open('$TMP_PLAN')).get('targets',[])))")"
# Phase 2: targets split across segments. VISIBLE (server-segment) ones are hosted
# on the server; INVISIBLE (client-segment) ones are hosted on the client by
# episode_netns.sh so their hops never cross the sensor. Server ops gate on VISIBLE.
N_VISIBLE="$(python3 -c "import json;print(sum(1 for t in json.load(open('$TMP_PLAN')).get('targets',[]) if t.get('segment','server')=='server'))")"
WARMUP_S="$(pget "$TMP_PLAN" "['schedule']['warmup_s']")"
ATTACK_S="$(pget "$TMP_PLAN" "['schedule']['attack_duration_s']")"
COOLDOWN_S="$(pget "$TMP_PLAN" "['schedule']['cooldown_s']")"
TOTAL_S=$(( WARMUP_S + ATTACK_S + COOLDOWN_S ))

OUT="${BUILD_DIR}/datasets/${EPISODE_ID}"
mkdir -p "${OUT}/zeek" "${OUT}/host-logs"
cp "$TMP_PLAN" "${OUT}/plan.json"; rm -f "$TMP_PLAN"
PLAN="${OUT}/plan.json"
REMOTE_PLAN="~/episode_plan.json"
STOP_FILE="/tmp/episode_stop"
REMOTE_LOGDIR="/tmp/episode-logs"

log_info "=== Episode ${EPISODE_ID} ==="
log_info "endpoint ${ENDPOINT} (${ENDPOINT_IP}); benign :${BENIGN_PORT}, tunnel :${TUNNEL_PORT}, http-sink :${TUNNEL_MATCH_PORT}, cloud-upload :${CLOUD_UPLOAD_PORT}, cloud-exfil :${CLOUD_EXFIL_PORT}"
log_info "schedule warmup ${WARMUP_S}s / attack ${ATTACK_S}s / cooldown ${COOLDOWN_S}s"

# ── Deploy ────────────────────────────────────────────────────────────────────────
bash "${SCRIPTS_DIR}/generate_ssh_config.sh" >/dev/null
bash "${SCRIPTS_DIR}/install_chisel.sh" client
bash "${SCRIPTS_DIR}/install_chisel.sh" "$ENDPOINT"

log_info "Deploying episode scripts..."
scp -q -F "$SSH_CONFIG" "${REPO_ROOT}/activities/episode/host_agent.sh" "client:~/host_agent.sh"
scp -q -F "$SSH_CONFIG" "${SCRIPTS_DIR}/episode_netns.sh" "client:~/episode_netns.sh"
scp -q -F "$SSH_CONFIG" "$PLAN" "client:${REMOTE_PLAN#\~/}"
scp -q -F "$SSH_CONFIG" "${REPO_ROOT}/activities/benign/content_server.py" "${ENDPOINT}:~/content_server.py"
scp -q -F "$SSH_CONFIG" "${REPO_ROOT}/activities/malicious/c2_endpoint.sh" "${ENDPOINT}:~/c2_endpoint.sh"
if [[ "$N_TARGETS" -gt 0 ]]; then
    # The client always needs the listener too, for any invisible (client-segment)
    # targets episode_netns.sh will host.
    scp -q -F "$SSH_CONFIG" "${REPO_ROOT}/activities/benign/target_listener.py" "client:~/target_listener.py"
fi
if [[ "$N_VISIBLE" -gt 0 ]]; then
    log_info "Deploying target pool (${N_VISIBLE} visible of ${N_TARGETS}) to the server..."
    scp -q -F "$SSH_CONFIG" "${SCRIPTS_DIR}/server_netns.sh" "server:~/server_netns.sh"
    scp -q -F "$SSH_CONFIG" "${REPO_ROOT}/activities/benign/target_listener.py" "server:~/target_listener.py"
    scp -q -F "$SSH_CONFIG" "${REPO_ROOT}/activities/benign/dns_resolver.py" "server:~/dns_resolver.py"
    scp -q -F "$SSH_CONFIG" "$PLAN" "server:${REMOTE_PLAN#\~/}"
fi

cleanup() {
    log_info "Cleaning up episode..."
    ssh_do client "bash ~/episode_netns.sh teardown ${REMOTE_PLAN} ${STOP_FILE}" || true
    ssh_do "$ENDPOINT" "bash ~/c2_endpoint.sh stop" || true
    [[ "$N_VISIBLE" -gt 0 ]] && ssh_do server "bash ~/server_netns.sh teardown ${REMOTE_PLAN}" || true
    bash "${SCRIPTS_DIR}/stop_zeek_router.sh" || true
}
trap cleanup EXIT

# ── Build namespaces + start endpoint and sensor ───────────────────────────────────
log_info "Building host namespaces on the client..."
ssh_do client "bash ~/episode_netns.sh setup ${REMOTE_PLAN}"
if [[ "$N_VISIBLE" -gt 0 ]]; then
    log_info "Building target pool on the server..."
    ssh_do server "bash ~/server_netns.sh setup ${REMOTE_PLAN}"
fi
ssh_do "$ENDPOINT" "bash ~/c2_endpoint.sh start ${BENIGN_PORT} ${TUNNEL_PORT} ${TUNNEL_MATCH_PORT} ${CLOUD_UPLOAD_PORT} ${CLOUD_EXFIL_PORT} ${PAYLOAD_PORT}"
ZEEK_FILTER="net 10.10.0.0/16" bash "${SCRIPTS_DIR}/run_zeek_router.sh"

# ── Launch the population ──────────────────────────────────────────────────────────
T0="$(router_now)"
log_info "Launching ${TOTAL_S}s episode (host agents)..."
ssh_do client "ENDPOINT_IP=${ENDPOINT_IP} BENIGN_PORT=${BENIGN_PORT} CLOUD_UPLOAD_PORT=${CLOUD_UPLOAD_PORT} CLOUD_EXFIL_PORT=${CLOUD_EXFIL_PORT} MAIL_IP=${MAIL_IP} MAIL_PORT=${MAIL_PORT} DNS_RESOLVER_IP=${DNS_RESOLVER_IP} DNS_PORT=${DNS_PORT} DNS_DOMAINS='${DNS_DOMAINS}' bash ~/episode_netns.sh launch ${REMOTE_PLAN} ${TOTAL_S} ${WARMUP_S} ${ATTACK_S} ${STOP_FILE} ${REMOTE_LOGDIR}" \
    || log_warn "launch returned non-zero (continuing)"

# Attack window on the router clock, with margins for per-host jitter/startup.
ATTACK_START="$(python3 -c "print(${T0} + ${WARMUP_S} - 5)")"
ATTACK_END="$(python3 -c "print(${T0} + ${WARMUP_S} + ${ATTACK_S} + 15)")"

log_info "Capturing for ${TOTAL_S}s (+10s drain)..."
sleep "$(( TOTAL_S + 10 ))"

# ── Stop + collect ─────────────────────────────────────────────────────────────────
ssh_do client "bash ~/episode_netns.sh teardown ${REMOTE_PLAN} ${STOP_FILE}" || log_warn "teardown non-zero"
ssh_do "$ENDPOINT" "bash ~/c2_endpoint.sh stop" || true
[[ "$N_VISIBLE" -gt 0 ]] && ssh_do server "bash ~/server_netns.sh teardown ${REMOTE_PLAN}" || true
sleep 2
bash "${SCRIPTS_DIR}/stop_zeek_router.sh"
trap - EXIT

log_info "Collecting Zeek logs + host logs..."
scp -q -F "$SSH_CONFIG" "router:/opt/zeek-demo/logs/*.log" "${OUT}/zeek/" || die "No Zeek logs collected"
scp -q -r -F "$SSH_CONFIG" "client:${REMOTE_LOGDIR}/*" "${OUT}/host-logs/" 2>/dev/null || true

# ── Ground truth: record the attack window into the plan ────────────────────────────
python3 - "$PLAN" "$ATTACK_START" "$ATTACK_END" "$T0" "$WARMUP_S" <<'PY'
import json, sys
p=sys.argv[1]; d=json.load(open(p))
d["attack_window"]={"start":float(sys.argv[2]),"end":float(sys.argv[3])}
# full_chain: convert each stage's relative window (offset from the START of the
# attack window) to an absolute [start,end] on the router clock, so the labeler
# can assign per-stage labels without touching the traffic. Anchor = T0 + warmup;
# margins (±5s) absorb per-host startup/jitter, matching attack_window's margins.
t0=float(sys.argv[4]); warmup=float(sys.argv[5]); anchor=t0+warmup
for h in d.get("hosts", []):
    stages=h.get("knobs", {}).get("stages")
    if not stages:
        continue
    for s in stages:
        s["abs_start"]=anchor+float(s["rel_start"])-5.0
        s["abs_end"]=anchor+float(s["rel_end"])+5.0
json.dump(d, open(p,"w"), indent=2)
PY

# ── Label ───────────────────────────────────────────────────────────────────────
log_info "Labeling flows (per-flow + per-host)..."
python3 "${REPO_ROOT}/labeling/label_episode.py" \
    --logs "${OUT}/zeek" --plan "$PLAN" \
    --flows-out "${OUT}/labeled_flows.csv" --hosts-out "${OUT}/host_labels.csv"

echo ""
log_ok "Episode complete. Dataset: ${OUT}/"
log_info "  plan.json, labeled_flows.csv, host_labels.csv, zeek/*.log, host-logs/"
