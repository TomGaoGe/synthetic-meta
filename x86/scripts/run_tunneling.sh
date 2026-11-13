#!/usr/bin/env bash
# Orchestrate the protocol-tunneling scenario end to end and emit a labeled
# dataset. Runs on the lab host (the machine that owns the VMs); drives the VMs
# over SSH via ssh_vm.sh. Output: build/datasets/<run-id>/.
#
#   1. read knobs from config/scenarios/tunneling.yaml, resolve actor IPs
#   2. install chisel + deploy generators to attacker (client) and endpoint (c2)
#   3. start Zeek on the router with a lab-only capture filter
#   4. schedule: warmup (benign twin only) -> attack (tunnel + twin) -> cooldown
#   5. record a ground-truth manifest (router clock), stop Zeek, collect logs
#   6. join logs + manifest -> labeled.csv

set -euo pipefail
source "$(dirname "$0")/lib.sh"

SCENARIO_FILE="${SCENARIO_FILE:-${REPO_ROOT}/config/scenarios/tunneling.yaml}"
require_file "$SCENARIO_FILE" "Scenario file"
SSH_CONFIG="${HOST_SSH_DIR}/config.generated"

sget() { yaml_get "$SCENARIO_FILE" "$1"; }

# Non-management IP of a VM (its lab-segment address) from lab.yaml.
vm_lab_ip() {
    python3 - "$CONFIG_FILE" "$1" <<'PY'
import sys, yaml
lab = yaml.safe_load(open(sys.argv[1]))["lab"]
vm = lab["vms"][sys.argv[2]]
for iface in vm["interfaces"]:
    if iface["network"] != "mgmt" and iface.get("ip"):
        print(iface["ip"].split("/")[0]); break
PY
}

router_now() { bash "${SCRIPTS_DIR}/ssh_vm.sh" router "date +%s.%N" 2>/dev/null | tr -d '[:space:]'; }

ssh_do() { bash "${SCRIPTS_DIR}/ssh_vm.sh" "$1" "$2"; }

# ── Read scenario ──────────────────────────────────────────────────────────────
ATTACKER="$(sget '.scenario.actors.attacker')"
ENDPOINT="$(sget '.scenario.actors.endpoint')"
CHECK_IN_INTERVAL_S="$(sget '.scenario.malicious.knobs.check_in_interval_s')"
JITTER_PCT="$(sget '.scenario.malicious.knobs.jitter_pct')"
PAYLOAD_BYTES="$(sget '.scenario.malicious.knobs.payload_bytes')"
REQUESTS_PER_CHECKIN="$(sget '.scenario.malicious.knobs.requests_per_checkin')"
PORT_MATCH="$(sget '.scenario.malicious.knobs.service_port_match')"
BENIGN_GEN="$(sget '.scenario.benign_twin.generator')"       # web_browse | ghosts
BENIGN_RPM="$(sget '.scenario.benign_twin.knobs.requests_per_min')"
BENIGN_JITTER="$(sget '.scenario.benign_twin.knobs.jitter_pct')"
WARMUP_S="$(sget '.scenario.schedule.warmup_s')"
ATTACK_DURATION_S="$(sget '.scenario.schedule.attack_duration_s')"
COOLDOWN_S="$(sget '.scenario.schedule.cooldown_s')"
BENIGN_PORT="$(sget '.scenario.ports.benign')"
TUNNEL_MISMATCH_PORT="$(sget '.scenario.ports.tunnel_mismatch')"

ATTACKER_IP="$(vm_lab_ip "$ATTACKER")"
ENDPOINT_IP="$(vm_lab_ip "$ENDPOINT")"
[[ -n "$ATTACKER_IP" && -n "$ENDPOINT_IP" ]] || die "Could not resolve actor IPs from lab.yaml"

# service_port_match=true -> tunnel reuses the benign port (hard to tell apart);
# false -> tunnel on a port whose expected service disagrees with chisel's HTTP.
if [[ "$PORT_MATCH" == "True" || "$PORT_MATCH" == "true" ]]; then
    TUNNEL_PORT="$BENIGN_PORT"
else
    TUNNEL_PORT="$TUNNEL_MISMATCH_PORT"
fi

RUN_ID="tunnel-$(date +%Y%m%d-%H%M%S)"
OUT="${BUILD_DIR}/datasets/${RUN_ID}"
mkdir -p "${OUT}/zeek"

log_info "=== Protocol-tunneling scenario: ${RUN_ID} ==="
log_info "attacker ${ATTACKER} (${ATTACKER_IP}) -> endpoint ${ENDPOINT} (${ENDPOINT_IP})"
log_info "tunnel port ${TUNNEL_PORT} (service_port_match=${PORT_MATCH}), benign port ${BENIGN_PORT}"

# ── Deploy ──────────────────────────────────────────────────────────────────────
bash "${SCRIPTS_DIR}/generate_ssh_config.sh" >/dev/null
bash "${SCRIPTS_DIR}/install_chisel.sh" "$ATTACKER"
bash "${SCRIPTS_DIR}/install_chisel.sh" "$ENDPOINT"

log_info "Deploying generators..."
scp -q -F "$SSH_CONFIG" "${REPO_ROOT}/activities/benign/content_server.py" "${ENDPOINT}:~/content_server.py"
scp -q -F "$SSH_CONFIG" "${REPO_ROOT}/activities/malicious/c2_endpoint.sh" "${ENDPOINT}:~/c2_endpoint.sh"
scp -q -F "$SSH_CONFIG" "${REPO_ROOT}/activities/malicious/tunnel.sh" "${ATTACKER}:~/tunnel.sh"
scp -q -F "$SSH_CONFIG" "${REPO_ROOT}/activities/benign/web_browse.sh" "${ATTACKER}:~/web_browse.sh"
scp -q -F "$SSH_CONFIG" "${REPO_ROOT}/activities/benign/run_ghosts.sh" "${ATTACKER}:~/run_ghosts.sh"

# GHOSTS benign mode: build the Lite client and push a timeline that browses the
# internal content target (so the traffic crosses the sensor).
if [[ "$BENIGN_GEN" == "ghosts" ]]; then
    bash "${SCRIPTS_DIR}/install_ghosts.sh" "$ATTACKER"
    GH_CFG="$(mktemp -d)"
    # GHOSTS fires a burst of ~1-9 page loads per scheduled run, so model the
    # benign rate as bursts-per-minute: with ~5 requests/burst, the inter-burst
    # interval (seconds) is ~ 300/requests_per_min, spread by the jitter knob.
    rpm="${BENIGN_RPM:-12}"; [[ "$rpm" -gt 0 ]] 2>/dev/null || rpm=12
    base_s=$(( 300 / rpm )); (( base_s >= 2 )) || base_s=2
    min_s=$(( base_s * (100 - BENIGN_JITTER) / 100 )); (( min_s >= 1 )) || min_s=1
    max_s=$(( base_s * (100 + BENIGN_JITTER) / 100 )); (( max_s > min_s )) || max_s=$(( min_s + 1 ))
    python3 "${REPO_ROOT}/activities/benign/ghosts_timeline.py" \
        --target "http://${ENDPOINT_IP}:${BENIGN_PORT}" --out "$GH_CFG" \
        --min-interval-s "$min_s" --max-interval-s "$max_s"
    ssh_do "$ATTACKER" "mkdir -p ~/ghosts-lite/config"
    scp -q -F "$SSH_CONFIG" "${GH_CFG}/application.json" "${GH_CFG}/timeline.json" "${ATTACKER}:~/ghosts-lite/config/"
    rm -rf "$GH_CFG"
fi

cleanup() {
    log_info "Cleaning up scenario processes..."
    ssh_do "$ATTACKER" "touch /tmp/benign_stop; bash ~/run_ghosts.sh stop 2>/dev/null; pkill -x chisel 2>/dev/null; true" || true
    ssh_do "$ENDPOINT" "bash ~/c2_endpoint.sh stop" || true
    bash "${SCRIPTS_DIR}/stop_zeek_router.sh" || true
}
trap cleanup EXIT

# ── Start capture + endpoint ────────────────────────────────────────────────────
ZEEK_FILTER="net 10.10.0.0/16" bash "${SCRIPTS_DIR}/run_zeek_router.sh"
ssh_do "$ENDPOINT" "bash ~/c2_endpoint.sh start ${BENIGN_PORT} ${TUNNEL_PORT}"

# ── Benign twin: runs for the whole capture (backgrounded on the attacker) ──────
log_info "Starting benign twin (warmup ${WARMUP_S}s)..."
# Tolerate non-zero from the generator SSH calls: a backgrounded tunnel process
# torn down at the end can make the session return non-zero even though the
# traffic ran fine. We must still reach collection/labeling, so never let these
# abort the run (set -e would otherwise jump to the cleanup trap).
if [[ "$BENIGN_GEN" == "ghosts" ]]; then
    ssh_do "$ATTACKER" "nohup bash ~/run_ghosts.sh start >/tmp/benign.log 2>&1 & echo started" \
        || log_warn "ghosts benign launch returned non-zero (continuing)"
else
    ssh_do "$ATTACKER" "REQUESTS_PER_MIN=${BENIGN_RPM} JITTER_PCT=${BENIGN_JITTER} nohup bash ~/web_browse.sh ${ENDPOINT_IP} ${BENIGN_PORT} >/tmp/benign.log 2>&1 & echo started" \
        || log_warn "benign twin launch returned non-zero (continuing)"
fi
sleep "$WARMUP_S"

# ── Attack: tunnel + beacons (blocks for the attack duration) ───────────────────
ATTACK_START="$(router_now)"
log_info "Attack window open (${ATTACK_DURATION_S}s)..."
ssh_do "$ATTACKER" "CHECK_IN_INTERVAL_S=${CHECK_IN_INTERVAL_S} JITTER_PCT=${JITTER_PCT} PAYLOAD_BYTES=${PAYLOAD_BYTES} REQUESTS_PER_CHECKIN=${REQUESTS_PER_CHECKIN} bash ~/tunnel.sh ${ENDPOINT_IP} ${TUNNEL_PORT} ${BENIGN_PORT} ${ATTACK_DURATION_S}" \
    || log_warn "attack generator returned non-zero (traffic likely ran; continuing to collection)"
ATTACK_END="$(router_now)"
log_info "Attack window closed (${ATTACK_START} .. ${ATTACK_END})"

# ── Cooldown: benign-only tail ──────────────────────────────────────────────────
sleep "$COOLDOWN_S"

# ── Stop + collect ──────────────────────────────────────────────────────────────
ssh_do "$ATTACKER" "touch /tmp/benign_stop; bash ~/run_ghosts.sh stop 2>/dev/null; true"
ssh_do "$ENDPOINT" "bash ~/c2_endpoint.sh stop"
sleep 2
bash "${SCRIPTS_DIR}/stop_zeek_router.sh"
trap - EXIT

log_info "Collecting Zeek logs..."
scp -q -F "$SSH_CONFIG" "router:/opt/zeek-demo/logs/*.log" "${OUT}/zeek/" || die "No Zeek logs collected"

# ── Ground-truth manifest ───────────────────────────────────────────────────────
cat > "${OUT}/ground_truth.json" <<JSON
{
  "run_id": "${RUN_ID}",
  "scenario": "protocol-tunneling",
  "attacker_ip": "${ATTACKER_IP}",
  "endpoint_ip": "${ENDPOINT_IP}",
  "knobs": {
    "check_in_interval_s": ${CHECK_IN_INTERVAL_S},
    "jitter_pct": ${JITTER_PCT},
    "payload_bytes": ${PAYLOAD_BYTES},
    "requests_per_checkin": ${REQUESTS_PER_CHECKIN},
    "service_port_match": "${PORT_MATCH}"
  },
  "windows": [
    { "class": "protocol_tunneling", "dst_port": ${TUNNEL_PORT},
      "start": ${ATTACK_START}, "end": ${ATTACK_END} }
  ]
}
JSON

# ── Label ───────────────────────────────────────────────────────────────────────
log_info "Labeling flows..."
python3 "${REPO_ROOT}/labeling/label_flows.py" \
    --logs "${OUT}/zeek" --truth "${OUT}/ground_truth.json" --out "${OUT}/labeled.csv"

echo ""
log_ok "Scenario complete. Dataset: ${OUT}/"
log_info "  labeled.csv, ground_truth.json, zeek/*.log"
