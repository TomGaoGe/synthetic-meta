#!/usr/bin/env bash
# Host-side driver for the Phase-1 POPULATION SWEEP (docs/realism-roadmap.md).
# Runs DETACHED on the lab host. The VM resize (client 32G/16cpu, etc.) is applied
# by `make rebuild` BEFORE this runs — this script assumes the VMs are already up
# at their new sizes. It:
#   1. install-zeek (idempotent; chisel is installed per-episode by run_episode.sh)
#   2. starts a RESOURCE LOGGER sampling client/server/router/c2 every ~15s
#      (load, mem, netns count, agent/chisel proc counts) -> build/metal-pop/resources.csv
#   3. runs the population sweep pop100/pop200/pop235 × seeds (capture + label + copy)
#   4. stops the logger, snapshots any OOM-killer evidence from each guest's dmesg
#   5. writes build/metal-pop/pop_sweep.done
#
# Scoring is intentionally NOT done here — the host's Python venv is unreliable
# (the earlier metal run crashed scoring on a missing numpy). Raw episodes are
# preserved per-variant under build/metal-pop/<tag>/ep-*; assemble + score LOCALLY.
#
# Usage (from ~/synthetic-meta/x86): bash scripts/pop_sweep.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1          # -> x86/
OUT=build/metal-pop; mkdir -p "$OUT"
SSH_CONFIG="host-ssh/config.generated"
SEEDS="${POP_SEEDS:-51 52 53}"
VARIANTS="${POP_VARIANTS:-pop100:97:3:24 pop200:197:3:24 pop235:232:3:24}"
SAMPLE_EVERY="${SAMPLE_EVERY:-15}"
log(){ echo "[pop_sweep $(date -u +%H:%M:%S)] $*"; }
rm -f "$OUT/pop_sweep.done" "$OUT/pop_sweep.fail" "$OUT/.reslog_stop"

# 0. Zeek on the router (make up does NOT install it).
log "install-zeek"
make install-zeek || { echo "ZEEK INSTALL FAILED" | tee "$OUT/pop_sweep.fail"; exit 1; }

# 1. Resource logger -----------------------------------------------------------
RES="$OUT/resources.csv"
echo "ts_utc,vm,nproc,load1,load5,mem_total_mb,mem_used_mb,mem_avail_mb,netns,agent_procs,chisel_procs" > "$RES"

sample_vm() {   # $1 = ssh alias; emits "nproc,load1,load5,memtot,memused,memavail,netns,agents,chisel"
    ssh -F "$SSH_CONFIG" -o ConnectTimeout=6 -o BatchMode=yes "$1" bash -s <<'REMOTE' 2>/dev/null
read l1 l5 l15 rest </proc/loadavg
np=$(nproc)
m=$(free -m | awk '/^Mem:/{print $2","$3","$7}')
ns=$(ip -o netns list 2>/dev/null | wc -l | tr -d ' ')
ag=$(pgrep -fc host_agent.sh 2>/dev/null); ag=${ag:-0}
ch=$(pgrep -xc chisel 2>/dev/null); ch=${ch:-0}
echo "$np,$l1,$l5,$m,$ns,$ag,$ch"
REMOTE
}

(
    while [[ ! -f "$OUT/.reslog_stop" ]]; do
        for vm in client server router c2; do
            ln="$(sample_vm "$vm")"
            [[ -n "$ln" ]] && echo "$(date -u +%FT%TZ),${vm},${ln}" >> "$RES"
        done
        sleep "$SAMPLE_EVERY"
    done
) &
RESLOG_PID=$!
log "resource logger pid ${RESLOG_PID} -> ${RES} (every ${SAMPLE_EVERY}s)"

# 2. Population sweep ----------------------------------------------------------
log "sweep variants: ${VARIANTS}  seeds: ${SEEDS}"
bash scripts/sweep_sensitivity.sh config/episodes/world-recon.yaml \
    --seeds "$SEEDS" --variants "$VARIANTS" --out-dir "$OUT" \
    || log "sweep returned non-zero (on-host scoring needs numpy and may fail; raw episodes are still captured — score locally)"

# 3. Stop logger + capture OOM evidence ----------------------------------------
touch "$OUT/.reslog_stop"
kill "$RESLOG_PID" 2>/dev/null || true
wait "$RESLOG_PID" 2>/dev/null || true
log "collecting OOM-killer evidence from guests"
: > "$OUT/oom.txt"
for vm in client server router c2; do
    {
        echo "=== ${vm} ==="
        ssh -F "$SSH_CONFIG" -o ConnectTimeout=6 -o BatchMode=yes "$vm" \
            'sudo dmesg 2>/dev/null | grep -iE "out of memory|oom-kill|killed process|cannot allocate|page allocation failure" | tail -40 || echo "(none)"' 2>/dev/null
    } >> "$OUT/oom.txt" 2>&1 || true
done

# 4. Episode inventory (so the local side can sanity-check the download) --------
{
    echo "# pop_sweep inventory $(date -u +%FT%TZ)"
    for tag in $(for v in $VARIANTS; do echo "${v%%:*}"; done); do
        for d in "$OUT/$tag"/ep-*; do
            [[ -d "$d" ]] || continue
            rows=$(( $(wc -l < "$d/labeled_flows.csv" 2>/dev/null || echo 1) - 1 ))
            hosts=$(python3 -c "import json;print(len(json.load(open('$d/plan.json'))['hosts']))" 2>/dev/null || echo "?")
            echo "${tag}/$(basename "$d"): ${rows} flows, ${hosts} hosts"
        done
    done
} > "$OUT/inventory.txt" 2>&1

log "ALL DONE"
echo DONE > "$OUT/pop_sweep.done"
