#!/usr/bin/env bash
# Host-side driver for the FINAL-REPORT dataset (docs/realism-roadmap.md).
# One mid-scale run that keeps the diverse benign world + all six scenarios but
# holds attacker prevalence fixed and realistic so the host-level metric is stable:
#   100 hosts = 95 benign + 5 compromised (5%), 24 targets all-visible,
#   6 worlds (recon/tunnel/lateral/exfil/evasion/chain) × 6 seeds (51..56) = 36 episodes.
# Capture is wall-clock: each episode is now ~25 min (single-attack worlds) / ~35
# min (chain), so the full grid is ~16h of capture. Drop to 3 seeds to roughly
# halve it (FINAL_SEEDS="51 52 53"). The ~2h narrative showcase is a SEPARATE
# one-off: bash scripts/run_episode.sh config/episodes/world-chain-showcase.yaml.
# Runs DETACHED on the lab host. Writes per-world ep-* under build/final/world-*/
# and a DONE marker. De-risked with a SMOKE GATE on the first world's first seed.
#
# Scoring is NOT done here (host venv unreliable) — assemble + score LOCALLY,
# both POOLED (benign vs compromised, all attacks) and PER-ATTACK.
#
# Usage (from ~/synthetic-meta/x86): bash scripts/final_run.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1          # -> x86/
OUT=build/final; mkdir -p "$OUT"
SEEDS="${FINAL_SEEDS:-51 52 53 54 55 56}"
VARIANT="${FINAL_VARIANT:-final:95:5:24}"   # 95 benign + 5 comp = 100 hosts, 24 targets, vf=1.0
PILOT_SEED="${SEEDS%% *}"
log(){ echo "[final_run $(date -u +%H:%M:%S)] $*"; }
rm -f "$OUT/final_run.done" "$OUT/final_run.fail"

# 0. Zeek (make up does NOT install it).
log "install-zeek"
make install-zeek || { echo "ZEEK INSTALL FAILED" | tee "$OUT/final_run.fail"; exit 1; }

# 1. SMOKE GATE: one pilot episode (world-recon, first seed) before the full grid.
log "smoke: world-recon seed ${PILOT_SEED}"
bash scripts/sweep_sensitivity.sh config/episodes/world-recon.yaml \
    --seeds "$PILOT_SEED" --variants "$VARIANT" --out-dir "${OUT}/world-recon" \
    || log "  pilot sweep returned non-zero (host scoring may fail; checking episode)"
pf="$(ls -1 "${OUT}"/world-recon/final/ep-*/labeled_flows.csv 2>/dev/null | head -1)"
if [[ -z "$pf" || ! -s "$pf" ]]; then
    echo "SMOKE FAIL: pilot produced no labeled_flows" | tee "$OUT/final_run.fail"; exit 2
fi
log "  SMOKE OK (pilot labeled $(( $(wc -l < "$pf") - 1 )) flows)"

# 2. Remaining seeds for recon, then the other three worlds (full seed set each).
REST="${SEEDS#* }"   # seeds after the pilot
[[ "$REST" != "$SEEDS" ]] && {
    log "world-recon remaining seeds: ${REST}"
    bash scripts/sweep_sensitivity.sh config/episodes/world-recon.yaml \
        --seeds "$REST" --variants "$VARIANT" --out-dir "${OUT}/world-recon" \
        || log "  world-recon rest returned non-zero"
}
for w in tunnel lateral exfil evasion chain; do
    log "world-${w}: seeds ${SEEDS}"
    bash scripts/sweep_sensitivity.sh "config/episodes/world-${w}.yaml" \
        --seeds "$SEEDS" --variants "$VARIANT" --out-dir "${OUT}/world-${w}" \
        || log "  world-${w} returned non-zero (episodes still captured)"
done

# 3. Inventory for the local side to sanity-check the download.
{
    echo "# final_run inventory $(date -u +%FT%TZ)  (variant ${VARIANT}, seeds ${SEEDS})"
    tot=0
    for w in recon tunnel lateral exfil evasion chain; do
        for d in "${OUT}/world-${w}/final"/ep-*; do
            [[ -d "$d" ]] || continue
            rows=$(( $(wc -l < "$d/labeled_flows.csv" 2>/dev/null || echo 1) - 1 ))
            hosts=$(python3 -c "import json;p=json.load(open('$d/plan.json'));print(len(p['hosts']),sum(1 for h in p['hosts'] if h['role']=='compromised'))" 2>/dev/null || echo "? ?")
            echo "world-${w}/$(basename "$d"): ${rows} flows, hosts(total comp)=${hosts}"
            tot=$((tot+1))
        done
    done
    echo "total episodes: ${tot} (expected 36)"
} > "$OUT/inventory.txt" 2>&1

log "ALL DONE"
echo DONE > "$OUT/final_run.done"
