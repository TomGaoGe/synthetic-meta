#!/usr/bin/env bash
# Host-side driver for the realism-roadmap metal run (docs/realism-roadmap.md).
# Runs DETACHED on the lab host; writes per-group tables + a DONE marker under
# build/metal/ so the local side can poll and then download. De-risked with a
# SMOKE GATE: if the very first episode (world-recon, the most new code) produces
# no labeled flows, it aborts before burning hours.
#
#   Phase 3 — four world-*.yaml (constant diverse benign world) × WORLD_SEEDS
#   Phase 2 — visibility sweep on world-recon (vis 100/50/25) × VIS_SEEDS
# Each group is assembled + scored at all three levels via ml/sweep_levels.py.
#
# Usage (from ~/synthetic-meta/x86): bash scripts/metal_run.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1          # -> x86/
PY=.venv/bin/python; [[ -x "$PY" ]] || PY=python3
OUT=build/metal; mkdir -p "$OUT"
WORLD_SEEDS="${WORLD_SEEDS:-51 52 53}"
VIS_SEEDS="${VIS_SEEDS:-51 52 53}"
log(){ echo "[metal_run $(date -u +%H:%M:%S)] $*"; }

rm -f "$OUT/metal_run.done" "$OUT/metal_run.fail"

# 0. Zeek (make up does NOT install it — the known gotcha).
log "install-zeek"
make install-zeek || { echo "ZEEK INSTALL FAILED" | tee "$OUT/metal_run.fail"; exit 1; }

# 1. World configs (Phase 3): run seeds, group each world's episodes, assemble.
DS_ARGS=(); first=1
for w in recon tunnel lateral exfil; do          # recon first = smoke (most new code)
    cfg="config/episodes/world-${w}.yaml"
    wdir="${OUT}/world-${w}"; mkdir -p "$wdir"
    for s in $WORLD_SEEDS; do
        log "world-${w} seed ${s}"
        before="$(ls -1d build/datasets/ep-* 2>/dev/null | sort || true)"
        bash scripts/run_episode.sh "$cfg" --seed "$s" || log "  world-${w} s${s} returned non-zero"
        after="$(ls -1d build/datasets/ep-* 2>/dev/null | sort || true)"
        new="$(comm -13 <(echo "$before") <(echo "$after") | tail -1)"
        if [[ -n "$new" && -d "$new" ]]; then
            cp -r "$new" "${wdir}/$(basename "$new")"
            if [[ $first -eq 1 ]]; then
                first=0
                if [[ ! -s "${wdir}/$(basename "$new")/labeled_flows.csv" ]]; then
                    echo "SMOKE FAIL: first episode produced no labeled_flows" | tee "$OUT/metal_run.fail"
                    exit 2
                fi
                log "  SMOKE OK (first episode labeled $(wc -l < "${wdir}/$(basename "$new")/labeled_flows.csv") rows)"
            fi
        else
            log "  world-${w} s${s}: no new episode dir"
        fi
    done
    "$PY" ml/assemble_dataset.py --datasets-dir "$wdir" --glob 'ep-*' --out "${wdir}/assembled" >/dev/null 2>&1 \
        && DS_ARGS+=(--dataset "${w}=${wdir}/assembled/flows.csv") \
        || log "  assemble world-${w} failed"
done

# 2. Score the four worlds at all three levels into one table.
if [[ "${#DS_ARGS[@]}" -gt 0 ]]; then
    log "scoring worlds"
    "$PY" ml/sweep_levels.py "${DS_ARGS[@]}" --json "${OUT}/worlds.json" --md "${OUT}/worlds.md" || log "world scoring failed"
fi

# 3. Phase 2 visibility sweep on the diverse world-recon.
log "visibility sweep (world-recon)"
bash scripts/sweep_sensitivity.sh config/episodes/world-recon.yaml \
    --seeds "$VIS_SEEDS" \
    --variants "vis100:20:3:24:1.0 vis50:20:3:24:0.5 vis25:20:3:24:0.25" \
    --out-dir "${OUT}/visibility" || log "visibility sweep failed"

log "ALL DONE"
echo DONE > "${OUT}/metal_run.done"
