#!/usr/bin/env bash
# Phase 0 of the realism roadmap (docs/realism-roadmap.md): the SENSITIVITY SWEEP.
#
# Vary the host/target population on an existing scenario, run one episode per
# (variant × seed), group each variant's episodes, and emit a single table of
# per-flow / per-source-IP / per-IP-per-minute PR-AUC + FPR via ml/sweep_levels.py.
# The resulting table tells us which later phases actually move the numbers.
#
# This runs on the lab host and drives the VMs over SSH, so the real run needs a
# live lab (make up on a *.metal box). Use --dry-run first: it generates every
# variant config and plans it offline (no VMs), to validate the grid.
#
# A VARIANT is "tag:benign:compromised:targets[:visible_fraction]". The default
# grid holds compromised=3 and sweeps benign population (10→22→47 ⇒ 13/25/50 total)
# and target-pool size (12→30→60), one axis at a time (Phase 0/1). Add a 5th field
# to also sweep Phase-2 partial VISIBILITY, e.g. "vis50:10:3:30:0.5" puts half the
# targets on the attacker's own segment (invisible to the sensor). Omitting it
# leaves visible_fraction at the config default (1.0 = all visible).
#
# Usage:
#   sweep_sensitivity.sh <base_config.yaml> [--dry-run] [--seeds "51 52 53"]
#                        [--variants "base:10:3:12 pop25:22:3:12 ..."]
#                        [--out-dir build/sweep-<name>]
#
# Examples (recon):
#   scripts/sweep_sensitivity.sh config/episodes/world-recon.yaml --dry-run
#   # Phase 0/1 — population + target scale:
#   scripts/sweep_sensitivity.sh config/episodes/world-recon.yaml --seeds "51 52 53"
#   # Phase 2 — visibility sweep at a fixed, larger pool:
#   scripts/sweep_sensitivity.sh config/episodes/world-recon.yaml --seeds "51 52 53" \
#     --variants "vis100:10:3:30:1.0 vis75:10:3:30:0.75 vis50:10:3:30:0.5 vis25:10:3:30:0.25"

set -euo pipefail
source "$(dirname "$0")/lib.sh"

BASE_CONFIG="${1:?Usage: sweep_sensitivity.sh <base_config.yaml> [--dry-run] ...}"
shift || true
[[ "$BASE_CONFIG" == /* ]] || BASE_CONFIG="${REPO_ROOT}/${BASE_CONFIG}"
require_file "$BASE_CONFIG" "Base episode config"

DRY_RUN=0
SEEDS="51 52 53"
VARIANTS="base:10:3:12 pop25:22:3:12 pop50:47:3:12 tgt30:10:3:30 tgt60:10:3:60"
OUT_DIR=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run) DRY_RUN=1; shift;;
        --seeds) SEEDS="${2:?}"; shift 2;;
        --variants) VARIANTS="${2:?}"; shift 2;;
        --out-dir) OUT_DIR="${2:?}"; shift 2;;
        *) die "Unknown arg: $1";;
    esac
done

base_name="$(basename "$BASE_CONFIG" .yaml)"
[[ -n "$OUT_DIR" ]] || OUT_DIR="${BUILD_DIR}/sweep-${base_name}"
mkdir -p "${OUT_DIR}/configs"

# Write a variant config = base config with population/targets counts overridden.
# Leaves everything else (activity, ranges, schedule, ports) untouched. If the
# base has no targets block, the targets override is skipped.
gen_variant() {  # tag benign comp targets [visible_fraction] -> path
    local tag="$1" benign="$2" comp="$3" targets="$4" vf="${5:-}"
    local out="${OUT_DIR}/configs/${base_name}-${tag}.yaml"
    python3 - "$BASE_CONFIG" "$out" "$benign" "$comp" "$targets" "$vf" "$SCRIPTS_DIR" <<'PY'
import sys, yaml
base, out = sys.argv[1], sys.argv[2]
benign, comp, targets, vf = int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]), sys.argv[6]
sys.path.insert(0, sys.argv[7])
import plan_episode as pe          # resolve `extends` so world-*.yaml flatten correctly
cfg = pe.load_config(base)         # merged full dict (no extends left)
ep = cfg["episode"]
ep["population"]["benign_count"] = benign
ep["population"]["compromised_count"] = comp
if ep.get("targets"):
    ep["targets"]["count"] = targets
    if vf != "":
        ep["targets"]["visible_fraction"] = float(vf)
yaml.safe_dump(cfg, open(out, "w"), sort_keys=False)
print(out)
PY
}

log_info "Sensitivity sweep on ${base_name}"
log_info "  variants: ${VARIANTS}"
log_info "  seeds:    ${SEEDS}"
log_info "  out:      ${OUT_DIR}"
[[ "$DRY_RUN" -eq 1 ]] && log_warn "DRY RUN — generating + planning configs only, no VMs."

# ── Dry run: generate + plan each variant offline ──────────────────────────────────
if [[ "$DRY_RUN" -eq 1 ]]; then
    ok=1
    for v in $VARIANTS; do
        IFS=: read -r tag benign comp targets vf <<<"$v"
        cfg="$(gen_variant "$tag" "$benign" "$comp" "$targets" "$vf")"
        tmp="$(mktemp)"
        if python3 "${SCRIPTS_DIR}/plan_episode.py" --config "$cfg" \
               --endpoint-ip 10.10.3.2 --out "$tmp" --seed "${SEEDS%% *}" >/dev/null 2>"$tmp.err"; then
            n_hosts="$(python3 -c "import json;print(len(json.load(open('$tmp'))['hosts']))")"
            n_comp="$(python3 -c "import json;print(sum(1 for h in json.load(open('$tmp'))['hosts'] if h['role']=='compromised'))")"
            n_tgt="$(python3 -c "import json;print(len(json.load(open('$tmp')).get('targets',[])))")"
            log_ok "  ${tag}: ${n_hosts} hosts (${n_comp} comp) · ${n_tgt} targets · ${cfg}"
        else
            log_error "  ${tag}: plan FAILED"; sed 's/^/      /' "$tmp.err"; ok=0
        fi
        rm -f "$tmp" "$tmp.err"
    done
    [[ "$ok" -eq 1 ]] && log_ok "Dry run OK — grid is valid." || die "Dry run had failures."
    exit 0
fi

# ── Real run: one episode per (variant × seed), grouped under the variant tag ───────
declare -a DATASET_ARGS=()
for v in $VARIANTS; do
    IFS=: read -r tag benign comp targets vf <<<"$v"
    cfg="$(gen_variant "$tag" "$benign" "$comp" "$targets" "$vf")"
    vdir="${OUT_DIR}/${tag}"
    mkdir -p "$vdir"
    log_info "=== variant ${tag} (benign=${benign} comp=${comp} targets=${targets}) ==="
    for s in $SEEDS; do
        # Snapshot existing episode dirs, run (tolerating failure), then take the
        # newest ep-* that appeared — robust to log-format changes.
        before="$(ls -1d "${BUILD_DIR}/datasets/"ep-* 2>/dev/null | sort || true)"
        bash "${SCRIPTS_DIR}/run_episode.sh" "$cfg" --seed "$s" || log_warn "  seed ${s}: run_episode non-zero"
        after="$(ls -1d "${BUILD_DIR}/datasets/"ep-* 2>/dev/null | sort || true)"
        out="$(comm -13 <(echo "$before") <(echo "$after") | tail -1)"
        if [[ -n "$out" && -d "$out" ]]; then
            cp -r "$out" "${vdir}/$(basename "$out")"
            log_ok "  seed ${s} → ${vdir}/$(basename "$out")"
        else
            log_warn "  seed ${s}: no new episode dir (run may have failed; continuing)"
        fi
    done
    # Assemble this variant's episodes into one flows.csv for scoring.
    python3 "${REPO_ROOT}/ml/assemble_dataset.py" --datasets-dir "$vdir" \
        --glob 'ep-*' --out "${vdir}/assembled" >/dev/null 2>&1 \
        && DATASET_ARGS+=(--dataset "${tag}=${vdir}/assembled/flows.csv") \
        || log_warn "  assemble failed for ${tag}"
done

# ── Score every variant at all three levels into one table ─────────────────────────
if [[ "${#DATASET_ARGS[@]}" -gt 0 ]]; then
    log_info "Scoring ${#DATASET_ARGS[@]} variants (3 levels each)..."
    PY="${REPO_ROOT}/.venv/bin/python"; [[ -x "$PY" ]] || PY=python3
    "$PY" "${REPO_ROOT}/ml/sweep_levels.py" "${DATASET_ARGS[@]}" \
        --json "${OUT_DIR}/sweep.json" --md "${OUT_DIR}/sweep.md"
    log_ok "Sweep table: ${OUT_DIR}/sweep.md  (json: ${OUT_DIR}/sweep.json)"
else
    die "No variants produced scorable datasets."
fi
