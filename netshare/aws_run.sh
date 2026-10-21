#!/usr/bin/env bash
# Train + generate every exported NetShare trace on a fresh Linux box (EC2),
# then pack the results to copy back. Run from the unpacked bundle:
#
#   tar xzf netshare-bundle.tgz && cd netshare && bash aws_run.sh
#
# The bundle holds this folder's scripts and build/inputs/ from `make export`
# (see `make bundle`). Steps, all idempotent so a rerun resumes:
#   1. Miniforge (conda-forge; no Anaconda channel terms to accept)
#   2. NetShare's env, via setup_env.sh
#   3. PARALLEL worker processes, each taking every PARALLEL-th trace
#   4. build/results.tgz: just the synthetic CSVs + logs
#
# PARALLEL defaults to 2 (one GPU, 4 vCPUs on a g4dn.xlarge). Each worker gets
# nproc / PARALLEL torch threads, so workers do not oversubscribe the CPU.
# Largest traces are dealt out first, so no worker ends up with two of them
# while another idles. Traces whose work/post_processed_data already holds a
# syn_df CSV are skipped.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
PARALLEL="${PARALLEL:-2}"
ENV_NAME="${NETSHARE_ENV:-netshare}"
LOGS="$ROOT/build/inputs/logs"
mkdir -p "$LOGS"

# 1. conda
if ! command -v conda >/dev/null 2>&1; then
    if [ ! -x "$HOME/miniforge3/bin/conda" ]; then
        curl -sL -o /tmp/miniforge.sh \
            "https://github.com/conda-forge/miniforge/releases/latest/download/Miniforge3-Linux-$(uname -m).sh"
        bash /tmp/miniforge.sh -b -p "$HOME/miniforge3"
    fi
    export PATH="$HOME/miniforge3/bin:$PATH"
fi

# 2. NetShare env (also clones NetShare + SDMetrics into build/vendor)
NETSHARE_ENV="$ENV_NAME" bash setup_env.sh
PY="$(conda run -n "$ENV_NAME" python -c 'import sys; print(sys.executable)')"
"$PY" -c "import torch; print('[INFO] torch', torch.__version__, '| CUDA available:', torch.cuda.is_available())"

# 3. workers
mapfile -t ANCHORS < <("$PY" -c "import json; t = json.load(open('build/inputs/export.json'))['traces']; [print(x['anchor_ip']) for x in sorted(t, key=lambda x: -x['flows'])]")
THREADS=$(( $(nproc) / PARALLEL )); [ "$THREADS" -lt 1 ] && THREADS=1
export OMP_NUM_THREADS="$THREADS" MKL_NUM_THREADS="$THREADS"
TODO=()
for a in "${ANCHORS[@]}"; do
    if ls "build/inputs/$a/work/post_processed_data/"syn_df,*.csv >/dev/null 2>&1; then
        echo "[INFO] $a already done, skipping"
    else
        TODO+=("build/inputs/$a")
    fi
done
echo "[INFO] ${#TODO[@]} trace(s) to run on $PARALLEL worker(s), $THREADS thread(s) each; logs in $LOGS"

pids=()
for ((w = 0; w < PARALLEL; w++)); do
    mine=()
    for ((i = w; i < ${#TODO[@]}; i += PARALLEL)); do mine+=("${TODO[$i]}"); done
    [ ${#mine[@]} -eq 0 ] && continue
    "$PY" driver.py "${mine[@]}" > "$LOGS/worker-$w.log" 2>&1 &
    pids+=($!)
    echo "[INFO] worker $w (pid $!): ${mine[*]##*/}"
done
status=0
for pid in "${pids[@]}"; do wait "$pid" || status=1; done

# 4. results
tar czf build/results.tgz build/inputs/logs \
    $(ls -d build/inputs/*/work/post_processed_data 2>/dev/null)
echo "[OK] results: $ROOT/build/results.tgz"
grep -h "\[netshare\].*\(done\|FAILED\)" "$LOGS"/worker-*.log || true
exit $status
