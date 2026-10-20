#!/usr/bin/env bash
# Train + generate every exported NetShare trace on a fresh Linux box (EC2),
# then pack the results to copy back. Run from the unpacked bundle:
#
#   tar xzf netshare-bundle.tgz && cd stan && bash baselines/aws_run.sh
#
# The bundle holds baselines/ and build/netshare/ from `make netshare-export`
# (see `make netshare-bundle`). Steps, all idempotent so a rerun resumes:
#   1. Miniforge (conda-forge; no Anaconda channel terms to accept)
#   2. NetShare's env, via setup_netshare_env.sh
#   3. PARALLEL worker processes, each taking every PARALLEL-th trace
#   4. build/netshare-results.tgz: just the synthetic CSVs + logs
#
# PARALLEL defaults to 2 (one GPU, 4 vCPUs on a g4dn.xlarge). Each worker gets
# nproc / PARALLEL torch threads, so workers do not oversubscribe the CPU.
# Largest traces are dealt out first, so no worker ends up with two of them
# while another idles. Traces whose work/post_processed_data already holds a
# syn_df CSV are skipped.
set -euo pipefail

STAN_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$STAN_ROOT"
PARALLEL="${PARALLEL:-2}"
ENV_NAME="${NETSHARE_ENV:-netshare}"
LOGS="$STAN_ROOT/build/netshare/logs"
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
NETSHARE_ENV="$ENV_NAME" bash baselines/setup_netshare_env.sh
PY="$(conda run -n "$ENV_NAME" python -c 'import sys; print(sys.executable)')"
"$PY" -c "import torch; print('[INFO] torch', torch.__version__, '| CUDA available:', torch.cuda.is_available())"

# 3. workers
mapfile -t ANCHORS < <("$PY" -c "import json; t = json.load(open('build/netshare/export.json'))['traces']; [print(x['anchor_ip']) for x in sorted(t, key=lambda x: -x['flows'])]")
THREADS=$(( $(nproc) / PARALLEL )); [ "$THREADS" -lt 1 ] && THREADS=1
export OMP_NUM_THREADS="$THREADS" MKL_NUM_THREADS="$THREADS"
TODO=()
for a in "${ANCHORS[@]}"; do
    if ls "build/netshare/$a/work/post_processed_data/"syn_df,*.csv >/dev/null 2>&1; then
        echo "[INFO] $a already done, skipping"
    else
        TODO+=("build/netshare/$a")
    fi
done
echo "[INFO] ${#TODO[@]} trace(s) to run on $PARALLEL worker(s), $THREADS thread(s) each; logs in $LOGS"

pids=()
for ((w = 0; w < PARALLEL; w++)); do
    mine=()
    for ((i = w; i < ${#TODO[@]}; i += PARALLEL)); do mine+=("${TODO[$i]}"); done
    [ ${#mine[@]} -eq 0 ] && continue
    "$PY" baselines/netshare_driver.py "${mine[@]}" > "$LOGS/worker-$w.log" 2>&1 &
    pids+=($!)
    echo "[INFO] worker $w (pid $!): ${mine[*]##*/}"
done
status=0
for pid in "${pids[@]}"; do wait "$pid" || status=1; done

# 4. results
tar czf build/netshare-results.tgz build/netshare/logs \
    $(ls -d build/netshare/*/work/post_processed_data 2>/dev/null)
echo "[OK] results: $STAN_ROOT/build/netshare-results.tgz"
grep -h "\[netshare\].*\(done\|FAILED\)" "$LOGS"/worker-*.log || true
exit $status
