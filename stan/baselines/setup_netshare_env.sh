#!/usr/bin/env bash
# Create NetShare's own conda env. Kept apart from STAN's: NetShare pins
# gensim==3.8.3, annoy==1.17.1 and config_io==0.4.0, and needs its fork of
# SDMetrics for picking the best model.
#
#   bash baselines/setup_netshare_env.sh            # env name: netshare
#   NETSHARE_ENV=ns bash baselines/setup_netshare_env.sh
#
# Sources are cloned into build/vendor/ (gitignored). Tested on macOS arm64
# (Python 3.9); the same steps apply on Linux x86_64.
#
# gensim 3.8.3 does not install from pip on a current toolchain, for two
# reasons this script works around:
#   * its setup.py does `__builtins__.__NUMPY_SETUP__ = False`, which fails under
#     PEP 517 builds where __builtins__ is a dict -> patched to use `builtins`;
#   * it needs numpy < 1.24 and Cython < 3 at build time, and scipy < 1.13 at
#     import time (scipy 1.13 removed scipy.linalg.special_matrices.triu).
set -euo pipefail

ENV_NAME="${NETSHARE_ENV:-netshare}"
STAN_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENDOR="$STAN_ROOT/build/vendor"
NETSHARE_REF="af02603"      # the commit this glue was written against
GENSIM_VERSION="3.8.3"

mkdir -p "$VENDOR"
[ -d "$VENDOR/NetShare" ] || git clone https://github.com/netsharecmu/NetShare.git "$VENDOR/NetShare"
git -C "$VENDOR/NetShare" checkout -q "$NETSHARE_REF"
[ -d "$VENDOR/SDMetrics_timeseries" ] || \
    git clone https://github.com/netsharecmu/SDMetrics_timeseries "$VENDOR/SDMetrics_timeseries"

if ! conda env list | awk '{print $1}' | grep -qx "$ENV_NAME"; then
    conda create -y -n "$ENV_NAME" python=3.9
fi
PY="$(conda run -n "$ENV_NAME" python -c 'import sys; print(sys.executable)')"

cat > "$VENDOR/constraints.txt" <<EOF
numpy==1.23.5
scipy==1.10.1
gensim==$GENSIM_VERSION
EOF

# gensim: build from a patched sdist against the legacy toolchain.
"$PY" -m pip install -q "numpy==1.23.5" "scipy==1.10.1" "Cython<3" "setuptools<60" wheel
if ! "$PY" -c "import gensim" 2>/dev/null; then
    src="$VENDOR/gensim-$GENSIM_VERSION"
    if [ ! -d "$src" ]; then
        url="$("$PY" - <<PYEOF
import json, urllib.request
meta = json.load(urllib.request.urlopen("https://pypi.org/pypi/gensim/$GENSIM_VERSION/json"))
print(next(u["url"] for u in meta["urls"] if u["packagetype"] == "sdist"))
PYEOF
)"
        curl -sL "$url" | tar xz -C "$VENDOR"
    fi
    sed -i.bak 's/__builtins__.__NUMPY_SETUP__ = False/import builtins; builtins.__NUMPY_SETUP__ = False/' "$src/setup.py"
    "$PY" -m pip install -q --no-build-isolation "$src"
fi

# NetShare drops a generated series whose key repeats an earlier one. That suits
# five-tuple keys; ours carry a synthetic window index, so repeats are expected
# and dropping them discards ~30% of the output. Make it opt-out.
DENORM="$VENDOR/NetShare/netshare/pre_post_processors/netshare/denormalize_fields.py"
grep -q NETSHARE_KEEP_DUPLICATE_KEYS "$DENORM" || sed -i.bak \
    's/if tuple(session_data_per_session) in session_key_set:/if tuple(session_data_per_session) in session_key_set and not os.environ.get("NETSHARE_KEEP_DUPLICATE_KEYS"):/' \
    "$DENORM"
grep -q NETSHARE_KEEP_DUPLICATE_KEYS "$DENORM" || { echo "[ERROR] could not patch $DENORM" >&2; exit 1; }

# NetShare and the SDMetrics fork: normal (isolated) builds, held to the pins.
"$PY" -m pip install -q -c "$VENDOR/constraints.txt" -e "$VENDOR/NetShare"
"$PY" -m pip install -q -c "$VENDOR/constraints.txt" -e "$VENDOR/SDMetrics_timeseries"
"$PY" -c "import netshare, gensim, annoy, sdmetrics; from netshare import Generator; print('[OK] netshare env ready: gensim', gensim.__version__)"
