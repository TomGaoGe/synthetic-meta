#!/usr/bin/env bash
set -euo pipefail

# Mirror the UWF Zeek network traffic datasets into stan/data/.
# Idempotent: --continue resumes partial downloads and skips complete files.

STAN_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="$STAN_ROOT/data"
LOG_FILE="$DATA_DIR/.wget-log.txt"

mkdir -p "$DATA_DIR"

echo "[INFO] Mirroring https://datasets.uwf.edu/data/ into $DATA_DIR"
wget -r -np -nH -l 0 --continue --cut-dirs=1 --reject-regex '.*\?.*' \
    -P "$DATA_DIR" "https://datasets.uwf.edu/data/" 2>&1 | tee "$LOG_FILE"

echo "[OK]    Download complete. Releases available:"
find "$DATA_DIR" -maxdepth 1 -mindepth 1 -type d -not -name '.*' -exec basename {} \; | sort
