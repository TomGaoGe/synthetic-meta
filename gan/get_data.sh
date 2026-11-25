#!/usr/bin/env bash
set -euo pipefail

# Mirror every UWF Zeek dataset release into gan/data/ (about 1.6 GB).
# Idempotent: --continue resumes partial downloads and skips complete files.
# The detector only needs seven UWF-ZeekData24 weeks; see detector/scripts/get_uwf.sh for that.

GAN_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="$GAN_ROOT/data"
LOG_FILE="$DATA_DIR/.wget-log.txt"

mkdir -p "$DATA_DIR"
echo "[INFO] Mirroring https://datasets.uwf.edu/data/ into $DATA_DIR"
wget -r -np -nH -l 0 --continue --cut-dirs=1 --reject-regex '.*\?.*' \
    -P "$DATA_DIR" "https://datasets.uwf.edu/data/" 2>&1 | tee "$LOG_FILE"
echo "[OK]    Download complete."
