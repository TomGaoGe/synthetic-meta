#!/usr/bin/env bash
# Download the UWF-ZeekData24 conn-log weeks this project uses (about 130 MB) into data/uwf_baseline/.
# Each week is a single Parquet file on datasets.uwf.edu; it is saved as <kind>/<week>.parquet.
set -euo pipefail

BASE="https://datasets.uwf.edu/data/UWF-ZeekData24/parquet"
OUT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/data/uwf_baseline"

ATTACK_WEEKS=("2024-02-25 - 2024-03-03" "2024-03-03 - 2024-03-10" "2024-03-10 - 2024-03-17"
              "2024-03-17 - 2024-03-24" "2024-03-24 - 2024-03-31")
BENIGN_WEEKS=("2024-10-27 - 2024-11-03" "2024-11-03 - 2024-11-10")

fetch() {  # kind week
    local kind="$1" week="$2" enc part dest
    dest="$OUT/$kind/$week.parquet"
    [[ -s "$dest" ]] && { echo "have  $kind/$week"; return; }
    enc="${week// /%20}"
    part="$(curl -fsSL "$BASE/$enc/" | grep -o 'part-[^"]*\.parquet' | head -n 1)"
    [[ -n "$part" ]] || { echo "no parquet file listed for $week" >&2; exit 1; }
    mkdir -p "$OUT/$kind"
    echo "fetch $kind/$week"
    curl -fsSL "$BASE/$enc/$part" -o "$dest.part" && mv "$dest.part" "$dest"
}

for w in "${ATTACK_WEEKS[@]}"; do fetch attack "$w"; done
for w in "${BENIGN_WEEKS[@]}"; do fetch benign "$w"; done
echo "UWF-ZeekData24 ready in $OUT"
