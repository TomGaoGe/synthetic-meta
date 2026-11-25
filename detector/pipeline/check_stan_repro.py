"""Check that pipeline.uwf + pipeline.traces rebuild data/stan/v1/training_input (the traces STAN v1 learned from) from the raw UWF files.

    .venv/bin/python -m pipeline.check_stan_repro
"""
import json
from pathlib import Path

import numpy as np
import pandas as pd

from pipeline.traces import build_trace
from pipeline.uwf import CANONICAL_COLUMNS, load_uwf

STAN_TRACES = Path(__file__).resolve().parent.parent / "data" / "stan" / "v1" / "training_input"


def main() -> None:
    flows = load_uwf(one_row_per_uid=False)
    manifest = json.loads((STAN_TRACES / "manifest.json").read_text())
    ok = True
    for entry in manifest["traces"]:
        host = entry["anchor_ip"]
        theirs = pd.read_parquet(STAN_TRACES / entry["file"])[CANONICAL_COLUMNS]
        ours = build_trace(flows, host, entry["attack_week"], entry["overlay"]["shift_seconds"])[CANONICAL_COLUMNS]
        same_len = len(ours) == len(theirs)
        diffs = {}
        if same_len:
            for c in CANONICAL_COLUMNS:
                a, b = ours[c].to_numpy(), theirs[c].to_numpy()
                bad = ~np.isclose(a, b) if a.dtype.kind == "f" else a != b
                if bad.any():
                    diffs[c] = int(bad.sum())
        match = same_len and not diffs
        ok &= match
        print(f"{host:14s} ours={len(ours):5d} theirs={len(theirs):5d} {'MATCH' if match else 'DIFF'} {diffs or ''}")
    print("ALL MATCH" if ok else "MISMATCHES FOUND")


if __name__ == "__main__":
    main()
