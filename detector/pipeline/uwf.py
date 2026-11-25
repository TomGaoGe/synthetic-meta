"""Load UWF-ZeekData24 conn logs into the canonical flow frame used by the STAN traces.

The mapping was recovered by matching data/stan/v1/training_input rows back to the raw UWF files
(every row matches); pipeline/check_stan_repro.py verifies it.
"""
from pathlib import Path

import pandas as pd

UWF_ROOT = Path(__file__).resolve().parent.parent / "data" / "uwf_baseline"

CANONICAL_COLUMNS = ["ts", "src_ip", "dst_ip", "src_port", "dst_port", "proto",
                     "duration", "bytes", "pkts", "label"]

RAW_COLUMNS = ["uid", "ts", "src_ip_zeek", "dest_ip_zeek", "src_port_zeek", "dest_port_zeek",
               "proto", "duration", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts",
               "label_tactic", "label_binary"]


def to_canonical(raw: pd.DataFrame) -> pd.DataFrame:
    """Zeek conn columns -> the 10 canonical columns (both directions summed)."""
    return pd.DataFrame({
        "ts": raw["ts"].astype("float64"),
        "src_ip": raw["src_ip_zeek"].astype(str),
        "dst_ip": raw["dest_ip_zeek"].astype(str),
        "src_port": raw["src_port_zeek"].astype("int64"),
        "dst_port": raw["dest_port_zeek"].astype("int64"),
        "proto": raw["proto"].where(raw["proto"].isin(["tcp", "udp"]), "other"),
        "duration": raw["duration"].fillna(0.0).astype("float64"),
        "bytes": (raw["orig_bytes"].fillna(0) + raw["resp_bytes"].fillna(0)).clip(lower=1).astype("int64"),
        "pkts": (raw["orig_pkts"].fillna(0) + raw["resp_pkts"].fillna(0)).astype("int64"),
        "label": raw["label_tactic"].fillna("none").astype(str),
    }, index=raw.index)


def load_uwf(root: Path = UWF_ROOT, one_row_per_uid: bool = True) -> pd.DataFrame:
    """All weeks, one row per Zeek connection, plus `week` and `kind` (attack/benign) columns.

    UWF repeats a connection once per tactic it was tagged with; the extra copies are marked
    label_binary == "Duplicate". A few hundred uids still carry two real tactic rows; by
    default the first wins. one_row_per_uid=False keeps both, as the STAN pipeline did.
    """
    frames = []
    for kind in ("attack", "benign"):
        for path in sorted((root / kind).glob("*.parquet")):
            raw = pd.read_parquet(path, columns=RAW_COLUMNS)
            raw = raw[raw["label_binary"] != "Duplicate"]
            if one_row_per_uid:
                raw = raw.drop_duplicates("uid")
            df = to_canonical(raw)
            df["uid"] = raw["uid"].values
            df["week"] = path.stem
            df["kind"] = kind
            frames.append(df)
    return pd.concat(frames, ignore_index=True)
