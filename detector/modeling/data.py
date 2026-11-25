"""Load processed flow tables for modelling."""
import json
from pathlib import Path

import pandas as pd

from pipeline.features import FEATURE_COLUMNS, FEATURE_GROUPS

PROCESSED = Path(__file__).resolve().parent.parent / "data" / "processed"

# Model output order. Persistence / Privilege Escalation never survive UWF's de-duplication.
CLASSES = ["none", "Reconnaissance", "Credential Access", "Defense Evasion", "Initial Access", "Exfiltration"]
CLASS_ID = {c: i for i, c in enumerate(CLASSES)}
# Model inputs: every feature except port identity (port numbers do not carry over to new networks).
FEATURES = [c for c in FEATURE_COLUMNS if c not in FEATURE_GROUPS["port"]]
SEEDS = [0, 1, 2]
META_COLUMNS = ["trace_id", "host", "seq", "ts", "dst_port", "label", "y_attack", "episode_id", "split"]


def generator_hosts() -> set[str]:
    """Hosts whose real traces any synthetic generator (STAN v1/v2, NetShare v2) learned from."""
    data = PROCESSED.parent
    return {t["anchor_ip"] for m in (data / "stan" / "v1" / "training_input" / "manifest.json",
                                     data / "stan" / "v2" / "training_input" / "manifest.json",
                                     data / "netshare" / "v2" / "training_input" / "manifest.json")
            for t in json.loads(m.read_text())["traces"]}


def load_test(name: str = "uwf_lablike") -> pd.DataFrame:
    """The test split minus every host a generator learned from, so synthetic-trained models are never
    scored on attacks their generator saw. Every model, baseline included, is scored on this set."""
    df = load(name, "test")
    return df[~df["host"].isin(generator_hosts())].reset_index(drop=True)


def load(name: str, split: str | None = None) -> pd.DataFrame:
    """One processed table (optionally one split), ordered by trace then time, with `y_class`."""
    df = pd.read_parquet(PROCESSED / f"{name}.parquet", columns=META_COLUMNS + FEATURE_COLUMNS,
                         filters=[("split", "==", split)] if split else None)
    df = df.sort_values(["trace_id", "seq"], kind="stable").reset_index(drop=True)
    df["y_class"] = df["label"].map(CLASS_ID).astype("int64")
    return df
