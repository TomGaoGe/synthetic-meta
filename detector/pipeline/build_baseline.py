"""Build the classifier-ready flow tables in data/processed/.

    .venv/bin/python -m pipeline.build_baseline

Outputs (one row per flow):
    uwf_lablike.parquet every UWF-ZeekData24 host, split train/val/test by host. Attack episodes are
                        injected into busy-workstation normal traffic (see pipeline/lablike.py);
                        normal-only hosts are kept as their own traces.
    summary.json        row / trace / label counts per split
"""
import json
from pathlib import Path

import numpy as np
import pandas as pd

from pipeline.features import FEATURE_GROUPS, WINDOW, featurize_trace
from pipeline.lablike import donor_pool, lablike_trace
from pipeline.traces import build_trace
from pipeline.uwf import load_uwf

ROOT = Path(__file__).resolve().parent.parent
STAN_DIR = ROOT / "data" / "stan" / "v1"
OUT_DIR = ROOT / "data" / "processed"
SEED = 0
BENIGN_TEST_FRACTION = 0.5
# Validation (for thresholds / early stopping) comes out of the training side. These two STAN hosts
# between them carry every tactic present in the test split; training keeps all tactics.
VAL_ATTACK_HOSTS = ["143.88.10.12", "143.88.12.12"]
VAL_DONORS = 2  # busy workstations moved to val so its lab-like traces get unseen normal traffic
VAL_BENIGN_FRACTION = 0.25  # of the remaining train-side benign-only hosts


def stan_hosts() -> list[str]:
    manifest = json.loads((STAN_DIR / "training_input" / "manifest.json").read_text())
    return sorted(e["anchor_ip"] for e in manifest["traces"])


def host_splits(flows: pd.DataFrame, held_in: list[str]) -> dict[str, str]:
    """host -> "train"/"val"/"test", so no host is in two splits.

    Hosts STAN was trained on are train or val, never test; the other attack hosts are test (unseen
    by STAN and by any real-data model); benign-only hosts are split at random, with busy
    workstations (lab-like donors) split separately so val gets some of its own.
    """
    attack_hosts = sorted(flows.loc[flows["kind"] == "attack", "src_ip"].unique())
    benign_only = sorted(set(flows.loc[flows["kind"] == "benign", "src_ip"]) - set(attack_hosts))
    rng = np.random.default_rng(SEED)
    benign_test = set(rng.choice(benign_only, int(len(benign_only) * BENIGN_TEST_FRACTION), replace=False))
    rest = [h for h in benign_only if h not in benign_test]
    donors = donor_pool(flows, rest)
    others = [h for h in rest if h not in donors]
    benign_val = {*rng.choice(donors, VAL_DONORS, replace=False),
                  *rng.choice(others, int(len(others) * VAL_BENIGN_FRACTION), replace=False)}
    splits = {h: "test" for h in attack_hosts if h not in held_in}
    splits |= {h: "val" if h in VAL_ATTACK_HOSTS else "train" for h in held_in}
    splits |= {h: "test" if h in benign_test else "val" if h in benign_val else "train" for h in benign_only}
    return splits


def build_uwf(flows: pd.DataFrame, splits: dict[str, str]) -> pd.DataFrame:
    """One trace per (attack host, attack week) and one per benign-only host.

    An attack host's benign flows recur in each of its weekly traces.
    """
    attack = flows[flows["kind"] == "attack"]
    attack_hosts = set(attack["src_ip"])
    parts = []
    for host, split in splits.items():
        weeks = sorted(attack.loc[attack["src_ip"] == host, "week"].unique()) if host in attack_hosts else [None]
        for week in weeks:
            t = featurize_trace(build_trace(flows, host, week), host)
            parts.append(t.assign(trace_id=f"{host}|{week or 'benign'}", split=split))
    return pd.concat(parts, ignore_index=True)


def build_uwf_lablike(flows: pd.DataFrame, splits: dict[str, str]) -> pd.DataFrame:
    """One trace per (attack host, attack week); donors rotate through the split's workstations."""
    rng = np.random.default_rng(SEED)
    attack = flows[flows["kind"] == "attack"]
    donors = {s: donor_pool(flows, [h for h, hs in splits.items() if hs == s]) for s in ("train", "val", "test")}
    parts, used = [], {"train": 0, "val": 0, "test": 0}
    for host, split in splits.items():
        for week in sorted(attack.loc[attack["src_ip"] == host, "week"].unique()):
            donor = donors[split][used[split] % len(donors[split])]
            used[split] += 1
            t = featurize_trace(lablike_trace(flows, host, week, donor, rng), host)
            parts.append(t.assign(trace_id=f"{host}|{week}|{donor}", split=split))
    return pd.concat(parts, ignore_index=True)


def summarize(df: pd.DataFrame) -> dict:
    out = {}
    for split, g in df.groupby("split"):
        out[split] = {
            "flows": len(g), "traces": g["trace_id"].nunique(), "hosts": g["host"].nunique(),
            "attack_flows": int(g["y_attack"].sum()),
            "attack_episodes": int(g.loc[g["episode_id"] >= 0, ["trace_id", "episode_id"]].drop_duplicates().shape[0]),
            "labels": g["label"].value_counts().to_dict(),
        }
    return out


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    held_in = stan_hosts()
    flows = load_uwf()
    splits = host_splits(flows, held_in)
    traces = build_uwf(flows, splits)
    benign_only = traces[traces["trace_id"].str.endswith("|benign")]
    datasets = {"uwf_lablike": pd.concat([build_uwf_lablike(flows, splits), benign_only], ignore_index=True)}
    summary = {"window": WINDOW, "feature_groups": FEATURE_GROUPS, "stan_hosts": held_in}
    for name, df in datasets.items():
        df = df.drop(columns="dataset", errors="ignore")
        df.insert(0, "dataset", name)
        df.to_parquet(OUT_DIR / f"{name}.parquet", index=False)
        summary[name] = summarize(df)
        print(f"{name}: {len(df):,} flows -> {OUT_DIR / (name + '.parquet')}")
    (OUT_DIR / "summary.json").write_text(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
