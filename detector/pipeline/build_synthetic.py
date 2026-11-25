"""Featurise the synthetic trace folders (and the real traces they were generated from) into
data/processed/, in the same format as the baseline tables.

    .venv/bin/python -m pipeline.build_synthetic

Each source folder holds one canonical-frame parquet per anchor host plus a manifest. Only anchors
listed in the folder's manifest "traces" are used (STAN v2's folder also keeps 4 dropped anchors).
Hosts are split like the baseline: the baseline's validation attack hosts -> val, the rest -> train,
so thresholds and early stopping use synthetic data only. Flows whose tactic is outside the model's
classes (3 "Command and Control" flows in v2) are dropped before featurising.
"""
import json
from pathlib import Path

import pandas as pd

from modeling.data import CLASSES
from pipeline.build_baseline import VAL_ATTACK_HOSTS, summarize
from pipeline.features import featurize_trace

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "data" / "processed"
SOURCES = {
    "stan_v1": ROOT / "data" / "stan" / "v1" / "synthetic_output",      # STAN, idle-host traces (6 hosts, 1 failed)
    "real_v2": ROOT / "data" / "stan" / "v2" / "training_input",        # the real traces v2 generators learned from
    "stan_v2": ROOT / "data" / "stan" / "v2" / "synthetic_output",      # STAN, v2 traces
    "netshare_v2": ROOT / "data" / "netshare" / "v2" / "synthetic_output",  # NetShare (DoppelGANger), v2 traces
}


def manifest_hosts(folder: Path) -> list[str]:
    return sorted(t["anchor_ip"] for t in json.loads((folder / "manifest.json").read_text())["traces"])


def build_source(folder: Path) -> tuple[pd.DataFrame, int]:
    parts, dropped = [], 0
    for host in manifest_hosts(folder):
        path = folder / f"{host}.parquet"
        if not path.exists():
            continue
        t = pd.read_parquet(path)
        known = t["label"].isin(CLASSES)
        dropped += int((~known).sum())
        split = "val" if host in VAL_ATTACK_HOSTS else "train"
        parts.append(featurize_trace(t[known], host).assign(trace_id=host, split=split))
    return pd.concat(parts, ignore_index=True), dropped


def main() -> None:
    summary = {}
    for name, folder in SOURCES.items():
        df, dropped = build_source(folder)
        df.insert(0, "dataset", name)
        df.to_parquet(OUT_DIR / f"{name}.parquet", index=False)
        summary[name] = {"source": str(folder.relative_to(ROOT)), "dropped_unknown_tactic_flows": dropped,
                         "hosts": {s: sorted(g["host"].unique()) for s, g in df.groupby("split")}, **summarize(df)}
        print(f"{name}: {len(df):,} flows from {df['host'].nunique()} hosts -> {OUT_DIR / (name + '.parquet')}")
    (OUT_DIR / "summary_synth.json").write_text(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
