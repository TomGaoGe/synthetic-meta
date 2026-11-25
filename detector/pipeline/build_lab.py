"""Featurise the lab world-* episodes into data/processed/lab.parquet (same columns as uwf_lablike).

    .venv/bin/python -m pipeline.build_lab

One trace per (host, episode). Split by seed so every scenario appears in every split and no episode
is in two: seed 51 -> train, 52 -> val, 53 -> test. Benign hosts' trace ids end in "|benign", the
convention modeling.evaluate uses for false alarms per host-day.
"""
import json
from pathlib import Path

import pandas as pd

from pipeline.build_baseline import summarize
from pipeline.features import featurize_trace
from pipeline.lab import episode_dirs, load_episode

OUT_DIR = Path(__file__).resolve().parent.parent / "data" / "processed"
SPLIT_BY_SEED = {51: "train", 52: "val", 53: "test"}


def main() -> None:
    parts = []
    for ep in episode_dirs():
        flows = load_episode(ep)
        split = SPLIT_BY_SEED[int(flows["seed"].iloc[0])]
        for host, g in flows.groupby("src_ip"):
            benign = (g["host_role"] == "benign").all()
            t = featurize_trace(g, host)
            parts.append(t.assign(trace_id=f"{host}|{ep.name}" + ("|benign" if benign else ""),
                                  split=split, scenario=g["scenario"].iloc[0], episode=ep.name))
        print(f"{ep.name} ({flows['scenario'].iloc[0]}, {split}): {len(flows):,} flows", flush=True)
    df = pd.concat(parts, ignore_index=True)
    df.insert(0, "dataset", "lab")
    df.to_parquet(OUT_DIR / "lab.parquet", index=False)
    summary = summarize(df)
    (OUT_DIR / "summary_lab.json").write_text(json.dumps(summary, indent=2))
    print(f"lab: {len(df):,} flows -> {OUT_DIR / 'lab.parquet'}")
    print(json.dumps({s: {k: v for k, v in d.items() if k != 'labels'} for s, d in summary.items()}, indent=1))


if __name__ == "__main__":
    main()
