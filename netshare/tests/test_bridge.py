"""Checks for the STAN <-> NetShare bridge. Run with: python tests/test_bridge.py

Needs only pandas and numpy — not NetShare, not stanlab.
"""

import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from bridge import (CANONICAL_COLUMNS, batch_size_for, build_config,  # noqa: E402
                    epochs_for, from_netshare_frame, port_only_accuracy,
                    series_key, to_netshare_frame)

ANCHOR = "10.1.2.3"
LABELS = ["none", "Credential Access", "Reconnaissance"]
FAILURES = []


def check(name, condition, detail=""):
    print(f"  {'PASS' if condition else 'FAIL'}  {name}" + ("" if condition else f"  {detail}"))
    if not condition:
        FAILURES.append(name)


def make_flows(n=300, seed=0, inbound=0.0):
    """Canonical flows from ANCHOR (plus an ``inbound`` share that are not)."""
    rng = np.random.default_rng(seed)
    remote = [f"{rng.integers(1, 254)}.{rng.integers(0, 256)}.{rng.integers(0, 256)}.{rng.integers(1, 254)}"
              for _ in range(8)]
    dst = rng.choice(remote, n)
    src = np.where(rng.random(n) < inbound, rng.choice(remote, n), ANCHOR)
    return pd.DataFrame({
        "ts": np.cumsum(rng.exponential(2.0, n)) + 1_700_000_000,
        "src_ip": src, "dst_ip": dst,
        "src_port": rng.integers(1024, 65535, n),
        "dst_port": rng.choice([80, 443, 53, 4848], n),
        "proto": rng.choice(["tcp", "udp", "other"], n, p=[0.7, 0.25, 0.05]),
        "duration": rng.exponential(1.5, n),
        "bytes": rng.integers(1, 500_000, n),
        "pkts": rng.integers(1, 2000, n),
        "label": rng.choice(LABELS, n, p=[0.5, 0.35, 0.15]),
    })[CANONICAL_COLUMNS]


def test_round_trip():
    print("\ncanonical -> NetShare CSV -> canonical")
    flows = make_flows(seed=41)
    frame = to_netshare_frame(flows, window=20, anchor=ANCHOR)
    back = from_netshare_frame(frame, ANCHOR)
    ref = flows.sort_values("ts", kind="stable").reset_index(drop=True)
    for col in ("src_ip", "dst_ip", "src_port", "dst_port", "proto", "pkts", "bytes", "label"):
        check(f"{col} round-trips", (back[col].astype(str) == ref[col].astype(str)).all())
    check("ts round-trips to the microsecond", np.allclose(back["ts"], ref["ts"], atol=1e-6))
    check("duration round-trips", np.allclose(back["duration"], ref["duration"]))
    check("output has exactly the canonical columns", list(back.columns) == CANONICAL_COLUMNS)
    sizes = frame.groupby(series_key()).size()
    check("no series is longer than the window", int(sizes.max()) <= 20, str(sizes.max()))
    check("every series is a single class (label is in the key)",
          int(frame.groupby(series_key())["label"].nunique().max()) == 1)
    old = to_netshare_frame(flows, window=20, anchor=ANCHOR, label_in_key=False)
    check("the old layout mixes classes within a series",
          int(old.groupby(series_key(False))["label"].nunique().max()) > 1)


def test_config():
    print("\nNetShare config")
    frame = to_netshare_frame(make_flows(seed=42), window=20, anchor=ANCHOR)
    config = build_config("/tmp/raw.csv", frame, window=20, epochs=1)
    pre = config["pre_post_processor"]["config"]
    ts_cols = {c["column"] for c in pre["timeseries"]}
    meta_cols = {c["column"] for c in pre["metadata"]}
    check("the label is metadata, generated once per series",
          "label" in meta_cols and "label" not in ts_cols)
    check("ports stay series columns", {"srcport", "dstport"} <= ts_cols)
    enc = {c["column"]: c.get("encoding") for c in pre["timeseries"]}
    check("a small destination-port vocabulary is one-hot, source ports word2vec",
          enc["dstport"] == "categorical" and enc["srcport"] == "word2vec_port", str(enc))
    check("the anchor is not generated", "srcip" not in frame and meta_cols == set(series_key()))
    old = build_config("/tmp/raw.csv", frame, window=20, epochs=1, label_in_key=False)
    old_ts = {c["column"] for c in old["pre_post_processor"]["config"]["timeseries"]}
    check("label_in_key=False restores the per-flow label column", "label" in old_ts)
    check("a small trace gets a batch it can fill (the loader drops partial batches)",
          batch_size_for(63) == 63 and batch_size_for(4375) == 100)
    check("step budget counts whole batches: 1/epoch -> 10000 epochs, 43/epoch -> 233",
          epochs_for(63, 10_000) == 10_000 and epochs_for(4375, 10_000) == 233,
          f"{epochs_for(63, 10_000)}, {epochs_for(4375, 10_000)}")


def test_guards():
    print("\nguards")
    try:
        to_netshare_frame(make_flows(seed=43, inbound=0.2), window=20, anchor=ANCHOR)
        check("inbound flows are rejected", False)
    except ValueError:
        check("inbound flows are rejected", True)
    trace = pd.DataFrame({"dst_port": [53, 53, 4848, 4848], "label": ["none", "none", "x", "x"]})
    check("port-only baseline is 1.0 on a port-separable trace", port_only_accuracy(trace) == 1.0)


if __name__ == "__main__":
    test_round_trip()
    test_config()
    test_guards()
    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILED: {', '.join(FAILURES)}")
        sys.exit(1)
    print("All checks passed.")
