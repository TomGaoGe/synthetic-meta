#!/usr/bin/env python3
"""Join Zeek conn.log with a scenario ground-truth manifest to produce a labeled
connection-level dataset.

Design rule (avoids label leakage): labels come from the orchestrator's
ground-truth manifest — who talked to whom, on which port, during which window —
NOT from the traffic itself. The fields used to assign the label (addresses,
ports) are deliberately EXCLUDED from the feature columns, so a model cannot
recover the label from an identifier instead of learning behavior.

Usage:
    label_flows.py --logs <dir> --truth <ground_truth.json> --out <labeled.csv>
"""

import argparse
import csv
import json
import sys
from pathlib import Path

# Behavioral features only. Identifiers (id.orig_h/id.resp_h/id.resp_p/id.orig_p)
# are used for labeling and then dropped — see the design rule above.
FEATURE_FIELDS = [
    "proto", "service", "duration",
    "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts",
    "orig_ip_bytes", "resp_ip_bytes", "conn_state", "history",
]
DERIVED_FIELDS = ["pkts_total", "bytes_total", "bytes_per_s", "resp_orig_byte_ratio"]
LABEL_FIELDS = ["label", "uid", "ts"]  # uid/ts kept for traceability, not features


def load_json_log(path):
    entries = []
    if not path.exists():
        return entries
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return entries


def label_for(conn, truth):
    """Return the attack class if conn falls in a ground-truth window, else 'benign'
    for attacker<->endpoint traffic, else None (unrelated, e.g. noise)."""
    src = conn.get("id.orig_h")
    dst = conn.get("id.resp_h")
    dport = conn.get("id.resp_p")
    ts = conn.get("ts")
    attacker = truth["attacker_ip"]
    endpoint = truth["endpoint_ip"]

    if src != attacker or dst != endpoint:
        return None  # only classify the compromised host's traffic to the endpoint

    for w in truth.get("windows", []):
        if (dport == w["dst_port"]
                and ts is not None
                and w["start"] <= ts <= w["end"]):
            return w["class"]
    return "benign"


def derive(conn):
    o_pkts = conn.get("orig_pkts", 0) or 0
    r_pkts = conn.get("resp_pkts", 0) or 0
    o_bytes = conn.get("orig_bytes", 0) or 0
    r_bytes = conn.get("resp_bytes", 0) or 0
    dur = conn.get("duration", 0) or 0
    total_bytes = o_bytes + r_bytes
    return {
        "pkts_total": o_pkts + r_pkts,
        "bytes_total": total_bytes,
        "bytes_per_s": round(total_bytes / dur, 3) if dur else 0,
        "resp_orig_byte_ratio": round(r_bytes / o_bytes, 3) if o_bytes else 0,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--logs", required=True, help="dir with Zeek conn.log")
    ap.add_argument("--truth", required=True, help="ground_truth.json")
    ap.add_argument("--out", required=True, help="output labeled CSV")
    args = ap.parse_args()

    truth = json.loads(Path(args.truth).read_text())
    conns = load_json_log(Path(args.logs) / "conn.log")

    rows = []
    counts = {}
    for c in conns:
        label = label_for(c, truth)
        if label is None:
            counts["(unrelated)"] = counts.get("(unrelated)", 0) + 1
            continue
        row = {k: c.get(k) for k in FEATURE_FIELDS}
        row.update(derive(c))
        row["label"] = label
        row["uid"] = c.get("uid")
        row["ts"] = c.get("ts")
        rows.append(row)
        counts[label] = counts.get(label, 0) + 1

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FEATURE_FIELDS + DERIVED_FIELDS + LABEL_FIELDS)
        w.writeheader()
        w.writerows(rows)

    print(f"Labeled {len(rows)} connections → {out}")
    for k in sorted(counts):
        print(f"  {k}: {counts[k]}")
    # A usable dataset needs both classes present.
    if counts.get("protocol_tunneling", 0) == 0:
        print("WARNING: no tunneling flows labeled — check the capture window / ports.",
              file=sys.stderr)
    if counts.get("benign", 0) == 0:
        print("WARNING: no benign flows labeled — the benign twin may not have run.",
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
