#!/usr/bin/env python3
"""Assemble many episode outputs into one leakage-safe dataset.

A fresh `make episode` run writes each episode to build/datasets/<episode_id>/;
the kept phase-1 quiet-beacon run lives in build/episodes-quiet-beacon/ (the
default here). Each holds {labeled_flows.csv, host_labels.csv}. One episode is a
single sample of a host population, not a dataset. This merges all of them into:

  <out>/flows.csv   every labeled flow, with episode_id/host_id/src_ip kept as
                    GROUP KEYS (so a train/test split can keep each host — and
                    each episode — entirely on one side and measure
                    generalization to unseen IPs, not memorization).
  <out>/hosts.csv   every host with its ground-truth role (the per-IP target).
  <out>/manifest.json  which episodes went in and their class balance.

Dependency-free on purpose (csv/json/glob) so it always runs.

Usage:
  assemble_dataset.py [--datasets-dir build/episodes-quiet-beacon] [--glob 'ep-*']
                      [--out build/dataset]
"""

import argparse
import csv
import json
import sys
from collections import Counter
from pathlib import Path


def read_csv(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--datasets-dir", default="build/episodes-quiet-beacon")
    ap.add_argument("--glob", default="ep-*")
    ap.add_argument("--out", default="build/dataset")
    args = ap.parse_args()

    root = Path(args.datasets_dir)
    eps = sorted(p for p in root.glob(args.glob)
                 if (p / "labeled_flows.csv").exists())
    if not eps:
        print(f"No episodes with labeled_flows.csv under {root}/{args.glob}", file=sys.stderr)
        return 1

    flows, hosts, manifest = [], [], []
    flow_header = None
    for ep in eps:
        f_rows = read_csv(ep / "labeled_flows.csv")
        h_rows = read_csv(ep / "host_labels.csv") if (ep / "host_labels.csv").exists() else []
        if f_rows:
            if flow_header is None:
                flow_header = list(f_rows[0].keys())
            elif list(f_rows[0].keys()) != flow_header:
                print(f"WARNING: {ep.name} flow schema differs; skipping", file=sys.stderr)
                continue
        flows.extend(f_rows)
        hosts.extend(h_rows)
        fl = Counter(r["flow_label"] for r in f_rows)
        manifest.append({
            "episode_id": ep.name,
            "flows": len(f_rows),
            "benign_flows": fl.get("benign", 0),
            "attack_flows": sum(v for k, v in fl.items() if k != "benign"),
            "attack_classes": {k: v for k, v in sorted(fl.items()) if k != "benign"},
            "hosts": len(h_rows),
            "compromised_hosts": sum(1 for h in h_rows if h.get("role") == "compromised"),
        })

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    if flows:
        with open(out / "flows.csv", "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=flow_header)
            w.writeheader()
            w.writerows(flows)
    if hosts:
        with open(out / "hosts.csv", "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(hosts[0].keys()))
            w.writeheader()
            w.writerows(hosts)
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2))

    fl = Counter(r["flow_label"] for r in flows)
    hr = Counter(h["role"] for h in hosts)
    n_ep = len(manifest)
    attack_breakdown = ", ".join(f"{k} {v}" for k, v in sorted(fl.items()) if k != "benign") or "none"
    print(f"Assembled {n_ep} episode(s) → {out}/")
    print(f"  flows: {len(flows)}  (benign {fl.get('benign',0)}, attack: {attack_breakdown})")
    print(f"  hosts: {len(hosts)}  (benign {hr.get('benign',0)}, "
          f"compromised {hr.get('compromised',0)})")
    uniq_hosts = len({(r["episode_id"], r["host_id"]) for r in flows})
    print(f"  distinct (episode,host) groups: {uniq_hosts}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
