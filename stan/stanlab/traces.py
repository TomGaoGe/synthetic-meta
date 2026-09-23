"""Build one interleaved benign/attack trace per anchor host.

    all weeks --[adapter.load]--> canonical
              --[split by class]--> benign weeks, attack weeks
              --[filter_anchor]--> one host
              --[align_onto]--> a single labelled timeline per host

The output is *real* traffic whose attack half has been shifted onto the benign
half's timeline. It is not a real capture: no host in this dataset was recorded
doing both at once (every week is 100% one class), so the interleaving is
constructed. Anything trained on these traces should say so.

Why one trace per host rather than one big file: STAN models a single host, the
canonical frame is single-host, and mixing hosts would put one machine's benign
chatter next to another's attack traffic on a shared clock. Per-host traces keep
each timeline something that could have happened.

**Read `port_only_accuracy` in the manifest before trusting a classifier
trained on these.** Attack traffic sits on ports benign traffic never uses
(4848 above all), so a lookup table on `dst_port` alone scores 93-99% per-flow.
A model that beats that number is learning something; one that merely matches it
has learned the port.
"""

import json
import logging

import numpy as np
import pandas as pd

from stanlab.datasets import get_adapter
from stanlab.encoding import BENIGN
from stanlab.overlay import align_onto, filter_anchor
from stanlab.paths import resolve

logger = logging.getLogger(__name__)

MANIFEST = "manifest.json"


def _is_attack_week(canonical):
    return bool(canonical["label"].ne(BENIGN).any())


def _port_only_accuracy(trace):
    """Accuracy of a majority-class-per-``dst_port`` lookup, fitted and scored
    on the whole trace.

    Deliberately an upper bound rather than a fair estimate: it is here to say
    "a trivial rule already gets this far", so it should be generous.
    """
    y = trace["label"].ne(BENIGN)
    if y.nunique() < 2:
        return None
    rule = y.groupby(trace["dst_port"]).agg(lambda s: bool(s.mean() >= 0.5))
    return round(float((trace["dst_port"].map(rule) == y).mean()), 4)


def _candidates(by_week, anchor_mode):
    """Per (host, attack week), what an interleaved trace would contain."""
    benign_weeks = sorted(w for w, df in by_week.items() if not _is_attack_week(df))
    attack_weeks = sorted(w for w, df in by_week.items() if _is_attack_week(df))
    if not benign_weeks or not attack_weeks:
        raise SystemExit(
            f"Need both benign and attack weeks; found benign={benign_weeks} "
            f"attack={attack_weeks}. Download more of the release."
        )

    benign = pd.concat([by_week[w] for w in benign_weeks], ignore_index=True)
    benign_n = benign["src_ip"].value_counts()

    rows = []
    for week in attack_weeks:
        counts = by_week[week]["src_ip"].value_counts()
        for host, n_attack in counts.items():
            n_benign = int(benign_n.get(host, 0))
            if not n_benign:
                continue
            total = n_benign + int(n_attack)
            rows.append({
                "anchor_ip": host, "attack_week": week, "benign_weeks": benign_weeks,
                "attack_flows": int(n_attack), "benign_flows": n_benign,
                "total_flows": total, "benign_pct": round(100 * n_benign / total, 1),
            })
    return pd.DataFrame(rows), benign_weeks, attack_weeks


def _pick(candidates, min_flows, min_benign_pct):
    """One attack week per host: the most balanced that still has enough data.

    Attack volume varies ~7x across weeks for the same host, so the week is a
    real knob on class balance — picking the largest week would bury the benign
    side at under 1%.
    """
    ok = candidates[candidates.total_flows >= min_flows]
    if ok.empty:
        return ok
    best = ok.sort_values("benign_pct", ascending=False).groupby("anchor_ip", as_index=False).first()
    return best[best.benign_pct >= min_benign_pct].sort_values("benign_pct", ascending=False)


def run(config, dataset, out_dir, selection=None, data_root=None, anchors=None,
        anchor_mode="source", snap="day", min_flows=500, min_benign_pct=10.0,
        keep_duplicates=False):
    selection = dict(selection or {})
    adapter = get_adapter(dataset)
    ds_config = config.dataset_config(dataset)
    data_root = resolve(data_root or ds_config.get("data_root", "data"))
    out_dir = resolve(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    found = adapter.discover(data_root)
    release = selection.get("release")
    weeks = sorted({f["week"] for f in found
                    if f.get("week") and (not release or f["release"] == release)})
    if not weeks:
        raise SystemExit(f"No weekly data under {data_root}. Run 'bash get_data.sh'.")
    logger.info("Reading %d week(s) of %s", len(weeks), release or "all releases")

    by_week = {}
    for week in weeks:
        sel = {**selection, "week": week}
        by_week[week] = adapter.load(data_root, keep_duplicates=keep_duplicates, **sel)

    candidates, benign_weeks, attack_weeks = _candidates(by_week, anchor_mode)
    logger.info("benign weeks: %s", ", ".join(benign_weeks))
    logger.info("attack weeks: %s", ", ".join(attack_weeks))

    chosen = _pick(candidates, min_flows, min_benign_pct)
    if anchors:
        chosen = chosen[chosen.anchor_ip.isin(anchors)]
    if chosen.empty:
        raise SystemExit(
            f"No host has both classes with >={min_flows} flows and "
            f">={min_benign_pct}% benign. Loosen --min-flows / --min-benign-pct."
        )
    logger.info("Building %d trace(s)", len(chosen))

    benign_all = pd.concat([by_week[w] for w in benign_weeks], ignore_index=True)
    benign_all = benign_all.sort_values("ts", kind="stable").reset_index(drop=True)

    entries = []
    for row in chosen.to_dict("records"):
        anchor = row["anchor_ip"]
        primary = filter_anchor(benign_all, anchor, mode=anchor_mode)
        secondary = filter_anchor(by_week[row["attack_week"]], anchor, mode=anchor_mode)
        trace, report = align_onto(primary, secondary, snap=snap)

        path = out_dir / f"{anchor}.parquet"
        trace.to_parquet(path, index=False)

        entry = dict(row)
        entry.update({
            "file": path.name,
            "flows": int(len(trace)),
            "benign_flows": int(trace["label"].eq(BENIGN).sum()),
            "attack_flows": int(trace["label"].ne(BENIGN).sum()),
            "tactics": trace.loc[trace["label"].ne(BENIGN), "label"].value_counts().to_dict(),
            "ts_min": float(trace["ts"].min()), "ts_max": float(trace["ts"].max()),
            "span_hours": round(float(trace["ts"].max() - trace["ts"].min()) / 3600, 2),
            "port_only_accuracy": _port_only_accuracy(trace),
            "overlay": report,
        })
        entry["benign_pct"] = round(100 * entry["benign_flows"] / entry["flows"], 1)
        entries.append(entry)
        logger.info("  %-14s %5d flows  %4.1f%% benign  port-only %.1f%%  -> %s",
                    anchor, entry["flows"], entry["benign_pct"],
                    100 * (entry["port_only_accuracy"] or 0), path.name)

    manifest = {
        "dataset": dataset,
        "data_root": str(data_root),
        "selection": selection,
        "anchor_mode": anchor_mode,
        "snap": snap,
        "benign_weeks": benign_weeks,
        "attack_weeks": attack_weeks,
        "schema": "canonical flow frame (see stanlab.encoding.CANONICAL_COLUMNS); "
                  "label is the MITRE tactic, or 'none' for benign",
        "caveat": "The attack half is timestamp-shifted onto the benign timeline. "
                  "No host was recorded doing both at once; the interleaving is "
                  "constructed. port_only_accuracy is what a dst_port lookup table "
                  "scores per flow -- treat it as the baseline any classifier must beat.",
        "traces": entries,
    }
    (out_dir / MANIFEST).write_text(json.dumps(manifest, indent=2, default=str))
    logger.info("Wrote %d trace(s) + %s -> %s", len(entries), MANIFEST, out_dir)
    return manifest
