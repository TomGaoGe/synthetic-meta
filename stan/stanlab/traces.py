"""Build one interleaved benign/attack trace per anchor host.

    all weeks --[adapter.load]--> canonical
              --[split by class]--> benign weeks, attack weeks
              --[filter_anchor]--> one host
              --[align_onto]--> a single labelled timeline per host

The output is *real* traffic whose attack half has been shifted onto the benign
half's timeline. It is not a real capture: no host in this dataset was recorded
doing both at once (every week is ~100% one class), so the interleaving is
constructed. Anything trained on these traces should say so.

Weeks can come from several releases at once (repeat ``release=`` in
``--select``). A week is classed by its *majority* label, not by whether any
attack row exists: ``UWF-ZeekDataFall24-2`` has a 516k-flow benign week holding
3 C2 flows, and an any-attack rule would throw the whole week away. The few
off-class rows are kept as recorded. A week present in more than one release is
loaded from each and de-duplicated.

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


def _attack_share(canonical):
    return float(canonical["label"].ne(BENIGN).mean())


def _is_attack_week(canonical):
    return _attack_share(canonical) >= 0.5


def _load_weeks(adapter, data_root, found, selection, keep_duplicates):
    """``{week: canonical}`` over every selected release.

    A week name that appears under several releases is loaded from each; the
    adapter drops the repeats, so the same capture is never counted twice.
    """
    releases = selection.get("release")
    releases = set(releases if isinstance(releases, list) else [releases]) if releases else None
    rest = {k: v for k, v in selection.items() if k not in ("release", "week")}

    sources = {}
    for f in found:
        if f.get("week") and (releases is None or f["release"] in releases):
            sources.setdefault(f["week"], []).append(f["release"])
    if releases:
        missing = releases - {r for rs in sources.values() for r in rs}
        if missing:
            raise SystemExit(f"No weekly data for release(s) {sorted(missing)} under {data_root}.")
    if not sources:
        raise SystemExit(f"No weekly data under {data_root}. Run 'bash get_data.sh'.")

    by_week = {week: adapter.load(data_root, release=rels, week=week,
                                  keep_duplicates=keep_duplicates, **rest)
               for week, rels in sorted(sources.items())}
    return by_week, sorted({r for rs in sources.values() for r in rs})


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


def _bursts(ts, gap):
    """Attack episodes in ``ts``: runs of flows no more than ``gap`` s apart."""
    ts = ts.sort_values()
    return int((ts.diff() > gap).sum()) + 1 if len(ts) else 0


def _contiguous_runs(weeks):
    """Group ``'YYYY-MM-DD - YYYY-MM-DD'`` week names into back-to-back runs.

    Two weeks are contiguous when one ends on the day the next starts.
    """
    runs = []
    for week in sorted(weeks):
        start = week.split(" - ")[0]
        if runs and runs[-1][-1].split(" - ")[1] == start:
            runs[-1].append(week)
        else:
            runs.append([week])
    return runs


def _benign_run_per_host(by_week, benign_weeks):
    """Per host, the contiguous benign run holding most of its benign flows.

    Benign weeks are not back to back: with Fall24-2 there are two runs, Oct
    27-Nov 10 and Nov 24-Dec 15, with attack weeks in between. Pooling both
    put a ~480-hour hole with no traffic at all inside every DNS-loop trace;
    a sequence model reads that as one enormous inter-arrival it cannot
    reproduce, and every timing comparison on the trace inherits it. One run
    per host keeps the benign timeline a stretch that was actually captured.

    Returns ``{host: (run_weeks, n_flows)}``.
    """
    best = {}
    for run in _contiguous_runs(benign_weeks):
        counts = pd.concat([by_week[w]["src_ip"] for w in run]).value_counts()
        for host, n in counts.items():
            if n > best.get(host, ((), 0))[1]:
                best[host] = (run, int(n))
    return best


def _candidates(by_week, anchor_mode, burst_gap=600.0):
    """Per (host, attack week), what an interleaved trace would contain."""
    benign_weeks = sorted(w for w, df in by_week.items() if not _is_attack_week(df))
    attack_weeks = sorted(w for w, df in by_week.items() if _is_attack_week(df))
    if not benign_weeks or not attack_weeks:
        raise SystemExit(
            f"Need both benign and attack weeks; found benign={benign_weeks} "
            f"attack={attack_weeks}. Download more of the release."
        )

    runs = _contiguous_runs(benign_weeks)
    if len(runs) > 1:
        logger.info("Benign weeks form %d contiguous runs; each host uses the run "
                    "holding most of its benign flows: %s", len(runs),
                    " | ".join(f"{r[0][:10]}..{r[-1][-10:]}" for r in runs))
    benign_run = _benign_run_per_host(by_week, benign_weeks)

    rows = []
    for week in attack_weeks:
        counts = by_week[week]["src_ip"].value_counts()
        attack = by_week[week][by_week[week]["label"].ne(BENIGN)]
        bursts = attack.groupby("src_ip")["ts"].agg(_bursts, gap=burst_gap)
        for host, n_attack in counts.items():
            if host not in benign_run:
                continue
            host_weeks, n_benign = benign_run[host]
            total = n_benign + int(n_attack)
            rows.append({
                "anchor_ip": host, "attack_week": week, "benign_weeks": list(host_weeks),
                "attack_flows": int(n_attack), "benign_flows": n_benign,
                "total_flows": total, "benign_pct": round(100 * n_benign / total, 1),
                "attack_bursts": int(bursts.get(host, 0)),
            })
    return pd.DataFrame(rows), benign_weeks, attack_weeks


def _pick(candidates, min_flows, min_benign_pct, min_bursts=0):
    """One attack week per host: the most balanced that still has enough data.

    A week must also hold at least ``min_bursts`` separate attack episodes.
    Some hosts' entire attack is one burst -- 8,309 flows in under two
    minutes -- and a per-host sequence model sees a single transition into
    it; STAN then generates one class only. Filtering per week, before the
    balance pick, lets such a host still qualify through another week.

    Attack volume varies ~7x across weeks for the same host, so the week is a
    real knob on class balance — picking the largest week would bury the benign
    side at under 1%. "Balanced" means closest to 50/50, not most benign: a host
    with a DNS loop has ~44k benign flows, and the most benign-heavy pick would
    be its smallest attack week.
    """
    ok = candidates[(candidates.total_flows >= min_flows)
                    & (candidates.attack_bursts >= min_bursts)]
    if ok.empty:
        return ok
    ok = ok.assign(_imbalance=(ok.benign_pct - 50).abs())
    best = (ok.sort_values("_imbalance").groupby("anchor_ip", as_index=False).first()
            .drop(columns="_imbalance"))
    return best[best.benign_pct >= min_benign_pct].sort_values("benign_pct", ascending=False)


def run(config, dataset, out_dir, selection=None, data_root=None, anchors=None,
        anchor_mode="source", snap="day", min_flows=500, min_benign_pct=10.0,
        keep_duplicates=False, min_bursts=20, burst_gap=600.0):
    selection = dict(selection or {})
    adapter = get_adapter(dataset)
    ds_config = config.dataset_config(dataset)
    data_root = resolve(data_root or ds_config.get("data_root", "data"))
    out_dir = resolve(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    found = adapter.discover(data_root)
    by_week, releases = _load_weeks(adapter, data_root, found, selection, keep_duplicates)
    logger.info("Read %d week(s) from %s", len(by_week), ", ".join(releases))
    week_attack_share = {w: round(_attack_share(df), 6) for w, df in by_week.items()}
    for week, share in week_attack_share.items():
        if 0 < share < 1:
            logger.info("  %s is %.4f%% attack; off-class rows kept as recorded",
                        week, 100 * share)

    candidates, benign_weeks, attack_weeks = _candidates(by_week, anchor_mode, burst_gap)
    logger.info("benign weeks: %s", ", ".join(benign_weeks))
    logger.info("attack weeks: %s", ", ".join(attack_weeks))

    chosen = _pick(candidates, min_flows, min_benign_pct, min_bursts)
    if anchors:
        chosen = chosen[chosen.anchor_ip.isin(anchors)]

    # Hosts that clear the size and balance bars but whose every attack week is
    # too few episodes -- reported, so they do not just silently vanish.
    sized = _pick(candidates, min_flows, min_benign_pct)
    excluded = []
    for row in sized[~sized.anchor_ip.isin(chosen.anchor_ip)].to_dict("records"):
        if anchors and row["anchor_ip"] not in anchors:
            continue
        most = int(candidates.loc[candidates.anchor_ip == row["anchor_ip"], "attack_bursts"].max())
        excluded.append({"anchor_ip": row["anchor_ip"], "max_attack_bursts": most,
                         "reason": f"no attack week with >= {min_bursts} bursts"})
        logger.info("  skipping %-14s at most %d attack burst(s) in any week (< %d)",
                    row["anchor_ip"], most, min_bursts)
    if chosen.empty:
        raise SystemExit(
            f"No host has both classes with >={min_flows} flows and "
            f">={min_benign_pct}% benign. Loosen --min-flows / --min-benign-pct."
        )
    logger.info("Building %d trace(s)", len(chosen))


    entries = []
    for row in chosen.to_dict("records"):
        anchor = row["anchor_ip"]
        benign_host = pd.concat([by_week[w] for w in row["benign_weeks"]], ignore_index=True)
        benign_host = benign_host.sort_values("ts", kind="stable").reset_index(drop=True)
        primary = filter_anchor(benign_host, anchor, mode=anchor_mode)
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
        "releases": releases,
        "week_attack_share": week_attack_share,
        "anchor_mode": anchor_mode,
        "snap": snap,
        "min_bursts": min_bursts,
        "burst_gap_seconds": burst_gap,
        "benign_weeks": benign_weeks,
        "attack_weeks": attack_weeks,
        "schema": "canonical flow frame (see stanlab.encoding.CANONICAL_COLUMNS); "
                  "label is the MITRE tactic, or 'none' for benign",
        "caveat": "The attack half is timestamp-shifted onto the benign timeline. "
                  "No host was recorded doing both at once; the interleaving is "
                  "constructed. Weeks are classed by majority label; the few "
                  "off-class rows in a week are kept as recorded. "
                  "port_only_accuracy is what a dst_port lookup table "
                  "scores per flow -- treat it as the baseline any classifier must beat.",
        "traces": entries,
        "excluded": excluded,
    }
    (out_dir / MANIFEST).write_text(json.dumps(manifest, indent=2, default=str))
    logger.info("Wrote %d trace(s) + %s -> %s", len(entries), MANIFEST, out_dir)
    return manifest
