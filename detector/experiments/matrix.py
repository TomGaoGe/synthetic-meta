"""Parts 2-4: every training source x every test target, at flow, interval and host level.

    .venv/bin/python -m experiments.matrix [gbt|transformer ...]

Train sources: experiments.common.SOURCES (UWF, STAN v2, NetShare v2, real v2, Lab, and the two
mixes). Test targets:
    UWF   clean real UWF test split (no host any generator learned from)       -> part 3, UWF diagonal
    Lab   held-out lab episodes (seed 53; train = 51, val = 52)                 -> part 4, Lab diagonal
    own   a generated source's own held-out hosts (threshold-free; part 2 for generated data)

Models:
    gbt          gradient-boosted trees (as in x86/ml): one on single flows, one on 60 s intervals
    transformer  Capstone's sequence model (last 32 flows), settings from results/baseline/chosen.json
Levels:
    flow      every flow scored
    interval  one host's traffic in a 60 s window; positive if it holds any attack flow
    host      one host's whole trace (a UWF host-week / a lab host-episode); score = its highest
              window (gbt) or flow (transformer) score, flagged if any of them alarms
Alarm cutoff: 0.1% false positives on the *target's* normal traffic (benign flows/windows of its
validation split), never on test. 3 seeds each. Runs are cached in results/plan/runs/.
"""
import json
import sys
import time

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier

from experiments.common import (CLASSES, FEATURES, GENERATED, INTERVAL_FEATURES, SOURCES, binary,
                                host_level, intervals, load_many, tactic_f1, targets, threshold_at_fpr)
from modeling.data import SEEDS
from modeling.evaluate import _early
from modeling.runner import RESULTS, compact_table
from modeling.sequence import SeqClassifier

OUT = RESULTS / "plan"
BASELINE_CHOSEN = RESULTS / "baseline" / "chosen.json"


def _gbt(seed: int) -> HistGradientBoostingClassifier:
    return HistGradientBoostingClassifier(max_iter=300, learning_rate=0.1, l2_regularization=1.0,
                                          early_stopping=True, random_state=seed)


def _early_short(df: pd.DataFrame, alarm: np.ndarray) -> dict:
    e = _early(df, alarm)
    return {"bursts detected": e["detected"], "within 1": e["within_1"], "within 5": e["within_5"],
            "median flows to detect": e["median_flows_to_detect"]}


def run_gbt(source: str, seed: int, data: dict) -> dict:
    train, val = data["train"][source], data["val"][source]
    flow = _gbt(seed).fit(train[FEATURES], train["y_attack"])
    itr = data["itrain"][source]
    inter = _gbt(seed).fit(itr[INTERVAL_FEATURES], itr["y"])
    rec = {"model": "gbt", "source": source, "seed": seed, "targets": {}}
    for tname, (test, calib) in data["targets"].items():
        itest, icalib = data["itargets"][tname]
        fs = flow.predict_proba(test[FEATURES])[:, 1]
        fthr = threshold_at_fpr(flow.predict_proba(calib.loc[calib["y_attack"] == 0, FEATURES])[:, 1])
        is_ = inter.predict_proba(itest[INTERVAL_FEATURES])[:, 1]
        ithr = threshold_at_fpr(inter.predict_proba(icalib.loc[icalib["y"] == 0, INTERVAL_FEATURES])[:, 1])
        y = test["y_attack"].to_numpy()
        rec["targets"][tname] = {
            "flow": {**binary(y, fs, fthr), **_early_short(test, fs > fthr)},
            "interval": binary(itest["y"].to_numpy(), is_, ithr),
            "host": host_level(itest["trace_id"], itest["y"].to_numpy(), is_, ithr),
        }
    if source in GENERATED:  # own held-out hosts: threshold-free only
        ival = data["ival"][source]
        rec["targets"]["own"] = {
            "flow": binary(val["y_attack"].to_numpy(), flow.predict_proba(val[FEATURES])[:, 1], None),
            "interval": binary(ival["y"].to_numpy(), inter.predict_proba(ival[INTERVAL_FEATURES])[:, 1], None)}
    return rec


def run_transformer(source: str, seed: int, data: dict) -> dict:
    settings = json.loads(BASELINE_CHOSEN.read_text())["transformer"]["settings"]
    train, val = data["train"][source], data["val"][source]
    model = SeqClassifier("transformer", FEATURES, seed, verbose=False, **settings).fit(train, val)
    train_classes = set(np.unique(train["y_class"]))
    rec = {"model": "transformer", "source": source, "seed": seed, "best_epoch": model.best_epoch,
           "settings": settings, "targets": {}}
    for tname, (test, calib) in data["targets"].items():
        probs = model.predict_proba(test)
        pc = model.predict_proba(calib)
        thr = threshold_at_fpr(1.0 - pc[calib["y_attack"].to_numpy() == 0, 0])
        p = 1.0 - probs[:, 0]
        alarm = p > thr
        pred = np.where(alarm, probs[:, 1:].argmax(axis=1) + 1, 0)
        yc = test["y_class"].to_numpy()
        f1, shared = tactic_f1(yc, pred, train_classes)
        recall = {CLASSES[c]: float((pred[yc == c] == c).mean()) for c in sorted(set(yc) - {0})}
        rec["targets"][tname] = {
            "flow": {**binary(test["y_attack"].to_numpy(), p, thr), **_early_short(test, alarm),
                     "tactic macro-F1 (shared)": f1, "shared tactics": shared, "tactic recall": recall},
            "host": host_level(test["trace_id"], test["y_attack"].to_numpy(), p, thr),
        }
    return rec


RUNNERS = {"gbt": run_gbt, "transformer": run_transformer}


def prepare(models: list[str]) -> dict:
    t0 = time.time()
    data = {"train": {}, "val": {}, "itrain": {}, "ival": {}}
    for name, parts in SOURCES.items():
        data["train"][name] = load_many([(t, tr) for t, tr, _ in parts])
        data["val"][name] = load_many([(t, va) for t, _, va in parts])
        if "gbt" in models:
            data["itrain"][name] = intervals(data["train"][name])
            if name in GENERATED:
                data["ival"][name] = intervals(data["val"][name])
    data["targets"] = targets()
    data["itargets"] = {k: (intervals(t), intervals(c)) for k, (t, c) in data["targets"].items()}
    print(f"data ready in {time.time() - t0:.0f}s: " + ", ".join(
        f"{k} train={len(v):,}" for k, v in data["train"].items()), flush=True)
    return data


def rows(records: list[dict], target: str, level: str, model: str) -> list[dict]:
    out = []
    for r in records:
        m = r["targets"].get(target, {}).get(level)
        if r["model"] == model and m:
            out.append({"train on": r["source"], **{k: v for k, v in m.items() if not isinstance(v, (list, dict))}})
    return out


TABLES = [  # (title, model, level, columns)
    ("Flow level, gradient-boosted trees (single flows)", "gbt", "flow",
     ["PR-AUC", "ROC-AUC", "recall", "precision", "FPR", "bursts detected", "within 5"]),
    ("Flow level, Transformer (last 32 flows)", "transformer", "flow",
     ["PR-AUC", "ROC-AUC", "recall", "precision", "FPR", "tactic macro-F1 (shared)", "bursts detected", "within 1", "within 5"]),
    ("Interval level (60 s windows), gradient-boosted trees", "gbt", "interval",
     ["PR-AUC", "ROC-AUC", "recall", "precision", "FPR"]),
    ("Host level, from the interval model", "gbt", "host",
     ["PR-AUC", "ROC-AUC", "compromised flagged", "benign hosts flagged"]),
    ("Host level, from the Transformer", "transformer", "host",
     ["PR-AUC", "ROC-AUC", "compromised flagged", "benign hosts flagged"]),
]


def report(records: list[dict]) -> str:
    parts = ["# Parts 2-4: train on each source, test on UWF and on the lab\n",
             "Mean ± std over seeds. Cutoff: 0.1% false positives on the test target's own normal traffic "
             "(validation split). PR-AUC / ROC-AUC do not depend on the cutoff. Diagonal cells (UWF→UWF, "
             "Lab→Lab) are the within-dataset reference (part 2).\n"]
    for target, blurb in (("UWF", "Part 3: UWF as the real test set"), ("Lab", "Part 4: lab as the real test set"),
                          ("own", "Part 2 for generated data: own held-out hosts (threshold-free)")):
        parts.append(f"\n# {blurb}\n")
        for title, model, level, cols in TABLES:
            rs = rows(records, target, level, model)
            if rs:
                cols = [c for c in cols if c in rs[0]]
                parts += [f"\n## {title}\n", compact_table(rs, "train on", cols)]
    prev = {t: next((r["targets"][t]["flow"]["prevalence"] for r in records if t in r["targets"]), None)
            for t in ("UWF", "Lab")}
    parts.append(f"\nNo-skill PR-AUC = prevalence: flow level UWF {prev['UWF']:.3f}, Lab {prev['Lab']:.3f}.\n")
    return "\n".join(parts) + "\n"


def main(models: list[str]) -> None:
    (OUT / "runs").mkdir(parents=True, exist_ok=True)
    data = prepare(models)
    records = []
    for model in models:
        for source in SOURCES:
            for seed in SEEDS:
                path = OUT / "runs" / f"{model}__{source}__seed{seed}.json"
                if path.exists():
                    records.append(json.loads(path.read_text()))
                    continue
                t0 = time.time()
                rec = RUNNERS[model](source, seed, data)
                rec["seconds"] = time.time() - t0
                path.write_text(json.dumps(rec, default=float))
                records.append(rec)
                print(f"  {model} {source} seed={seed}: " + ", ".join(
                    f"{t} PR-AUC={v['flow']['PR-AUC']:.3f}" for t, v in rec["targets"].items())
                    + f" ({rec['seconds']:.0f}s)", flush=True)
    # include cached runs of models not run this time
    for p in sorted((OUT / "runs").glob("*.json")):
        r = json.loads(p.read_text())
        if r["model"] not in models:
            records.append(r)
    (OUT / "matrix.md").write_text(report(records))
    print((OUT / "matrix.md").read_text())


if __name__ == "__main__":
    main(sys.argv[1:] or ["gbt", "transformer"])
