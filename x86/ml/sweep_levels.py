#!/usr/bin/env python3
"""Run the three aggregation levels (per flow / per source IP / per source IP per
60s window) across several datasets and emit ONE combined table.

This is the shared measurement core for the realism roadmap (see
docs/realism-roadmap.md). Every phase answers the same question — "does per-IP
PR-AUC / FPR move?" — so every phase feeds its datasets to this script.

Each dataset is one assembled flows.csv (as produced by ml/assemble_dataset.py).
Reuses the model + metrics from ml/train_baseline.py so numbers match the CLI
baseline exactly.

Usage:
  sweep_levels.py --dataset recon=build/dataset-recon/flows.csv \
                  --dataset lateral=build/dataset-lateral/flows.csv \
                  [--seed 0] [--test-size 0.3] [--recall 0.9] \
                  [--json out.json] [--md out.md]

A dataset arg is NAME=PATH. PATH may be a flows.csv or a directory containing
one. Output goes to stdout as a Markdown table; --json / --md also save copies.
"""

import argparse
import importlib.util
import json
import pathlib
import sys

import numpy as np

HERE = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("tb", HERE / "train_baseline.py")
tb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tb)

from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.inspection import permutation_importance
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit
from sklearn.preprocessing import OrdinalEncoder

LEVELS = [("flow", "per flow"), ("host", "per source IP"),
          ("interval", "per IP / 60s")]


def eval_task(df, task, seed, test_size, recall):
    if task == "flow":
        X, y, cat_mask, names = tb.build_flow_xy(df)
        groups = df["episode_id"].to_numpy()
    elif task == "host":
        X, y, cat_mask, names, groups = tb.build_host_xy(df)
    else:
        X, y, cat_mask, names, groups = tb.build_interval_xy(
            df, window_s=60, label="host", group_by="episode")

    out = {"task": task, "rows": int(len(y)), "positives": int(y.sum()),
           "n_groups": int(len(set(groups)))}
    if y.sum() == 0 or y.sum() == len(y):
        out["error"] = "one class only"
        return out

    Xenc = X.copy()
    if any(cat_mask):
        cat_cols = [n for n, m in zip(names, cat_mask) if m]
        # HistGradientBoostingClassifier caps categorical cardinality at 255.
        # At large host counts a categorical (e.g. a port column) can exceed
        # that; fold the least-frequent levels into one "__other__" bucket so
        # the column has <=255 distinct values. Only triggers above the cap, so
        # smaller runs (and any column already <=255) are numerically unchanged.
        for c in cat_cols:
            vc = X[c].value_counts()
            if len(vc) > 255:
                keep = set(vc.index[:254])
                Xenc[c] = X[c].where(X[c].isin(keep), other="__other__")
        enc = OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1)
        Xenc[cat_cols] = enc.fit_transform(Xenc[cat_cols]).astype(int)
    Xenc = Xenc.to_numpy(dtype=float)

    gss = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=seed)
    tr, te = next(gss.split(Xenc, y, groups))
    out["test_rows"] = int(len(te))
    out["test_positives"] = int(y[te].sum())
    out["test_prevalence"] = float(y[te].mean())
    if y[te].sum() == 0:
        out["error"] = "no test positives"
        return out

    min_leaf = max(2, min(20, len(tr) // 20))
    clf = HistGradientBoostingClassifier(
        categorical_features=cat_mask if any(cat_mask) else None,
        learning_rate=0.1, max_iter=300, l2_regularization=1.0,
        min_samples_leaf=min_leaf, random_state=seed)
    clf.fit(Xenc[tr], y[tr])
    score = clf.predict_proba(Xenc[te])[:, 1]

    out["pr_auc"] = float(average_precision_score(y[te], score))
    out["roc_auc"] = float(roc_auc_score(y[te], score))
    fpr, thr = tb.fpr_at_recall(y[te], score, recall)
    out["fpr_at_recall"] = None if np.isnan(fpr) else float(fpr)
    out["lift"] = (float(out["pr_auc"] / out["test_prevalence"])
                   if out["test_prevalence"] else None)
    try:
        pi = permutation_importance(clf, Xenc[te], y[te], n_repeats=10,
                                    random_state=seed, scoring="average_precision")
        idx = np.argsort(-pi.importances_mean)[:5]
        out["top_features"] = [[names[i], float(pi.importances_mean[i])] for i in idx]
    except Exception:
        out["top_features"] = []
    return out


def resolve(path):
    p = pathlib.Path(path)
    if p.is_dir():
        p = p / "flows.csv"
    return p


def fmt(x, nd=3):
    return "—" if x is None else f"{x:.{nd}f}"


def markdown(results, recall):
    lines = []
    lines.append(f"| Dataset | Level | PR-AUC | no-skill | lift | ROC | FPR@{recall:.0%} | test pos/rows |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for name, levels in results.items():
        for key, label in LEVELS:
            r = levels[key]
            if "error" in r:
                lines.append(f"| {name} | {label} | — | — | — | — | — | {r.get('error','')} |")
                continue
            lines.append(
                f"| {name} | {label} | **{fmt(r['pr_auc'])}** | {fmt(r['test_prevalence'])} | "
                f"{fmt(r['lift'],1)}× | {fmt(r['roc_auc'])} | {fmt(r['fpr_at_recall'],3)} | "
                f"{r['test_positives']}/{r['test_rows']} |")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", action="append", required=True,
                    metavar="NAME=PATH", help="repeatable; PATH is a flows.csv or its dir")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--test-size", type=float, default=0.3)
    ap.add_argument("--recall", type=float, default=0.9)
    ap.add_argument("--json", default=None)
    ap.add_argument("--md", default=None)
    args = ap.parse_args()

    results = {}
    for spec in args.dataset:
        if "=" not in spec:
            print(f"bad --dataset '{spec}' (want NAME=PATH)", file=sys.stderr)
            return 2
        name, path = spec.split("=", 1)
        fp = resolve(path)
        if not fp.exists():
            print(f"[{name}] missing {fp} — skipping", file=sys.stderr)
            continue
        df = tb.load(str(fp))
        results[name] = {}
        for key, label in LEVELS:
            print(f"[{name}] {label} ...", file=sys.stderr)
            results[name][key] = eval_task(df, key, args.seed, args.test_size, args.recall)

    md = markdown(results, args.recall)
    print(md)
    if args.md:
        pathlib.Path(args.md).write_text(md + "\n")
    if args.json:
        pathlib.Path(args.json).write_text(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
