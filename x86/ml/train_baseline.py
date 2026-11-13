#!/usr/bin/env python3
"""Gradient-boosted-tree baseline for the synthetic range.

A reference model + the right metrics, to answer: is there a learnable,
GENERALIZABLE signal in the collected data, and how strong is simple? Any fancier
model (sequence nets, GAN-augmented data) must beat this to justify itself.

Three tasks:
  flow      classify each connection: benign vs protocol_tunneling.
  host      classify each ORIGIN IP: benign vs compromised, from features
            aggregated over that host's flows. This is the project's per-IP goal.
  interval  classify one IP's traffic inside a time window (default 60s). Between
            flow and host: many more rows than per-host, and the unit that later
            carries temporal/rhythm features and an earliness metric.

Honest evaluation (the whole point):
  * GROUPED split — all of a host's (and, with --group-by episode, a whole
    episode's) rows go to one side, so the test set is UNSEEN hosts/episodes, not
    memorized ones.
  * PR-AUC (not accuracy) because the attack class is rare — a "all benign"
    model looks ~96% accurate and catches nothing. Baseline PR-AUC = prevalence.
  * FPR at a high-recall operating point — in the "block the IP" setting, a false
    positive blocks a real user, so this is the constraint that matters.

Identifiers (IP, port, uid, ts, episode_id, host_id) are NEVER features.

Usage:
  train_baseline.py --flows build/dataset/flows.csv [--task flow|host]
                    [--group-by host|episode] [--test-size 0.3] [--seed 0]
"""

import argparse
import sys

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.inspection import permutation_importance
from sklearn.metrics import (average_precision_score, confusion_matrix,
                             precision_score, recall_score, roc_auc_score)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.preprocessing import OrdinalEncoder

# Behavioral per-flow features only. Identifiers/labels are excluded by design.
NUM = ["duration", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts",
       "orig_ip_bytes", "resp_ip_bytes", "pkts_total", "bytes_total",
       "bytes_per_s", "resp_orig_byte_ratio"]
CAT = ["proto", "service", "conn_state", "history"]


def load(path):
    df = pd.read_csv(path)
    for c in NUM:
        df[c] = pd.to_numeric(df[c], errors="coerce").fillna(0.0)
    for c in CAT:
        df[c] = df[c].fillna("").astype(str)
    df["group"] = df["episode_id"].astype(str) + "/" + df["host_id"].astype(str)
    return df


def build_flow_xy(df):
    X = df[NUM + CAT].copy()
    # Positive = any attack flow (protocol_tunneling, exfiltration, ...), so the
    # baseline is tactic-agnostic and works on mixed-scenario datasets too.
    y = (df["flow_label"] != "benign").astype(int).to_numpy()
    cat_mask = [c in CAT for c in X.columns]
    return X, y, cat_mask, list(X.columns)


def _aggregate_flows(g, svc_vocab, cs_vocab):
    """One feature row from a group of flows: counts, numeric stats, categorical
    mix. OBSERVED behavior only — never the label, IP, or timestamp."""
    feat = {"n_flows": len(g)}
    for c in NUM:
        v = g[c].to_numpy()
        feat[f"{c}_mean"] = float(np.mean(v))
        feat[f"{c}_std"] = float(np.std(v))
        feat[f"{c}_max"] = float(np.max(v))
        feat[f"{c}_min"] = float(np.min(v))
    for s in svc_vocab:
        feat[f"svc_frac_{s}"] = float((g["service"] == s).mean())
    for s in cs_vocab:
        feat[f"cs_frac_{s}"] = float((g["conn_state"] == s).mean())
    return feat


def build_host_xy(df):
    """Aggregate each host's flows into one row (per-IP task)."""
    rows, ys, groups = [], [], []
    svc_vocab = sorted(df["service"].unique())
    cs_vocab = sorted(df["conn_state"].unique())
    for (ep, host), g in df.groupby(["episode_id", "host_id"]):
        rows.append(_aggregate_flows(g, svc_vocab, cs_vocab))
        ys.append(int((g["host_role"] == "compromised").any()))
        groups.append(ep)  # group hosts by their episode
    X = pd.DataFrame(rows).fillna(0.0)
    return X, np.array(ys), [False] * X.shape[1], list(X.columns), np.array(groups)


def build_interval_xy(df, window_s=60, label="host", group_by="episode"):
    """One row per (IP, time window): aggregate a host's flows inside each
    `window_s`-second slice. More rows than the per-host task and the natural
    unit for temporal signal (check-in rhythm) and an earliness metric later.

    Windows are indexed from each episode's own first flow, so the slicing never
    sees wall-clock time. The window index is NOT a feature (it would leak the
    attack schedule); only the behavior inside the window is.

    label:
      host     — every window of a compromised IP is positive (per-IP goal;
                 note a compromised host's warmup/cooldown windows look benign,
                 which is the label noise that an earliness analysis explains).
      activity — a window is positive only if it contains beacon flows (cleaner
                 target: "is there malicious activity in this IP-minute").
    group_by: episode (unseen episodes) or host (unseen IPs) for the split.
    """
    svc_vocab = sorted(df["service"].unique())
    cs_vocab = sorted(df["conn_state"].unique())
    d = df.copy()
    d["_t0"] = d.groupby("episode_id")["ts"].transform("min")
    d["_win"] = ((d["ts"] - d["_t0"]) // window_s).astype(int)
    rows, ys, groups = [], [], []
    for (ep, host, _win), g in d.groupby(["episode_id", "host_id", "_win"]):
        rows.append(_aggregate_flows(g, svc_vocab, cs_vocab))
        if label == "activity":
            ys.append(int((g["flow_label"] != "benign").any()))
        else:
            ys.append(int((g["host_role"] == "compromised").any()))
        groups.append(ep if group_by == "episode" else f"{ep}/{host}")
    X = pd.DataFrame(rows).fillna(0.0)
    return X, np.array(ys), [False] * X.shape[1], list(X.columns), np.array(groups)


def fpr_at_recall(y, score, target_recall=0.9):
    """Smallest FPR achievable while recall >= target."""
    order = np.argsort(-score)
    P = y.sum(); N = len(y) - P
    if P == 0 or N == 0:
        return float("nan"), float("nan")
    tp = fp = 0
    best = (float("nan"), float("nan"))
    for i in order:
        if y[i] == 1:
            tp += 1
        else:
            fp += 1
        rec = tp / P
        if rec >= target_recall:
            best = (fp / N, score[i])
            break
    return best


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--flows", default="build/dataset/flows.csv")
    ap.add_argument("--task", choices=["flow", "host", "interval"], default="flow")
    ap.add_argument("--group-by", choices=["host", "episode"], default="host")
    ap.add_argument("--window-s", type=int, default=60,
                    help="interval task: window length in seconds")
    ap.add_argument("--label", choices=["host", "activity"], default="host",
                    help="interval task: label a window by its host's role, or "
                         "by whether it actually contains beacon flows")
    ap.add_argument("--test-size", type=float, default=0.3)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--recall", type=float, default=0.9)
    args = ap.parse_args()

    df = load(args.flows)

    if args.task == "flow":
        X, y, cat_mask, names = build_flow_xy(df)
        groups = (df["group"] if args.group_by == "host" else df["episode_id"]).to_numpy()
    elif args.task == "interval":
        X, y, cat_mask, names, groups = build_interval_xy(
            df, window_s=args.window_s, label=args.label, group_by=args.group_by)
    else:
        X, y, cat_mask, names, groups = build_host_xy(df)

    print(f"task={args.task}  rows={len(y)}  positives={int(y.sum())} "
          f"({y.mean():.3%})  groups={len(set(groups))}  group_by={args.group_by}")
    if y.sum() == 0 or y.sum() == len(y):
        print("Only one class present — need more/again data.", file=sys.stderr)
        return 1

    # Encode categoricals to integers for HistGBT's native categorical support.
    Xenc = X.copy()
    if any(cat_mask):
        enc = OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1)
        cat_cols = [n for n, m in zip(names, cat_mask) if m]
        Xenc[cat_cols] = enc.fit_transform(X[cat_cols]).astype(int)
    Xenc = Xenc.to_numpy(dtype=float)

    gss = GroupShuffleSplit(n_splits=1, test_size=args.test_size, random_state=args.seed)
    tr, te = next(gss.split(Xenc, y, groups))
    print(f"train={len(tr)} rows / {len(set(groups[tr]))} groups   "
          f"test={len(te)} rows / {len(set(groups[te]))} groups   "
          f"test positives={int(y[te].sum())}")
    if y[te].sum() == 0:
        print("Test split has no positives (too few groups) — add episodes or "
              "lower --test-size / use --group-by host.", file=sys.stderr)
        return 1

    # min_samples_leaf defaults to 20, which is fine for the thousands of rows in
    # the flow task but larger than the whole positive class in the host task
    # (tens of hosts). When a separating split would put fewer than 20 rows in a
    # leaf, the tree refuses it and the model predicts the base rate — scoring at
    # chance on data that a single threshold separates perfectly. Scale the leaf
    # size to the training set so small (host) tasks can still learn.
    min_leaf = max(2, min(20, len(tr) // 20))
    clf = HistGradientBoostingClassifier(
        categorical_features=cat_mask if any(cat_mask) else None,
        learning_rate=0.1, max_iter=300, l2_regularization=1.0,
        min_samples_leaf=min_leaf, random_state=args.seed)
    clf.fit(Xenc[tr], y[tr])
    score = clf.predict_proba(Xenc[te])[:, 1]

    prevalence = y[te].mean()
    pr_auc = average_precision_score(y[te], score)
    roc = roc_auc_score(y[te], score)
    fpr, thr = fpr_at_recall(y[te], score, args.recall)

    pred05 = (score >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(y[te], pred05, labels=[0, 1]).ravel()

    print("\n── results (unseen groups) ──")
    print(f"  PR-AUC        {pr_auc:.3f}   (no-skill baseline = prevalence {prevalence:.3f})")
    print(f"  ROC-AUC       {roc:.3f}")
    print(f"  FPR @ recall≥{args.recall:.0%}   {fpr:.4f}   (threshold {thr:.3f})")
    print(f"  @0.5: precision {precision_score(y[te],pred05,zero_division=0):.3f}  "
          f"recall {recall_score(y[te],pred05,zero_division=0):.3f}")
    print(f"  @0.5 confusion: TN={tn} FP={fp} FN={fn} TP={tp}")

    # Permutation importance: which behavioral features carry the signal.
    try:
        pi = permutation_importance(clf, Xenc[te], y[te], n_repeats=10,
                                    random_state=args.seed,
                                    scoring="average_precision")
        idx = np.argsort(-pi.importances_mean)[:8]
        print("\n  top features (permutation importance, PR-AUC drop):")
        for i in idx:
            print(f"    {names[i]:24s} {pi.importances_mean[i]:+.3f}")
        if pi.importances_mean.max() <= 1e-9:
            print("    (all ~0: classes are separable by several redundant features,"
                  " so no single one is necessary — a sign the task is easy)")
    except Exception as e:  # importance is diagnostic, never fatal
        print(f"  (permutation importance skipped: {e})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
