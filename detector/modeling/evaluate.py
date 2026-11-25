"""One scoring function for every model.

A model outputs, per flow, a probability for each class in modeling.data.CLASSES (column 0 is
"none"). P(attack) = 1 - P(none). The alarm threshold is picked on validation so that at most
TARGET_FPR of benign validation flows raise an alarm; the test set is never used for tuning.
All binary, tactic and early-detection numbers are then reported at that one operating point.
"""
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, f1_score

from modeling.data import CLASSES

TARGET_FPR = 0.001  # 1 alarm per 1,000 normal connections, ~1 per 10 hours on a busy workstation
EARLY_K = (1, 5, 10)


def pick_threshold(p_attack: np.ndarray, y_attack: np.ndarray, target_fpr: float = TARGET_FPR) -> float:
    """Alarm when p_attack > threshold; at most target_fpr of benign flows exceed it."""
    benign = np.sort(p_attack[y_attack == 0])
    allowed = int(target_fpr * len(benign))
    return float(benign[len(benign) - allowed - 1])


def _benign_hours(df: pd.DataFrame) -> float:
    """Total observed hours of the benign-only traces (attack-host traces reuse benign flows)."""
    b = df[df["trace_id"].str.endswith("|benign")]
    return float(b.groupby("trace_id")["ts"].agg(lambda s: s.max() - s.min()).sum() / 3600)


def _early(df: pd.DataFrame, alarm: np.ndarray) -> dict:
    """Per attack episode: how many of its flows (and seconds) pass before the first alarm."""
    att = df.loc[df["y_attack"] == 1, ["trace_id", "episode_id", "ts", "label"]].assign(alarm=alarm[df["y_attack"] == 1])
    att["rank"] = att.groupby(["trace_id", "episode_id"]).cumcount() + 1
    g = att.groupby(["trace_id", "episode_id"])
    ep = pd.DataFrame({
        "start": g["ts"].min(),
        "tactic": g["label"].first(),  # the tactic that opens the episode
        "first_rank": att[att["alarm"]].groupby(["trace_id", "episode_id"])["rank"].min(),
        "first_ts": att[att["alarm"]].groupby(["trace_id", "episode_id"])["ts"].min(),
    })
    hit = ep["first_rank"].notna()
    out = {"episodes": len(ep), "detected": float(hit.mean()),
           **{f"within_{k}": float((ep["first_rank"] <= k).mean()) for k in EARLY_K},
           "median_flows_to_detect": float(ep.loc[hit, "first_rank"].median()) if hit.any() else None,
           "median_seconds_to_detect": float((ep["first_ts"] - ep["start"])[hit].median()) if hit.any() else None}
    out["detected_by_opening_tactic"] = {t: {"episodes": int(len(e)), "detected": float(e["first_rank"].notna().mean())}
                                         for t, e in ep.groupby("tactic")}
    return out


def evaluate(df: pd.DataFrame, probs: np.ndarray, threshold: float) -> dict:
    """Metrics for one model on one split. `probs` is (n_flows, len(CLASSES)), rows aligned to df."""
    y, yc = df["y_attack"].to_numpy(), df["y_class"].to_numpy()
    p_attack = 1.0 - probs[:, 0]
    alarm = p_attack > threshold
    pred_class = np.where(alarm, probs[:, 1:].argmax(axis=1) + 1, 0)

    tp, fp = int((alarm & (y == 1)).sum()), int((alarm & (y == 0)).sum())
    benign_only = df["trace_id"].str.endswith("|benign").to_numpy()
    present = sorted(set(yc))
    binary = {
        "pr_auc": float(average_precision_score(y, p_attack)),
        "recall": tp / max(int(y.sum()), 1),
        "precision": tp / max(tp + fp, 1),
        "f1": float(f1_score(y, alarm)),
        "fpr": fp / max(int((y == 0).sum()), 1),
        "false_alarms_per_host_day": float((alarm & benign_only).sum() / max(_benign_hours(df) / 24, 1e-9)),
    }
    tactic = {
        "macro_f1": float(f1_score(yc, pred_class, labels=present, average="macro", zero_division=0)),
        "recall": {CLASSES[c]: float((pred_class[yc == c] == c).mean()) for c in present},
        "confusion": pd.crosstab(pd.Series(yc).map(dict(enumerate(CLASSES))).rename("true"),
                                 pd.Series(pred_class).map(dict(enumerate(CLASSES))).rename("pred")).to_dict(),
    }
    return {"threshold": threshold, "binary": binary, "tactic": tactic, "early": _early(df, alarm)}


def flat(metrics: dict) -> dict:
    """The headline numbers of one run, as a flat dict (one row of the results table)."""
    b, t, e = metrics["binary"], metrics["tactic"], metrics["early"]
    row = {"PR-AUC": b["pr_auc"], "recall": b["recall"], "precision": b["precision"],
           "FPR": b["fpr"], "FA/host-day": b["false_alarms_per_host_day"], "tactic macro-F1": t["macro_f1"]}
    row |= {f"recall {c}": t["recall"].get(c, np.nan) for c in CLASSES[1:5]}
    row |= {"episodes detected": e["detected"], **{f"within {k}": e[f"within_{k}"] for k in EARLY_K},
            "median flows to detect": e["median_flows_to_detect"],
            "median sec to detect": e["median_seconds_to_detect"]}
    return row
