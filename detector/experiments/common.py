"""Shared pieces for the plan experiments: sources, the feature set, 60 s interval tables, metrics.

The lab has tactics UWF never has (Command and Control, Lateral Movement). They are appended to
modeling.data.CLASSES *in place* so the existing SeqClassifier / evaluate code picks them up
without being edited; the first six class ids are unchanged.
"""
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, f1_score, roc_auc_score

import modeling.data as md

for _c in ("Command and Control", "Lateral Movement"):
    if _c not in md.CLASSES:
        md.CLASSES.append(_c)
        md.CLASS_ID[_c] = len(md.CLASSES) - 1
CLASSES = md.CLASSES

# Capstone's 16 model features minus the two that cannot transfer between networks:
#   dst_same_net  /16 test: varies on UWF (143.88/16 vs outside), always 1 in the lab (all 10.10/16)
#   host_is_src   always 1 in every real table (traces are outbound-only)
# A feature that is constant in one training source standardises to +-1e6 on another, so both go.
FEATURES = [f for f in md.FEATURES if f not in ("dst_same_net", "host_is_src")]

TARGET_FPR = 0.001
WINDOW_S = 60
COLUMNS = ["trace_id", "host", "seq", "ts", "dst_ip", "dst_port", "label", "y_attack", "episode_id", "split",
           *md.FEATURE_COLUMNS]

# name -> list of (processed table, train split, val split)
SOURCES = {
    "UWF": [("uwf_lablike", "train", "val")],
    "STAN v2": [("stan_v2", "train", "val")],
    "NetShare v2": [("netshare_v2", "train", "val")],
    "real v2": [("real_v2", "train", "val")],
    "Lab": [("lab", "train", "val")],
    "STAN+NetShare+Lab": [("stan_v2", "train", "val"), ("netshare_v2", "train", "val"), ("lab", "train", "val")],
    "STAN+NetShare+UWF": [("stan_v2", "train", "val"), ("netshare_v2", "train", "val"), ("uwf_lablike", "train", "val")],
}
GENERATED = {"STAN v2", "NetShare v2", "real v2"}  # sources whose held-out hosts give an "own" test


def load(name: str, split: str) -> pd.DataFrame:
    df = pd.read_parquet(md.PROCESSED / f"{name}.parquet", columns=COLUMNS, filters=[("split", "==", split)])
    df["trace_id"] = name + ":" + df["trace_id"]  # unique once sources are mixed
    df = df.sort_values(["trace_id", "seq"], kind="stable").reset_index(drop=True)
    df["y_class"] = df["label"].map(md.CLASS_ID).astype("int64")
    return df


def load_many(parts: list[tuple[str, str]]) -> pd.DataFrame:
    return pd.concat([load(n, s) for n, s in parts], ignore_index=True)


def targets() -> dict:
    """Test target -> (test frame, real-normal calibration frame). Calibration uses only the
    benign flows of the target's validation split (its normal traffic), never test."""
    uwf_test = load("uwf_lablike", "test")
    uwf_test = uwf_test[~uwf_test["host"].isin(md.generator_hosts())].reset_index(drop=True)
    return {"UWF": (uwf_test, load("uwf_lablike", "val")),
            "Lab": (load("lab", "test"), load("lab", "val"))}


# ---------------------------------------------------------------- interval (60 s) tables
AGG_FLOW = ["log_duration", "log_bytes", "log_pkts", "log_bytes_per_pkt"]


def intervals(df: pd.DataFrame, w: int = WINDOW_S) -> pd.DataFrame:
    """One row per (trace, w-second window from the trace's first flow): behaviour inside it.
    The window index and times are not features."""
    d = df.assign(_win=((df["ts"] - df.groupby("trace_id")["ts"].transform("min")) // w).astype("int64"))
    g = d.groupby(["trace_id", "_win"], sort=False)
    agg = {"n_flows": ("seq", "size"), "y": ("y_attack", "max"), "host": ("host", "first")}
    for f in AGG_FLOW:
        agg |= {f"{f}_mean": (f, "mean"), f"{f}_max": (f, "max"), f"{f}_min": (f, "min"), f"{f}_std": (f, "std")}
    agg |= {"tcp_frac": ("proto_tcp", "mean"), "udp_frac": ("proto_udp", "mean"),
            "uniq_dst": ("dst_ip", "nunique"), "uniq_dport": ("dst_port", "nunique"),
            "gap_mean": ("log_dt_prev", "mean"), "gap_std": ("log_dt_prev", "std")}
    out = g.agg(**agg).reset_index()
    for c in ("n_flows", "uniq_dst", "uniq_dport"):
        out[c] = np.log1p(out[c])
    return out.fillna(0.0)


INTERVAL_FEATURES = ["n_flows", *[f"{f}_{s}" for f in AGG_FLOW for s in ("mean", "max", "min", "std")],
                     "tcp_frac", "udp_frac", "uniq_dst", "uniq_dport", "gap_mean", "gap_std"]


# ---------------------------------------------------------------- metrics
def threshold_at_fpr(benign_scores: np.ndarray, target_fpr: float = TARGET_FPR) -> float:
    s = np.sort(benign_scores)
    return float(s[len(s) - int(target_fpr * len(s)) - 1])


def binary(y: np.ndarray, score: np.ndarray, thr: float | None) -> dict:
    out = {"PR-AUC": float(average_precision_score(y, score)) if y.any() else np.nan,
           "ROC-AUC": float(roc_auc_score(y, score)) if 0 < y.sum() < len(y) else np.nan,
           "prevalence": float(y.mean())}
    if thr is not None:
        alarm = score > thr
        tp, fp = int((alarm & (y == 1)).sum()), int((alarm & (y == 0)).sum())
        out |= {"recall": tp / max(int(y.sum()), 1), "precision": tp / max(tp + fp, 1),
                "FPR": fp / max(int((y == 0).sum()), 1)}
    return out


def host_level(trace_ids: pd.Series, y: np.ndarray, score: np.ndarray, thr: float) -> dict:
    """Per trace (a host's traffic in one week / episode): compromised if it has any attack flow;
    host score = its highest window/flow score; flagged = any alarm."""
    h = pd.DataFrame({"t": trace_ids.to_numpy(), "y": y, "s": score}).groupby("t").agg(y=("y", "max"), s=("s", "max"))
    flagged = h["s"] > thr
    yb = h["y"].to_numpy().astype(bool)
    return {"PR-AUC": float(average_precision_score(yb, h["s"])), "ROC-AUC": float(roc_auc_score(yb, h["s"])),
            "hosts": int(len(h)), "compromised": int(yb.sum()),
            "compromised flagged": float(flagged[yb].mean()), "benign hosts flagged": float(flagged[~yb].mean())}


def tactic_f1(yc: np.ndarray, pred: np.ndarray, train_classes: set[int]) -> tuple[float, list[str]]:
    """Macro-F1 over the attack tactics present in both the training source and the test set
    (the `none` class is excluded, unlike modeling.evaluate)."""
    shared = sorted((set(np.unique(yc)) & train_classes) - {0})
    if not shared:
        return np.nan, []
    return float(f1_score(yc, pred, labels=shared, average="macro", zero_division=0)), [CLASSES[c] for c in shared]
