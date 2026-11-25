"""Final real-data baseline: the four sequence models trained on UWF lab-like data.

    .venv/bin/python -m modeling.train_baseline

Every candidate setting -- unregularised included -- is trained with all SEEDS, and the setting
with the best *mean* validation tactic macro-F1 is kept. Selection never looks at test. Every run is
also scored on the clean test split (modeling.data.load_test), and only the chosen setting's test
scores are reported. Runs are cached in results/baseline/runs/, so a rerun resumes.
"""
import json
import time

import pandas as pd

from modeling.data import FEATURES, SEEDS, load, load_test
from modeling.evaluate import evaluate, flat, pick_threshold
from modeling.runner import RESULTS, compact_table
from modeling.sequence import ARCHS, UNREGULARISED, SeqClassifier

DATASET = "uwf_lablike"
OUT = RESULTS / "baseline"
CANDIDATES = {"unregularised": UNREGULARISED,
              **{f"d{d}_dropout{p}": dict(d=d, dropout=p, weight_decay=1e-2) for d in (32, 64) for p in (0.1, 0.3)}}
REPORT = ["PR-AUC", "recall", "precision", "FPR", "tactic macro-F1", "recall Reconnaissance",
          "recall Credential Access", "recall Defense Evasion", "recall Initial Access", "episodes detected",
          "within 1", "within 5", "within 10", "median flows to detect", "median sec to detect"]


def run_one(arch: str, name: str, settings: dict, seed: int, train, val, test) -> dict:
    path = OUT / "runs" / f"{arch}__{name}__seed{seed}.json"
    if path.exists():
        return json.loads(path.read_text())
    start = time.time()
    model = SeqClassifier(arch, FEATURES, seed, verbose=False, **settings).fit(train, val)
    p_val = model.predict_proba(val)
    threshold = pick_threshold(1.0 - p_val[:, 0], val["y_attack"].to_numpy())
    rec = {"arch": arch, "config": name, "settings": settings, "seed": seed, "best_epoch": model.best_epoch,
           "threshold": threshold, "val": evaluate(val, p_val, threshold),
           "test": evaluate(test, model.predict_proba(test), threshold), "seconds": time.time() - start}
    path.write_text(json.dumps(rec, default=float))
    print(f"  {arch} {name} seed={seed}: val macro-F1={rec['val']['tactic']['macro_f1']:.3f} "
          f"(best epoch {model.best_epoch}, {rec['seconds']:.0f}s)", flush=True)
    return rec


def main() -> None:
    (OUT / "runs").mkdir(parents=True, exist_ok=True)
    train, val, test = load(DATASET, "train"), load(DATASET, "val"), load_test(DATASET)
    print(f"train={len(train):,} val={len(val):,} clean test={len(test):,} flows", flush=True)
    records = [run_one(a, n, s, seed, train, val, test)
               for a in ARCHS for n, s in CANDIDATES.items() for seed in SEEDS]

    sel = pd.DataFrame([{"arch": r["arch"], "config": r["config"], "seed": r["seed"],
                         "val macro-F1": r["val"]["tactic"]["macro_f1"], "val within 1": r["val"]["early"]["within_1"],
                         "best epoch": r["best_epoch"]} for r in records])
    agg = sel.groupby(["arch", "config"], sort=False).agg(**{
        "val macro-F1 (mean)": ("val macro-F1", "mean"), "val macro-F1 (std)": ("val macro-F1", "std"),
        "val within 1 (mean)": ("val within 1", "mean"), "best epoch (mean)": ("best epoch", "mean")}).reset_index()
    chosen = agg.loc[agg.groupby("arch", sort=False)["val macro-F1 (mean)"].idxmax()].set_index("arch")["config"].to_dict()
    agg["chosen"] = [("yes" if chosen[a] == c else "") for a, c in zip(agg["arch"], agg["config"])]
    (OUT / "chosen.json").write_text(json.dumps({a: {"config": c, "settings": CANDIDATES[c]} for a, c in chosen.items()}, indent=2))

    rows = [{"model": r["arch"], **flat(r["test"])} for r in records if chosen[r["arch"]] == r["config"]]
    (OUT / "selection.md").write_text(
        "# Baseline model selection (validation only)\n\nEach setting trained with seeds "
        f"{SEEDS}; the best mean validation tactic macro-F1 per model is chosen.\n\n"
        + agg.round(3).to_markdown(index=False) + "\n")
    (OUT / "results.md").write_text(
        f"# Baseline: four sequence models trained on real UWF ({DATASET})\n\n"
        f"Chosen settings: {json.dumps(chosen)}. Threshold set on validation for 0.1% false positives; "
        "scored on the clean test split (test hosts no generator learned from). Mean ± std over seeds.\n\n"
        + compact_table(rows, "model", REPORT) + "\n")
    print((OUT / "results.md").read_text())


if __name__ == "__main__":
    main()
