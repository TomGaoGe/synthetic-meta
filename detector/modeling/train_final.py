"""Train and save the final detector: a Transformer trained on STAN v2 + NetShare v2 + lab data.

    .venv/bin/python -m modeling.train_final          # needs data/processed/{stan_v2,netshare_v2,lab}.parquet

This is the only training mix that detects attacks well on both test networks (results/plan/matrix.md,
"STAN+NetShare+Lab"). It uses the Transformer settings chosen on the UWF baseline
(results/baseline/chosen.json) and the 14 features that carry over between networks
(experiments.common.FEATURES). One model is trained per seed; the one with the best validation
score is kept (validation only, never test) and saved to models/final_transformer.pt together with
its input normalisation and an alarm threshold for each test network (0.1% false positives on that
network's own normal validation traffic).

Outputs:
    models/final_transformer.pt   weights + everything needed to rebuild it (SeqClassifier.load)
    results/final/final_model.md  its scores on the clean UWF test set and the lab test set
"""
import json
from pathlib import Path

import numpy as np

from experiments.common import FEATURES, SOURCES, binary, load_many, targets, threshold_at_fpr
from modeling.data import SEEDS
from modeling.evaluate import _early
from modeling.runner import RESULTS
from modeling.sequence import SeqClassifier

SOURCE = "STAN+NetShare+Lab"
MODEL_DIR = Path(__file__).resolve().parent.parent / "models"
MODEL_PATH = MODEL_DIR / "final_transformer.pt"
OUT = RESULTS / "final"


def main() -> None:
    settings = json.loads((RESULTS / "baseline" / "chosen.json").read_text())["transformer"]["settings"]
    parts = SOURCES[SOURCE]
    train = load_many([(t, tr) for t, tr, _ in parts])
    val = load_many([(t, va) for t, _, va in parts])
    print(f"{SOURCE}: {len(train):,} train flows, {len(val):,} val flows", flush=True)

    models = []
    for seed in SEEDS:
        m = SeqClassifier("transformer", FEATURES, seed, **settings).fit(train, val)
        print(f"seed {seed}: best validation macro-F1 {m.best_score:.3f} (epoch {m.best_epoch})", flush=True)
        models.append(m)
    model = max(models, key=lambda m: m.best_score)

    rows, thresholds = [], {}
    for name, (test, calib) in targets().items():
        pc = model.predict_proba(calib)
        thr = threshold_at_fpr(1.0 - pc[calib["y_attack"].to_numpy() == 0, 0])
        p = 1.0 - model.predict_proba(test)[:, 0]
        alarm = p > thr
        early = _early(test, alarm)
        thresholds[name] = thr
        rows.append({"test set": name, **binary(test["y_attack"].to_numpy(), p, thr),
                     "bursts detected": early["detected"], "within 1": early["within_1"],
                     "within 5": early["within_5"]})

    MODEL_DIR.mkdir(exist_ok=True)
    model.save(MODEL_PATH, source=SOURCE, seed=model.seed, settings=settings, thresholds=thresholds,
               best_val_macro_f1=float(model.best_score))
    OUT.mkdir(parents=True, exist_ok=True)
    cols = ["PR-AUC", "ROC-AUC", "recall", "precision", "FPR", "bursts detected", "within 1", "within 5"]
    table = "| test set | " + " | ".join(cols) + " |\n|---|" + "---|" * len(cols) + "\n" + "".join(
        f"| {r['test set']} | " + " | ".join(f"{r[c]:.4f}" if c == "FPR" else f"{r[c]:.3f}" for c in cols) + " |\n"
        for r in rows)
    (OUT / "final_model.md").write_text(
        f"# Final model: Transformer trained on {SOURCE}\n\n"
        f"Seed {model.seed} (best of {len(SEEDS)} on validation). Saved to `models/{MODEL_PATH.name}`. "
        "Alarm threshold: 0.1% false positives on each test network's own normal validation traffic.\n\n"
        + table)
    print((OUT / "final_model.md").read_text())


if __name__ == "__main__":
    np.set_printoptions(precision=3)
    main()
