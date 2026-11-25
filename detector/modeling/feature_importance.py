"""Which input features a trained baseline model relies on (permutation importance).

    .venv/bin/python -m modeling.feature_importance [arch] [seed]

Trains `arch` (default transformer) with the setting chosen in results/baseline/chosen.json,
fixes its alarm threshold on validation, then for each feature shuffles that one column across the
clean test set (breaking its link to the label) and re-scores. The drop from the unshuffled score is
the feature's importance. Output: results/baseline/feature_importance_<arch>.md
"""
import json
import sys

import numpy as np
import pandas as pd

from modeling.data import FEATURES, load, load_test
from modeling.evaluate import evaluate, pick_threshold
from modeling.train_baseline import OUT
from modeling.sequence import SeqClassifier


def score(model: SeqClassifier, test: pd.DataFrame, threshold: float) -> dict:
    m = evaluate(test, model.predict_proba(test), threshold)
    return {"PR-AUC": m["binary"]["pr_auc"], "recall": m["binary"]["recall"],
            "tactic macro-F1": m["tactic"]["macro_f1"], "within 5": m["early"]["within_5"]}


def main(arch: str = "transformer", seed: int = 0) -> None:
    settings = json.loads((OUT / "chosen.json").read_text())[arch]["settings"]
    train, val, test = load("uwf_lablike", "train"), load("uwf_lablike", "val"), load_test()
    model = SeqClassifier(arch, FEATURES, seed, verbose=False, **settings).fit(train, val)
    threshold = pick_threshold(1.0 - model.predict_proba(val)[:, 0], val["y_attack"].to_numpy())
    base = score(model, test, threshold)
    print(f"{arch} seed={seed} unshuffled: {base}", flush=True)

    rng = np.random.default_rng(seed)
    rows = []
    for feature in FEATURES:
        shuffled = test.copy()
        shuffled[feature] = rng.permutation(shuffled[feature].to_numpy())
        s = score(model, shuffled, threshold)
        rows.append({"feature": feature, **{f"drop in {k}": base[k] - v for k, v in s.items()}})
        print(f"  {feature}: " + ", ".join(f"{k} {v:.3f}" for k, v in s.items()), flush=True)
    table = pd.DataFrame(rows).sort_values("drop in PR-AUC", ascending=False)
    (OUT / f"feature_importance_{arch}.md").write_text(
        f"# Permutation importance: {arch} (seed {seed}), clean test set\n\n"
        f"Unshuffled: {json.dumps({k: round(v, 3) for k, v in base.items()})}. Each row shuffles one feature; "
        "larger drop = the model relies on it more.\n\n" + table.round(3).to_markdown(index=False) + "\n")
    print(table.round(3).to_string(index=False))


if __name__ == "__main__":
    main(*(sys.argv[1:2] or ["transformer"]), *(int(a) for a in sys.argv[2:3]))
