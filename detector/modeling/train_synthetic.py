"""Train the four sequence models on synthetic data only, test on real UWF traffic.

    .venv/bin/python -m modeling.train_baseline    # first: chooses each model's settings
    .venv/bin/python -m modeling.train_synthetic [source ...]

Sources are built by pipeline.build_synthetic:
    stan_v1      STAN, generated from the original idle-host traces
    stan_v2      STAN, generated from the v2 traces
    netshare_v2  NetShare (DoppelGANger), generated from the v2 traces
    real_v2      the real v2 traces both v2 generators learned from (reference: same hosts, real data)

Each model keeps the settings chosen for it on the real baseline and early-stops on the source's own
validation hosts. Two alarm thresholds are reported, both at 0.1% false positives:
    synthetic    picked on the source's validation hosts -- no real traffic used at all
    real-normal  picked on real *normal* traffic only (the benign flows of the baseline's validation
                 hosts): what a new network has from day one, with no attack labels needed
Everything is scored on the same clean real test split as the baseline. Runs are cached.
"""
import json
import sys
import time

from modeling.data import FEATURES, SEEDS, load, load_test
from modeling.evaluate import evaluate, flat, pick_threshold
from modeling.train_baseline import OUT as BASELINE, REPORT
from modeling.runner import RESULTS, compact_table
from modeling.sequence import ARCHS, SeqClassifier

SOURCES = ["stan_v1", "stan_v2", "netshare_v2", "real_v2"]
OUT = RESULTS / "synthetic"
LABELS = {"baseline": "real UWF baseline", "real_v2": "real v2 (generators' source)", "stan_v1": "STAN v1",
          "stan_v2": "STAN v2", "netshare_v2": "NetShare v2"}
THRESHOLDS = {"synthetic": "Threshold from synthetic data only", "real_normal": "Threshold from real normal traffic only"}
HEADLINE = ["PR-AUC", "recall", "precision", "FPR", "tactic macro-F1", "recall Reconnaissance",
            "episodes detected", "within 1", "within 5"]


def run_one(source: str, arch: str, settings: dict, seed: int, train, val, real_val, test) -> dict:
    path = OUT / "runs" / f"{source}__{arch}__seed{seed}.json"
    if path.exists():
        return json.loads(path.read_text())
    start = time.time()
    model = SeqClassifier(arch, FEATURES, seed, verbose=False, **settings).fit(train, val)
    thresholds = {"synthetic": pick_threshold(1.0 - model.predict_proba(val)[:, 0], val["y_attack"].to_numpy()),
                  "real_normal": pick_threshold(1.0 - model.predict_proba(real_val)[:, 0], real_val["y_attack"].to_numpy())}
    probs = model.predict_proba(test)
    rec = {"source": source, "arch": arch, "settings": settings, "seed": seed, "best_epoch": model.best_epoch,
           "thresholds": thresholds, "test": {k: evaluate(test, probs, t) for k, t in thresholds.items()},
           "seconds": time.time() - start}
    path.write_text(json.dumps(rec, default=float))
    print(f"  {source} {arch} seed={seed}: PR-AUC={rec['test']['synthetic']['binary']['pr_auc']:.3f} "
          f"recall synth/real-normal threshold={rec['test']['synthetic']['binary']['recall']:.3f}/"
          f"{rec['test']['real_normal']['binary']['recall']:.3f} ({rec['seconds']:.0f}s)", flush=True)
    return rec


def baseline_rows(chosen: dict) -> list[dict]:
    """The real-data baseline's chosen runs; its threshold is also set on real validation traffic."""
    return [{"arch": arch, "source": LABELS["baseline"], **flat(json.loads(p.read_text())["test"])}
            for arch, c in chosen.items()
            for p in sorted((BASELINE / "runs").glob(f"{arch}__{c['config']}__seed*.json"))]


def main(sources: list[str]) -> None:
    (OUT / "runs").mkdir(parents=True, exist_ok=True)
    chosen = json.loads((BASELINE / "chosen.json").read_text())
    real_val, test = load("uwf_lablike", "val"), load_test()
    records = []
    for source in sources:
        train, val = load(source, "train"), load(source, "val")
        print(f"{source}: train={len(train):,} val={len(val):,} flows", flush=True)
        records += [run_one(source, arch, chosen[arch]["settings"], seed, train, val, real_val, test)
                    for arch in ARCHS for seed in SEEDS]

    base = baseline_rows(chosen)
    parts = ["# Synthetic-trained models tested on real UWF traffic\n",
             "Each model is trained only on the named source and tested on the clean real test split (same "
             "as the baseline). Mean ± std over seeds. PR-AUC does not depend on the threshold.\n"]
    for key, title in THRESHOLDS.items():
        rows = base + [{"arch": r["arch"], "source": LABELS[r["source"]], **flat(r["test"][key])} for r in records]
        parts += [f"\n# {title}\n"]
        for arch in ARCHS:
            parts += [f"\n## {arch}\n", compact_table([r for r in rows if r["arch"] == arch], "source", HEADLINE)]
        parts += [f"\n### All metrics ({title.lower()})\n"]
        for arch in ARCHS:
            parts += [f"\n#### {arch}\n", compact_table([r for r in rows if r["arch"] == arch], "source", REPORT)]
    (OUT / "results.md").write_text("\n".join(parts) + "\n")
    print((OUT / "results.md").read_text())


if __name__ == "__main__":
    main(sys.argv[1:] or SOURCES)
