"""Part 1: how closely STAN v2 and NetShare v2 reproduce the real traces they learned from (real_v2).

    .venv/bin/python -m experiments.fidelity

Three views, each with a real-vs-real floor (every host's real trace split in half by time, per
class) so "close" has a scale:
  marginals   Wasserstein-1 per model feature, in units of the real feature's std, benign/attack apart
  timing      inter-arrival gaps, burst count / size / duration / internal rate, attack share per host
  joint       a classifier trained to tell real from generated (leave-one-host-out ROC-AUC; 0.5 =
              indistinguishable), on all features and on the flow / context groups separately
Output: results/plan/fidelity.md
"""
import numpy as np
import pandas as pd
from scipy.stats import wasserstein_distance
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import roc_auc_score

from modeling.data import FEATURES, PROCESSED
from modeling.runner import RESULTS
from pipeline.features import FEATURE_GROUPS

OUT = RESULTS / "plan"
GENERATED = {"STAN v2": "stan_v2", "NetShare v2": "netshare_v2"}
COLS = ["host", "ts", "y_attack", "label", "episode_id", *FEATURES]
PER_HOST_CAP = 20_000
SEED = 0


def load(name: str) -> pd.DataFrame:
    return pd.read_parquet(PROCESSED / f"{name}.parquet", columns=COLS)


def halves(real: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Each host's flows of each class split at the median time: the real-vs-real floor."""
    r = real.sort_values(["host", "ts"], kind="stable")
    rank = r.groupby(["host", "y_attack"]).cumcount()
    size = r.groupby(["host", "y_attack"])["ts"].transform("size")
    first = rank < size / 2
    return r[first], r[~first]


def marginals(a: pd.DataFrame, b: pd.DataFrame, ref: pd.DataFrame) -> dict:
    """W1 per feature and class. Scale = the real feature's std over all flows; a feature that is
    (near-)constant in the real data (e.g. host_is_src) is left unscaled, so its W1 is the raw gap."""
    scale = {f: (s if s > 0.05 else 1.0) for f, s in ref[FEATURES].std().items()}
    out = {}
    for cls, name in ((0, "benign"), (1, "attack")):
        xa, xb = (d[d["y_attack"] == cls] for d in (a, b))
        w = [wasserstein_distance(xa[f], xb[f]) / scale[f] for f in FEATURES]
        out[name] = dict(zip(FEATURES, w))
    return out


def _bursts(d: pd.DataFrame) -> pd.DataFrame:
    a = d[d["episode_id"] >= 0]
    g = a.groupby(["host", "episode_id"])["ts"]
    return pd.DataFrame({"flows": g.size(), "duration_s": g.max() - g.min()})


def timing(d: pd.DataFrame) -> dict:
    dt = np.expm1(d["log_dt_prev"])
    b = _bursts(d)
    rate = (b["flows"] / b["duration_s"].clip(lower=1e-3))[b["flows"] > 1]
    share = d.groupby("host")["y_attack"].mean()
    return {"median gap, attack flows (s)": float(dt[d["y_attack"] == 1].median()),
            "median gap, benign flows (s)": float(dt[d["y_attack"] == 0].median()),
            "bursts": int(len(b)), "median flows per burst": float(b["flows"].median()),
            "median burst duration (s)": float(b["duration_s"].median()),
            "median flows/s inside a burst": float(rate.median()) if len(rate) else np.nan,
            "attack share per host (mean)": float(share.mean())}


def tactic_tvd(real: pd.DataFrame, gen: pd.DataFrame) -> float:
    """Mean over hosts of the total-variation distance between real and generated label mixes."""
    vals = []
    for h in sorted(set(real["host"]) & set(gen["host"])):
        p = real.loc[real["host"] == h, "label"].value_counts(normalize=True)
        q = gen.loc[gen["host"] == h, "label"].value_counts(normalize=True)
        vals.append(0.5 * p.subtract(q, fill_value=0).abs().sum())
    return float(np.mean(vals))


def _cap(d: pd.DataFrame, rng) -> pd.DataFrame:
    d = d.iloc[rng.permutation(len(d))]
    return d[d.groupby("host").cumcount() < PER_HOST_CAP]


def discriminator(a: pd.DataFrame, b: pd.DataFrame, features: list[str]) -> float:
    """Leave-one-host-out ROC-AUC of a classifier telling `a` (0) from `b` (1)."""
    rng = np.random.default_rng(SEED)
    x = pd.concat([_cap(a, rng).assign(_y=0), _cap(b, rng).assign(_y=1)], ignore_index=True)
    scores = np.zeros(len(x))
    for h in sorted(x["host"].unique()):
        te = (x["host"] == h).to_numpy()
        clf = HistGradientBoostingClassifier(max_iter=200, random_state=SEED)
        clf.fit(x.loc[~te, features], x.loc[~te, "_y"])
        scores[te] = clf.predict_proba(x.loc[te, features])[:, 1]
    return float(roc_auc_score(x["_y"], scores))


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    real = load("real_v2")
    gens = {k: load(v) for k, v in GENERATED.items()}
    h1, h2 = halves(real)
    groups = {"all features": FEATURES,
              "flow features": FEATURE_GROUPS["flow"],
              "context features": [f for f in FEATURE_GROUPS["context"] if f in FEATURES]}

    pairs = {"real vs real (floor)": (h1, h2), **{f"real vs {k}": (real, g) for k, g in gens.items()}}
    marg = {k: marginals(a, b, real) for k, (a, b) in pairs.items()}
    disc = {k: {gname: discriminator(a, b, cols) for gname, cols in groups.items()} for k, (a, b) in pairs.items()}
    for k, v in disc.items():
        print(k, {g: round(s, 3) for g, s in v.items()}, flush=True)

    lines = ["# Part 1: fidelity of generated data to its real source (real_v2)\n",
             "Real source = the 9 UWF traces both v2 generators learned from. The floor compares each real "
             "trace's first half with its second half (per class), so it shows how much real traffic differs "
             "from itself.\n",
             "## Joint: can a classifier tell real from generated? (ROC-AUC, leave-one-host-out; 0.5 = cannot)\n",
             pd.DataFrame(disc).T.round(3).to_markdown(), "\n",
             "## Marginals: mean Wasserstein-1 over the 16 features (in real-std units)\n"]
    summ = {k: {c: float(np.mean(list(v[c].values()))) for c in ("benign", "attack")} for k, v in marg.items()}
    lines += [pd.DataFrame(summ).T.round(3).to_markdown(), "\n",
              "### Per feature (attack flows)\n",
              pd.DataFrame({k: v["attack"] for k, v in marg.items()}).round(3).to_markdown(), "\n",
              "### Per feature (benign flows)\n",
              pd.DataFrame({k: v["benign"] for k, v in marg.items()}).round(3).to_markdown(), "\n",
              "## Timing and burst structure\n"]
    tim = {"real v2": timing(real), **{k: timing(g) for k, g in gens.items()}}
    lines += [pd.DataFrame(tim).round(3).to_markdown(), "\n",
              "## Label mix per host (total-variation distance from the real trace; 0 = identical mix)\n",
              pd.Series({k: tactic_tvd(real, g) for k, g in gens.items()}, name="mean TVD").round(3).to_markdown(), "\n"]
    (OUT / "fidelity.md").write_text("\n".join(lines))
    print((OUT / "fidelity.md").read_text())


if __name__ == "__main__":
    main()
