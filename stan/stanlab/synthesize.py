"""Train one model per anchor host and generate a synthetic twin of its trace.

    build/traces/manifest.json --> per anchor:
        preprocess (same selection the real trace was built from)
        train
        generate --raw  -->  build/traces_synth/<anchor>.parquet

The point is a matched pair: for every real trace in ``build/traces`` there is a
synthetic one with the same anchor, the same schema and the same flow count, so
a downstream classifier can be trained on one and tested on the other without
any further alignment. Output is the canonical frame, exactly like the real
traces — ``generate --raw`` skips ``adapter.emit`` so no dataset-specific
columns appear on one side and not the other.

Flow count is matched to the real trace deliberately. ``--rows`` makes count an
input, and asking for more flows than the model was trained on forces it to
invent a proportionally longer timeline, which biases every timing comparison
(see README "Known defects"). Matching keeps the pair swappable.

Each anchor gets its own model because STAN models a single host: one set of
normalization constants, one anchor IP baked into the encoding. There is no
sense in which these six runs could be one model.
"""

import json
import logging
import time

from stanlab import generate, preprocess, train
from stanlab.encoding import BENIGN
from stanlab.paths import PREPARED_DIR, RUNS_DIR, resolve
from stanlab.traces import MANIFEST, _port_only_accuracy

logger = logging.getLogger(__name__)


def _epochs_for(flows, epochs, row_budget):
    """Epochs for one trace under a fixed training budget.

    Traces now range from ~1k to ~110k flows. A flat epoch count spends ~100x
    more training on the largest than the smallest; ``row_budget`` instead holds
    rows-seen (epochs x flows) roughly constant, capped at ``epochs`` so small
    traces train no longer than they did before.
    """
    if not row_budget:
        return epochs
    return max(1, min(epochs, round(row_budget / max(flows, 1))))


def run(config, dataset, traces_dir, out_dir, epochs=None, seed=None,
        anchors=None, window=None, data_root=None, prefix="trace", row_budget=None):
    import pandas as pd

    traces_dir, out_dir = resolve(traces_dir), resolve(out_dir)
    manifest_path = traces_dir / MANIFEST
    if not manifest_path.exists():
        raise SystemExit(f"No {MANIFEST} in {traces_dir}. Run 'stanlab traces' first.")
    real = json.loads(manifest_path.read_text())
    out_dir.mkdir(parents=True, exist_ok=True)

    entries = real["traces"]
    if anchors:
        entries = [e for e in entries if e["anchor_ip"] in anchors]
    if not entries:
        raise SystemExit(f"No matching traces in {manifest_path}.")

    release = real.get("selection", {}).get("release")
    max_epochs = config.get("epochs", epochs)
    logger.info("Synthesizing %d trace(s) from %s", len(entries), manifest_path)

    done, failed = [], []
    for i, entry in enumerate(entries, 1):
        anchor = entry["anchor_ip"]
        tag = f"{prefix}-{anchor}"
        started = time.time()
        n_epochs = _epochs_for(entry["flows"], max_epochs, row_budget)
        logger.info("[%d/%d] %s — %d real flows, %.1f%% benign, %d epochs",
                    i, len(entries), anchor, entry["flows"], entry["benign_pct"], n_epochs)
        try:
            selection = {"week": list(entry["benign_weeks"])}
            if release:
                selection["release"] = release

            meta = preprocess.run(
                config, dataset=dataset, out_dir=PREPARED_DIR / tag,
                selection=selection, anchor_ip=anchor,
                overlay={"week": entry["attack_week"]},
                anchor_mode=real.get("anchor_mode", "source"),
                snap=real.get("snap", "day"), window=window, data_root=data_root,
            )
            if meta["n_flows"] != entry["flows"]:
                # The real trace and the model's training set must be the same
                # flows, or the pair is not matched and nothing downstream means
                # what it claims to.
                raise ValueError(
                    f"preprocess rebuilt {meta['n_flows']} flows but the real trace has "
                    f"{entry['flows']}; the manifest and the data disagree."
                )

            train.run(config, prepared_dir=PREPARED_DIR / tag, out_dir=RUNS_DIR / tag,
                      epochs=n_epochs, window=window, seed=seed)

            path = out_dir / f"{anchor}.parquet"
            synth = generate.run(
                config, run_dir=RUNS_DIR / tag, out_path=path,
                rows=entry["flows"], seed=seed, raw=True,
                start_ts=entry["ts_min"], window=window,
            )
            synth = pd.read_parquet(path)
            n_ben = int(synth["label"].eq(BENIGN).sum())
            done.append({
                "anchor_ip": anchor, "file": path.name, "run": tag,
                "flows": int(len(synth)),
                "benign_flows": n_ben, "attack_flows": int(len(synth) - n_ben),
                "benign_pct": round(100 * n_ben / len(synth), 1),
                "tactics": synth.loc[synth["label"].ne(BENIGN), "label"].value_counts().to_dict(),
                "span_hours": round(float(synth["ts"].max() - synth["ts"].min()) / 3600, 2),
                "port_only_accuracy": _port_only_accuracy(synth),
                "epochs": n_epochs,
                "real": {k: entry[k] for k in
                         ("flows", "benign_pct", "span_hours", "port_only_accuracy")},
                "seconds": round(time.time() - started, 1),
            })
            logger.info("[%d/%d] %s done in %.0fs — %d flows, %.1f%% benign (real %.1f%%)",
                        i, len(entries), anchor, time.time() - started,
                        len(synth), done[-1]["benign_pct"], entry["benign_pct"])
        except Exception as exc:  # one bad anchor must not lose the other five
            logger.error("[%d/%d] %s FAILED: %s: %s", i, len(entries), anchor,
                         type(exc).__name__, exc)
            failed.append({"anchor_ip": anchor, "error": f"{type(exc).__name__}: {exc}"})

    out = {
        "source_manifest": str(manifest_path),
        "dataset": dataset,
        "schema": real["schema"],
        "generation": "count-matched to the real trace (--rows = real flow count), "
                      "start_ts aligned to the real trace",
        "row_budget": row_budget,
        "caveat": "One model per anchor; STAN models a single host. Synthetic traces "
                  "inherit the real ones' constructed interleaving, and the same "
                  "port_only_accuracy caveat applies.",
        "traces": done,
        "failed": failed,
    }
    (out_dir / MANIFEST).write_text(json.dumps(out, indent=2, default=str))
    logger.info("Wrote %d synthetic trace(s)%s -> %s", len(done),
                f" ({len(failed)} failed)" if failed else "", out_dir)
    return out
