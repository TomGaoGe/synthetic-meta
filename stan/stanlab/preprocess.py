"""Step 1 — raw dataset files to a STAN training CSV.

    raw files --[adapter.load]--> canonical --[encoder.encode]--> features
              --[windowing]--> train.csv (+ encoding.json, selection.json)

``encoding.json`` records the normalization constants fitted here. Training and
generation both read it back, so a checkpoint can never be decoded with
mismatched statistics.
"""

import json
import logging

import pandas as pd

from stanlab.datasets import get_adapter
from stanlab.encoding import NetflowEncoder
from stanlab.overlay import align_onto, filter_anchor
from stanlab.paths import ENCODING_JSON, SELECTION_JSON, TRAIN_CSV, resolve
from stanlab.windowing import write_windowed_csv

logger = logging.getLogger(__name__)


def run(config, dataset, out_dir, selection=None, anchor_ip=None, max_rows=None,
        window=None, data_root=None, keep_duplicates=False, overlay=None,
        anchor_mode="source", snap="day", memory=None):
    selection = dict(selection or {})
    memory = bool(config.get("memory_features", memory))
    overlay = dict(overlay) if overlay else None
    window = config.get("window", window)
    adapter = get_adapter(dataset)

    ds_config = config.dataset_config(dataset)
    data_root = resolve(data_root or ds_config.get("data_root", "data"))
    out_dir = resolve(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    logger.info("Loading dataset %r from %s (selection: %s)", dataset, data_root, selection or "all")
    canonical = adapter.load(data_root, keep_duplicates=keep_duplicates, **selection)
    logger.info("Loaded %d canonical flows", len(canonical))
    if canonical.empty:
        raise SystemExit("Selection produced 0 flows — nothing to train on.")

    # STAN models one host, so the anchor filter comes first — including for the
    # overlay, so both captures are the same host's traffic before merging.
    if anchor_ip:
        canonical = filter_anchor(canonical, anchor_ip, mode=anchor_mode)

    overlay_report = None
    if overlay:
        merged_selection = {**selection, **overlay}
        logger.info("Loading overlay (selection: %s)", merged_selection)
        second = adapter.load(data_root, keep_duplicates=keep_duplicates, **merged_selection)
        if anchor_ip:
            second = filter_anchor(second, anchor_ip, mode=anchor_mode)
        canonical, overlay_report = align_onto(canonical, second, snap=snap)
        logger.info("Combined %d flows; label mix: %s",
                    len(canonical), canonical["label"].value_counts().head(5).to_dict())

    if max_rows and max_rows > 0 and len(canonical) > max_rows:
        logger.info("Truncating to the first %d flows (--max-rows)", max_rows)
        canonical = canonical.iloc[:max_rows].reset_index(drop=True)

    encoder = NetflowEncoder.fit(canonical, anchor_ip=anchor_ip, memory=memory)
    feats, clipped = encoder.encode(canonical)
    targets = encoder.encode_targets(feats)

    train_csv = out_dir / TRAIN_CSV
    n_rows = write_windowed_csv(feats, targets, train_csv, window=window)
    if n_rows != len(canonical):
        raise RuntimeError(f"Wrote {n_rows} rows for {len(canonical)} flows — windowing lost data.")

    encoder.to_json(out_dir / ENCODING_JSON)
    meta = {
        "dataset": dataset,
        "selection": selection,
        "data_root": str(data_root),
        "window": window,
        "dim": encoder.dim,
        "row_width": (window + 2) * encoder.dim,
        "labels": encoder.labels,
        "memory_features": encoder.memory_columns and list(encoder.memory["features"]),
        "n_flows": int(len(canonical)),
        "clipped": clipped,
        "anchor_ip": anchor_ip,
        "anchor_mode": anchor_mode if anchor_ip else None,
        "overlay": overlay,
        "overlay_report": overlay_report,
        "ts_min": float(canonical["ts"].min()),
        "ts_max": float(canonical["ts"].max()),
        "label_counts": canonical["label"].value_counts().to_dict(),
    }
    with open(out_dir / SELECTION_JSON, "w") as f:
        json.dump(meta, f, indent=2, default=str)

    logger.info("Prepared %d rows -> %s", n_rows, train_csv)
    return meta


def load_canonical(config, meta, data_root=None):
    """Replay the selection recorded in ``selection.json``.

    Returns the same canonical frame ``run`` built — anchor filter and overlay
    included — so a trained run can be compared against its own training data
    without re-specifying how it was assembled.
    """
    adapter = get_adapter(meta["dataset"])
    ds_config = config.dataset_config(meta["dataset"])
    root = resolve(data_root or meta.get("data_root") or ds_config.get("data_root", "data"))
    anchor, mode = meta.get("anchor_ip"), meta.get("anchor_mode") or "source"

    canonical = adapter.load(root, **meta["selection"])
    if anchor:
        canonical = filter_anchor(canonical, anchor, mode=mode)
    if meta.get("overlay"):
        second = adapter.load(root, **{**meta["selection"], **meta["overlay"]})
        if anchor:
            second = filter_anchor(second, anchor, mode=mode)
        snap = (meta.get("overlay_report") or {}).get("snap", "day")
        canonical, _ = align_onto(canonical, second, snap=snap)

    # A replay that silently reconstructs different data than the run was
    # trained on produces plausible-looking but meaningless comparisons, so
    # verify the row count rather than trusting the metadata to be complete.
    expected = meta.get("n_flows")
    if expected and len(canonical) != expected:
        raise ValueError(
            f"Replaying {SELECTION_JSON} produced {len(canonical)} flows, but this run was "
            f"trained on {expected}. The metadata is probably from an older preprocess "
            f"(missing anchor_ip or overlay); re-run preprocess and train to regenerate it."
        )
    return canonical


def load_template(config, meta, data_root=None, limit=50_000):
    """Re-read a sample of the source data, for ``adapter.emit`` at generate time.

    An overlaid run trained on two captures, so the template covers both. Taking
    it from the primary selection alone gives ``emit`` a pool with none of the
    attack traffic in it — every resampled column then carries benign-week
    marginals no matter what the model generated.
    """
    adapter = get_adapter(meta["dataset"])
    ds_config = config.dataset_config(meta["dataset"])
    root = resolve(data_root or meta.get("data_root") or ds_config.get("data_root", "data"))
    template = adapter.template(root, limit=limit, **meta["selection"])

    if meta.get("overlay"):
        second = adapter.template(root, limit=limit, **{**meta["selection"], **meta["overlay"]})
        if list(second.columns) == list(template.columns):
            template = pd.concat([template, second], ignore_index=True)
            logger.info("Template covers both captures (%d rows)", len(template))
        else:
            # Different releases can carry different schema versions; emit keys
            # its output columns off the template, so a mismatched concat would
            # inject all-null columns into the generated file.
            logger.warning(
                "Overlay template has a different schema (%s); using the primary "
                "capture only. Resampled columns will not reflect the overlay.",
                sorted(set(second.columns) ^ set(template.columns))[:5],
            )
    return template
