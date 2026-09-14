"""Step 2 — train the per-column STAN models on a prepared directory.

Copies ``encoding.json`` and ``selection.json`` into the run directory so the
run is self-describing: generation needs only ``--run``.
"""

import json
import logging
import shutil

import numpy as np
import torch

from stanlab.encoding import DIM
from stanlab.model import STANCustomDataLoader, STANSynthesizer, device
from stanlab.paths import ENCODING_JSON, SELECTION_JSON, TRAIN_CSV, resolve

logger = logging.getLogger(__name__)


def run(config, prepared_dir, out_dir, epochs=None, batch_size=None, window=None,
        lr_continuous=None, lr_discrete=None, grad_clip=None, arch_mode=None,
        seed=None, save_every=10):
    prepared_dir = resolve(prepared_dir)
    out_dir = resolve(out_dir)
    train_csv = prepared_dir / TRAIN_CSV
    if not train_csv.exists():
        raise SystemExit(f"No {TRAIN_CSV} in {prepared_dir}. Run 'preprocess' first.")

    epochs = config.get("epochs", epochs)
    batch_size = config.get("batch_size", batch_size)
    window = config.get("window", window)
    arch_mode = config.get("arch_mode", arch_mode)
    grad_clip = config.get("grad_clip", grad_clip)
    seed = config.get("seed", seed)

    torch.manual_seed(seed)
    np.random.seed(seed)

    out_dir.mkdir(parents=True, exist_ok=True)
    for name in (ENCODING_JSON, SELECTION_JSON):
        source = prepared_dir / name
        if source.exists():
            shutil.copy2(source, out_dir / name)

    meta = json.loads((prepared_dir / SELECTION_JSON).read_text())
    if meta["window"] != window:
        raise SystemExit(
            f"{prepared_dir} was built with window={meta['window']} but training was asked for "
            f"window={window}. Re-run preprocess, or pass --window {meta['window']}."
        )

    logger.info("Loading %s (%d flows) on device=%s", train_csv, meta["n_flows"], device)
    loader = STANCustomDataLoader(train_csv, height=window + 1, width=DIM,
                                  batch_size=batch_size).get_loader()

    stan = STANSynthesizer(
        dim_window=window, arch_mode=arch_mode, run_dir=out_dir,
        lr_continuous=config.get("lr_continuous", lr_continuous),
        lr_discrete=config.get("lr_discrete", lr_discrete),
        grad_clip=grad_clip, **config.model_kwargs(),
    )

    logger.info("Training %d column models for %d epochs", len(stan.models), epochs)
    stan.batch_fit(loader, epochs=epochs, save_every=save_every)
    logger.info("Run written to %s", out_dir)
    return out_dir
