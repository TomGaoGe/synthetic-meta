"""Step 3 — sample synthetic flows from a trained run.

    checkpoints --[STANSynthesizer.sample]--> features
                --[encoder.decode]--> canonical
                --[adapter.emit]--> the source dataset's native schema

If sampling raises, it raises. Upstream wrapped this in a retry loop that
trained a few more epochs and tried again, which turned a diagnosable numeric
failure into a stack trace three epochs later.
"""

import json
import logging

import numpy as np
import pandas as pd
import torch

from stanlab.datasets import get_adapter
from stanlab.encoding import NetflowEncoder
from stanlab.model import STANSynthesizer, device
from stanlab.paths import ENCODING_JSON, SELECTION_JSON, resolve
from stanlab.preprocess import load_template

logger = logging.getLogger(__name__)


def run(config, run_dir, out_path, rows=None, duration=None, checkpoint="latest",
        window=None, arch_mode=None, seed=None, start_ts=None, raw=False):
    run_dir = resolve(run_dir)
    out_path = resolve(out_path)
    if not (run_dir / ENCODING_JSON).exists():
        raise SystemExit(f"{run_dir} has no {ENCODING_JSON}. Was it produced by 'train'?")
    if rows is None and duration is None:
        raise SystemExit("Pass --rows N (or --duration SECONDS) to say how much to generate.")

    window = config.get("window", window)
    arch_mode = config.get("arch_mode", arch_mode)
    seed = config.get("seed", seed)
    torch.manual_seed(seed)
    np.random.seed(seed)

    encoder = NetflowEncoder.from_json(run_dir / ENCODING_JSON)
    meta = json.loads((run_dir / SELECTION_JSON).read_text())

    stan = STANSynthesizer(dim_window=window, arch_mode=arch_mode, run_dir=run_dir,
                           support_penalty=config.get("support_penalty", None),
                           **config.model_kwargs(encoder))
    stan.load_model(checkpoint)
    logger.info("Loaded checkpoint %r from %s (device=%s)", checkpoint, run_dir, device)

    # decode() rebuilds timestamps from the generated gaps, starting here, so
    # the sampler derives hour-of-day from the same clock. Without it a flow's
    # hour column contradicts the timestamp it is decoded to.
    base_ts = encoder.ts_start if start_ts is None else start_ts
    # Fractional, not the whole hour: a run starting at 07:58 is two minutes
    # from the next bucket, and truncating to 7 would hold the derived hour a
    # step behind the decoded timestamps for most of every hour.
    start_hour = (float(base_ts) % 86400.0) / 3600.0

    # A run fitted with attack memory recomputes it from its own output.
    tracker = encoder.memory_tracker()
    memory = ({"memory": tracker, "label_columns": encoder.label_columns}
              if tracker is not None else {})
    if tracker is not None:
        logger.info("Attack memory on: columns %s", encoder.memory_columns)

    with torch.no_grad():
        if duration is not None:
            logger.info("Sampling %.0f seconds of traffic from hour %.2f", duration, start_hour)
            feats = stan.time_series_sample(duration, gap_fn=encoder.gap_to_seconds,
                                            start_hour=start_hour, **memory)
        else:
            logger.info("Sampling %d flows from hour %.2f", rows, start_hour)
            feats = stan.sample(rows, gap_fn=encoder.gap_to_seconds, start_hour=start_hour,
                                **memory)
    logger.info("Sampled %d flows", len(feats))

    canonical = encoder.decode(feats, start_ts=start_ts, seed=seed)
    _report(canonical, encoder.anchor_ip)

    adapter = get_adapter(meta["dataset"])
    if raw:
        result = canonical
        out_path.parent.mkdir(parents=True, exist_ok=True)
        (result.to_csv(out_path, index=False) if out_path.suffix == ".csv"
         else result.to_parquet(out_path, index=False))
    else:
        template = load_template(config, meta)
        result = adapter.emit(canonical, template)
        # The adapter owns its output formats — Zeek writes JSON lines, UWF parquet.
        adapter.write(result, out_path)
    logger.info("Wrote %d rows -> %s", len(result), out_path)
    return result


def _report(canonical, anchor_ip):
    """Log the generated marginals — the cheapest sanity check there is."""
    outbound = int((canonical["src_ip"] == anchor_ip).sum())
    logger.info("  protocols: %s", canonical["proto"].value_counts().to_dict())
    logger.info("  directions: %d outbound / %d total (anchor %s)",
                outbound, len(canonical), anchor_ip)
    logger.info(
        "  bytes: median=%.0f max=%.0f | duration: median=%.3fs max=%.1fs",
        canonical["bytes"].median(), canonical["bytes"].max(),
        canonical["duration"].median(), canonical["duration"].max(),
    )
    top_ports = canonical["dst_port"].value_counts().head(5).to_dict()
    logger.info("  top destination ports: %s", top_ports)
    logger.info("  labels: %s", canonical["label"].value_counts().to_dict())
