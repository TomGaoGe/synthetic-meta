"""Turn a flow-feature stream into STAN's windowed training rows.

Each CSV line is ``(window + 2) * dim`` floats, laid out as::

    [ flow[t-w] ... flow[t-1] flow[t] ] [ target[t] ]
      <------ (window + 1) * dim ------>  <-- dim -->

The first ``window + 1`` blocks are the context the model sees (the current
flow is included; ``SingleTaskNet`` masks off the columns it has not predicted
yet). The trailing block is the training target for that flow.

The file is written **without a header**, and ``STANCustomDataset`` reads it
with ``header=None``. Upstream wrote headerless but read with header inference,
which silently consumed the first flow of every dataset as column names.
"""

import logging

import numpy as np

logger = logging.getLogger(__name__)

DEFAULT_CHUNK_ROWS = 50_000


def build_window_rows(feats, targets, window, prev=None):
    """Build ``(n, (window + 2) * dim)`` rows for one chunk of features.

    ``prev`` is the ``window`` feature rows immediately preceding this chunk,
    so chunked writing produces the same result as a single pass. Pass ``None``
    at the start of a stream to zero-pad instead.
    """
    feats = np.asarray(feats, dtype=np.float64)
    targets = np.asarray(targets, dtype=np.float64)
    if len(feats) != len(targets):
        raise ValueError(f"feats/targets length mismatch: {len(feats)} vs {len(targets)}")

    n, dim = feats.shape
    if prev is None:
        prev = np.zeros((window, dim), dtype=np.float64)
    prev = np.asarray(prev, dtype=np.float64)
    if prev.shape != (window, dim):
        raise ValueError(f"prev must be ({window}, {dim}), got {prev.shape}")

    padded = np.vstack([prev, feats])
    # Block j holds flow[t - window + j] for every t, so block `window` is the
    # current flow.
    blocks = [padded[j : j + n] for j in range(window + 1)]
    blocks.append(targets)
    return np.concatenate(blocks, axis=1)


def write_windowed_csv(feats, targets, path, window, chunk_rows=DEFAULT_CHUNK_ROWS):
    """Stream windowed rows to ``path`` as headerless CSV. Returns the row count."""
    feats = np.asarray(feats, dtype=np.float64)
    targets = np.asarray(targets, dtype=np.float64)
    n, dim = feats.shape
    expected_width = (window + 2) * dim

    written = 0
    with open(path, "w") as f:
        for start in range(0, n, chunk_rows):
            end = min(start + chunk_rows, n)
            prev = feats[max(0, start - window) : start]
            if len(prev) < window:
                prev = np.vstack([np.zeros((window - len(prev), dim)), prev])
            rows = build_window_rows(feats[start:end], targets[start:end], window, prev=prev)
            assert rows.shape[1] == expected_width, (rows.shape, expected_width)
            np.savetxt(f, rows, delimiter=",", fmt="%.6g")
            written += len(rows)

    logger.info("Wrote %d windowed rows (%d columns) to %s", written, expected_width, path)
    return written
