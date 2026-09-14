"""The contract every dataset adapter implements.

An adapter is the only place that knows a dataset's native schema. It maps that
schema onto the canonical flow frame going in, and back out again for generated
data, so nothing between those two points is dataset-specific.

Canonical schema (see ``stanlab.encoding.CANONICAL_COLUMNS``):

    ts        float  Unix epoch seconds, ascending
    src_ip    str    dotted IPv4
    dst_ip    str    dotted IPv4
    src_port  int    0-65535
    dst_port  int    0-65535
    proto     str    'tcp' | 'udp' | 'other'
    duration  float  seconds, nulls imputed to 0
    bytes     int    total payload bytes, >= 1
    pkts      int    total packets, >= 1
    label     str    class name, or 'none'

To add a dataset: subclass ``DatasetAdapter``, implement the three methods, and
register it in ``stanlab/datasets/__init__.py``.
"""

from abc import ABC, abstractmethod

import pandas as pd

from stanlab.encoding import CANONICAL_COLUMNS, normalize_proto


class DatasetAdapter(ABC):
    #: Registry key, used as ``--dataset <name>``.
    name = None

    #: ``--select key=value`` pairs this adapter understands, for help text.
    selectors = ()

    @abstractmethod
    def discover(self, data_root):
        """Return a list of dicts describing the selections available on disk."""

    @abstractmethod
    def resolve_paths(self, data_root, **selection):
        """Return the raw file paths a selection maps to, in a stable order."""

    @abstractmethod
    def load(self, data_root, **selection):
        """Read the selected raw files and return a canonical flow frame."""

    @abstractmethod
    def template(self, data_root, limit=50_000, **selection):
        """Return a sample of the real data, in this dataset's native schema.

        ``emit`` draws the columns the model does not produce from this, so
        their marginals stay plausible.
        """

    @abstractmethod
    def emit(self, canonical, template):
        """Map generated canonical flows back to this dataset's native schema.

        ``template`` is a sample of the real data, used to fill columns the
        model does not produce (identifiers, connection state, labels) with
        values drawn from the real distribution.
        """

    # ── Shared helpers ────────────────────────────────────────────────────────

    @staticmethod
    def finalize(df):
        """Coerce a partially built frame to the canonical schema and sort it.

        Every adapter should return ``self.finalize(df)`` so that type coercion,
        null handling and ordering are applied consistently.
        """
        missing = [c for c in CANONICAL_COLUMNS if c not in df.columns]
        if missing:
            raise ValueError(f"Adapter produced a frame missing canonical columns: {missing}")

        out = df[CANONICAL_COLUMNS].copy()
        out["ts"] = pd.to_numeric(out["ts"], errors="coerce")
        out = out.dropna(subset=["ts"])

        out["src_ip"] = out["src_ip"].astype(str)
        out["dst_ip"] = out["dst_ip"].astype(str)
        for col in ("src_port", "dst_port"):
            out[col] = pd.to_numeric(out[col], errors="coerce").fillna(0).clip(0, 65535).astype(int)
        out["proto"] = out["proto"].map(normalize_proto)
        out["duration"] = pd.to_numeric(out["duration"], errors="coerce").fillna(0.0).clip(lower=0.0)
        # Floored at 1 because the encoder takes log1p and a 0-byte flow is
        # indistinguishable from a missing measurement here.
        for col in ("bytes", "pkts"):
            out[col] = pd.to_numeric(out[col], errors="coerce").fillna(1).clip(lower=1).astype("int64")
        out["label"] = out["label"].fillna("none").astype(str)

        return out.sort_values("ts", kind="stable").reset_index(drop=True)
