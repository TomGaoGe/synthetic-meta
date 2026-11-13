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

import logging
from abc import ABC, abstractmethod

import pandas as pd

from stanlab.encoding import CANONICAL_COLUMNS, normalize_proto

logger = logging.getLogger(__name__)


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

    def write(self, frame, path):
        """Write a native-schema frame. Adapters override to add their own formats."""
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.suffix == ".csv":
            frame.to_csv(path, index=False)
        else:
            frame.to_parquet(path, index=False)
        return path

    # ── Shared helpers ────────────────────────────────────────────────────────

    @staticmethod
    def _resample(series, size, seed):
        """Draw ``size`` values from a column, preserving its null rate.

        Sampling the column itself rather than its ``value_counts`` keeps NaNs
        in the pool — ``service`` is null for most real flows, and dropping
        those would emit a fully-populated column that no real file has.
        """
        if series.empty:
            return pd.Series([pd.NA] * size)
        return series.sample(n=size, replace=True, random_state=seed).reset_index(drop=True)

    @staticmethod
    def _resample_conditional(series, key_series, keys, seed):
        """Draw from ``series``, conditioned on a key column.

        Sub-fields of a generated column must be drawn *given* it, not beside
        it: ``label_technique`` belongs to a specific ``label_tactic``, and
        sampling the two independently pairs a Reconnaissance technique with a
        Credential Access tactic. Keys the template never contains fall back to
        the marginal, with a warning — that means the template does not cover
        the traffic being generated.
        """
        keys = pd.Series(list(keys), dtype=object).reset_index(drop=True)
        key_series = pd.Series(key_series, dtype=object).astype(str)
        pools = {k: g for k, g in series.groupby(key_series, dropna=False)}

        out = pd.Series([pd.NA] * len(keys), dtype=object)
        uncovered = []
        for key in keys.unique():
            where = (keys == key).to_numpy()
            pool = pools.get(str(key))
            if pool is None or pool.empty:
                uncovered.append(str(key))
                pool = series
            out[where] = DatasetAdapter._resample(pool, int(where.sum()), seed).to_numpy()
        if uncovered:
            logger.warning(
                "Template has no rows for %d generated key(s) (%s); drew from the "
                "marginal instead.", len(uncovered), ", ".join(sorted(uncovered)[:5]),
            )
        return out

    @staticmethod
    def _match_dtype(values, dtype):
        """Cast to the template's dtype, tolerating columns that cannot hold NA."""
        series = pd.Series(values).reset_index(drop=True)
        try:
            return series.astype(dtype)
        except (TypeError, ValueError):
            return series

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
