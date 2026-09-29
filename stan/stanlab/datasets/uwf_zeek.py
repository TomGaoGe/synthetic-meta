"""Adapter for the UWF Zeek network traffic datasets.

Source: https://datasets.uwf.edu/data/ (downloaded by ``stan/get_data.sh``).
Layout and schema are documented in ``gan/README.md``.

    <release>/parquet/<YYYY-MM-DD - YYYY-MM-DD>/part-*.snappy.parquet
    <release>/csv/<Tactic>/part-*.csv

Three schema versions exist across releases; this adapter normalizes all of
them onto the canonical frame:

* **V1** (``UWF-ZeekData22``) — ``src_ip``/``dest_ip``/``src_port``/
  ``dest_port``/``protocol`` column names, and a single ``mitre_attack_tactics``
  label column.
* **V2** (``ZeekDataFall22``, ``ZeekData24``, ``ZeekDataFall24-2``) — the
  ``*_zeek`` column names and three separate ``label_*`` columns.
* **V3** (``ZeekDataFall24-2`` CSV, ``ZeekDataSum25-*``) — V2 plus ``vlan`` and
  ``label_cve``.
"""

import logging

import numpy as np
import pandas as pd

from stanlab.datasets.base import DatasetAdapter
from stanlab.encoding import BENIGN

logger = logging.getLogger(__name__)

# V1 -> V2 column names.
V1_RENAME = {
    "src_ip": "src_ip_zeek",
    "dest_ip": "dest_ip_zeek",
    "src_port": "src_port_zeek",
    "dest_port": "dest_port_zeek",
    "protocol": "proto",
}

# Sidecar directories that sit alongside the real weekly data.
METRIC_DIR_PREFIX = "_parquet_"


def _as_list(value):
    """Normalize a selector that may be a single value or several."""
    if value is None:
        return []
    return list(value) if isinstance(value, (list, tuple, set)) else [value]


class UwfZeekAdapter(DatasetAdapter):
    name = "uwf_zeek"
    selectors = ("release", "week", "tactic", "format")

    # ── discovery ─────────────────────────────────────────────────────────────

    def discover(self, data_root):
        found = []
        if not data_root.is_dir():
            return found

        for release_dir in sorted(p for p in data_root.iterdir() if p.is_dir() and not p.name.startswith(".")):
            parquet_root = release_dir / "parquet"
            if parquet_root.is_dir():
                for week_dir in sorted(p for p in parquet_root.iterdir() if p.is_dir()):
                    if week_dir.name.startswith(METRIC_DIR_PREFIX):
                        continue
                    files = list(week_dir.glob("*.parquet"))
                    if files:
                        found.append({
                            "release": release_dir.name, "format": "parquet",
                            "week": week_dir.name, "files": len(files),
                        })

            csv_root = release_dir / "csv"
            if csv_root.is_dir():
                for tactic_dir in sorted(p for p in csv_root.iterdir() if p.is_dir()):
                    files = list(tactic_dir.glob("*.csv"))
                    if files:
                        found.append({
                            "release": release_dir.name, "format": "csv",
                            "tactic": tactic_dir.name, "files": len(files),
                        })
                # UWF-ZeekData22 keeps flat CSVs directly under csv/.
                flat = list(csv_root.glob("*.csv"))
                if flat:
                    found.append({
                        "release": release_dir.name, "format": "csv",
                        "tactic": "*", "files": len(flat),
                    })
        return found

    # ── load ──────────────────────────────────────────────────────────────────

    def load(self, data_root, release=None, week=None, tactic=None, format="parquet",
             keep_duplicates=False, **_):
        paths = self.resolve_paths(data_root, release=release, week=week, tactic=tactic, format=format)
        logger.info("Reading %d %s file(s)", len(paths), format)
        frames = self._read_deduplicated(paths, format)
        raw = pd.concat(frames, ignore_index=True) if len(frames) > 1 else frames[0]
        logger.info("Read %d raw rows", len(raw))

        return self.finalize(self._to_canonical(raw, tactic=tactic, keep_duplicates=keep_duplicates))

    def template(self, data_root, limit=50_000, format="parquet",
                 keep_duplicates=False, **selection):
        """A sample of the real data for ``emit`` to resample columns from.

        Applies the same ``Duplicate`` filter as :meth:`load`. Those rows have
        ambiguous labels — they fell inside overlapping attack windows — so
        leaving them in the pool lets ``emit`` draw the literal string
        ``'Duplicate'`` into ``label_technique`` on a generated flow.
        """
        paths = self.resolve_paths(data_root, format=format, **selection)
        raw = self._read(paths[0], format)
        if not keep_duplicates and "label_binary" in raw.columns:
            raw = raw[raw["label_binary"] != "Duplicate"]
        return raw.head(limit).reset_index(drop=True)

    def _read_deduplicated(self, paths, format):
        """Read ``paths``, dropping flows another release already supplied.

        Releases overlap: ``ZeekDataFall24-2`` re-publishes two of
        ``ZeekData24``'s weeks. When a week comes from several releases, a flow
        (by Zeek ``uid``) is kept from the first release that has it. Only
        *cross-release* repeats are dropped, so ``keep_duplicates`` still means
        what it says within one release.
        """
        frames, seen = [], {}  # week -> {release: set(uid)}
        for path in paths:
            raw = self._read(path, format)
            if format == "parquet" and "uid" in raw.columns:
                week, rel = path.parent.name, path.parent.parent.parent.name
                by_release = seen.setdefault(week, {})
                other = set().union(*(u for r, u in by_release.items() if r != rel))
                if other:
                    before = len(raw)
                    raw = raw[~raw["uid"].isin(other)]
                    logger.info("Week %s: dropped %d flows %s repeats from another release",
                                week, before - len(raw), rel)
                by_release.setdefault(rel, set()).update(raw["uid"])
            frames.append(raw)
        return frames

    @staticmethod
    def _read(path, format):
        return pd.read_parquet(path) if format == "parquet" else pd.read_csv(path)

    def resolve_paths(self, data_root, release=None, week=None, tactic=None, format="parquet", **_):
        if release:
            releases = [data_root / r for r in _as_list(release)]
        elif data_root.is_dir():
            releases = sorted(p for p in data_root.iterdir()
                              if p.is_dir() and not p.name.startswith("."))
        else:
            releases = []

        # A week may live in any of the selected releases, but must live in at
        # least one; several releases can each hold a copy (see load).
        if format == "parquet" and week:
            roots = [r / "parquet" for r in releases]
            for name in _as_list(week):
                if not any((root / name).is_dir() for root in roots):
                    raise FileNotFoundError(
                        f"No such week {name!r} under {', '.join(map(str, roots))}. "
                        f"Run 'make datasets' to see what is available."
                    )

        paths = []
        for release_dir in releases:
            if format == "parquet":
                root = release_dir / "parquet"
                if not root.is_dir():
                    continue
                # A list of weeks selects exactly those; no week means every
                # week, which is not the same thing -- on this dataset that
                # pulls the attack weeks in alongside the benign ones.
                if week:
                    week_dirs = [root / name for name in _as_list(week) if (root / name).is_dir()]
                else:
                    week_dirs = [
                        p for p in sorted(root.iterdir())
                        if p.is_dir() and not p.name.startswith(METRIC_DIR_PREFIX)
                    ]
                for week_dir in week_dirs:
                    paths.extend(sorted(week_dir.glob("*.parquet")))
            else:
                root = release_dir / "csv"
                if not root.is_dir():
                    continue
                if tactic and tactic != "*":
                    paths.extend(sorted((root / tactic).glob("*.csv")))
                else:
                    paths.extend(sorted(root.glob("*.csv")))
                    paths.extend(sorted(root.glob("*/*.csv")))

        if not paths:
            raise FileNotFoundError(
                f"No {format} files matched release={release!r} week={week!r} tactic={tactic!r} "
                f"under {data_root}. Run 'bash get_data.sh', or 'make datasets' to see what is available."
            )
        return paths

    def _to_canonical(self, raw, tactic=None, keep_duplicates=False):
        df = raw.rename(columns={k: v for k, v in V1_RENAME.items() if k in raw.columns})

        # "Duplicate" rows are flows that fell inside overlapping attack windows;
        # their labels are ambiguous and they repeat the same flow several times.
        if not keep_duplicates and "label_binary" in df.columns:
            before = len(df)
            df = df[df["label_binary"] != "Duplicate"]
            if before != len(df):
                logger.info("Dropped %d 'Duplicate' rows (%d remain)", before - len(df), len(df))

        label = self._resolve_label(df, tactic)

        out = pd.DataFrame(index=df.index)
        out["ts"] = df["ts"]
        out["src_ip"] = df["src_ip_zeek"]
        out["dst_ip"] = df["dest_ip_zeek"]
        out["src_port"] = df["src_port_zeek"]
        out["dst_port"] = df["dest_port_zeek"]
        out["proto"] = df["proto"]
        # Nulls here are structural: connections that never completed (S0, REJ).
        out["duration"] = pd.to_numeric(df["duration"], errors="coerce").fillna(0.0)
        out["bytes"] = (
            pd.to_numeric(df["orig_bytes"], errors="coerce").fillna(0)
            + pd.to_numeric(df["resp_bytes"], errors="coerce").fillna(0)
        )
        out["pkts"] = (
            pd.to_numeric(df["orig_pkts"], errors="coerce").fillna(0)
            + pd.to_numeric(df["resp_pkts"], errors="coerce").fillna(0)
        )
        out["label"] = label
        return out

    @staticmethod
    def _resolve_label(df, tactic):
        """Pick a class label, tolerating all three schema versions.

        ``ZeekDataFall24-2`` CSVs carry no label columns at all — the containing
        folder name is the tactic, so fall back to the requested selector.
        """
        if "label_tactic" in df.columns:
            return df["label_tactic"].fillna("none")
        if "mitre_attack_tactics" in df.columns:
            return df["mitre_attack_tactics"].fillna("none")
        return pd.Series(tactic or "none", index=df.index)

    # ── emit ──────────────────────────────────────────────────────────────────

    def to_canonical_frame(self, native):
        """Native schema -> canonical. The read-side inverse of :meth:`emit`.

        Used to load generated output back for comparison; ``load`` goes through
        files, this takes a frame already in memory.
        """
        return self.finalize(self._to_canonical(native))

    def emit(self, canonical, template, seed=42):
        """Rebuild the native UWF schema from generated canonical flows."""
        n = len(canonical)
        out = pd.DataFrame(index=pd.RangeIndex(n))

        out["ts"] = canonical["ts"].to_numpy()
        out["datetime"] = pd.to_datetime(out["ts"], unit="s", errors="coerce")
        out["src_ip_zeek"] = canonical["src_ip"].to_numpy()
        out["dest_ip_zeek"] = canonical["dst_ip"].to_numpy()
        out["src_port_zeek"] = canonical["src_port"].to_numpy()
        out["dest_port_zeek"] = canonical["dst_port"].to_numpy()
        out["proto"] = canonical["proto"].to_numpy()
        out["duration"] = canonical["duration"].to_numpy()

        # The model produces a single total; split it back into the two
        # directions using the ratio observed in the real data.
        orig_share = self._orig_share(template)
        total_bytes = canonical["bytes"].to_numpy()
        total_pkts = canonical["pkts"].to_numpy()
        out["orig_bytes"] = np.rint(total_bytes * orig_share).astype("int64")
        out["resp_bytes"] = (total_bytes - out["orig_bytes"]).astype("int64")
        out["orig_pkts"] = np.rint(total_pkts * orig_share).astype("int64")
        out["resp_pkts"] = (total_pkts - out["orig_pkts"]).astype("int64")
        out["orig_ip_bytes"] = out["orig_bytes"]
        out["resp_ip_bytes"] = out["resp_bytes"]

        out["uid"] = [f"SYN{i:016d}" for i in range(n)]
        out["community_id"] = [f"1:synthetic-{i}" for i in range(n)]

        # The class label is generated, not resampled: it is a modelled column
        # of the feature vector, so a flow's tactic is a property of the flow.
        tactic = canonical["label"].astype(str).to_numpy()
        if "label_tactic" in template.columns:
            out["label_tactic"] = tactic
        if "label_binary" in template.columns:
            out["label_binary"] = np.where(tactic == BENIGN, *self._binary_spelling(template))
        # Sub-fields of the tactic, drawn given it rather than beside it.
        for col in ("label_technique", "label_cve"):
            if col in template.columns and "label_tactic" in template.columns:
                out[col] = self._resample_conditional(
                    template[col], template["label_tactic"], tactic, seed)

        # Columns the model does not produce: resample from the real column so
        # marginals — including how often the field is null — stay plausible,
        # even though they are not conditioned on the flow.
        passthrough = (
            "conn_state", "history", "service", "local_orig", "local_resp",
            "missed_bytes", "label_cve", "vlan",
        )
        for col in passthrough:
            if col in template.columns and col not in out.columns:
                out[col] = self._resample(template[col], n, seed)

        # Match the template's column order and dtypes exactly so the output is
        # drop-in wherever the real files are.
        result = pd.DataFrame(index=out.index)
        for col in template.columns:
            values = out[col] if col in out.columns else self._resample(template[col], n, seed)
            result[col] = self._match_dtype(values, template[col].dtype)
        return result

    @staticmethod
    def _binary_spelling(template):
        """How this release spells benign / malicious in ``label_binary``.

        Returns ``(benign, malicious)``. Across the UWF releases the column
        holds the strings ``'False'``/``'True'`` rather than booleans, but the
        spelling is read off the template rather than assumed, so a release that
        differs does not silently emit a value no real file contains.
        """
        values = template["label_binary"].dropna().astype(str)
        seen = set(values.unique()) - {"Duplicate"}
        malicious = next((v for v in ("True", "true", "1") if v in seen), "True")
        benign = next((v for v in ("False", "false", "0") if v in seen), "False")
        return benign, malicious

    @staticmethod
    def _orig_share(template):
        """Fraction of total bytes sent by the originator, from real data."""
        if "orig_bytes" not in template.columns or "resp_bytes" not in template.columns:
            return 0.5
        orig = pd.to_numeric(template["orig_bytes"], errors="coerce").fillna(0)
        resp = pd.to_numeric(template["resp_bytes"], errors="coerce").fillna(0)
        total = float((orig + resp).sum())
        return float(orig.sum() / total) if total > 0 else 0.5
