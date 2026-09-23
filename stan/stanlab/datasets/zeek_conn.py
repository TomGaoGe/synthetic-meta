"""Adapter for native Zeek ``conn.log``, in JSON-lines or TSV form.

This is the format the VM lab in ``arm/`` and ``x86/`` produces
(``LogAscii::use_json = T`` in ``zeek/policy/json-logs.zeek``), and the format
UWF's parquet files are a renamed derivative of. Having it as a first-class
adapter means lab captures train directly and generated flows come back out as
Zeek, without routing through UWF's conventions.

Differences from the UWF schema, which this adapter reverses:

* the connection tuple is ``id.orig_h`` / ``id.orig_p`` / ``id.resp_h`` /
  ``id.resp_p``, not ``src_ip_zeek`` and friends;
* unset fields are *absent* in JSON and ``-`` in TSV, never NaN or 0 — a missing
  ``orig_bytes`` means the connection never completed (``S0``, ``REJ``), which
  is not the same as zero bytes transferred;
* there are no label columns, because live capture has no ground truth;
* ``tunnel_parents`` exists here and not in UWF.

``service`` is a ``set[string]`` in Zeek's type system. The TSV writer joins it
with commas; JSON output may render it either as a comma-joined string or as an
array depending on writer version. Reading accepts both; writing emits a string,
which is what UWF stores and what the ASCII writer produces.
"""

import gzip
import json
import logging

import numpy as np
import pandas as pd

from stanlab.datasets.base import DatasetAdapter

logger = logging.getLogger(__name__)

# Zeek conn.log field order, as the ASCII writer emits it.
ZEEK_FIELDS = [
    "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
    "proto", "service", "duration", "orig_bytes", "resp_bytes", "conn_state",
    "local_orig", "local_resp", "missed_bytes", "history",
    "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes", "tunnel_parents",
]

TUPLE = {
    "id.orig_h": "src_ip", "id.orig_p": "src_port",
    "id.resp_h": "dst_ip", "id.resp_p": "dst_port",
}

# Columns the model does not produce; resampled from a template so their
# marginals stay plausible. They are NOT conditioned on the flow.
PASSTHROUGH = ("service", "conn_state", "history", "missed_bytes",
               "local_orig", "local_resp", "tunnel_parents")

UNSET = "-"
EMPTY = "(empty)"


class ZeekConnAdapter(DatasetAdapter):
    name = "zeek_conn"
    selectors = ("path", "glob")

    # -- discovery ------------------------------------------------------------

    def discover(self, data_root):
        if not data_root.is_dir():
            return []
        found = []
        for path in sorted(data_root.rglob("conn*.log*")):
            if path.is_file():
                found.append({
                    "path": str(path.relative_to(data_root)),
                    "format": self._sniff(path),
                    "files": 1,
                })
        return found

    def resolve_paths(self, data_root, path=None, glob=None, **_):
        if path:
            candidate = data_root / path
            paths = [candidate] if candidate.is_file() else sorted(data_root.glob(path))
        else:
            paths = sorted(data_root.rglob(glob or "conn*.log*"))
        paths = [p for p in paths if p.is_file()]
        if not paths:
            raise FileNotFoundError(
                f"No Zeek conn logs matched path={path!r} glob={glob!r} under {data_root}."
            )
        return paths

    # -- load -----------------------------------------------------------------

    def load(self, data_root, **selection):
        paths = self.resolve_paths(data_root, **selection)
        logger.info("Reading %d Zeek conn log(s)", len(paths))
        frames = [self._read(p) for p in paths]
        raw = pd.concat(frames, ignore_index=True) if len(frames) > 1 else frames[0]
        logger.info("Read %d raw rows", len(raw))
        return self.finalize(self._to_canonical(raw))

    def template(self, data_root, limit=50_000, **selection):
        return self._read(self.resolve_paths(data_root, **selection)[0]).head(limit)

    def to_canonical_frame(self, native):
        return self.finalize(self._to_canonical(native))

    @staticmethod
    def _open(path):
        return gzip.open(path, "rt") if path.suffix == ".gz" else open(path)

    @classmethod
    def _sniff(cls, path):
        """JSON lines start with '{'; TSV starts with Zeek's '#separator' block."""
        with cls._open(path) as f:
            for line in f:
                line = line.strip()
                if line:
                    return "json" if line.startswith("{") else "tsv"
        return "json"

    @classmethod
    def _read(cls, path):
        return cls._read_json(path) if cls._sniff(path) == "json" else cls._read_tsv(path)

    @classmethod
    def _read_json(cls, path):
        rows = []
        with cls._open(path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    logger.warning("Skipping malformed JSON line in %s", path)
        return pd.DataFrame(rows)

    @classmethod
    def _read_tsv(cls, path):
        """Parse the ASCII writer's format, honouring its #fields header."""
        fields, rows = None, []
        with cls._open(path) as f:
            for line in f:
                line = line.rstrip("\n")
                if line.startswith("#"):
                    if line.startswith("#fields"):
                        fields = line.split("\t")[1:]
                    continue
                if not line or fields is None:
                    continue
                values = line.split("\t")
                rows.append({
                    k: (None if v == UNSET else ("" if v == EMPTY else v))
                    for k, v in zip(fields, values)
                })
        return pd.DataFrame(rows, columns=fields or None)

    def _to_canonical(self, raw):
        df = raw.rename(columns=TUPLE)
        missing = [c for c in ("ts", "src_ip", "dst_ip", "proto") if c not in df.columns]
        if missing:
            raise ValueError(
                f"Not a Zeek conn log: missing {missing}. Expected id.orig_h / id.resp_h "
                f"(got columns: {list(raw.columns)[:8]}...)."
            )

        out = pd.DataFrame(index=df.index)
        out["ts"] = pd.to_numeric(df["ts"], errors="coerce")
        for col in ("src_ip", "dst_ip"):
            out[col] = df[col]
        for col in ("src_port", "dst_port"):
            out[col] = pd.to_numeric(df.get(col), errors="coerce")
        out["proto"] = df["proto"]
        # Unset means "never completed", not zero. finalize() imputes to 0 for
        # modelling, but the distinction is preserved up to this point.
        out["duration"] = pd.to_numeric(df.get("duration"), errors="coerce")
        out["bytes"] = (pd.to_numeric(df.get("orig_bytes"), errors="coerce").fillna(0)
                        + pd.to_numeric(df.get("resp_bytes"), errors="coerce").fillna(0))
        out["pkts"] = (pd.to_numeric(df.get("orig_pkts"), errors="coerce").fillna(0)
                       + pd.to_numeric(df.get("resp_pkts"), errors="coerce").fillna(0))
        # Live capture carries no ground truth.
        out["label"] = "none"
        return out

    # -- emit -----------------------------------------------------------------

    def emit(self, canonical, template, seed=42):
        n = len(canonical)
        out = pd.DataFrame(index=pd.RangeIndex(n))
        out["ts"] = canonical["ts"].to_numpy()
        out["uid"] = [f"CSyn{i:013d}" for i in range(n)]
        out["id.orig_h"] = canonical["src_ip"].to_numpy()
        out["id.orig_p"] = canonical["src_port"].to_numpy()
        out["id.resp_h"] = canonical["dst_ip"].to_numpy()
        out["id.resp_p"] = canonical["dst_port"].to_numpy()
        out["proto"] = canonical["proto"].to_numpy()
        out["duration"] = canonical["duration"].to_numpy()

        share = self._orig_share(template)
        total_b = canonical["bytes"].to_numpy()
        total_p = canonical["pkts"].to_numpy()
        out["orig_bytes"] = np.rint(total_b * share).astype("int64")
        out["resp_bytes"] = (total_b - out["orig_bytes"]).astype("int64")
        out["orig_pkts"] = np.rint(total_p * share).astype("int64")
        out["resp_pkts"] = (total_p - out["orig_pkts"]).astype("int64")
        # IP-level bytes include headers; approximate with the payload counts.
        out["orig_ip_bytes"] = out["orig_bytes"]
        out["resp_ip_bytes"] = out["resp_bytes"]

        for col in PASSTHROUGH:
            if template is not None and col in template.columns:
                out[col] = self._resample(template[col], n, seed)

        return out.reindex(columns=[c for c in ZEEK_FIELDS if c in out.columns])

    @staticmethod
    def _orig_share(template):
        if template is None or "orig_bytes" not in template.columns:
            return 0.5
        orig = pd.to_numeric(template["orig_bytes"], errors="coerce").fillna(0)
        resp = pd.to_numeric(template.get("resp_bytes"), errors="coerce").fillna(0)
        total = float((orig + resp).sum())
        return float(orig.sum() / total) if total > 0 else 0.5

    # -- write ----------------------------------------------------------------

    def write(self, frame, path):
        """Write Zeek's own formats; fall back to the base writer otherwise.

        ``.log``/``.json``/``.jsonl`` produce JSON lines with unset fields
        omitted, matching how Zeek's JSON writer represents them.
        """
        if path.suffix in (".log", ".json", ".jsonl"):
            with open(path, "w") as f:
                for record in frame.to_dict(orient="records"):
                    f.write(json.dumps(
                        {k: v for k, v in record.items() if not pd.isna(v)},
                        default=str) + "\n")
            return path
        return super().write(frame, path)
