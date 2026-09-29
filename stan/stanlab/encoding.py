"""Canonical flows <-> STAN's feature vector.

One class owns both directions. The upstream ``NetflowFormatTransformer`` split
encode (``transfer``) and decode (``rev_transfer``) across two methods that were
edited independently, and they drifted: octets were reversed on the way in but
not on the way out, ports were scaled by 65535 going in and 1670 coming out.
Keeping the pair together — and round-trip testing it — is the fix.

The normalization constants are *fitted* on the training data and persisted to
``encoding.json``, rather than hardcoded. Upstream baked in UGR'16 statistics
(log-byte max 20.129, packet max 12.83, duration max 363); applied to a
different dataset those push features outside [0, 1], which is where the GMM
heads destabilize.

Feature layout. The first ``BASE_DIM`` columns are fixed and match
``model.*`` in ``config/stan.yaml``; the label block that follows is **fitted
per dataset**, so the total width is ``BASE_DIM + len(labels)``:

    [0]      hour of day / 24
    [1]      log1p(inter-arrival gap) / log1p(gap_max)
    [2]      log1p(bytes) / logb_max
    [3]      log1p(pkts) / logp_max
    [4]      log1p(duration) / log1p(dur_max)
    [5]      local port   (bucketed, 1670 classes)
    [6]      remote port  (bucketed, 1670 classes)
    [7-10]   remote IP octets o1..o4, each / 256
    [11-12]  direction one-hot [outbound, inbound]
    [13-15]  protocol one-hot [tcp, udp, other]
    [16-...] class label one-hot, fitted (index 0 is always BENIGN)
    [...]    optional attack memory, 2 columns after the label block (see
             ``AttackMemory``); present only when fitted with ``memory=True``

"Local" means the anchor host; "remote" is the other end. Which of src/dst is
which is recorded by the direction one-hot, so the pair round-trips exactly.

The label is a **one-hot block rather than a single scaled class id**, for the
same reason protocol is. Class ids are ordinal; tactics are not, and a lone
``class / n_classes`` column would tell the context CNN that Exfiltration sits
numerically between Defense Evasion and Initial Access. Ports and IP octets
tolerate that encoding because they genuinely are ordered and far too wide to
one-hot; a handful of tactics are neither.
"""

import ipaddress
import json
import logging
from collections import deque

import numpy as np
import pandas as pd

logger = logging.getLogger(__name__)

FORMAT_VERSION = 5

#: Width of the dataset-independent core. The label block extends it, so the
#: full width is ``NetflowEncoder.dim`` — there is no module-level total.
BASE_DIM = 16
N_PORT_CLASSES = 1670
N_OCTET_CLASSES = 256
HOURS = 24

COL_HOUR = 0
COL_GAP = 1
COL_BYTES = 2
COL_PKTS = 3
COL_DURATION = 4
COL_LOCAL_PORT = 5
COL_REMOTE_PORT = 6
COL_OCTETS = slice(7, 11)
COL_DIRECTION = slice(11, 13)
COL_PROTO = slice(13, 16)
COL_LABEL_START = 16  # the fitted label one-hot begins here and runs to the end

PROTOS = ("tcp", "udp", "other")

#: Attack memory: derived context columns, never predicted. See AttackMemory.
MEMORY_FEATURES = ("since_attack", "attacks_last_hour")
MEMORY_HORIZON = 3600.0      # seconds counted by attacks_last_hour
MEMORY_SINCE_CAP = 86400.0   # since_attack saturates at one day

#: Canonical label for a flow that fell inside no attack window. Pinned to
#: index 0 of every fitted vocabulary so "not an attack" means the same thing
#: across runs and datasets.
BENIGN = "none"

CANONICAL_COLUMNS = [
    "ts",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "proto",
    "duration",
    "bytes",
    "pkts",
    "label",
]


def port_to_class(port):
    """Bucket a port into one of 1670 classes.

    Ports below 1024 keep their identity (they carry service meaning); above
    that they are grouped in blocks of 100, since the exact ephemeral port is
    noise. 65535 maps to class 1669, hence 1670 classes.
    """
    port = np.clip(np.asarray(port, dtype=np.int64), 0, 65535)
    return np.where(port >= 1024, (port - 1024) // 100 + 1024, port)


def class_to_port_uniform(cls, rng):
    """Invert :func:`port_to_class` by drawing uniformly inside the bucket.

    Only used for buckets absent from the fitted vocabulary. Uniform resampling
    is lossy: it spreads a bucket's whole probability mass across 100 ports, so
    a dominant service port above 1024 comes out diluted 100x. See
    :meth:`NetflowEncoder.decode_ports`.
    """
    cls = np.clip(np.asarray(cls, dtype=np.int64), 0, N_PORT_CLASSES - 1)
    lo = (cls - 1024) * 100 + 1024
    high = rng.integers(0, 100, size=cls.shape)
    return np.where(cls < 1024, cls, np.clip(lo + high, 0, 65535)).astype(np.int64)


def build_port_vocab(ports):
    """Empirical port distribution within each bucket, for classes >= 1024.

    Ports below 1024 are their own class and need no vocabulary. Stored in
    ``encoding.json`` so decode can reproduce the real distribution inside a
    bucket instead of smearing it uniformly.
    """
    ports = np.asarray(ports, dtype=np.int64)
    ports = ports[ports >= 1024]
    if not len(ports):
        return {}
    classes = port_to_class(ports)
    vocab = {}
    for cls, port in zip(classes.tolist(), ports.tolist()):
        vocab.setdefault(cls, {})
        vocab[cls][port] = vocab[cls].get(port, 0) + 1
    return vocab


class AttackMemory:
    """Running summary of the attack flows *before* the current one.

    Two values, both normalized to [0, 1]:

    * ``since_attack`` — log seconds from the most recent attack flow to the
      previous flow, saturating at ``since_cap`` (and at the cap before any
      attack has been seen);
    * ``attacks_last_hour`` — log count of attack flows in the ``horizon``
      seconds up to the previous flow.

    Why: STAN's context is the last ``window`` flows. In a trace where a DNS
    loop fills the gaps, the previous attack burst ended a median 45 flows
    before the next one starts, so a 5-row window only ever sees DNS and burst
    onset is memoryless — the ~20-minute attack cycle comes back as 38-54
    minutes. These two numbers carry that history in constant width.

    They are *derived*, like hour-of-day: computed from the real flows at encode
    time and from the generated flows at sample time, by this one class, so the
    two paths cannot drift. Row t only ever sees rows < t — its own label is
    what the model is predicting.
    """

    def __init__(self, since_cap=MEMORY_SINCE_CAP, count_cap=1.0, horizon=MEMORY_HORIZON):
        self.since_cap = float(since_cap)
        self.count_cap = max(float(count_cap), 1.0)
        self.horizon = float(horizon)
        self.now = None
        self.last_attack = None
        self.recent = deque()

    def raw(self):
        """``(seconds since the last attack, attacks in the horizon)``."""
        if self.now is None or self.last_attack is None:
            since = self.since_cap
        else:
            since = min(max(self.now - self.last_attack, 0.0), self.since_cap)
        return since, len(self.recent)

    def features(self):
        since, count = self.raw()
        return np.array([
            np.log1p(since) / np.log1p(self.since_cap),
            min(np.log1p(count) / np.log1p(self.count_cap), 1.0),
        ])

    def observe(self, ts, is_attack):
        """Advance past one flow."""
        self.now = float(ts)
        if is_attack:
            self.last_attack = self.now
            self.recent.append(self.now)
        while self.recent and self.recent[0] <= self.now - self.horizon:
            self.recent.popleft()


def normalize_label(value):
    """Canonicalize one label. Blank / missing / whitespace all mean BENIGN."""
    if pd.isna(value):
        return BENIGN
    return str(value).strip() or BENIGN


def build_label_vocab(labels):
    """The class labels to model, with BENIGN pinned to index 0.

    Fitted from the data rather than hardcoded, exactly like the port
    vocabulary: "the set of MITRE tactics" is a property of a capture, and the
    next dataset will label traffic differently. Sorting the rest keeps the
    block's column order stable across re-runs of the same selection, which
    matters because checkpoints are indexed by column number.
    """
    seen = {normalize_label(v) for v in pd.Series(list(labels), dtype=object)}
    seen.discard(BENIGN)
    return [BENIGN] + sorted(seen)


def ip_to_octets(series):
    """Dotted IPv4 strings -> (n, 4) int array. Unparseable addresses -> 0.0.0.0.

    Octets stay in natural order o1..o4. Upstream reversed them on encode and
    forgot to un-reverse on decode; not reversing at all is symmetric by
    construction.
    """
    out = np.zeros((len(series), 4), dtype=np.int64)
    for i, value in enumerate(series):
        try:
            out[i] = list(ipaddress.IPv4Address(str(value)).packed)
        except (ipaddress.AddressValueError, ValueError):
            pass  # leave as 0.0.0.0
    return out


def octets_to_ip(octets):
    """(n, 4) numeric array -> dotted IPv4 strings."""
    clipped = np.clip(np.rint(octets), 0, 255).astype(np.int64)
    return [".".join(str(o) for o in row) for row in clipped]


def normalize_proto(value):
    if pd.isna(value):
        return "other"
    p = str(value).strip().lower()
    return p if p in ("tcp", "udp") else "other"


class NetflowEncoder:
    """Fitted, serializable encoder between canonical flows and STAN features."""

    def __init__(self, stats):
        self.stats = stats
        self.anchor_ip = stats["anchor_ip"]
        self.gap_max = stats["gap_max"]
        self.logb_max = stats["logb_max"]
        self.logp_max = stats["logp_max"]
        self.dur_max = stats["dur_max"]
        self.ts_start = stats["ts_start"]
        # The gap is log-scaled: a fixed bin in normalized space then covers a
        # constant *ratio* rather than a constant number of seconds. See
        # README "Why the gap is log-scaled".
        self.log_gap_max = np.log1p(self.gap_max)
        # Duration has the same shape problem as the gap: its median (~0.02s on
        # real data) is smaller than one linear bin, so 51% of values collapsed
        # into a single indistinguishable target.
        self.log_dur_max = np.log1p(self.dur_max)
        self.labels = list(stats["labels"])
        # Absent in encodings written before attack memory existed, which keeps
        # every earlier run loadable with its original layout.
        self.memory = stats.get("memory")
        # JSON keys are strings; restore int keys.
        self.port_vocab = {
            int(k): {int(p): c for p, c in v.items()}
            for k, v in stats.get("port_vocab", {}).items()
        }

    # ── derived layout ────────────────────────────────────────────────────────
    #
    # The label block's width is fitted, so every consumer that needs the total
    # feature width asks the encoder for it rather than importing a constant.

    @property
    def n_labels(self):
        return len(self.labels)

    @property
    def n_memory(self):
        return len(MEMORY_FEATURES) if self.memory else 0

    @property
    def dim(self):
        return BASE_DIM + self.n_labels + self.n_memory

    @property
    def memory_columns(self):
        """Column indices of the derived attack-memory block (empty when off)."""
        start = COL_LABEL_START + self.n_labels
        return list(range(start, start + self.n_memory))

    def memory_tracker(self):
        """A fresh :class:`AttackMemory` with this encoder's caps, or None."""
        if not self.memory:
            return None
        return AttackMemory(self.memory["since_cap"], self.memory["count_cap"],
                            self.memory["horizon"])

    @property
    def label_columns(self):
        """The column indices of the label one-hot block."""
        return list(range(COL_LABEL_START, COL_LABEL_START + self.n_labels))

    @property
    def col_label(self):
        return slice(COL_LABEL_START, COL_LABEL_START + self.n_labels)

    def label_indices(self, labels):
        """Label values -> vocabulary indices. Unknown labels fall back to BENIGN."""
        lookup = {name: i for i, name in enumerate(self.labels)}
        names = [normalize_label(v) for v in pd.Series(list(labels), dtype=object)]
        unknown = sorted({n for n in names if n not in lookup})
        if unknown:
            # Not an error: encode() is also used on held-out data, and a tactic
            # the training slice never saw has no column to go in. Say so loudly
            # rather than silently relabelling attack traffic as benign.
            logger.warning(
                "%d label(s) outside the fitted vocabulary %s -> encoded as %r: %s",
                len(unknown), self.labels, BENIGN, ", ".join(unknown[:5]),
            )
        return np.array([lookup.get(n, 0) for n in names], dtype=np.int64)

    # ── fit / persist ─────────────────────────────────────────────────────────

    @classmethod
    def fit(cls, canonical, anchor_ip=None, quantile=0.999, memory=False):
        """Derive normalization constants from real data.

        ``memory=True`` appends the two derived attack-memory columns (see
        :class:`AttackMemory`); their count cap is fitted like every other.

        Uses a high quantile rather than the maximum so a single outlier flow
        cannot compress every other value toward zero. Anything above it is
        clipped at encode time and counted.
        """
        ts = pd.to_numeric(canonical["ts"], errors="coerce").fillna(0.0)
        gaps = ts.diff().fillna(0.0).clip(lower=0.0)
        log_bytes = np.log1p(pd.to_numeric(canonical["bytes"], errors="coerce").fillna(0).clip(lower=0))
        log_pkts = np.log1p(pd.to_numeric(canonical["pkts"], errors="coerce").fillna(0).clip(lower=0))
        duration = pd.to_numeric(canonical["duration"], errors="coerce").fillna(0.0).clip(lower=0.0)

        if anchor_ip is None:
            anchor_ip = cls._pick_anchor_ip(canonical)

        def cap(series, floor):
            value = float(series.quantile(quantile)) if len(series) else floor
            return max(value, floor)

        stats = {
            "format_version": FORMAT_VERSION,
            "anchor_ip": str(anchor_ip),
            "gap_max": cap(gaps, 1.0),
            "logb_max": cap(log_bytes, 1.0),
            "logp_max": cap(log_pkts, 1.0),
            "dur_max": cap(duration, 1.0),
            "ts_start": float(ts.min()) if len(ts) else 0.0,
            "labels": build_label_vocab(canonical.get("label", pd.Series(dtype=object))),
            "quantile": quantile,
            "n_fit_rows": int(len(canonical)),
            "port_vocab": build_port_vocab(
                np.concatenate([
                    pd.to_numeric(canonical["src_port"], errors="coerce").fillna(0).to_numpy(),
                    pd.to_numeric(canonical["dst_port"], errors="coerce").fillna(0).to_numpy(),
                ])
            ),
        }
        if memory:
            tracker = AttackMemory()
            counts = []
            attack = pd.Series(canonical.get("label", pd.Series(dtype=object))).map(
                normalize_label).ne(BENIGN).to_numpy()
            for t, a in zip(ts.to_numpy(), attack):
                counts.append(tracker.raw()[1])
                tracker.observe(t, a)
            stats["memory"] = {
                "features": list(MEMORY_FEATURES),
                "since_cap": MEMORY_SINCE_CAP,
                "count_cap": cap(pd.Series(counts, dtype=float), 1.0),
                "horizon": MEMORY_HORIZON,
            }
        logger.info(
            "Fitted encoder on %d rows: anchor_ip=%s gap_max=%.3f logb_max=%.3f "
            "logp_max=%.3f dur_max=%.3f",
            len(canonical), stats["anchor_ip"], stats["gap_max"],
            stats["logb_max"], stats["logp_max"], stats["dur_max"],
        )
        logger.info("  %d label classes (%d feature columns): %s",
                    len(stats["labels"]), BASE_DIM + len(stats["labels"]),
                    ", ".join(stats["labels"]))
        return cls(stats)

    @staticmethod
    def _pick_anchor_ip(canonical):
        """Most frequent source IP: the host whose traffic we are modelling."""
        src = canonical["src_ip"].dropna().astype(str)
        if src.empty:
            raise ValueError("Cannot pick an anchor IP: no src_ip values present.")
        return src.value_counts().idxmax()

    def to_json(self, path):
        with open(path, "w") as f:
            json.dump(self.stats, f, indent=2)

    @classmethod
    def from_json(cls, path):
        with open(path) as f:
            stats = json.load(f)
        version = stats.get("format_version")
        if version != FORMAT_VERSION:
            raise ValueError(
                f"{path} was written by encoding format v{version}, but this code "
                f"is v{FORMAT_VERSION}. Re-run preprocess to regenerate it."
            )
        return cls(stats)

    # ── encode ────────────────────────────────────────────────────────────────

    def encode(self, canonical):
        """Canonical flows -> ``(n, self.dim)`` float array, every value in [0, 1].

        Assumes ``canonical`` is sorted by ``ts``. Returns the feature array and
        a dict of clip counts; a large count means the fitted stats do not match
        this data, which is worth surfacing rather than silently absorbing.
        """
        n = len(canonical)
        feats = np.zeros((n, self.dim), dtype=np.float64)
        clipped = {}

        ts = pd.to_numeric(canonical["ts"], errors="coerce").fillna(0.0)
        if not ts.is_monotonic_increasing:
            raise ValueError("encode() requires flows sorted by ts.")

        hours = pd.to_datetime(ts, unit="s", errors="coerce").dt.hour.fillna(0)
        feats[:, COL_HOUR] = hours.to_numpy() / HOURS

        gaps = ts.diff().fillna(0.0).clip(lower=0.0)
        feats[:, COL_GAP], clipped["gap"] = self._scale(np.log1p(gaps), self.log_gap_max)

        log_bytes = np.log1p(pd.to_numeric(canonical["bytes"], errors="coerce").fillna(0).clip(lower=0))
        feats[:, COL_BYTES], clipped["bytes"] = self._scale(log_bytes, self.logb_max)

        log_pkts = np.log1p(pd.to_numeric(canonical["pkts"], errors="coerce").fillna(0).clip(lower=0))
        feats[:, COL_PKTS], clipped["pkts"] = self._scale(log_pkts, self.logp_max)

        duration = pd.to_numeric(canonical["duration"], errors="coerce").fillna(0.0).clip(lower=0.0)
        feats[:, COL_DURATION], clipped["duration"] = self._scale(
            np.log1p(duration), self.log_dur_max)

        # Direction splits src/dst into local (anchor) and remote.
        outbound = (canonical["src_ip"].astype(str) == self.anchor_ip).to_numpy()
        feats[:, 11] = outbound.astype(float)
        feats[:, 12] = (~outbound).astype(float)

        src_port = pd.to_numeric(canonical["src_port"], errors="coerce").fillna(0).to_numpy()
        dst_port = pd.to_numeric(canonical["dst_port"], errors="coerce").fillna(0).to_numpy()
        local_port = np.where(outbound, src_port, dst_port)
        remote_port = np.where(outbound, dst_port, src_port)
        feats[:, COL_LOCAL_PORT] = port_to_class(local_port) / N_PORT_CLASSES
        feats[:, COL_REMOTE_PORT] = port_to_class(remote_port) / N_PORT_CLASSES

        remote_ip = np.where(outbound, canonical["dst_ip"].astype(str), canonical["src_ip"].astype(str))
        feats[:, COL_OCTETS] = ip_to_octets(remote_ip) / N_OCTET_CLASSES

        proto = canonical["proto"].map(normalize_proto)
        for i, name in enumerate(PROTOS):
            feats[:, 13 + i] = (proto == name).to_numpy().astype(float)

        if n:
            labels = canonical["label"] if "label" in canonical else pd.Series([BENIGN] * n)
            label_idx = self.label_indices(labels)
            feats[np.arange(n), COL_LABEL_START + label_idx] = 1.0

            tracker = self.memory_tracker()
            if tracker is not None:
                cols = self.memory_columns
                for i, t in enumerate(ts.to_numpy()):
                    feats[i, cols] = tracker.features()
                    tracker.observe(t, label_idx[i] != 0)

        total_clipped = sum(clipped.values())
        if total_clipped:
            logger.warning(
                "Clipped %d/%d values to [0,1] during encoding (%s). "
                "A large fraction means the fitted stats do not match this data.",
                total_clipped, n * 4,
                ", ".join(f"{k}={v}" for k, v in clipped.items() if v),
            )
        return feats, clipped

    @staticmethod
    def _scale(series, denom):
        """Normalize to [0, 1], returning the value and how many were clipped."""
        scaled = series.to_numpy(dtype=np.float64) / denom
        n_clipped = int(np.count_nonzero(scaled > 1.0))
        return np.clip(scaled, 0.0, 1.0), n_clipped

    def encode_targets(self, feats):
        """Build the training-target row from encoded features.

        Continuous columns (0-4) and the one-hot groups (direction, protocol
        and the label block) stay as they are; the softmax heads for columns
        5-10 need integer class ids rather than normalized values, because
        ``SingleTaskNet.loss`` feeds them straight to ``CrossEntropyLoss``.
        """
        targets = feats.copy()
        targets[:, COL_LOCAL_PORT] = np.rint(feats[:, COL_LOCAL_PORT] * N_PORT_CLASSES)
        targets[:, COL_REMOTE_PORT] = np.rint(feats[:, COL_REMOTE_PORT] * N_PORT_CLASSES)
        targets[:, COL_OCTETS] = np.rint(feats[:, COL_OCTETS] * N_OCTET_CLASSES)
        targets[:, COL_LOCAL_PORT] = np.clip(targets[:, COL_LOCAL_PORT], 0, N_PORT_CLASSES - 1)
        targets[:, COL_REMOTE_PORT] = np.clip(targets[:, COL_REMOTE_PORT], 0, N_PORT_CLASSES - 1)
        targets[:, COL_OCTETS] = np.clip(targets[:, COL_OCTETS], 0, N_OCTET_CLASSES - 1)
        return targets

    # ── decode ────────────────────────────────────────────────────────────────

    def gap_to_seconds(self, normalized):
        """Invert the gap encoding for a single normalized value."""
        return float(np.expm1(min(max(normalized, 0.0), 1.0) * self.log_gap_max))

    def decode_ports(self, classes, rng):
        """Turn predicted port classes back into ports.

        Within a bucket, draw from the port distribution actually observed in
        training rather than uniformly across all 100. Uniform sampling spreads
        a bucket's entire mass over its range, so a dominant service port above
        1024 — say 4848, which is 82% of one of these captures — comes back
        diluted a hundredfold even when the model predicted its bucket perfectly.
        Buckets the model invents that were never seen fall back to uniform.
        """
        classes = np.clip(np.asarray(classes, dtype=np.int64), 0, N_PORT_CLASSES - 1)
        out = class_to_port_uniform(classes, rng)
        for cls in np.unique(classes[classes >= 1024]):
            counts = self.port_vocab.get(int(cls))
            if not counts:
                continue  # unseen bucket: keep the uniform draw
            where = classes == cls
            ports = np.fromiter(counts.keys(), dtype=np.int64)
            weights = np.fromiter(counts.values(), dtype=np.float64)
            out[where] = rng.choice(ports, size=int(where.sum()), p=weights / weights.sum())
        return out

    def decode(self, feats, start_ts=None, seed=None):
        """``(n, self.dim)`` generated features -> canonical flows.

        Expects the same normalized encoding ``encode`` produces. The generator
        guarantees that by routing every sampled column through
        ``STANSynthesizer._fill_variable_i``.
        """
        feats = np.asarray(feats, dtype=np.float64)
        if feats.ndim != 2 or feats.shape[1] != self.dim:
            raise ValueError(
                f"Expected an (n, {self.dim}) array ({BASE_DIM} core features + "
                f"{self.n_labels} label classes), got {feats.shape}."
            )
        rng = np.random.default_rng(seed)
        n = len(feats)

        gaps = np.expm1(np.clip(feats[:, COL_GAP], 0.0, 1.0) * self.log_gap_max)
        ts = (self.ts_start if start_ts is None else start_ts) + np.cumsum(gaps)

        out = pd.DataFrame(index=pd.RangeIndex(n))
        out["ts"] = ts
        out["bytes"] = np.rint(np.expm1(np.clip(feats[:, COL_BYTES], 0.0, 1.0) * self.logb_max)).astype(np.int64)
        out["pkts"] = np.rint(np.expm1(np.clip(feats[:, COL_PKTS], 0.0, 1.0) * self.logp_max)).astype(np.int64)
        out["duration"] = np.expm1(np.clip(feats[:, COL_DURATION], 0.0, 1.0) * self.log_dur_max)

        local_port = self.decode_ports(np.rint(feats[:, COL_LOCAL_PORT] * N_PORT_CLASSES), rng)
        remote_port = self.decode_ports(np.rint(feats[:, COL_REMOTE_PORT] * N_PORT_CLASSES), rng)
        remote_ip = octets_to_ip(feats[:, COL_OCTETS] * N_OCTET_CLASSES)

        outbound = feats[:, 11] >= feats[:, 12]
        out["src_ip"] = np.where(outbound, self.anchor_ip, remote_ip)
        out["dst_ip"] = np.where(outbound, remote_ip, self.anchor_ip)
        out["src_port"] = np.where(outbound, local_port, remote_port)
        out["dst_port"] = np.where(outbound, remote_port, local_port)

        proto_idx = np.argmax(feats[:, COL_PROTO], axis=1)
        out["proto"] = [PROTOS[i] for i in proto_idx]

        # The label is generated, not stamped on afterwards, so a flow's class
        # is a property of the flow the model produced.
        label_idx = np.argmax(feats[:, self.col_label], axis=1)
        out["label"] = [self.labels[i] for i in label_idx]

        return out[CANONICAL_COLUMNS]
