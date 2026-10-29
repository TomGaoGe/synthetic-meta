"""Bridge between STAN's per-anchor traces and NetShare.

    ../stan/build/traces/<anchor>.parquet
        --[python bridge.py export]--> build/inputs/<anchor>/{raw.csv, config.json}
        --[driver.py, NetShare's own env]--> build/inputs/<anchor>/work/post_processed_data/syn_df*.csv
        --[python bridge.py import]--> build/twins/<anchor>.parquet + manifest.json

NetShare (SIGCOMM '22, github.com/netsharecmu/NetShare) is a DoppelGANger
time-series GAN: it groups rows by the ``metadata`` columns and learns each
group as one series, so only rows inside a group depend on each other. The
grouping is therefore the modelling decision, and the one made here is:

* **Key = (src_ip, dst_ip, window).** NetShare's default five-tuple fails on
  Zeek conn logs: every connection has a fresh source port, so 93-97% of
  five-tuple "series" are one flow long and the GAN degenerates into a
  row-by-row generator. Keying on the address pair makes each series one
  conversation — ports, protocol and the label move into the series, so the
  model can learn e.g. SMB recon followed by a 4848 brute force.
* **Series are cut into windows of ``window`` flows** (default 20). Keyed on the
  pair alone a host has ~23 series, far too few samples for a GAN; windowing is
  what STAN's own sliding window does for it. The window index joins the key
  on export and is dropped on import; windows are generated independently.
* **The label is part of the key** (default), so every series is one class and
  DoppelGANger generates the label once, as metadata, and conditions every flow
  in the series on it. The first run kept the label as a per-flow series
  column; the GAN then matched each column's marginals without tying label to
  port (half of a host's 4848 brute-force came out labelled benign). Only 4.8%
  of real 20-flow windows mix classes. ``label_in_key=False`` restores the old
  layout for reproducing that run.
* **The anchor is not generated.** Traces are built with ``anchor_mode=source``,
  so every flow's source is the anchor host; asking the GAN to learn a constant
  32-bit address only lets it get it wrong. Export drops ``srcip`` and import
  writes the anchor back.

Output is STAN's canonical flow frame, like ``stan/build/traces_synth``, so the
same comparisons apply. Flow count is *not* matched: NetShare generates as many
series as it trained on, each with a generated length, and drops generated
series whose key repeats an earlier one. The manifest records the count.

This script needs only pandas, numpy and pyarrow, and imports neither NetShare
nor ``stanlab``: the few things it shares with STAN (the canonical columns, the
benign label, the trace manifest, the port-only baseline) are restated below.
``driver.py`` is the half that runs in NetShare's environment.
"""

import argparse
import ipaddress
import json
import logging
import math
from pathlib import Path

import numpy as np
import pandas as pd

logger = logging.getLogger(__name__)

ROOT = Path(__file__).resolve().parent
TRACES_DIR = ROOT.parent / "stan" / "build" / "traces"   # STAN's `make traces` output
INPUTS_DIR = ROOT / "build" / "inputs"
TWINS_DIR = ROOT / "build" / "twins"

# Shared with STAN (stan/stanlab/encoding.py, stan/stanlab/traces.py). Restated
# rather than imported so this folder stands alone; they are a file format.
CANONICAL_COLUMNS = ["ts", "src_ip", "dst_ip", "src_port", "dst_port", "proto",
                     "duration", "bytes", "pkts", "label"]
BENIGN = "none"
MANIFEST = "manifest.json"


def port_only_accuracy(trace):
    """Accuracy of a majority-class-per-``dst_port`` lookup on the whole trace.

    The same generous baseline STAN's manifests record: what a trivial rule
    already scores, so a generated trace that breaks the port-label link shows.
    """
    y = trace["label"].ne(BENIGN)
    if y.nunique() < 2:
        return None
    rule = y.groupby(trace["dst_port"]).agg(lambda s: bool(s.mean() >= 0.5))
    return round(float((trace["dst_port"].map(rule) == y).mean()), 4)


def resolve(path):
    path = Path(path)
    return path if path.is_absolute() else (Path.cwd() / path)

RAW_CSV = "raw.csv"
CONFIG_JSON = "config.json"
WORK_DIR = "work"

#: Destination ports with at most this many distinct values are one-hot
#: (categorical) rather than word2vec. Every trace here uses 6-10; word2vec
#: snaps a generated 10-d vector to the nearest known port, which in the
#: first runs left port unrelated to the series' label and destination.
MAX_CATEGORICAL_PORTS = 64

#: NetShare's DoppelGANger trains one model per value here and keeps the best;
#: ``window`` must be a multiple of every one of them.
SAMPLE_LEN = (1, 5, 10)
BATCH_SIZE = 100


def batch_size_for(n_series):
    """NetShare's batch of 100, shrunk to fit small traces.

    DoppelGANger's loader drops the last partial batch, so a trace with fewer
    series than the batch size trains on *nothing* — every small trace here has
    63-99 series.
    """
    return min(BATCH_SIZE, n_series)


def epochs_for(n_series, steps):
    """Epochs giving about ``steps`` gradient steps.

    A DoppelGANger epoch is one pass over the series in whole batches, so the
    step count per epoch is 1 for a 63-series trace and 43 for a 4,375-series
    one. A flat epoch count would train the small traces ~40x less.
    """
    per_epoch = max(1, n_series // batch_size_for(n_series))
    return max(1, math.ceil(steps / per_epoch))


def _ip_to_int(series):
    return series.map(lambda s: int(ipaddress.IPv4Address(str(s)))).astype("int64")


def _int_to_ip(series):
    ints = pd.to_numeric(series, errors="coerce").fillna(0).round().astype("int64").clip(0, 2**32 - 1)
    return ints.map(lambda i: str(ipaddress.IPv4Address(int(i))))


def to_netshare_frame(trace, window, anchor, label_in_key=True):
    """Canonical trace -> NetShare's netflow CSV layout, with window ids.

    Every flow must originate at ``anchor``; the source column is dropped.
    Windows are cut per destination, and per label too when ``label_in_key``.
    """
    df = trace.sort_values("ts", kind="stable").reset_index(drop=True)
    others = df["src_ip"].astype(str) != anchor
    if others.any():
        raise ValueError(f"{int(others.sum())} flows do not originate at the anchor {anchor}; "
                         f"NetShare export expects traces built with anchor_mode=source.")
    by = ["dst_ip", "label"] if label_in_key else ["dst_ip"]
    win = df.groupby(by, sort=False).cumcount() // window
    return pd.DataFrame({
        "dstip": _ip_to_int(df["dst_ip"]),
        "win": win.astype("int64"),
        "srcport": df["src_port"].astype("int64"),
        "dstport": df["dst_port"].astype("int64"),
        "proto": df["proto"].astype(str).str.upper(),
        # Microseconds, the unit NetShare's own netflow example uses; the
        # interarrival encoding min-max normalizes it either way.
        "ts": np.rint(df["ts"].to_numpy() * 1e6).astype("int64"),
        "td": df["duration"].astype(float),
        "pkt": df["pkts"].astype(float),
        "byt": df["bytes"].astype(float),
        "label": df["label"].astype(str),
    })


def from_netshare_frame(syn, anchor):
    """NetShare's synthetic CSV -> canonical flows from ``anchor``, sorted by ts."""
    out = pd.DataFrame({
        "ts": pd.to_numeric(syn["ts"], errors="coerce") / 1e6,
        "src_ip": anchor,
        "dst_ip": _int_to_ip(syn["dstip"]),
        "src_port": pd.to_numeric(syn["srcport"], errors="coerce").fillna(0).round().clip(0, 65535).astype("int64"),
        "dst_port": pd.to_numeric(syn["dstport"], errors="coerce").fillna(0).round().clip(0, 65535).astype("int64"),
        "proto": syn["proto"].astype(str).str.lower().where(
            syn["proto"].astype(str).str.lower().isin(["tcp", "udp"]), "other"),
        "duration": pd.to_numeric(syn["td"], errors="coerce").fillna(0.0).clip(lower=0.0),
        "bytes": pd.to_numeric(syn["byt"], errors="coerce").fillna(1).round().clip(lower=1).astype("int64"),
        "pkts": pd.to_numeric(syn["pkt"], errors="coerce").fillna(1).round().clip(lower=1).astype("int64"),
        "label": syn["label"].astype(str),
    })
    return (out.dropna(subset=["ts"]).sort_values("ts", kind="stable")
            .reset_index(drop=True)[CANONICAL_COLUMNS])


def series_key(label_in_key=True):
    """The columns NetShare groups series by (its ``metadata``)."""
    return ["dstip", "label", "win"] if label_in_key else ["dstip", "win"]


def build_config(raw_csv, frame, window, epochs, batch_size=BATCH_SIZE, label_in_key=True):
    """NetShare config for one trace; everything not set here is its default."""
    win_bits = max(1, math.ceil(math.log2(int(frame["win"].max()) + 1)))
    label = {"column": "label", "type": "string", "encoding": "categorical"}
    metadata = [
        {"column": "dstip", "type": "integer", "encoding": "bit",
         "n_bits": 32, "categorical_mapping": False},
        {"column": "win", "type": "integer", "encoding": "bit",
         "n_bits": win_bits, "categorical_mapping": False},
    ]
    timeseries = [
        {"column": "srcport", "type": "integer", "encoding": "word2vec_port"},
        ({"column": "dstport", "type": "integer", "encoding": "categorical"}
         if frame["dstport"].nunique() <= MAX_CATEGORICAL_PORTS else
         {"column": "dstport", "type": "integer", "encoding": "word2vec_port"}),
        {"column": "proto", "type": "string", "encoding": "categorical"},
        {"column": "td", "type": "float", "normalization": "ZERO_ONE", "log1p_norm": True},
        {"column": "pkt", "type": "float", "normalization": "ZERO_ONE", "log1p_norm": True},
        {"column": "byt", "type": "float", "normalization": "ZERO_ONE", "log1p_norm": True},
    ]
    if label_in_key:
        metadata.insert(1, label)    # generated once per series; flows conditioned on it
    else:
        timeseries.append(label)     # the first run's layout: a per-flow column
    return {
        "global_config": {
            "original_data_file": str(raw_csv),
            "overwrite": True,
            "dataset_type": "netflow",
            # One chunk: traces are small, and chunking by time would cut
            # conversations at arbitrary points on top of our own windows.
            "n_chunks": 1,
            "dp": False,
        },
        "default": "single_event_per_row.json",
        "pre_post_processor": {
            "class": "NetsharePrePostProcessor",
            "config": {
                "max_flow_len": window,
                "timestamp": {"column": "ts", "generation": True,
                              "encoding": "interarrival", "normalization": "ZERO_ONE"},
                "word2vec": {"vec_size": 10, "model_name": "word2vec_vecSize",
                             "annoy_n_trees": 100, "pretrain_model_path": None},
                "metadata": metadata,
                "timeseries": timeseries,
            },
        },
        "model": {
            "class": "DoppelGANgerTorchModel",
            "config": {"batch_size": batch_size, "sample_len": list(SAMPLE_LEN),
                       "sample_len_expand": True, "epochs": epochs,
                       "extra_checkpoint_freq": max(1, epochs // 4),
                       "epoch_checkpoint_freq": max(1, epochs // 4)},
        },
    }


def export(traces_dir, out_dir, window=20, steps=10_000, anchors=None, label_in_key=True):
    """Write one NetShare input folder per trace, each trained for ~``steps`` steps."""
    if any(window % n for n in SAMPLE_LEN):
        raise SystemExit(f"--window must be a multiple of {SAMPLE_LEN}; got {window}.")
    traces_dir, out_dir = resolve(traces_dir), resolve(out_dir)
    real = json.loads((traces_dir / MANIFEST).read_text())
    entries = [e for e in real["traces"] if not anchors or e["anchor_ip"] in anchors]
    if not entries:
        raise SystemExit(f"No matching traces in {traces_dir / MANIFEST}.")

    written = []
    for entry in entries:
        anchor = entry["anchor_ip"]
        frame = to_netshare_frame(pd.read_parquet(traces_dir / entry["file"]), window, anchor,
                                  label_in_key=label_in_key)
        folder = out_dir / anchor
        folder.mkdir(parents=True, exist_ok=True)
        frame.to_csv(folder / RAW_CSV, index=False)
        n_series = int(frame.groupby(series_key(label_in_key)).ngroups)
        epochs = epochs_for(n_series, steps)
        config = build_config((folder / RAW_CSV).resolve(), frame, window, epochs,
                              batch_size=batch_size_for(n_series), label_in_key=label_in_key)
        (folder / CONFIG_JSON).write_text(json.dumps(config, indent=2))
        logger.info("%-14s %6d flows -> %5d series of <= %d (%d destinations), %d epochs -> %s",
                    anchor, len(frame), n_series, window, frame["dstip"].nunique(), epochs, folder)
        written.append({"anchor_ip": anchor, "folder": str(folder), "flows": int(len(frame)),
                        "series": n_series, "window": window, "epochs": epochs})
    (out_dir / "export.json").write_text(json.dumps(
        {"source_manifest": str(traces_dir / MANIFEST), "window": window,
         "steps": steps, "label_in_key": label_in_key, "traces": written}, indent=2))
    return written


def _latest_syn_csv(work):
    found = sorted((work / "post_processed_data").glob("syn_df,*.csv"),
                   key=lambda p: int(p.stem.rsplit("id-", 1)[-1]))
    return found[-1] if found else None


def _switches(trace):
    y = trace["label"].ne(BENIGN).astype(int)
    return int((y.diff().abs() == 1).sum())


def import_(traces_dir, inputs_dir, out_dir, anchors=None):
    """Read each finished NetShare run back as a canonical twin."""
    traces_dir, inputs_dir, out_dir = map(resolve, (traces_dir, inputs_dir, out_dir))
    real = {e["anchor_ip"]: e for e in json.loads((traces_dir / MANIFEST).read_text())["traces"]}
    exported = json.loads((inputs_dir / "export.json").read_text())
    out_dir.mkdir(parents=True, exist_ok=True)

    done, missing = [], []
    for item in exported["traces"]:
        anchor = item["anchor_ip"]
        if anchors and anchor not in anchors:
            continue
        # By anchor under inputs_dir, not the recorded path: the folders may
        # have been trained elsewhere and copied back.
        folder = inputs_dir / anchor
        csv = _latest_syn_csv(folder / WORK_DIR)
        if csv is None:
            missing.append(anchor)
            logger.warning("%s: no NetShare output under %s yet", anchor, folder)
            continue
        synth = from_netshare_frame(pd.read_csv(csv), anchor)
        path = out_dir / f"{anchor}.parquet"
        synth.to_parquet(path, index=False)
        n_ben = int(synth["label"].eq(BENIGN).sum())
        entry = real[anchor]
        done.append({
            "anchor_ip": anchor, "file": path.name, "source": str(csv),
            "flows": int(len(synth)), "benign_flows": n_ben, "attack_flows": int(len(synth) - n_ben),
            "benign_pct": round(100 * n_ben / max(len(synth), 1), 1),
            "tactics": synth.loc[synth["label"].ne(BENIGN), "label"].value_counts().to_dict(),
            "switches": _switches(synth),
            "span_hours": round(float(synth["ts"].max() - synth["ts"].min()) / 3600, 2) if len(synth) else 0.0,
            "port_only_accuracy": port_only_accuracy(synth),
            "window": exported["window"], "steps": exported.get("steps"),
            "label_in_key": exported.get("label_in_key", False),
            "epochs": item["epochs"],
            "real": {k: entry[k] for k in ("attack_week", "flows", "benign_pct",
                                           "span_hours", "port_only_accuracy")},
        })
        logger.info("%-14s %6d flows (real %d), %.1f%% benign (real %.1f%%)",
                    anchor, len(synth), entry["flows"], done[-1]["benign_pct"], entry["benign_pct"])

    (out_dir / MANIFEST).write_text(json.dumps({
        "source_manifest": str(traces_dir / MANIFEST),
        "generator": "NetShare (DoppelGANger), key=(dst_ip, {}window); src_ip is the anchor".format(
            "label, " if exported.get("label_in_key") else ""),
        "caveat": "Flow count is not matched to the real trace; see 'flows' vs 'real.flows'. "
                  "Series (windows) are generated independently of each other.",
        "traces": done, "missing": missing,
    }, indent=2, default=str))
    return done


def main(argv=None):
    parser = argparse.ArgumentParser(description="STAN traces <-> NetShare.")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("export", help="Traces -> build/inputs/<anchor>/{raw.csv, config.json}")
    p.add_argument("--traces", default=TRACES_DIR, help="STAN traces directory (default: %(default)s)")
    p.add_argument("--out", default=INPUTS_DIR, help="Output directory (default: %(default)s)")
    p.add_argument("--anchor", dest="anchors", action="append", help="Restrict to this anchor IP")
    p.add_argument("--window", type=int, default=20,
                   help="Flows per NetShare series; a multiple of 10 (default: 20)")
    p.add_argument("--steps", type=int, default=10_000,
                   help="Gradient steps per trace; epochs = steps / batches (default: 10000)")
    p.add_argument("--label-in-series", action="store_true",
                   help="Old layout: label as a per-flow series column instead of part of the key")

    p = sub.add_parser("import", help="NetShare output -> build/twins/<anchor>.parquet")
    p.add_argument("--traces", default=TRACES_DIR, help="STAN traces directory (default: %(default)s)")
    p.add_argument("--inputs", default=INPUTS_DIR, help="Exported inputs + work (default: %(default)s)")
    p.add_argument("--out", default=TWINS_DIR, help="Output directory (default: %(default)s)")
    p.add_argument("--anchor", dest="anchors", action="append", help="Restrict to this anchor IP")

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(message)s")
    if args.command == "export":
        export(args.traces, args.out, window=args.window, steps=args.steps, anchors=args.anchors,
               label_in_key=not args.label_in_series)
    else:
        import_(args.traces, args.inputs, args.out, anchors=args.anchors)


if __name__ == "__main__":
    main()
