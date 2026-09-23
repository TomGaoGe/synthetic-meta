"""Compare real and generated traffic visually.

Every panel answers "does the synthetic distribution match the real one?", so
the two series are the only categorical dimension: real and generated, assigned
fixed colour slots that never swap between charts.

Continuous columns are drawn as ECDFs on a log x-axis rather than histograms.
Flow features span six orders of magnitude — sub-millisecond gaps to multi-hour
idle periods — and a histogram of that either bins the bulk into one bar or the
tail into empty space. An ECDF shows the whole range at once and makes the
difference between two distributions a readable vertical gap.

Timing uses elapsed hours from the first flow, not wall-clock: real and
generated cover different absolute spans, and plotting them against one date
axis would imply an alignment that does not exist.
"""

import logging

import numpy as np
import pandas as pd

logger = logging.getLogger(__name__)

# Categorical slots 1 and 2 of the reference palette, in fixed order. Validated
# for lightness band, chroma, protan/deutan separation, normal-vision floor and
# contrast against both surfaces — do not substitute by eye.
REAL, GEN = "#2a78d6", "#eb6834"
SURFACE = "#fcfcfb"
INK, INK_2, GRID = "#0b0b0b", "#52514e", "#d9d8d4"

LABELS = {"real": "Real", "gen": "Generated"}
FLOOR = 1e-4  # log axes cannot show zero; clip below this and say so in the axis label
BENIGN = "none"  # canonical label for a flow inside no attack window
CLASSES = ["malicious", "benign"]


def _style(ax, title, xlabel, ylabel):
    ax.set_title(title, fontsize=10, color=INK, loc="left", pad=8)
    ax.set_xlabel(xlabel, fontsize=8, color=INK_2)
    ax.set_ylabel(ylabel, fontsize=8, color=INK_2)
    ax.tick_params(labelsize=7, colors=INK_2, length=3)
    ax.grid(True, color=GRID, linewidth=0.6, alpha=0.7)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)


def _ecdf(ax, real, gen, title, xlabel):
    """Two empirical CDFs on a shared log x-axis."""
    for values, color, key in ((real, REAL, "real"), (gen, GEN, "gen")):
        v = np.sort(np.clip(np.asarray(values, dtype=float), FLOOR, None))
        if not len(v):
            continue
        ax.step(v, np.arange(1, len(v) + 1) / len(v), where="post",
                color=color, linewidth=2, label=LABELS[key])
    ax.set_xscale("log")
    ax.set_ylim(0, 1.02)
    _style(ax, title, xlabel, "cumulative share")


def _paired_bars(ax, real_share, gen_share, keys, title, xlabel, counts=None):
    """Horizontal paired bars: the same category, measured twice.

    ``counts`` is an optional ``(real, gen)`` pair of dicts. Shares make the two
    series comparable when they have different row counts, but "how many" is a
    question a share cannot answer, so the raw count is written at the bar end.
    """
    y = np.arange(len(keys))
    h = 0.38
    # 2px-equivalent gap between the two fills of a pair.
    bars = (
        ax.barh(y + h / 2 + 0.01, [real_share.get(k, 0) for k in keys], height=h,
                color=REAL, label=LABELS["real"]),
        ax.barh(y - h / 2 - 0.01, [gen_share.get(k, 0) for k in keys], height=h,
                color=GEN, label=LABELS["gen"]),
    )
    if counts is not None:
        for container, source in zip(bars, counts):
            ax.bar_label(container, labels=[f"{source.get(k, 0):,}" for k in keys],
                         padding=3, fontsize=7, color=INK_2)
        ax.set_xlim(0, 1.2)  # headroom so the widest label is not clipped
    ax.set_yticks(y)
    ax.set_yticklabels([str(k) for k in keys], fontsize=7)
    ax.invert_yaxis()
    _style(ax, title, xlabel, "")


def _share(series, keys):
    counts = series.value_counts(normalize=True)
    return {k: float(counts.get(k, 0.0)) for k in keys}


def _split_classes(frame):
    """Split a canonical frame into (malicious, benign).

    The canonical ``label`` carries the MITRE tactic a flow was attributed to,
    or ``BENIGN`` for one that fell inside no attack window — so the binary
    split is simply "is the label something other than that".
    """
    tactic = frame["label"].fillna(BENIGN).astype(str).str.strip().str.lower()
    malicious = tactic.ne(BENIGN) & tactic.ne("")
    return frame[malicious], frame[~malicious]


def _class_counts(frame):
    malicious, benign = _split_classes(frame)
    return {"malicious": len(malicious), "benign": len(benign)}


def _hour_profile(ax, pairs, title, guide=True):
    """Share of each series' flows falling in each hour bucket.

    Folding time onto 24 hours answers a different question from elapsed time,
    and for this data the two disagree: the attack ran continuously for a day,
    so mod-24 it is perfectly flat, while the benign script fires every four
    hours and is the spiky one. Both readings are needed.
    """
    for df, color, key in pairs:
        if df.empty:
            continue
        share = (pd.to_datetime(df["ts"], unit="s").dt.hour
                 .value_counts(normalize=True).reindex(range(24), fill_value=0).sort_index())
        ax.plot(share.index, share.to_numpy(), color=color, linewidth=2,
                marker="o", markersize=3, label=LABELS[key])
    if guide:
        # A flat profile is the thing to hit here, so draw where flat *is*.
        # The key sits in axes space, clear of the line it describes — at data
        # coordinates it lands on 1/24, which is exactly where a well-matched
        # series runs.
        ax.axhline(1 / 24, color=INK_2, linewidth=0.8, linestyle=(0, (4, 3)), zorder=0)
        ax.text(0.995, 1.015, "- - -  uniform (1/24)", transform=ax.transAxes,
                fontsize=6.5, color=INK_2, ha="right", va="bottom")
    ax.set_xticks(range(0, 24, 3))
    ax.set_ylim(bottom=0)
    _style(ax, title, "hour of day", "share of this series")


def _cumulative_share(ax, pairs, title):
    """Cumulative share of a class against elapsed time from a *shared* origin.

    The origin is the capture's first flow, not the first flow of this class.
    Re-zeroing per class would hide the thing worth seeing — that the attack
    occupies one day inside the benign capture's three.
    """
    for df, origin, color, key in pairs:
        if df.empty:
            continue
        hours = (df["ts"].to_numpy() - origin) / 3600.0
        ax.plot(hours, np.arange(1, len(df) + 1) / len(df),
                color=color, linewidth=2, label=LABELS[key])
    ax.set_ylim(0, 1.02)
    _style(ax, title, "hours from the capture's first flow", "share of this class")


def _legend(fig, ncol=2):
    handles = [
        plt.Line2D([], [], color=REAL, linewidth=2.5, label=LABELS["real"]),
        plt.Line2D([], [], color=GEN, linewidth=2.5, label=LABELS["gen"]),
    ]
    fig.legend(handles=handles, loc="upper right", ncol=ncol, frameon=False,
               fontsize=9, labelcolor=INK, bbox_to_anchor=(0.99, 0.995))


def _figure(nrows, ncols, figsize, suptitle):
    fig, axes = plt.subplots(nrows, ncols, figsize=figsize)
    fig.patch.set_facecolor(SURFACE)
    for ax in np.atleast_1d(axes).ravel():
        ax.set_facecolor(SURFACE)
    fig.suptitle(suptitle, fontsize=12, color=INK, x=0.01, ha="left", y=0.99)
    return fig, axes


def plot_distributions(real, gen, out_path):
    """Volume and timing: the four continuous columns the model produces."""
    fig, axes = _figure(2, 2, (11, 7), "Flow feature distributions — real vs generated")
    _ecdf(axes[0, 0], real["bytes"], gen["bytes"], "Bytes per flow", "bytes (log)")
    _ecdf(axes[0, 1], real["pkts"], gen["pkts"], "Packets per flow", "packets (log)")
    _ecdf(axes[1, 0], real["duration"], gen["duration"],
          "Connection duration", f"seconds (log, clipped at {FLOOR})")
    _ecdf(axes[1, 1], real["ts"].diff().dropna(), gen["ts"].diff().dropna(),
          "Inter-arrival gap", f"seconds (log, clipped at {FLOOR})")
    _legend(fig)
    fig.tight_layout(rect=(0, 0, 1, 0.95))
    fig.savefig(out_path, dpi=150, facecolor=SURFACE)
    plt.close(fig)
    return out_path


def plot_categoricals(real, gen, out_path, top=8):
    """Who is being talked to, on what port, over what protocol — and how much
    of the traffic is attack traffic."""
    fig, axes = _figure(2, 2, (12, 8.5), "Categorical distributions — real vs generated")
    ports = list(real["dst_port"].value_counts().head(top).index)
    _paired_bars(axes[0, 0], _share(real["dst_port"], ports), _share(gen["dst_port"], ports),
                 ports, f"Top {len(ports)} destination ports", "share of flows")
    ips = list(real["dst_ip"].value_counts().head(top).index)
    _paired_bars(axes[0, 1], _share(real["dst_ip"], ips), _share(gen["dst_ip"], ips),
                 ips, f"Top {len(ips)} destination IPs", "share of flows")
    protos = ["tcp", "udp", "other"]
    _paired_bars(axes[1, 0], _share(real["proto"], protos), _share(gen["proto"], protos),
                 protos, "Protocol mix", "share of flows")

    real_n, gen_n = _class_counts(real), _class_counts(gen)
    ax = axes[1, 1]
    _paired_bars(ax,
                 {k: real_n[k] / max(len(real), 1) for k in CLASSES},
                 {k: gen_n[k] / max(len(gen), 1) for k in CLASSES},
                 CLASSES, "Benign vs malicious", "share of flows (count at bar end)",
                 counts=(real_n, gen_n))
    # Say what the panel is measuring. The label is a generated column drawn
    # before port, protocol and volume, so unlike every other panel here a gap
    # is a genuine modelling result rather than a resampling artifact.
    ax.text(0, -0.2, "The label is a modelled column, generated before port,\n"
                     "protocol and volume — a gap here is model error.",
            transform=ax.transAxes, fontsize=7, color=INK_2, va="top")

    _legend(fig)
    fig.tight_layout(rect=(0, 0, 1, 0.95))
    fig.savefig(out_path, dpi=150, facecolor=SURFACE)
    plt.close(fig)
    return out_path


def plot_timeline(real, gen, out_path):
    """Pacing and diurnal shape.

    Cumulative flows against elapsed hours puts both series in the same units on
    one axis, so the generated timeline being too long shows up as a shallower
    curve rather than needing a second y-scale.
    """
    fig, axes = _figure(1, 2, (12, 4.6), "Timing — real vs generated")

    # Cumulative *share*, not raw count: the number of generated flows is a
    # command-line argument, so plotting absolute counts makes the two curves
    # differ partly because of a flag. On share, a generated timeline that runs
    # too long still reads correctly — as a shallower curve reaching 1.0 later.
    _cumulative_share(
        axes[0],
        ((real, float(real["ts"].iloc[0]), REAL, "real"),
         (gen, float(gen["ts"].iloc[0]), GEN, "gen")),
        f"Cumulative share vs elapsed time ({len(real):,} real / {len(gen):,} generated)",
    )

    _hour_profile(axes[1], ((real, REAL, "real"), (gen, GEN, "gen")),
                  "Hour-of-day profile — all traffic")

    _legend(fig)
    fig.tight_layout(rect=(0, 0, 1, 0.92))
    fig.savefig(out_path, dpi=150, facecolor=SURFACE)
    plt.close(fig)
    return out_path


def plot_timeline_by_class(real, gen, out_path):
    """The same two clocks, split into attack and benign traffic.

    Rows are the class, columns are the clock. They disagree, and that is the
    point: on elapsed time the attack is a burst inside a longer benign
    capture, while folded onto 24 hours it is the *flat* series and the benign
    script — firing every four hours — is the spiky one. Reading only one
    column gives the opposite impression of which class is bursty.

    Color still means real vs generated and nothing else, so class is carried
    by position rather than by a second hue.
    """
    real_mal, real_ben = _split_classes(real)
    gen_mal, gen_ben = _split_classes(gen)
    r0 = float(real["ts"].iloc[0]) if len(real) else 0.0
    g0 = float(gen["ts"].iloc[0]) if len(gen) else 0.0

    fig, axes = _figure(2, 2, (12, 8.5), "Timing by class — real vs generated")
    for row, (name, r, g) in enumerate((("Malicious", real_mal, gen_mal),
                                        ("Benign", real_ben, gen_ben))):
        _cumulative_share(
            axes[row, 0],
            ((r, r0, REAL, "real"), (g, g0, GEN, "gen")),
            f"{name} — cumulative share vs elapsed time "
            f"({len(r):,} real / {len(g):,} generated)",
        )
        _hour_profile(axes[row, 1], ((r, REAL, "real"), (g, GEN, "gen")),
                      f"{name} — hour-of-day profile")

    _legend(fig)
    fig.tight_layout(rect=(0, 0, 1, 0.95))
    fig.savefig(out_path, dpi=150, facecolor=SURFACE)
    plt.close(fig)
    return out_path


def run(config, run_dir, generated, out_dir, top=8):
    global plt
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt  # noqa: F811
    except ImportError as exc:
        raise SystemExit("matplotlib is required: pip install -r requirements.txt") from exc

    import json

    from stanlab.datasets import get_adapter
    from stanlab.paths import SELECTION_JSON, resolve
    from stanlab.preprocess import load_canonical

    run_dir, out_dir = resolve(run_dir), resolve(out_dir)
    generated = resolve(generated)
    out_dir.mkdir(parents=True, exist_ok=True)

    meta = json.loads((run_dir / SELECTION_JSON).read_text())
    logger.info("Rebuilding the real flows this run was trained on")
    real = load_canonical(config, meta)

    adapter = get_adapter(meta["dataset"])
    gen = adapter.to_canonical_frame(pd.read_parquet(generated))
    logger.info("Comparing %d real flows against %d generated", len(real), len(gen))
    logger.info("  class split: real %s / generated %s", _class_counts(real), _class_counts(gen))

    written = [
        plot_distributions(real, gen, out_dir / "distributions.png"),
        plot_categoricals(real, gen, out_dir / "categoricals.png", top=top),
        plot_timeline(real, gen, out_dir / "timeline.png"),
        plot_timeline_by_class(real, gen, out_dir / "timeline_by_class.png"),
    ]
    for path in written:
        logger.info("  wrote %s", path)
    return written
