"""Overlay one capture onto another's timeline.

UWF weekly captures are ~100% one class — benign and attack traffic were
recorded in separate exercises (see ``gan/README.md``). To model a host that
does both, the two captures have to be placed on a single timeline.

The shift is snapped to a whole number of days by default. An arbitrary offset
would scramble hour-of-day, which is feature 0 of the encoding and the only
thing carrying diurnal structure; a day-aligned shift moves the traffic without
disturbing when-in-the-day it happened.
"""

import logging

import pandas as pd

logger = logging.getLogger(__name__)

SECONDS_PER_DAY = 86400.0


def align_onto(primary, secondary, snap="day"):
    """Shift ``secondary`` onto ``primary``'s timeline and merge, sorted by ts.

    ``primary`` defines the timeline and is left untouched. Returns the merged
    canonical frame and a dict describing what the shift did.
    """
    if primary.empty or secondary.empty:
        raise ValueError(
            f"Cannot overlay: primary has {len(primary)} rows, secondary has {len(secondary)}."
        )

    raw = float(primary["ts"].median() - secondary["ts"].median())
    if snap == "day":
        shift = round(raw / SECONDS_PER_DAY) * SECONDS_PER_DAY
    elif snap == "none":
        shift = raw
    else:
        raise ValueError(f"Unknown snap mode {snap!r}; expected 'day' or 'none'.")

    shifted = secondary.copy()
    shifted["ts"] = shifted["ts"] + shift

    lo, hi = shifted["ts"].min(), shifted["ts"].max()
    p_lo, p_hi = primary["ts"].min(), primary["ts"].max()
    contained = bool(lo >= p_lo and hi <= p_hi)

    report = {
        "shift_seconds": shift,
        "shift_days": shift / SECONDS_PER_DAY,
        "snap": snap,
        "hour_of_day_preserved": snap == "day",
        "secondary_inside_primary_window": contained,
        "primary_rows": int(len(primary)),
        "secondary_rows": int(len(secondary)),
        "primary_span": [float(p_lo), float(p_hi)],
        "secondary_span_after_shift": [float(lo), float(hi)],
    }

    logger.info(
        "Overlay: shifted %d rows by %+.0f days onto %d rows; inside window=%s",
        len(secondary), report["shift_days"], len(primary), contained,
    )
    if not contained:
        logger.warning(
            "Overlaid traffic falls outside the primary window "
            "(%s..%s vs %s..%s) — it will sit at one end rather than interleave.",
            pd.to_datetime(lo, unit="s"), pd.to_datetime(hi, unit="s"),
            pd.to_datetime(p_lo, unit="s"), pd.to_datetime(p_hi, unit="s"),
        )

    merged = (
        pd.concat([primary, shifted], ignore_index=True)
        .sort_values("ts", kind="stable")
        .reset_index(drop=True)
    )
    return merged, report


def filter_anchor(df, anchor_ip, mode="source"):
    """Keep only the flows a single-host model is defined over.

    STAN's encoding has one local endpoint. ``source`` keeps flows the anchor
    originated (upstream's ``sa == theUserIP``); ``either`` keeps all flows the
    anchor takes part in (upstream's ``(sa == ip) | (da == ip)``).
    """
    if mode == "source":
        keep = df["src_ip"] == anchor_ip
    elif mode == "either":
        keep = (df["src_ip"] == anchor_ip) | (df["dst_ip"] == anchor_ip)
    else:
        raise ValueError(f"Unknown anchor mode {mode!r}; expected 'source' or 'either'.")

    out = df[keep].reset_index(drop=True)
    logger.info(
        "Anchor %s (%s): kept %d of %d flows (%.2f%%), %d distinct destinations",
        anchor_ip, mode, len(out), len(df), 100 * len(out) / max(len(df), 1),
        out["dst_ip"].nunique() if len(out) else 0,
    )
    if out.empty:
        raise ValueError(f"Anchor {anchor_ip!r} ({mode}) matched no flows.")
    if len(out) < 500:
        logger.warning("Only %d flows for this anchor — likely too few to train on.", len(out))
    return out
