"""Build per-host traces by overlaying an attack week onto the host's benign weeks.

UWF never records a host doing benign and attack traffic in the same week, so (as in the
STAN pipeline) the attack flows are shifted by a whole number of days so their midpoint
lands on the benign window's midpoint. Hour of day is preserved; the interleaving is
constructed, so cross-boundary timing features are partly artificial.
"""
import pandas as pd

DAY = 86400.0


def overlay_shift(benign_ts: pd.Series, attack_ts: pd.Series) -> float:
    """Whole-day shift that centres the attack span on the benign span."""
    b_mid = (benign_ts.min() + benign_ts.max()) / 2
    a_mid = (attack_ts.min() + attack_ts.max()) / 2
    return round((b_mid - a_mid) / DAY) * DAY


def build_trace(flows: pd.DataFrame, host: str, attack_week: str | None,
                shift: float | None = None) -> pd.DataFrame:
    """One host's outbound flows: its benign weeks, plus `attack_week` shifted in (if given).

    `shift` (seconds) overrides the centring rule, e.g. to replay a STAN manifest.
    """
    own = flows[flows["src_ip"] == host]
    benign = own[own["kind"] == "benign"]
    parts = [benign]
    if attack_week is not None:
        attack = own[(own["kind"] == "attack") & (own["week"] == attack_week)].copy()
        if len(benign) and len(attack):
            attack["ts"] = attack["ts"] + (shift if shift is not None else overlay_shift(benign["ts"], attack["ts"]))
        parts.append(attack)
    return pd.concat(parts).sort_values("ts", kind="stable").reset_index(drop=True)
