"""Lab-like UWF traces: a few attack episodes injected into a busy workstation's normal traffic.

In the plain overlay traces (pipeline/traces.py) an attack host's own benign traffic is ~2 flows
an hour and its whole attack week is dropped in, so attacks are ~2/3 of the flows and trivially
visible as "idle host got busy". A lab host will be in normal use when it is attacked, so here:

  1. Normal traffic: a donor workstation's benign weeks (~100 flows/hour) re-addressed as if the
     attack host sent them, plus the attack host's own benign flows. Donors come from the same
     split's benign-only hosts, so train and test still share no host.
  2. Attacks: whole episodes (bursts split by EPISODE_GAP_S) sampled from one attack week, each
     keeping its internal timing but started at a random time in the normal traffic, until attacks
     reach ~ATTACK_FRACTION of the trace. Episodes are sampled by episode, not by flow, so short
     Reconnaissance bursts are not drowned out by long Credential Access ones.

Still constructed: the donor is another machine's behaviour, and episode start times ignore hour
of day. The donor's flows also appear in its own benign-only trace and in other lab-like traces.
"""
import numpy as np
import pandas as pd

from pipeline.features import attack_episodes

DONOR_MIN_FLOWS, DONOR_MAX_FLOWS = 5_000, 30_000  # workstation-like: ~40-200 flows/hour, not servers
ATTACK_FRACTION = 0.05


def donor_pool(flows: pd.DataFrame, hosts: list[str]) -> list[str]:
    counts = flows[(flows["kind"] == "benign") & flows["src_ip"].isin(hosts)].groupby("src_ip").size()
    return sorted(counts[(counts >= DONOR_MIN_FLOWS) & (counts <= DONOR_MAX_FLOWS)].index)


def lablike_trace(flows: pd.DataFrame, host: str, week: str, donor: str,
                  rng: np.random.Generator, attack_fraction: float = ATTACK_FRACTION) -> pd.DataFrame:
    benign_flows = flows[flows["kind"] == "benign"]
    donor_flows = benign_flows[benign_flows["src_ip"] == donor].assign(src_ip=host)
    benign = pd.concat([benign_flows[benign_flows["src_ip"] == host], donor_flows])
    t0, t1 = benign["ts"].min(), benign["ts"].max()

    attack = flows[(flows["kind"] == "attack") & (flows["week"] == week) & (flows["src_ip"] == host)]
    attack = attack.sort_values("ts", kind="stable")
    episode = attack_episodes(attack["ts"].to_numpy(), np.ones(len(attack), dtype=bool))
    sizes = np.bincount(episode)
    budget = attack_fraction / (1 - attack_fraction) * len(benign)

    parts, used = [benign], 0
    for e in rng.permutation(len(sizes)):
        if used and used + sizes[e] > budget:
            continue  # the first episode always goes in; later ones only if they fit
        seg = attack[episode == e].copy()
        span = seg["ts"].max() - seg["ts"].min()
        seg["ts"] = seg["ts"] - seg["ts"].min() + rng.uniform(t0, max(t0, t1 - span))
        parts.append(seg)
        used += sizes[e]
        if used >= budget:
            break
    return pd.concat(parts).sort_values("ts", kind="stable").reset_index(drop=True)
