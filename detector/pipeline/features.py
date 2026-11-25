"""Per-flow model features, computed causally within each trace (only the current flow and
the WINDOW - 1 flows before it are used), plus binary targets and attack-episode ids.

Raw IPs and absolute timestamps are deliberately not features: IPs let a model memorise
the UWF hosts, and the attack timestamps were shifted when the traces were built.
"""
import ipaddress

import numpy as np
import pandas as pd

WINDOW = 32
EPISODE_GAP_S = 1800.0  # attack flows further apart than this start a new episode
SERVICE_PORTS = [21, 22, 23, 25, 53, 80, 88, 123, 135, 137, 139, 389, 443, 445, 3389, 5985]

FEATURE_GROUPS = {
    # what the flow itself looks like
    "flow": ["log_duration", "log_bytes", "log_pkts", "log_bytes_per_pkt",
             "proto_tcp", "proto_udp", "proto_other"],
    # port identity -- network-specific, so excluded from the model inputs
    "port": ["dport_wellknown", "dport_registered", "dport_dynamic",
             *[f"dport_{p}" for p in SERVICE_PORTS],
             "sport_wellknown", "sport_registered", "sport_dynamic"],
    # the host's recent behaviour over the last WINDOW flows
    "context": ["host_is_src", "dst_same_net", "log_dt_prev", "win_log_rate",
                "win_uniq_dst", "win_uniq_dport", "win_dst_seen", "win_dport_seen",
                "win_same_dport_frac"],
}
FEATURE_COLUMNS = [c for cols in FEATURE_GROUPS.values() for c in cols]


def _port_classes(ports: pd.Series, prefix: str) -> dict:
    return {f"{prefix}_wellknown": (ports < 1024), f"{prefix}_registered": (ports >= 1024) & (ports < 49152),
            f"{prefix}_dynamic": (ports >= 49152)}


def _same_net(ips: pd.Series, host: str, prefix: int = 16) -> np.ndarray:
    """dst in the host's /16 -- network-agnostic, so it carries over to the lab's address plan."""
    net = ipaddress.ip_network(f"{host}/{prefix}", strict=False)
    lookup = {ip: ipaddress.ip_address(ip) in net for ip in ips.unique()}
    return ips.map(lookup).to_numpy()


def _window_stats(codes: np.ndarray, w: int) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """For each position: distinct values, whether the current value appeared earlier, and the
    fraction equal to the current value -- all over the trailing window of up to w items."""
    padded = np.concatenate([np.full(w - 1, -1, dtype=codes.dtype), codes])
    win = np.lib.stride_tricks.sliding_window_view(padded, w)
    n_valid = np.minimum(np.arange(1, len(codes) + 1), w)
    s = np.sort(win, axis=1)
    uniq = (np.diff(s, axis=1) != 0).sum(axis=1) + 1 - (s[:, 0] == -1)
    cur = win[:, -1:]
    seen = (win[:, :-1] == cur).any(axis=1)
    same = (win == cur).sum(axis=1) / n_valid
    return uniq / n_valid, seen, same


def attack_episodes(ts: np.ndarray, is_attack: np.ndarray) -> np.ndarray:
    """-1 for benign flows; otherwise a per-trace episode number (runs split by EPISODE_GAP_S)."""
    out = np.full(len(ts), -1, dtype=np.int64)
    idx = np.flatnonzero(is_attack)
    if len(idx):
        out[idx] = np.concatenate([[0], np.diff(ts[idx]) > EPISODE_GAP_S]).cumsum()
    return out


def featurize_trace(trace: pd.DataFrame, host: str, w: int = WINDOW) -> pd.DataFrame:
    """Canonical flows of one host (sorted by ts) -> feature columns + targets."""
    t = trace.sort_values("ts", kind="stable").reset_index(drop=True)
    ts = t["ts"].to_numpy()
    f = {
        "log_duration": np.log1p(t["duration"].clip(lower=0)),
        "log_bytes": np.log1p(t["bytes"].clip(lower=0)),
        "log_pkts": np.log1p(t["pkts"].clip(lower=0)),
        "log_bytes_per_pkt": np.log1p(t["bytes"].clip(lower=0) / t["pkts"].clip(lower=1)),
        "proto_tcp": t["proto"] == "tcp",
        "proto_udp": t["proto"] == "udp",
        "proto_other": ~t["proto"].isin(["tcp", "udp"]),
        **_port_classes(t["dst_port"], "dport"),
        **{f"dport_{p}": t["dst_port"] == p for p in SERVICE_PORTS},
        **_port_classes(t["src_port"], "sport"),
        "host_is_src": t["src_ip"] == host,
        "dst_same_net": _same_net(t["dst_ip"], host),
        "log_dt_prev": np.log1p(np.diff(ts, prepend=ts[:1]).clip(min=0)),
    }
    pos = np.arange(len(ts))
    first = ts[np.maximum(pos - w + 1, 0)]  # ts of the window's oldest flow
    f["win_log_rate"] = np.log1p(np.minimum(pos + 1, w) / (ts - first + 1.0))
    peer = t["dst_ip"].where(t["src_ip"] == host, t["src_ip"])  # the other end of the flow
    f["win_uniq_dst"], f["win_dst_seen"], _ = _window_stats(pd.factorize(peer)[0], w)
    f["win_uniq_dport"], f["win_dport_seen"], f["win_same_dport_frac"] = _window_stats(
        t["dst_port"].to_numpy(), w)

    feats = pd.DataFrame({k: np.asarray(v, dtype=np.float32) for k, v in f.items()})[FEATURE_COLUMNS]
    y_attack = (t["label"] != "none").to_numpy()
    meta = pd.DataFrame({
        "host": host, "seq": np.arange(len(t)), "ts": ts,
        "src_ip": t["src_ip"], "dst_ip": t["dst_ip"], "dst_port": t["dst_port"],
        "label": t["label"], "y_attack": y_attack.astype(np.int8),
        "episode_id": attack_episodes(ts, y_attack),
    })
    return pd.concat([meta, feats], axis=1)
