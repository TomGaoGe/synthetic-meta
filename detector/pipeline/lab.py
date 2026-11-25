"""Load the x86 lab's world-* episodes into the canonical flow frame used by every other source.

Each episode folder (x86/build/final/world-*/final/ep-*) holds `labeled_flows.csv` (the lab's own
per-flow labels, keyed by Zeek uid) and `zeek/conn.log` (JSON). The labeled CSV drops the responder
address and ports, so they are joined back from conn.log on uid.

Lab labels are snake_case and include tactics UWF never has; LABEL_MAP puts them on the MITRE
names this repo uses. protocol_tunneling is the lab's C2 channel, so it maps to Command and Control.
"""
import json
from pathlib import Path

import pandas as pd

from pipeline.uwf import CANONICAL_COLUMNS

LAB_ROOT = Path(__file__).resolve().parent.parent.parent / "x86" / "build" / "final"

LABEL_MAP = {
    "benign": "none",
    "reconnaissance": "Reconnaissance",
    "credential_access": "Credential Access",
    "defense_evasion": "Defense Evasion",
    "initial_access": "Initial Access",
    "exfiltration": "Exfiltration",
    "command_and_control": "Command and Control",
    "protocol_tunneling": "Command and Control",
    "lateral_movement": "Lateral Movement",
}


def episode_dirs(root: Path = LAB_ROOT) -> list[Path]:
    return sorted(p for p in root.glob("world-*/final/ep-*") if (p / "labeled_flows.csv").exists())


def _conn(path: Path) -> pd.DataFrame:
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.startswith("{")]
    c = pd.DataFrame(rows)
    return c[["uid", "id.resp_h", "id.orig_p", "id.resp_p"]].rename(
        columns={"id.resp_h": "dst_ip", "id.orig_p": "src_port", "id.resp_p": "dst_port"}).drop_duplicates("uid")


def load_episode(ep: Path) -> pd.DataFrame:
    """One episode -> canonical frame + episode, scenario, seed, host_role."""
    lf = pd.read_csv(ep / "labeled_flows.csv")
    lf = lf.merge(_conn(ep / "zeek" / "conn.log"), on="uid", how="left", validate="many_to_one")
    unknown = set(lf["flow_label"]) - set(LABEL_MAP)
    if unknown:
        raise ValueError(f"{ep.name}: unmapped lab labels {unknown}")
    out = pd.DataFrame({
        "ts": lf["ts"].astype("float64"),
        "src_ip": lf["src_ip"].astype(str),
        "dst_ip": lf["dst_ip"].fillna("0.0.0.0").astype(str),
        "src_port": lf["src_port"].fillna(0).astype("int64"),
        "dst_port": lf["dst_port"].fillna(0).astype("int64"),
        "proto": lf["proto"].where(lf["proto"].isin(["tcp", "udp"]), "other"),
        "duration": pd.to_numeric(lf["duration"], errors="coerce").fillna(0.0),
        # same convention as pipeline.uwf: both directions summed, bytes floored at 1
        "bytes": (pd.to_numeric(lf["orig_bytes"], errors="coerce").fillna(0)
                  + pd.to_numeric(lf["resp_bytes"], errors="coerce").fillna(0)).clip(lower=1).astype("int64"),
        "pkts": (pd.to_numeric(lf["orig_pkts"], errors="coerce").fillna(0)
                 + pd.to_numeric(lf["resp_pkts"], errors="coerce").fillna(0)).astype("int64"),
        "label": lf["flow_label"].map(LABEL_MAP),
    })[CANONICAL_COLUMNS]
    out["episode"] = ep.name
    out["scenario"] = ep.parent.parent.name
    out["seed"] = int(ep.name.rsplit("-s", 1)[1])
    out["host_role"] = lf["host_role"].values
    return out
