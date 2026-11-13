#!/usr/bin/env python3
"""Label an episode's Zeek conn.log against its plan.json.

Produces two tables:
  labeled_flows.csv  one row per connection from a simulated host to the endpoint,
                     with a per-flow label (benign / the host's attack class, e.g.
                     protocol_tunneling or exfiltration) AND the host's
                     ground-truth role, plus group keys (host_id, episode_id).
                     Behavioral features only.
  host_labels.csv    one row per host: its role (the per-IP classification target)
                     and flow counts.

Design rule (no leakage): the label comes from the plan (which IP is compromised,
which port the tunnel used, the attack window) — never from the traffic. The
fields used to assign labels (IPs, ports) are kept ONLY as identifiers/group keys
and are excluded from the feature columns. A compromised host also browses
benignly, so its benign flows are labeled benign at the flow level while the host
is labeled compromised — that is the point of the per-IP task.

Usage:
  label_episode.py --logs <dir> --plan <plan.json>
                   --flows-out <csv> --hosts-out <csv>
"""

import argparse
import csv
import json
import sys
from pathlib import Path

FEATURE_FIELDS = [
    "proto", "service", "duration",
    "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts",
    "orig_ip_bytes", "resp_ip_bytes", "conn_state", "history",
]
DERIVED_FIELDS = ["pkts_total", "bytes_total", "bytes_per_s", "resp_orig_byte_ratio"]
# Identifiers / labels / group keys — NOT features.
META_FIELDS = ["flow_label", "host_role", "host_id", "episode_id", "src_ip", "uid", "ts"]


def load_json_log(path):
    out = []
    if not path.exists():
        return out
    for line in open(path):
        line = line.strip()
        if line and not line.startswith("#"):
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return out


def derive(c):
    o_pkts = c.get("orig_pkts", 0) or 0
    r_pkts = c.get("resp_pkts", 0) or 0
    o_bytes = c.get("orig_bytes", 0) or 0
    r_bytes = c.get("resp_bytes", 0) or 0
    dur = c.get("duration", 0) or 0
    total = o_bytes + r_bytes
    return {
        "pkts_total": o_pkts + r_pkts,
        "bytes_total": total,
        "bytes_per_s": round(total / dur, 3) if dur else 0,
        "resp_orig_byte_ratio": round(r_bytes / o_bytes, 3) if o_bytes else 0,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--logs", required=True)
    ap.add_argument("--plan", required=True)
    ap.add_argument("--flows-out", required=True)
    ap.add_argument("--hosts-out", required=True)
    args = ap.parse_args()

    plan = json.loads(Path(args.plan).read_text())
    episode_id = plan["episode_id"]
    endpoint = plan["endpoint_ip"]
    win = plan.get("attack_window", {})
    w_start, w_end = win.get("start"), win.get("end")
    by_ip = {h["ip"]: h for h in plan["hosts"]}
    # Peer-to-peer scenarios (recon / lateral movement) have valid destinations
    # beyond the single endpoint: the far-segment target pool. `target_ips` keeps
    # every target (incl. pinned infra like the mail server) so their flows are
    # recognised and labeled benign rather than skipped as unrelated; `pool_ips`
    # is the attackable pool only (pinned infra excluded), used to label the
    # pool-directed chain/recon/lateral stages — so a benign mail poll during an
    # attack window is never mislabeled as a pool attack.
    target_ips = {t["ip"] for t in plan.get("targets", [])}
    pool_ips = {t["ip"] for t in plan.get("targets", []) if not t.get("pinned")}

    conns = load_json_log(Path(args.logs) / "conn.log")

    rows = []
    # per-host tallies seeded from the plan so hosts with zero flows still appear
    tally = {h["ip"]: {"host_id": h["id"], "role": h["role"], "flows": 0,
                       "tunnel_flows": 0, "first_ts": None} for h in plan["hosts"]}
    unrelated = 0

    for c in conns:
        src = c.get("id.orig_h")
        dst = c.get("id.resp_h")
        dport = c.get("id.resp_p")
        ts = c.get("ts")
        host = by_ip.get(src)
        to_target = dst in target_ips
        if host is None or (dst != endpoint and not to_target):
            unrelated += 1
            continue

        # A flow is an attack flow when it leaves a compromised host, inside the
        # attack window, as that host's attack. Two shapes:
        #   endpoint attacks (tunnel/exfil) — to the endpoint on the labeled port;
        #   peer attacks (recon/lateral)    — to any host in the target pool.
        # The class is whatever attack this host ran. Everything else — including
        # the host's own benign browsing/uploads and benign hosts' health checks
        # to targets — is benign. IPs/ports are used only for labeling here and
        # are excluded from the feature columns.
        # full_chain: one compromised host runs several stages in sequence, so the
        # label is whichever stage's absolute window contains ts AND whose
        # destination set the flow matches. Endpoint/cloud stages also require the
        # stage port (so the host's own benign browse/upload to the endpoint during
        # a stage window is NOT caught); pool stages match any pool target.
        if host["role"] == "compromised" and host.get("attack_class") == "full_chain":
            flow_label = "benign"
            for s in host.get("knobs", {}).get("stages", []):
                a, b = s.get("abs_start"), s.get("abs_end")
                if a is None or ts is None or not (a <= ts <= b):
                    continue
                dc = s.get("dst_class")
                if dc in ("endpoint", "cloud"):
                    sp = s.get("port")
                    if dst == endpoint and (not sp or dport == sp):
                        flow_label = s["class"]; break
                elif dc == "pool":
                    if dst in pool_ips:
                        flow_label = s["class"]; break
            is_attack = flow_label != "benign"
        else:
            in_window = (w_start is not None and ts is not None and w_start <= ts <= w_end)
            is_endpoint_attack = (
                host["role"] == "compromised" and in_window
                and host["tunnel_port"] and dst == endpoint and dport == host["tunnel_port"]
            )
            is_peer_attack = (
                host["role"] == "compromised" and in_window and dst in pool_ips
                and host.get("attack_class") in ("reconnaissance", "lateral_movement")
            )
            is_attack = is_endpoint_attack or is_peer_attack
            flow_label = host.get("attack_class", "protocol_tunneling") if is_attack else "benign"

        row = {k: c.get(k) for k in FEATURE_FIELDS}
        row.update(derive(c))
        row.update({
            "flow_label": flow_label,
            "host_role": host["role"],
            "host_id": host["id"],
            "episode_id": episode_id,
            "src_ip": src,
            "uid": c.get("uid"),
            "ts": ts,
        })
        rows.append(row)

        t = tally[src]
        t["flows"] += 1
        if is_attack:
            t["tunnel_flows"] += 1  # count of labeled attack flows (any class)
        if t["first_ts"] is None or (ts is not None and ts < t["first_ts"]):
            t["first_ts"] = ts

    # ── Write per-flow table ──
    fout = Path(args.flows_out)
    fout.parent.mkdir(parents=True, exist_ok=True)
    with open(fout, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FEATURE_FIELDS + DERIVED_FIELDS + META_FIELDS)
        w.writeheader()
        w.writerows(rows)

    # ── Write per-host table ──
    with open(args.hosts_out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=[
            "episode_id", "host_id", "src_ip", "role", "flows", "tunnel_flows", "first_ts"])
        w.writeheader()
        for ip, t in sorted(tally.items(), key=lambda kv: kv[1]["host_id"]):
            w.writerow({"episode_id": episode_id, "host_id": t["host_id"], "src_ip": ip,
                        "role": t["role"], "flows": t["flows"],
                        "tunnel_flows": t["tunnel_flows"], "first_ts": t["first_ts"]})

    # ── Summary ──
    n_attack = sum(1 for r in rows if r["flow_label"] != "benign")
    n_benign = len(rows) - n_attack
    n_comp = sum(1 for t in tally.values() if t["role"] == "compromised")
    classes = sorted({r["flow_label"] for r in rows if r["flow_label"] != "benign"})
    print(f"Episode {episode_id}: {len(rows)} flows "
          f"({n_benign} benign, {n_attack} attack [{','.join(classes) or '-'}]) "
          f"from {len(tally)} hosts "
          f"({n_comp} compromised); {unrelated} unrelated conns skipped")
    print(f"  → {fout}")
    print(f"  → {args.hosts_out}")
    silent = [t["host_id"] for t in tally.values() if t["role"] == "compromised" and t["tunnel_flows"] == 0]
    if silent:
        print(f"WARNING: compromised hosts with no tunnel flows: {silent}", file=sys.stderr)
    if n_benign == 0:
        print("WARNING: no benign flows labeled — host agents may not have run.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
