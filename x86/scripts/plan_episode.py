#!/usr/bin/env python3
"""Turn an episode config into a concrete, reproducible host plan.

Reads config/episodes/<name>.yaml, assigns each simulated host an IP from the
pool and a role (benign / compromised), and samples per-host knobs from the
configured ranges using the episode seed. Writes plan.json, which the episode
orchestrator (run_episode.sh) and labeler (label_episode.py) both consume.

Keeping planning separate and seeded means a run is reproducible and the exact
host population is recorded alongside the data — essential for grouped splits.

Usage:
  plan_episode.py --config <episode.yaml> --endpoint-ip <ip> --out <plan.json>
                  [--seed N]
"""

import argparse
import ipaddress
import json
import random
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml


def sample_int(rng, rng_pair):
    lo, hi = rng_pair
    return rng.randint(int(lo), int(hi))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--endpoint-ip", required=True, help="resolved IP of the endpoint VM")
    ap.add_argument("--out", required=True)
    ap.add_argument("--seed", type=int, default=None, help="override the config seed")
    args = ap.parse_args()

    cfg = yaml.safe_load(Path(args.config).read_text())["episode"]
    seed = args.seed if args.seed is not None else int(cfg.get("seed", 1))
    rng = random.Random(seed)

    n_benign = int(cfg["population"]["benign_count"])
    n_comp = int(cfg["population"]["compromised_count"])
    n_total = n_benign + n_comp

    net = ipaddress.ip_network(cfg["ip_pool"]["cidr"])
    start = int(cfg["ip_pool"]["start"])
    base = int(net.network_address)
    ips = [str(ipaddress.ip_address(base + start + i)) for i in range(n_total)]

    ports = cfg["ports"]
    benign_port = int(ports["benign"])
    tunnel_mismatch_port = int(ports["tunnel_mismatch"])
    tunnel_match_port = int(ports.get("tunnel_match", 8081))
    cloud_upload_port = int(ports.get("cloud_upload", 0))
    cloud_exfil_port = int(ports.get("cloud_exfil", 0))

    # Which attack the compromised hosts run this episode (default: tunnel).
    activity = str(cfg.get("activity", "tunnel")).lower()

    # Far-segment target pool (recon / lateral movement). Each target gets a
    # seeded subset of "open" service ports so a scan sees an SF/REJ conn_state
    # mix. Sampled here so it is recorded in the plan and reproducible.
    targets = []
    tcfg = cfg.get("targets")
    if tcfg:
        tnet = ipaddress.ip_network(tcfg["cidr"])
        tstart = int(tcfg["start"])
        tbase = int(tnet.network_address)
        svc_ports = list(tcfg.get("service_ports", [22, 80, 445]))
        open_frac = float(tcfg.get("open_fraction", 0.4))
        for j in range(int(tcfg["count"])):
            tip = str(ipaddress.ip_address(tbase + tstart + j))
            open_ports = [p for p in svc_ports if rng.random() < open_frac]
            targets.append({"id": f"t{j:02d}", "ip": tip, "open_ports": open_ports})
    target_ips = [t["ip"] for t in targets]

    rnd = cfg["randomize"]
    bspec = rnd["benign"]
    mspec = rnd["malicious"]

    # Assign roles, then shuffle so compromised hosts are not always the last IPs
    # (otherwise IP ordering would leak the label).
    roles = ["compromised"] * n_comp + ["benign"] * n_benign
    rng.shuffle(roles)

    # For lateral movement, only a few benign hosts are the ADMIN/orchestration
    # twin (patch mgmt etc.) that fans out to peers; the rest are quiet. (Recon's
    # twin is every benign host doing health checks, handled below.)
    admin_idx = set()
    if activity == "lateral_movement" and target_ips:
        benign_positions = [i for i, r in enumerate(roles) if r == "benign"]
        n_admin = min(len(benign_positions), sample_int(rng, bspec.get("admin_count", [1, 2])))
        admin_idx = set(rng.sample(benign_positions, n_admin))

    hosts = []
    for i, (ip, role) in enumerate(zip(ips, roles)):
        knobs = {
            "requests_per_min": sample_int(rng, bspec["requests_per_min"]),
            "jitter_pct": sample_int(rng, bspec["jitter_pct"]),
        }
        # Benign-twin cloud uploads: every host (incl. compromised) does legit
        # uploads for the whole capture when the exfil scenario provides a sink.
        # Each host is randomly (seeded) a drip or a bulk uploader — the SAME two
        # shapes exfil uses, so neither shape alone is a tell.
        if cloud_upload_port:
            u_bulk = rng.random() < float(bspec.get("bulk_fraction", 0.5))
            knobs.update({
                "upload_mode": "bulk" if u_bulk else "drip",
                "upload_object_bytes": sample_int(rng, bspec.get("upload_object_bytes", [50000, 5000000])),
                "upload_interval_s": sample_int(rng, bspec.get("upload_interval_s", [20, 90])),
                "upload_jitter_pct": sample_int(rng, bspec.get("upload_jitter_pct", [30, 80])),
                "upload_bulk_bytes": sample_int(rng, bspec.get("upload_bulk_bytes", [20000000, 200000000])),
                "upload_bulk_count": sample_int(rng, bspec.get("upload_bulk_count", [1, 4])),
            })
        # Benign twin for the peer scenarios: a monitoring/admin host that touches
        # a MANAGED subset of the target pool, periodically, for the whole capture
        # (peer_passes=0 = loop until the capture ends). Recon: every benign host
        # health-checks (connect-only). Lateral: only the designated admin hosts,
        # and they also PUSH files (patch/agent updates) like the attacker does.
        benign_twin = role == "benign" and target_ips and (
            activity == "reconnaissance"
            or (activity == "lateral_movement" and i in admin_idx))
        if benign_twin:
            m = min(len(target_ips), sample_int(rng, bspec.get("managed_count", [3, 6])))
            managed = rng.sample(target_ips, m)
            knobs.update({
                "peer_targets": ",".join(managed),
                "peer_ports": ",".join(str(p) for p in bspec.get("health_ports", [22, 80, 445])),
                "peer_interval_ms": sample_int(rng, bspec.get("health_interval_ms", [4000, 12000])),
                "peer_passes": 0,
                "peer_push_bytes": (sample_int(rng, bspec.get("admin_tool_bytes", [100000, 5000000]))
                                    if activity == "lateral_movement" else 0),
            })
        attack_class = "benign"
        attack_port = 0
        if role == "compromised":
            if activity == "reconnaissance":
                attack_class = "reconnaissance"
                attack_port = 0  # recon sweeps many ports; labeled by dst-in-pool
                f = min(len(target_ips), sample_int(rng, mspec.get("recon_fanout", [6, 12])))
                swept = rng.sample(target_ips, f) if target_ips else []
                knobs.update({
                    "peer_targets": ",".join(swept),
                    "peer_ports": ",".join(str(p) for p in mspec.get("recon_ports", [22, 80, 445])),
                    "peer_interval_ms": sample_int(rng, mspec.get("recon_gap_ms", [50, 400])),
                    "peer_passes": sample_int(rng, mspec.get("recon_passes", [1, 3])),
                })
            elif activity == "lateral_movement":
                attack_class = "lateral_movement"
                attack_port = 0  # labeled by dst-in-pool, like recon
                f = min(len(target_ips), sample_int(rng, mspec.get("lateral_fanout", [3, 8])))
                moved = rng.sample(target_ips, f) if target_ips else []
                knobs.update({
                    "peer_targets": ",".join(moved),
                    # exec method = the port set (smb 445 / ssh 22 / winrm 5985)
                    "peer_ports": ",".join(str(p) for p in mspec.get("lateral_ports", [445, 22])),
                    "peer_interval_ms": sample_int(rng, mspec.get("lateral_gap_ms", [500, 4000])),
                    "peer_passes": sample_int(rng, mspec.get("lateral_passes", [1, 2])),
                    "peer_push_bytes": sample_int(rng, mspec.get("tool_bytes", [100000, 5000000])),
                })
            elif activity == "exfiltration":
                attack_class = "exfiltration"
                attack_port = cloud_exfil_port
                x_bulk = rng.random() < float(mspec.get("bulk_fraction", 0.5))
                knobs.update({
                    "exfil_mode": "bulk" if x_bulk else "drip",
                    "exfil_object_bytes": sample_int(rng, mspec.get("exfil_object_bytes", [50000, 5000000])),
                    "exfil_interval_s": sample_int(rng, mspec.get("exfil_interval_s", [20, 90])),
                    "exfil_jitter_pct": sample_int(rng, mspec.get("exfil_jitter_pct", [30, 80])),
                    "exfil_bulk_bytes": sample_int(rng, mspec.get("exfil_bulk_bytes", [20000000, 200000000])),
                    "exfil_bulk_count": sample_int(rng, mspec.get("exfil_bulk_count", [1, 4])),
                })
            else:
                spm = bool(mspec.get("service_port_match", False))
                knobs.update({
                    "check_in_interval_s": sample_int(rng, mspec["check_in_interval_s"]),
                    "c2_jitter_pct": sample_int(rng, mspec["jitter_pct"]),
                    "payload_bytes": sample_int(rng, mspec["payload_bytes"]),
                    "requests_per_checkin": sample_int(rng, mspec["requests_per_checkin"]),
                    "service_port_match": spm,
                })
                attack_class = "protocol_tunneling"
                attack_port = tunnel_match_port if spm else tunnel_mismatch_port
        hosts.append({
            "id": f"h{i:02d}",
            "ip": ip,
            "role": role,
            # tunnel_port = the labeled attack channel's port (kept this name for
            # schema continuity; it is the exfil sink port in the exfil scenario).
            "tunnel_port": attack_port,
            "attack_class": attack_class,
            "knobs": knobs,
        })

    episode_id = f"ep-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}-s{seed}"
    plan = {
        "episode_id": episode_id,
        "seed": seed,
        "endpoint_ip": args.endpoint_ip,
        "activity": activity,
        "ports": {"benign": benign_port, "tunnel_mismatch": tunnel_mismatch_port,
                  "tunnel_match": tunnel_match_port,
                  "cloud_upload": cloud_upload_port, "cloud_exfil": cloud_exfil_port},
        "targets": targets,
        "schedule": {
            "warmup_s": int(cfg["schedule"]["warmup_s"]),
            "attack_duration_s": int(cfg["schedule"]["attack_duration_s"]),
            "cooldown_s": int(cfg["schedule"]["cooldown_s"]),
        },
        "hosts": hosts,
    }

    Path(args.out).write_text(json.dumps(plan, indent=2))
    n_c = sum(1 for h in hosts if h["role"] == "compromised")
    print(f"{episode_id}: {len(hosts)} hosts ({n_c} compromised) → {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
