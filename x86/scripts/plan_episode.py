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

    rnd = cfg["randomize"]
    bspec = rnd["benign"]
    mspec = rnd["malicious"]

    # Assign roles, then shuffle so compromised hosts are not always the last IPs
    # (otherwise IP ordering would leak the label).
    roles = ["compromised"] * n_comp + ["benign"] * n_benign
    rng.shuffle(roles)

    hosts = []
    for i, (ip, role) in enumerate(zip(ips, roles)):
        knobs = {
            "requests_per_min": sample_int(rng, bspec["requests_per_min"]),
            "jitter_pct": sample_int(rng, bspec["jitter_pct"]),
        }
        if role == "compromised":
            spm = bool(mspec.get("service_port_match", False))
            knobs.update({
                "check_in_interval_s": sample_int(rng, mspec["check_in_interval_s"]),
                "c2_jitter_pct": sample_int(rng, mspec["jitter_pct"]),
                "payload_bytes": sample_int(rng, mspec["payload_bytes"]),
                "requests_per_checkin": sample_int(rng, mspec["requests_per_checkin"]),
                "service_port_match": spm,
            })
            tunnel_port = tunnel_match_port if spm else tunnel_mismatch_port
        else:
            tunnel_port = 0
        hosts.append({
            "id": f"h{i:02d}",
            "ip": ip,
            "role": role,
            "tunnel_port": tunnel_port,
            "knobs": knobs,
        })

    episode_id = f"ep-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}-s{seed}"
    plan = {
        "episode_id": episode_id,
        "seed": seed,
        "endpoint_ip": args.endpoint_ip,
        "ports": {"benign": benign_port, "tunnel_mismatch": tunnel_mismatch_port,
                  "tunnel_match": tunnel_match_port},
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
