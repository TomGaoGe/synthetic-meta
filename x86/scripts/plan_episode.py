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


def deep_merge(base, over):
    """Recursively merge `over` onto `base` (dicts merge; lists/scalars replace)."""
    out = dict(base)
    for k, v in over.items():
        if k in out and isinstance(out[k], dict) and isinstance(v, dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def load_config(path):
    """Load an episode config, resolving an optional top-level `extends: <file>`
    (relative to this file) by deep-merging this file ONTO the base. Lets every
    scenario share one 'benign world' substrate (pool + sinks + archetypes) and
    differ only in its attack — encoding 'the benign world is constant' in the
    file layout (Phase 3 increment 2)."""
    from pathlib import Path as _P
    raw = yaml.safe_load(_P(path).read_text())
    base_ref = raw.get("extends")
    if base_ref:
        base = load_config(_P(path).parent / base_ref)
        raw = deep_merge(base, raw)
        raw.pop("extends", None)
    return raw


def sample_int(rng, rng_pair):
    lo, hi = rng_pair
    return rng.randint(int(lo), int(hi))


def build_chain_stages(rng, mspec, attack_s, pool_ips, endpoint_ip,
                       cloud_exfil_port, tunnel_match_port, payload_port):
    """full_chain scenario: build the ordered kill-chain stages one compromised
    host runs IN SEQUENCE during the attack window. Returns a list of stage dicts,
    each with:
      class      — the per-flow label the stage's flows get (initial_access,
                   command_and_control, reconnaissance, credential_access,
                   lateral_movement, exfiltration)
      dst_class  — which destination set the stage's attack flows go to, so the
                   labeler can require dst ∈ that set (endpoint | pool | cloud)
      gap_before_s / duration_s — timing; the host agent sleeps the gap then runs
                   the stage for duration_s
      rel_start / rel_end — the stage's window as offsets from the START of the
                   attack window (run_episode converts these to absolute ts for
                   leakage-safe labeling, exactly like the single attack_window)
      plus the per-stage behaviour knobs the host agent needs.

    The attack window is partitioned across the requested stages by stage_weights
    (minus inter-stage gaps), so the stages are sequential and non-overlapping —
    which is what lets the labeler assign one host several classes purely by time."""
    order = list(mspec.get("stages",
                 ["initial_access", "command_and_control", "reconnaissance",
                  "credential_access", "lateral_movement", "exfiltration"]))
    weights = list(mspec.get("stage_weights", [1] * len(order)))
    if len(weights) < len(order):
        weights += [1] * (len(order) - len(weights))

    # Draw an inter-stage gap before each stage, then split the remaining window
    # among the stages by weight.
    gaps = [sample_int(rng, mspec.get("stage_gap_s", [2, 6])) for _ in order]
    usable = max(1.0, float(attack_s) - sum(gaps))
    wsum = float(sum(weights[:len(order)])) or 1.0

    # One victim target carried across the credential_access → lateral_movement
    # stages (brute-force then move to the SAME host), plus a broad recon subset.
    victim = rng.choice(pool_ips) if pool_ips else None
    cred_port = rng.choice(list(mspec.get("cred_ports", [22, 445, 3389]))) if pool_ips else 0

    stages = []
    cursor = 0.0
    for name, w, gap in zip(order, weights, gaps):
        dur = usable * (float(w) / wsum)
        cursor += gap
        rel_start = cursor
        rel_end = cursor + dur
        cursor = rel_end
        st = {"class": name, "gap_before_s": gap,
              "duration_s": round(dur, 2),
              "rel_start": round(rel_start, 2), "rel_end": round(rel_end, 2)}
        if name == "initial_access":
            st["dst_class"] = "endpoint"
            st["port"] = payload_port
            st["download_bytes"] = sample_int(rng, mspec.get("download_bytes", [200000, 4000000]))
            st["download_count"] = sample_int(rng, mspec.get("download_count", [1, 3]))
        elif name == "command_and_control":
            st["dst_class"] = "endpoint"
            st["port"] = tunnel_match_port
            st["check_in_interval_s"] = sample_int(rng, mspec.get("check_in_interval_s", [15, 45]))
            st["c2_jitter_pct"] = sample_int(rng, mspec.get("jitter_pct", [10, 40]))
            st["payload_bytes"] = sample_int(rng, mspec.get("payload_bytes", [128, 1024]))
            st["requests_per_checkin"] = sample_int(rng, mspec.get("requests_per_checkin", [2, 6]))
        elif name == "reconnaissance":
            st["dst_class"] = "pool"
            f = min(len(pool_ips), sample_int(rng, mspec.get("recon_fanout", [6, 12]))) if pool_ips else 0
            st["peer_targets"] = ",".join(rng.sample(pool_ips, f)) if f else ""
            st["peer_ports"] = ",".join(str(p) for p in mspec.get("recon_ports", [22, 80, 445, 3389, 8080]))
            st["peer_interval_ms"] = sample_int(rng, mspec.get("recon_gap_ms", [50, 400]))
            st["peer_passes"] = sample_int(rng, mspec.get("recon_passes", [1, 2]))
        elif name == "credential_access":
            st["dst_class"] = "pool"
            st["victim"] = victim or ""
            st["cred_port"] = cred_port
            st["cred_attempts"] = sample_int(rng, mspec.get("cred_attempts", [40, 120]))
            st["cred_gap_ms"] = sample_int(rng, mspec.get("cred_gap_ms", [100, 600]))
        elif name == "lateral_movement":
            st["dst_class"] = "pool"
            st["victim"] = victim or ""
            st["lateral_ports"] = ",".join(str(p) for p in mspec.get("lateral_ports", [445, 22]))
            st["tool_bytes"] = sample_int(rng, mspec.get("tool_bytes", [100000, 5000000]))
            st["lateral_gap_ms"] = sample_int(rng, mspec.get("lateral_gap_ms", [500, 4000]))
            st["lateral_passes"] = sample_int(rng, mspec.get("lateral_passes", [1, 2]))
        elif name == "exfiltration":
            st["dst_class"] = "cloud"
            st["port"] = cloud_exfil_port
            st["exfil_bulk_bytes"] = sample_int(rng, mspec.get("exfil_bulk_bytes", [20000000, 200000000]))
            st["exfil_bulk_count"] = sample_int(rng, mspec.get("exfil_bulk_count", [1, 4]))
        else:
            st["dst_class"] = "endpoint"
        stages.append(st)
    return stages


def sample_benign_archetype(rng, archetypes, bspec, cloud_upload_port, target_ips):
    """Phase 3 (benign diversity): draw one benign host's knobs from a weighted
    ARCHETYPE instead of the single uniform twin. An archetype is a named bundle of
    parameter distributions over the behaviours host_agent already runs (browse
    rate, cloud uploads, peer fan-out/push), so no host_agent change is needed.

    Returns (archetype_name, knobs). The name is recorded on the host for
    provenance/analysis only — it is NEVER a model feature. Upload knobs are added
    only when a cloud sink exists; peer knobs only when a target pool exists and the
    archetype's peer_managed range is > 0 (so 'office' hosts stay quiet). This keeps
    the per-scenario sink coupling identical to the uniform twin; cross-scenario
    near-miss benign is Phase 3 increment 2 (needs sinks in every scenario)."""
    names = [a["name"] for a in archetypes]
    weights = [float(a.get("weight", 1)) for a in archetypes]
    arch = rng.choices(archetypes, weights=weights, k=1)[0]

    def pair(key, default):
        return arch.get(key, bspec.get(key, default))

    knobs = {
        "requests_per_min": sample_int(rng, pair("requests_per_min", [6, 24])),
        "jitter_pct": sample_int(rng, pair("jitter_pct", [20, 60])),
    }
    if cloud_upload_port:
        u_bulk = rng.random() < float(arch.get("upload_bulk_fraction",
                                               bspec.get("bulk_fraction", 0.5)))
        knobs.update({
            "upload_mode": "bulk" if u_bulk else "drip",
            "upload_object_bytes": sample_int(rng, pair("upload_object_bytes", [50000, 5000000])),
            "upload_interval_s": sample_int(rng, pair("upload_interval_s", [20, 90])),
            "upload_jitter_pct": sample_int(rng, pair("upload_jitter_pct", [30, 80])),
            "upload_bulk_bytes": sample_int(rng, pair("upload_bulk_bytes", [20000000, 200000000])),
            "upload_bulk_count": sample_int(rng, pair("upload_bulk_count", [1, 4])),
        })
    if target_ips:
        m = min(len(target_ips), sample_int(rng, arch.get("peer_managed", [0, 0])))
        if m > 0:
            managed = rng.sample(target_ips, m)
            knobs.update({
                "peer_targets": ",".join(managed),
                "peer_ports": ",".join(str(p) for p in arch.get(
                    "peer_ports", bspec.get("health_ports", [22, 80, 445]))),
                "peer_interval_ms": sample_int(rng, arch.get(
                    "peer_interval_ms", bspec.get("health_interval_ms", [4000, 12000]))),
                "peer_passes": 0,
                "peer_push_bytes": sample_int(rng, arch.get("peer_push_bytes", [0, 0])),
            })
    return arch["name"], knobs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--endpoint-ip", required=True, help="resolved IP of the endpoint VM")
    ap.add_argument("--out", required=True)
    ap.add_argument("--seed", type=int, default=None, help="override the config seed")
    args = ap.parse_args()

    cfg = load_config(args.config)["episode"]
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
    payload_port = int(ports.get("payload", 0))  # full_chain initial_access download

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
        # Phase 2 (partial visibility): a fraction of targets live on the
        # ATTACKER's own segment (the client CIDR) instead of the far server
        # segment. A hop to a same-segment target is switched locally and never
        # crosses the router, so the Zeek sensor cannot see it — the real-world
        # east-west blind spot. visible_fraction=1.0 (default) reproduces the
        # all-visible topology EXACTLY: no extra RNG draw is consumed, so existing
        # seeded plans are byte-for-byte unchanged. Invisible targets are placed
        # counting DOWN from invisible_start (default .254) to avoid the host IPs.
        vf = float(tcfg.get("visible_fraction", 1.0))
        cnet = ipaddress.ip_network(cfg["ip_pool"]["cidr"])  # client/attacker segment
        cbase = int(cnet.network_address)
        inv_anchor = int(tcfg.get("invisible_start", 254))
        inv_k = 0
        for j in range(int(tcfg["count"])):
            open_ports = [p for p in svc_ports if rng.random() < open_frac]
            visible = True if vf >= 1.0 else (rng.random() < vf)
            if visible:
                tip = str(ipaddress.ip_address(tbase + tstart + j))
                seg = "server"
            else:
                tip = str(ipaddress.ip_address(cbase + inv_anchor - inv_k))
                inv_k += 1
                seg = "client"
            targets.append({"id": f"t{j:02d}", "ip": tip, "open_ports": open_ports,
                            "visible": visible, "segment": seg})

    # Mail server (full_chain scenario): a pinned, always-on, fixed-IP host on the
    # server segment that every host polls ("checks mail"). Appended AFTER the pool
    # is sampled (no RNG draw) so it never disturbs the pool's seeded draws, and
    # marked `pinned` so it is NOT itself a recon/peer target — it is benign
    # infrastructure + the phish delivery point. Present only when a `mail:` block
    # exists (i.e. the chain world), so the other worlds are unchanged.
    mailcfg = cfg.get("mail")
    mail_ip = None
    if mailcfg:
        mail_ip = str(mailcfg["ip"])
        targets.append({"id": "mail", "ip": mail_ip,
                        "open_ports": list(mailcfg.get("open_ports", [143])),
                        "visible": True, "segment": "server", "pinned": True,
                        "kind": "mail"})

    # DNS resolver (benign substrate, all worlds): a pinned UDP responder every
    # host queries. `kind: dns` tells server_netns to run dns_resolver.py (UDP/53)
    # instead of the TCP target listener. Appended after sampling (no RNG draw).
    dnscfg = cfg.get("dns")
    dns_ip = None
    if dnscfg:
        dns_ip = str(dnscfg["ip"])
        targets.append({"id": "dns", "ip": dns_ip,
                        "open_ports": [int(dnscfg.get("port", 53))],
                        "visible": True, "segment": "server", "pinned": True,
                        "kind": "dns"})
    # Attack/peer sampling draws from the pool only (pinned infra excluded).
    target_ips = [t["ip"] for t in targets if not t.get("pinned")]

    rnd = cfg["randomize"]
    bspec = rnd["benign"]
    mspec = rnd["malicious"]
    # Phase 3: optional benign archetypes. When present, each benign host's knobs
    # are drawn from a weighted role (office / developer / service / admin /
    # backup) instead of the single uniform twin. Absent => current behaviour,
    # byte-for-byte (no extra RNG consumed).
    archetypes = bspec.get("archetypes")

    # Assign roles, then shuffle so compromised hosts are not always the last IPs
    # (otherwise IP ordering would leak the label).
    roles = ["compromised"] * n_comp + ["benign"] * n_benign
    rng.shuffle(roles)

    # For lateral movement, only a few benign hosts are the ADMIN/orchestration
    # twin (patch mgmt etc.) that fans out to peers; the rest are quiet. (Recon's
    # twin is every benign host doing health checks, handled below.)
    # (Archetypes supersede the admin designation: an 'admin' archetype carries the
    # fan-out+push, so skip admin_idx sampling entirely when archetypes are active.)
    admin_idx = set()
    if activity == "lateral_movement" and target_ips and not archetypes:
        benign_positions = [i for i, r in enumerate(roles) if r == "benign"]
        n_admin = min(len(benign_positions), sample_int(rng, bspec.get("admin_count", [1, 2])))
        admin_idx = set(rng.sample(benign_positions, n_admin))

    hosts = []
    for i, (ip, role) in enumerate(zip(ips, roles)):
        host_archetype = None
        if archetypes:
            # Archetype-driven benign BASELINE for every host (Phase 3): browse +
            # (if a sink exists) uploads + (if a pool exists and the role fans out)
            # peer activity, from one weighted role. A compromised host gets this
            # baseline too — its normal cover traffic — and then the attack is
            # overlaid below. EXCEPTION: for a peer-based attack (recon/lateral) the
            # host's peer channel IS the attack, so strip the benign peer cover here
            # (it would be indistinguishable from, and mislabeled as, the attack).
            host_archetype, knobs = sample_benign_archetype(
                rng, archetypes, bspec, cloud_upload_port, target_ips)
            if role == "compromised" and activity in ("reconnaissance", "lateral_movement", "full_chain"):
                for k in ("peer_targets", "peer_ports", "peer_interval_ms",
                          "peer_passes", "peer_push_bytes"):
                    knobs.pop(k, None)
        else:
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
        # DNS lookups (substrate): every host, benign, for the whole capture.
        if dns_ip:
            knobs["dns_interval_s"] = sample_int(rng, dnscfg.get("query_interval_s", [8, 30]))
        # Mail poll (full_chain world): every host, benign, for the whole capture.
        if mail_ip:
            knobs["mail_poll_interval_s"] = sample_int(rng, mailcfg.get("poll_interval_s", [20, 60]))

        attack_class = "benign"
        attack_port = 0
        if role == "compromised":
            if activity == "full_chain":
                attack_class = "full_chain"
                attack_port = 0  # multi-stage; labeled per stage-window + dst
                knobs["stages"] = build_chain_stages(
                    rng, mspec, int(cfg["schedule"]["attack_duration_s"]),
                    target_ips, args.endpoint_ip, cloud_exfil_port,
                    tunnel_match_port, payload_port)
            elif activity == "reconnaissance":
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
                # defense_evasion reuses the quiet-beacon path (same behaviour,
                # same sink) — it is just a STEALTHIER C2: the config dials longer,
                # higher-jitter check-ins with benign-matched payloads so the
                # regular rhythm that gives the plain tunnel away is blurred. Only
                # the label differs; host_agent/labeler/ML need no change.
                attack_class = "defense_evasion" if activity == "defense_evasion" else "protocol_tunneling"
                attack_port = tunnel_match_port if spm else tunnel_mismatch_port
        host = {
            "id": f"h{i:02d}",
            "ip": ip,
            "role": role,
            # tunnel_port = the labeled attack channel's port (kept this name for
            # schema continuity; it is the exfil sink port in the exfil scenario).
            "tunnel_port": attack_port,
            "attack_class": attack_class,
            "knobs": knobs,
        }
        if host_archetype:  # provenance/analysis only — never a model feature
            host["archetype"] = host_archetype
        hosts.append(host)

    episode_id = f"ep-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}-s{seed}"
    plan = {
        "episode_id": episode_id,
        "seed": seed,
        "endpoint_ip": args.endpoint_ip,
        "activity": activity,
        "ports": {"benign": benign_port, "tunnel_mismatch": tunnel_mismatch_port,
                  "tunnel_match": tunnel_match_port,
                  "cloud_upload": cloud_upload_port, "cloud_exfil": cloud_exfil_port,
                  "payload": payload_port},
        "targets": targets,
        "mail": ({"ip": mail_ip, "poll_port": int(mailcfg.get("poll_port", 143))}
                 if mail_ip else None),
        "dns": ({"ip": dns_ip, "port": int(dnscfg.get("port", 53)),
                 "domains": list(dnscfg.get("domains", ["www.example.com"]))}
                if dns_ip else None),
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
