# Episodes: a host population for per-IP classification

A single attack run (`make scenario-tunneling`) gives one compromised host and
one benign host — enough to prove the pipeline, but a classifier trained on it
learns "10.10.1.2 is the bad one", not malicious *behavior*. An **episode**
scales to a population: many benign hosts and a few compromised ones, each a
distinct source IP with its own randomized behavior, captured in one window.

```
make episode                                  # default.yaml (8 benign + 2 compromised)
bash scripts/run_episode.sh config/episodes/quick.yaml   # fast smoke (~2 min)
bash scripts/run_episode.sh --seed 42         # different host population
```

Output per run: `build/datasets/<episode_id>/` with `plan.json`,
`labeled_flows.csv`, `host_labels.csv`, `zeek/*.log`, `host-logs/`.

## Why network namespaces + routing (not aliases, not bridging)

Each simulated host must have its own source IP so the sensor attributes flows to
it — and the attack tool (chisel) has no "source IP" flag, so plain IP aliases
won't carry the tunnel's identity. We give each host a **network namespace**;
anything run inside it (curl *and* chisel) sources from that host's IP.

Connecting the namespace to the lab segment is the subtle part. **macvlan/bridge
does not work on a VirtualBox internal network**: those give each namespace a new
MAC, and the intnet switch *drops frames with a source MAC other than the
adapter's* (no MAC spoofing on TX; verified — the router never saw the frames).
So instead of L2 bridging we use **L3 routing + proxy-ARP**:

```
ns h01 (10.10.1.21/32)          client root ns                 router
  veth-n ───────────────► veth-h ──(ip route)──► enp0s8 ──► 10.10.1.1 ──► c2
  default dev veth-n        route 10.10.1.21/32 dev veth-h
                            proxy_arp on enp0s8 answers ARP for .21
```

- Outbound: the namespace's packet is **routed** (not bridged) out `enp0s8`, so it
  egresses with the adapter's MAC (intnet-legal) while keeping src IP `.21`.
- Inbound: the router ARPs for `.21` on the segment; the client answers via
  **proxy-ARP** (because it has a route to `.21` out a different interface) with
  the adapter's MAC, so return frames are addressed to the adapter and delivered.

`scripts/episode_netns.sh` builds/tears this down from `plan.json`.

## Pieces

| File | Role |
|------|------|
| `config/episodes/*.yaml` | Episode definition: population counts, IP pool, ports, schedule, per-host knob ranges. |
| `scripts/plan_episode.py` | Seeded planner → `plan.json`: assigns each host an IP + role + sampled knobs (reproducible). Roles are shuffled so IP order doesn't leak the label. |
| `scripts/episode_netns.sh` | Runs on the client: `setup` / `launch` / `teardown` the per-host namespaces and agents. |
| `activities/episode/host_agent.sh` | Runs inside one namespace: benign browsing for the whole capture; compromised hosts also beacon via chisel during the attack window. |
| `scripts/run_episode.sh` | Orchestrator: plan → namespaces → c2 + Zeek → launch → capture → teardown → label. |
| `labeling/label_episode.py` | Joins conn.log with the plan → `labeled_flows.csv` (per-flow label + host role + group keys) and `host_labels.csv` (per-IP role). |

## Labels and the ML task

- **Per-flow** (`flow_label`): `benign` or `protocol_tunneling`. A compromised
  host's own web browsing is labeled `benign` at the flow level — only its tunnel
  flows are `protocol_tunneling`.
- **Per-host** (`host_role` / `host_labels.csv`): `benign` or `compromised`. This
  is the per-IP target: *is this origin IP malicious*, decided from its flows.

Group keys `host_id` and `episode_id` are included so train/test splits can be
**grouped by host/episode** — the honest test is generalization to unseen IPs,
not memorizing the ones in training. IPs, ports, `uid` and `ts` are kept only as
identifiers/group keys and are **excluded from the feature columns** (the label
must never also be a feature).

## Reality-gap knobs

Every host samples its own knobs from the ranges in the episode config, so the
benign and malicious populations are diverse:

- benign: `requests_per_min`, `jitter_pct`.
- compromised (on top of benign browsing): `check_in_interval_s`, `jitter_pct`,
  `payload_bytes`, `requests_per_checkin`, and `service_port_match`.

`service_port_match` is the hardness lever, and it changes the *attack transport*:

- **`false` (loud control)** — the compromised host runs the `chisel` tunnel to
  the c2 on port 8443. Zeek records `service=http,websocket` and the tunnel moves
  far more data than a page load. This is trivially separable: an ablation on the
  collected data showed `service`, raw volume (`pkts_total`/`bytes_total`), and
  `history` each *independently* give PR-AUC ~1.000. The task is too easy.
- **`true` (quiet beacon, phase 1)** — the host instead beacons over **plain
  HTTP** to a dedicated c2 sink port (`ports.tunnel_match`, 8081), with small,
  varied requests (`payload_bytes`, `requests_per_checkin`). The sensor now
  records `service=http` for *both* classes, and the beacon's byte/packet shapes
  overlap benign browsing — so none of the easy per-flow tells survive. See
  `config/episodes/match.yaml`. The ground-truth label still comes from the sink
  port, which is excluded from features like every other identifier.

Why a dedicated sink port and not simply chisel-on-8080: chisel's transport is a
WebSocket upgrade, so Zeek would still record `http,websocket` whatever port it
runs on — moving the port alone does not remove the `service` tell. A plain-HTTP
beacon does, and is closer to real HTTP C2 (ATT&CK T1071.001) anyway.

The deliberate residual signal under `true` is the **check-in rhythm** (a regular
interval between beacons). Per-flow features do not expose rhythm, so the per-flow
baseline is expected to collapse toward chance — that collapse is the phase-1
result. **Phase 2** adds per-host temporal features (inter-arrival regularity) so
a model can perceive and exploit that rhythm, plus an earliness measure (how few
check-ins are needed to decide).

## Scope / next

- One physical client VM hosts the whole population via namespaces — cheap, no
  extra VMs. The endpoint (c2) serves benign content and terminates the tunnel.
- Not yet: GHOSTS per host (memory — dozens of .NET processes); the curl-based
  benign profile here is lightweight and gives varied sizes via `content_server`.
- Next: a **dataset assembler** (merge many episodes' CSVs, tag run metadata) and
  a **GBT baseline** (PR-AUC + FPR, grouped split) to measure whether added
  diversity actually helps before scaling further.
