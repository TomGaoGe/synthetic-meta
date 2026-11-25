# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Capstone research on synthetic network traffic. Five independent top-level directories:

| Dir | Purpose |
|---|---|
| `x86/` | Three-VM routed virtual network lab with Zeek capture on the router — the **data-producing** side |
| `gan/` | UWF Zeek dataset landing zone: `get_data.sh` + a schema data dictionary in its README |
| `stan/` | STAN synthesizer pipeline (preprocess → train → generate) — the **data-synthesizing** side |
| `netshare/` | NetShare GAN baseline: twins of STAN's per-anchor traces, for comparison |
| `detector/` | Sequence-model detectors trained on real / synthetic / lab traffic, all evaluations, the final model (`models/final_transformer.pt`) — see `detector/README.md` |

Each is self-contained with its own `Makefile`; there is no root Makefile.

### The VM lab (`x86/`)

CLI-first framework for creating and managing a three-VM routed virtual network lab with Zeek traffic analysis on the router. Topology: client (10.10.1.2) ↔ router (10.10.1.1/10.10.2.1) ↔ server (10.10.2.2); client and server sit on separate L2 segments so traffic must traverse the router.

x86_64 Linux + VirtualBox. All VMs native amd64. Lab segments are VirtualBox internal networks (`intnet`). VM creation via `VBoxManage`. Requires bare-metal host (on AWS: `*.metal` instance family — regular EC2 instances don't expose VT-x).

## Common Commands

Run inside `x86/`:

```bash
# One-time setup
make bootstrap          # apt installs virtualbox+qemu-utils+genisoimage, downloads amd64 cloud image, converts to VDI, generates SSH key

# VM lifecycle (primary workflow)
make up                 # Create + start + wait-for-SSH (idempotent, main entry point)
make down               # Stop all VMs
make destroy            # Delete all VMs and build/
make rebuild            # destroy + up

# SSH access
make ssh-client         # SSH to client (localhost:2201)
make ssh-router         # SSH to router (localhost:2202)
make ssh-server         # SSH to server (localhost:2203)

# Validation
make test               # SSH reachability, hostnames, ping pairs, routes, IP forwarding
make status             # Show VM statuses

# Full Zeek demo pipeline
make demo               # End-to-end: deploy apps, capture, verify logs
# Individual demo steps: install-zeek, deploy, start-server, start-zeek,
#                        run-client, stop-zeek, collect-logs, verify
```

## Architecture

### Networking Model

- **Management** — default route for apt/internet and host SSH port forwards: VirtualBox NAT with `--natpf1 "ssh,tcp,127.0.0.1,220x,,22"` (2201/2202/2203 → 22).
- **Lab segments** — VirtualBox internal networks `lab-netA` / `lab-netB`; no host bridging. Start order is conventional (router first) but not strictly required.

Traffic between client and server must traverse the router (separate L2 segments).

### VM Creation Flow

`scripts/render_cloud_init.py` reads `config/lab.yaml` + per-VM overrides, renders Jinja2 templates (`user-data`, `meta-data`, `network-config`) into `build/<vm>/`; `scripts/create_seed_iso.sh` wraps those into a NoCloud seed ISO.

`scripts/create_vm.sh`: `VBoxManage createvm` → `clonemedium` (base VDI → per-VM VDI) → `modifyvm` (CPU, RAM, EFI, NAT NIC1 with `natpf1`, intnet NIC2/3 with colon-stripped MACs via `--macaddress<N>`) → `storagectl/storageattach` (SATA controller, VDI on port 0, seed ISO as DVD on port 1).

### Configuration

- `config/lab.yaml` — single source of truth: `defaults`, `networks` (`type: intnet` + `intnet_name`), `vms` with `interfaces`/`routes`/`ip_forwarding`/`ssh_port_forward`/`packages_extra`.
- `config/vm/*.yaml` — optional per-VM overrides (CPU/RAM/disk/cloud-init flags).
- Netplan uses MAC-based interface matching (deterministic `52:54:00:xx:xx:xx`) to avoid PCI order dependencies; colons are stripped before passing to `VBoxManage`.

### Key Design Constraints

- Host must expose VT-x / AMD-V. On AWS this means a bare-metal instance (`*.metal`); regular EC2 instances will not run VirtualBox.
- `vboxdrv` kernel module must be loaded. After a kernel upgrade, `sudo /sbin/vboxconfig` rebuilds it (requires `linux-headers-$(uname -r)` + `dkms`).
- Base VDI is built once in bootstrap (`qemu-img convert -O vdi` + `VBoxManage modifymedium --resize`); per-VM disks are cloned from it via `clonemedium`.
- All create/start/stop operations are idempotent — check existing state before acting.

### Build Artifacts

All generated artifacts go to `x86/build/` (gitignored):

- `build/images/` — downloaded amd64 `.img` + converted base `.vdi`
- `build/<vm>/` — rendered cloud-init files + `seed.iso`
- `build/vms/<vm>/` — VirtualBox VM directory (`.vbox`, cloned `.vdi`)
- `build/zeek-logs/` — collected Zeek output (conn.log, http.log)
- `host-ssh/config.generated` — SSH client config

### Scripts Library

`scripts/lib.sh` provides shared helpers used by all bash scripts: repo path resolution, YAML parsing via embedded Python, logging functions (`log_info`, `log_error`, `log_warn`, `log_ok`, `die`), `vm_exists`/`vm_status`/`vm_running` wrappers around `VBoxManage`, `mac_to_vbox` for colon-stripping, and port availability checks.

### Demo Application

- `server/app.py` — minimal HTTP server on port 8080: GET /hello → 200, POST /submit → 200, * → 404
- `client/client_demo.py` — sends fixed sequence of 3 requests with 0.5s delays (for distinguishable Zeek timestamps); validates response codes
- `scripts/verify_logs.py` — parses Zeek JSON logs, checks for expected GET /hello, POST /submit, GET /missing traffic
- `zeek/policy/json-logs.zeek` — loads HTTP + DNS analyzers, enables JSON logging

## STAN Pipeline (`stan/`)

Trains an autoregressive synthesizer on real network flows and generates synthetic traffic in the same schema. Three commands, all via `python -m stanlab` (the Makefile wraps them):

```bash
make preprocess TAG=x SELECT='release=UWF-ZeekData24 "week=2024-03-03 - 2024-03-10"'
make train      TAG=x EPOCHS=50
make generate   TAG=x ROWS=10000
make test       # encoding/windowing round-trip checks
```

**Two data facts that drive the workflow** (both documented in `stan/README.md`):

1. **STAN models one host.** The feature vector carries a single IP (the *remote* end) plus a direction flag; the other endpoint is the anchor, implicitly. Feeding it multi-host traffic silently discards the destination IP for every flow the anchor isn't part of. Always pass `--anchor-ip`.
2. **UWF weekly captures are ~100% one class.** `2024-03-03` is 100% attack (15 attacker hosts, port 4848 credential brute-force); `2024-10-27` is 100% benign (98% DNS). To model a host doing both, `--overlay` shifts one week onto the other's timeline, snapped to whole days so hour-of-day (feature 0) survives. `stanlab/overlay.py` holds `align_onto()` and `filter_anchor()`.

Key structure — see `stan/README.md` for the full data-format spec:

- **`stanlab/datasets/`** — the pluggability seam. Each adapter maps its dataset's native schema onto a **canonical flow frame** (`ts, src_ip, dst_ip, src_port, dst_port, proto, duration, bytes, pkts, label`) via `load()`, and back again via `emit()`. Adding a dataset = one file + one line in `datasets/__init__.py`. Nothing else is dataset-aware.
- **`stanlab/encoding.py`** — canonical ↔ STAN's feature vector. Encode and decode live in one class deliberately: upstream split them across two methods that drifted apart. Normalization constants are **fitted per dataset** and persisted to `encoding.json` (upstream hardcoded UGR'16 statistics, which is what destabilized the mixture-density heads on other data).
- **The feature width is not a constant.** 16 fixed core columns plus a one-hot block for the class labels the encoder fitted, so `model.dim_in` in `config/stan.yaml` describes the core only and `Config.model_kwargs(encoder)` returns the real layout. The label is generated *second*, right after hour-of-day, so port, protocol and volume are all conditioned on whether the flow is attack traffic. Changing the label vocabulary invalidates existing checkpoints.
- **`stanlab/model/`** — vendored from ShengzheXu/stan (`stannetflow/synthesizers/`), trimmed to the netflow path. Several upstream bugs are fixed here; `stan/README.md` § Provenance lists them. The most consequential: `sample()` now routes through `_fill_variable_i`, without which generated ports, protocol and direction all decode wrong.
- **Artifacts** — `build/prepared/<tag>/` (train.csv + encoding.json), `build/runs/<tag>/` (checkpoints + train_loss.csv), `build/generated/<tag>.parquet`. Both `stan/data/` and `stan/build/` are gitignored.

Reference checkout of the original research code lives outside this repo at `../stan` — not a dependency, and not kept in sync.

## NetShare baseline (`netshare/`)

Generates NetShare (DoppelGANger) twins of STAN's per-anchor traces so the two synthesizers compare on identical inputs. Shares no code with `stan/`; the interface is the trace files in `stan/build/traces` and the canonical schema.

```bash
make env       # once: NetShare's own conda env (pins gensim 3.8.3; built from a patched sdist)
make export    # ../stan/build/traces -> build/inputs/<anchor>/
make train     # local; or `make bundle` + aws_run.sh on EC2
make import    # -> build/twins/<anchor>.parquet
```

- `bridge.py` (pandas only) does export/import; `driver.py` runs inside NetShare's env. Never import one from the other.
- Series key is (dst_ip, 20-flow window) with the label as a series column; the anchor source IP is restored on import, not generated. `netshare/README.md` explains why the default five-tuple key fails on Zeek logs.
- Training length is a step budget; batch = min(100, series) because DoppelGANger's loader drops partial batches.

## Prerequisites

- `x86/`: x86_64 Linux with VT-x/AMD-V exposed (on AWS: bare-metal `*.metal` instance), Ubuntu/Debian preferred (bootstrap uses `apt-get`), Python 3.9+. `make bootstrap` installs VirtualBox, qemu-utils, genisoimage, Python YAML/Jinja2, downloads + converts the cloud image.
- `stan/`: Python 3.9+ with torch, pandas, numpy, pyarrow, pyyaml. `make bootstrap` installs them; `make get-data` downloads ~1.6 GB of UWF Zeek data.
