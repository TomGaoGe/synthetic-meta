# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

CLI-first framework for creating and managing a three-VM routed virtual network lab on macOS Apple Silicon using UTM and QEMU. Topology: client (10.10.1.2) ↔ router (10.10.1.1/10.10.2.1) ↔ server (10.10.2.2), with Zeek traffic analysis on the router.

## Common Commands

```bash
# One-time setup
make bootstrap          # Install host deps, download cloud images, generate SSH key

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
make demo               # End-to-end: install Zeek, deploy apps, capture, verify logs
# Individual demo steps: check-platform, install-zeek, deploy, start-server,
#                        start-zeek, run-client, stop-zeek, collect-logs, verify
```

## Architecture

### Networking Model

- **Management**: QEMU user networking with hostfwd SSH (localhost:2201/2202/2203). Default routes stay on this interface for internet/apt access.
- **Lab segments**: TCP socket netdevs on localhost loopback — no vmnet.
  - netA (10.10.1.0/24): router listens on TCP 10001; client connects
  - netB (10.10.2.0/24): router listens on TCP 10002; server connects
  - **Router must start first** — Makefile enforces this by waiting on ports 10001/10002
- Traffic between client and server **must traverse the router** (separate L2 segments)

### VM Architecture Mix

- **client, server**: ARM64 native (Apple Hypervisor, full speed)
- **router**: AMD64 emulated via QEMU TCG (~5-10x slower) — required because Zeek has no ARM64 Linux packages

### VM Creation Flow

1. `scripts/render_cloud_init.py` — reads `config/lab.yaml` + per-VM overrides, renders Jinja2 templates → `build/<vm>/`
2. `scripts/create_seed_iso.sh` — builds NoCloud seed ISO from rendered templates
3. `scripts/create_vm.sh` — AppleScript creates VM with both boot disk and seed ISO registered as UTM drives (required for macOS sandbox access)
4. AppleScript clears UTM's network list and injects QEMU args for socket TCP netdevs

### Configuration

- `config/lab.yaml` — single source of truth for all VM specs, network topology, IPs, MACs, routes, packages, SSH port forwards
- `config/vm/*.yaml` — optional per-VM overrides (CPU/RAM/disk/cloud-init flags)
- Netplan uses MAC-based interface matching (deterministic MACs: 52:54:00:xx:xx:xx) to avoid PCI order dependencies

### Key Design Constraints

- **Seed ISO as UTM drive**: Passing seed ISO only via raw QEMU args hits EPERM on macOS sandbox; must register as a UTM drive
- **No `utmctl create`**: UTM doesn't support CLI VM creation; AppleScript + `osascript` is the only headless path
- **AppleScript port-forward bug**: UTM's AppleScript port-forward functionality is broken; all port forwards are set via QEMU additional args instead
- **Idempotency**: All create/start/stop operations check existing state before acting

### Build Artifacts

All generated artifacts go to `build/` (gitignored):
- `build/images/` — downloaded Ubuntu cloud images
- `build/<vm>/` — disk.qcow2, seed.iso, rendered cloud-init files, create_vm.applescript
- `build/zeek-logs/` — collected Zeek output (conn.log, http.log)
- `host-ssh/config.generated` — SSH client config

### Scripts Library

`scripts/lib.sh` provides shared helpers used by all bash scripts: repo path resolution, YAML parsing, logging functions (`log_info`, `log_error`, etc.), UTM helpers (`ensure_utm_running`, `vm_status`, `vm_exists`), and port availability checks.

### Demo Application

- `server/app.py` — minimal HTTP server on port 8080: GET /hello → 200, POST /submit → 200, * → 404
- `client/client_demo.py` — sends fixed sequence of 3 requests with 0.5s delays (for distinguishable Zeek timestamps); validates response codes
- `scripts/verify_logs.py` — parses Zeek JSON logs, checks for expected GET /hello, POST /submit, GET /missing traffic

## Prerequisites

macOS Apple Silicon, UTM 4.5+, Homebrew, Python 3.9+. `make bootstrap` installs everything else.
