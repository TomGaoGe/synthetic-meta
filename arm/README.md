# UTM Virtual Network Lab

CLI-first framework for creating and managing a three-VM routed virtual network
on macOS Apple Silicon using [UTM](https://mac.getutm.app).

```
┌──────────────────────────────────────────────────────────────────────────┐
│  macOS Host                                                              │
│                                                                          │
│   localhost:2201 ──► client  (10.10.1.2)                                 │
│   localhost:2202 ──► router  (10.10.1.1 / 10.10.2.1)                    │
│   localhost:2203 ──► server  (10.10.2.2)                                 │
│                                                                          │
│   ┌─────────────────────────────────────────────────────────────┐        │
│   │  netA  10.10.1.0/24              netB  10.10.2.0/24         │        │
│   │  (TCP socket :10001)             (TCP socket :10002)        │        │
│   │                                                             │        │
│   │  ┌────────┐    ┌────────────────────┐    ┌────────┐        │        │
│   │  │ client │────│       router       │────│ server │        │        │
│   │  │ .1.2   │    │ .1.1         .2.1  │    │  .2.2  │        │        │
│   │  └────────┘    └────────────────────┘    └────────┘        │        │
│   └─────────────────────────────────────────────────────────────┘        │
└──────────────────────────────────────────────────────────────────────────┘
```

Traffic between client and server **must traverse the router** — they are on
separate L2 segments.

---

## Project layout

| Path | Role |
|------|------|
| `config/lab.yaml` | Lab-wide defaults, networks, VM definitions (IPs, MACs, routes, ports). |
| `config/vm/<name>.yaml` | Optional per-VM overrides (CPU, RAM, disk, …). |
| `cloud-init/templates/*.j2` | Jinja templates for `user-data`, `meta-data`, `network-config`. |
| `scripts/` | Bash automation: bootstrap, `create_vm.sh`, `start_vm.sh`, `wait_for_ssh.sh`, Zeek demo scripts, tests, SSH helpers. |
| `scripts/render_cloud_init.py` | Renders templates from `lab.yaml` (+ VM overrides) into `build/<vm>/`. |
| `build/` | **Generated** (typically gitignored): per-VM `disk.qcow2`, `seed.iso`, rendered cloud-init, AppleScript logs. |
| `build/images/` | Downloaded Ubuntu cloud images — ARM64 and AMD64 (after `make bootstrap`). |
| `host-ssh/config.generated` | SSH client config for `ssh client` / `ssh router` / `ssh server`. |
| `docs/` | Architecture, troubleshooting, and platform notes. |
| `server/app.py` | Minimal HTTP server for the Zeek demo (deployed to server VM). |
| `client/client_demo.py` | HTTP client script for the Zeek demo (deployed to client VM). |
| `zeek/policy/` | Zeek policy scripts (e.g. `json-logs.zeek` for JSON log output). |
| `build/zeek-logs/` | Collected Zeek logs after running the demo (generated). |
| `Makefile` | Entry points: `bootstrap`, `up`, `start`, `wait-ssh`, `test`, `destroy`, … |
| `bootstrap.sh` | Installs `cdrtools`, `qemu` (for `qemu-img`), `pip3` packages `pyyaml` / `jinja2`, cloud images (ARM64 + AMD64), `utmctl` symlink. |
| `requirements.txt` | Optional pin list for Python deps used by `render_cloud_init.py`. |

---

## Prerequisites

| Requirement | Version | Install |
|-------------|---------|---------|
| macOS | Apple Silicon (ARM64) | — |
| UTM | 4.5+ | `brew install --cask utm` or [mac.getutm.app](https://mac.getutm.app) |
| Homebrew | any | [brew.sh](https://brew.sh) |
| Python 3 | 3.9+ | Xcode CLT or `brew install python` |

Everything else is installed automatically by `make bootstrap`.

## First-Time Setup

```bash
cd /path/to/Capstone

# Install host deps, download Ubuntu cloud images (ARM64 + AMD64, ~1.2 GB total),
# symlink utmctl
make bootstrap

# Create all three VMs, boot them, and wait until SSH is reachable
make up
```

`make up` usually finishes in about 1–2 minutes for the ARM64 VMs (client,
server). The **router is AMD64** (required for Zeek) and runs under QEMU TCG
emulation, so it takes **3–5 minutes** to boot. Default cloud-init skips `apt`
dist-upgrade and does not force a reboot; `wait-ssh` waits until
`cloud-init status` is `done` so SSH is stable. When it finishes you'll see:

```
All VMs are up and reachable via SSH.
  make ssh-client   make ssh-router   make ssh-server
```

Run the validation suite to confirm everything works:

```bash
make test
```

### Installing Zeek (one-time)

After the VMs are up, install Zeek on the router:

```bash
make install-zeek
```

This adds the Zeek APT repository and installs Zeek on the AMD64 router VM.
Expect **5–10 minutes** due to emulation overhead. Only needs to run once (or
after `make rebuild`).

---

## Day-to-Day Usage

### Starting the VMs

If the VMs already exist but are stopped (e.g. after a reboot or `make down`):

```bash
make start          # boots router first, then client + server
make wait-ssh       # blocks until SSH is reachable on all three
```

Or combine both:

```bash
make up             # idempotent — skips creation if VMs exist, starts + waits
```

> **Start order matters.** The router must start before client and server
> because it hosts the TCP socket listeners that form the lab network segments.
> `make start` handles this automatically.

### Stopping the VMs

```bash
make down           # gracefully stop all VMs (alias for make stop)
```

### SSH Access

```bash
make ssh-client     # SSH into client  (localhost:2201)
make ssh-router     # SSH into router  (localhost:2202)
make ssh-server     # SSH into server  (localhost:2203)
```

Or connect manually:

```bash
ssh -i ~/.ssh/id_ed25519 -p 2201 labuser@localhost   # client
ssh -i ~/.ssh/id_ed25519 -p 2202 labuser@localhost   # router
ssh -i ~/.ssh/id_ed25519 -p 2203 labuser@localhost   # server
```

You can also `Include` the generated config in your `~/.ssh/config`:

```
Include /path/to/Capstone/host-ssh/config.generated
```

Then simply: `ssh client`, `ssh router`, `ssh server`.

### Checking Status

```bash
make status
```

```
VM           STATUS
---          ------
router       started
client       started
server       started
```

### Running Tests

```bash
make test
```

Validates: SSH reachability, hostnames, ping between all pairs (including
client ↔ server through the router), route tables, and IP forwarding on the
router. Prints a pass/fail summary.

### Running the Zeek Demo

Once Zeek is installed (`make install-zeek`), run the full end-to-end demo:

```bash
make demo
```

This single command:

1. Verifies the router is running x86_64 (`check-platform`)
2. Deploys `server/app.py` and `client/client_demo.py` to VMs (`deploy`)
3. Starts the HTTP server on the server VM (`start-server`)
4. Starts Zeek capture on the router (`start-zeek`)
5. Runs the client script which sends GET/POST requests through the router (`run-client`)
6. Stops Zeek and flushes logs (`stop-zeek`)
7. Copies Zeek logs to `build/zeek-logs/` on the host (`collect-logs`)
8. Verifies `conn.log` and `http.log` contain the expected traffic (`verify`)

You can also run individual steps:

```bash
make deploy         # SCP apps to VMs
make start-server   # start HTTP server on server VM
make start-zeek     # start Zeek on router
make run-client     # send demo requests from client
make stop-zeek      # stop Zeek on router
make collect-logs   # SCP Zeek logs to host
make verify         # check logs match expected traffic
```

Collected logs are in `build/zeek-logs/` (JSON format, one entry per line).

### Rebuilding from Scratch

```bash
make rebuild        # destroy + up in one step
```

Or manually:

```bash
make destroy        # delete all VMs and build artifacts
make up             # recreate everything fresh
```

---

## Make Targets Reference

| Target | Description |
|--------|-------------|
| `make help` | Show all available targets |
| `make bootstrap` | Install host deps, download cloud image, symlink utmctl |
| `make validate` | Check host environment readiness |
| `make create` | Create all VMs (idempotent) |
| `make start` | Start all VMs (router first) |
| `make stop` | Stop all VMs |
| `make up` | Create + start + wait for SSH |
| `make down` | Stop all VMs |
| `make destroy` | Delete all VMs and build artifacts |
| `make rebuild` | Destroy then recreate everything |
| `make ssh-client` | SSH into client |
| `make ssh-router` | SSH into router |
| `make ssh-server` | SSH into server |
| `make test` | Run connectivity and configuration tests |
| `make status` | Show VM statuses |
| `make ssh-config` | Regenerate host SSH config |
| **Zeek Demo** | |
| `make check-platform` | Verify router VM is running x86_64 |
| `make install-zeek` | Install Zeek on the router (one-time, slow) |
| `make deploy` | Deploy server and client apps to VMs |
| `make start-server` | Start HTTP demo server on server VM |
| `make start-zeek` | Start Zeek capture on router |
| `make run-client` | Run client demo requests |
| `make stop-zeek` | Stop Zeek capture on router |
| `make collect-logs` | Copy Zeek logs from router to host |
| `make verify` | Verify Zeek logs contain expected traffic |
| `make demo` | Run the full Zeek demo end-to-end |

---

## VM Details

| VM | Lab IP(s) | SSH Port | Role | Arch |
|----|-----------|----------|------|------|
| **client** | 10.10.1.2 (netA) | 2201 | End host on netA | ARM64 |
| **router** | 10.10.1.1 (netA), 10.10.2.1 (netB) | 2202 | Forwarding gateway + Zeek observer | **AMD64** |
| **server** | 10.10.2.2 (netB) | 2203 | End host on netB | ARM64 |

- **Username:** `labuser`
- **Auth:** SSH key (`~/.ssh/id_ed25519`)
- **OS:** Ubuntu Server 24.04 (ARM64 for client/server, AMD64 for router)
- **Specs:** 2 vCPU, 2 GB RAM, 20 GB disk (configurable in `config/lab.yaml`)
- **Router extras:** IP forwarding enabled, `tcpdump`, `nftables`, `iptables`
  pre-installed, Zeek installed via `make install-zeek`

> **Why AMD64 for the router?** Zeek does not provide ARM64 packages. The
> router runs under QEMU TCG software emulation on Apple Silicon, which is
> slower (~5-10x) but fully functional. See
> [docs/platform-notes.md](docs/platform-notes.md) for details.

### Routing model

- **Management (`mgmt`)** — QEMU user networking (DHCP). This carries host↔guest
  SSH port forwards and is where the **default route** for apt and general
  internet traffic lives.
- **Lab NICs (`netA` / `netB`)** — QEMU **TCP socket** links (localhost ports
  `10001` / `10002`). Client and server get **static** lab addresses and
  **only static routes to the other lab subnet** via the router (see
  `config/lab.yaml`). They do **not** get a second default route on a lab
  interface; that pattern breaks netplan on Ubuntu 24.04.

## Configuration

All settings live in `config/lab.yaml`. Key sections:

- **`lab.defaults`** — CPU, RAM, disk, OS image, SSH key, default packages
- **`lab.networks`** — Network segments with TCP socket ports and subnets
- **`lab.vms`** — Per-VM interfaces, IPs, routes, port forwards, extra packages

Per-VM overrides can be placed in `config/vm/<name>.yaml`.

### Changing the Guest OS

1. Edit `config/lab.yaml`:
   - `lab.defaults.os` — default arch, cloud image URL, and filename (applies to all VMs without an override)
   - `lab.vms.<name>.os` — per-VM override (e.g. the router uses AMD64)
2. The cloud image must support cloud-init with NoCloud datasource.
3. Re-run `make bootstrap` to download any new images, then `make rebuild`.

Individual VMs can use different architectures. The framework automatically
selects the correct QEMU backend (hypervisor for native, TCG for cross-arch).

### Cloud-init and SSH reliability (`lab.defaults.cloud_init`)

| Key | Default | Effect |
|-----|---------|--------|
| `package_update` | `false` | If `true`, runs `apt update` on first boot. |
| `package_upgrade` | `false` | If `true`, runs full upgrade (slower, more failure modes). |
| `reboot_after_provision` | `false` | If `true`, reboots after cloud-init (can race with naive SSH waits). |

Set `reboot_after_provision: true` only if you need a post-provision reboot;
`make up` waits for `cloud-init` to finish first, but the reboot still drops
active sessions. After changing these keys, run `make rebuild` so new seed ISOs
are applied.

### Changing VM Resources

Edit the VM entry in `lab.yaml` or add overrides in `config/vm/<name>.yaml`:

```yaml
# config/vm/router.yaml
cpu: 4
memory: 4096
disk: 40960
```

Then `make rebuild` to apply.

---

## Architecture (summary)

- **Backend**: QEMU with hypervisor acceleration for native-arch VMs (ARM64)
  and TCG software emulation for cross-arch VMs (AMD64 router). Not Apple
  Virtualization-only mode, so custom netdevs can be injected.
- **NICs**: UTM’s own network interface list is cleared; **every** NIC is added
  via **QEMU additional arguments** (workaround for an AppleScript port-forward
  bug). That includes user networking + `hostfwd` for SSH
  (`localhost:220x → guest:22`) and **TCP socket** netdevs for the lab.
- **Lab links**: The router **listens** on `127.0.0.1:10001` (netA) and
  `127.0.0.1:10002` (netB); client and server **connect** to those ports so
  each segment is a point-to-point L2 link without relying on macOS vmnet.
- **Disks**: Boot disk is a resized Ubuntu **cloud** `qcow2` under `build/<vm>/`.
  The **NoCloud** seed (`cidata`) is a second **UTM-registered drive** pointing
  at `build/<vm>/seed.iso` (required for macOS sandbox access; see docs).
- **Provisioning**: Jinja templates in `cloud-init/templates/` →
  `render_cloud_init.py` → `mkisofs` seed ISO; defaults in `lab.yaml` favor a
  fast first boot (`cloud_init` keys) and stable SSH (`wait_for_ssh.sh` waits
  for `cloud-init status: done`).
- **VM creation**: AppleScript (`osascript`) — `utmctl` has no create API.
- **Lifecycle**: `utmctl` for start/stop/status/delete.

See [docs/architecture.md](docs/architecture.md) for diagrams and data flow.

## Documentation

| Document | Contents |
|----------|----------|
| [docs/architecture.md](docs/architecture.md) | Repo layout, data flow, QEMU networking (TCP lab sockets), cloud-init, sandbox drives, `wait_for_ssh` phases. |
| [docs/troubleshooting.md](docs/troubleshooting.md) | UTM/SSH/cloud-init issues, seed EPERM, routing mistakes, lab port checks. |
| [docs/platform-notes.md](docs/platform-notes.md) | AMD64 router requirement, mixed-architecture setup, performance notes, adaptation guide. |

## Troubleshooting

See [docs/troubleshooting.md](docs/troubleshooting.md) for common issues.

Quick checks:

```bash
# Is UTM running?
pgrep -x UTM || open -a UTM

# Are SSH ports listening?
lsof -iTCP:2201 -sTCP:LISTEN
lsof -iTCP:2202 -sTCP:LISTEN
lsof -iTCP:2203 -sTCP:LISTEN

# Are lab network sockets connected?
lsof -iTCP:10001 -P
lsof -iTCP:10002 -P

# VM not booting? Check serial console:
utmctl start <vm_name>
# read the PTTY shown by:
utmctl attach <vm_name>

# Cloud-init logs inside a VM:
make ssh-<vm_name>
sudo cat /var/log/cloud-init-output.log
cloud-init status
```

## Known Limitations

1. **No `utmctl create`** — VM creation uses AppleScript; UTM.app must be
   running but no GUI interaction is needed.
2. **UTM AppleScript port-forward bug** — port forwards can't be set via
   AppleScript's configuration record (error -1700), so all networking is
   handled via QEMU additional arguments.
3. **Start order dependency** — the router must start before client/server
   because it hosts TCP socket listeners. `make start` handles this
   automatically.
4. **First boot time** — defaults favor a quick, stable bring-up (no
   dist-upgrade, no forced reboot). Enabling `package_upgrade` or
   `reboot_after_provision` in `lab.defaults.cloud_init` lengthens first boot;
   increase the `wait_for_ssh.sh` timeout if needed (second argument).
5. **UTM.app must be running** — `utmctl` communicates with UTM via IPC.
6. **AMD64 router emulation is slow** — the router runs under QEMU TCG
   emulation (~5-10x slower than native). Boot takes 3-5 minutes and Zeek
   installation takes 5-10 minutes. See [docs/platform-notes.md](docs/platform-notes.md).

## v2 Improvements

- Ansible playbooks for post-boot configuration management
- Vagrant-style `utm up` CLI wrapper
- Snapshot/restore support via utmctl
- Multi-topology support (mesh, ring) defined in YAML
- Automated packet capture analysis pipeline on router
- Support for additional guest OS families (Debian, Alpine, Fedora)
- CI integration with headless UTM testing
