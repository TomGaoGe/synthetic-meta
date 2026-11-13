# VirtualBox Virtual Network Lab (x86 Linux)

CLI-first framework for creating and managing a three-VM routed virtual network
on an x86_64 Linux host using [VirtualBox](https://www.virtualbox.org). Designed
for AWS bare-metal EC2 (`c5.metal`, `m5.metal`, `i3.metal`, ...) or any other
x86_64 Linux box with hardware virtualization (VT-x / AMD-V).

This is the x86-Linux counterpart to [`../arm/`](../arm/README.md), which
targets macOS Apple Silicon + UTM. Program behavior and the `make` workflow are
the same; the platform-specific layer (VirtualBox instead of UTM, internal
networks instead of QEMU TCP sockets, `VBoxManage` instead of AppleScript) is
the only thing that changes.

```
┌──────────────────────────────────────────────────────────────────────────┐
│  Linux x86_64 Host (e.g. EC2 *.metal)                                    │
│                                                                          │
│   localhost:2201 ──► client  (10.10.1.2)                                 │
│   localhost:2202 ──► router  (10.10.1.1 / 10.10.2.1)                     │
│   localhost:2203 ──► server  (10.10.2.2)                                 │
│                                                                          │
│   ┌─────────────────────────────────────────────────────────────┐        │
│   │  netA  10.10.1.0/24              netB  10.10.2.0/24         │        │
│   │  (VirtualBox intnet "lab-netA")  (VirtualBox intnet "lab-netB")      │
│   │                                                             │        │
│   │  ┌────────┐    ┌────────────────────┐    ┌────────┐         │        │
│   │  │ client │────│       router       │────│ server │         │        │
│   │  │ .1.2   │    │ .1.1         .2.1  │    │  .2.2  │         │        │
│   │  └────────┘    └────────────────────┘    └────────┘         │        │
│   └─────────────────────────────────────────────────────────────┘        │
└──────────────────────────────────────────────────────────────────────────┘
```

Traffic between client and server **must traverse the router** — they are on
separate VirtualBox internal networks with no shared L2.

---

## Prerequisites

| Requirement | Version | Notes |
|-------------|---------|-------|
| Host OS | Ubuntu 22.04+ (Debian-family) | `apt-get`-based; other distros need manual package install |
| Arch | x86_64 | |
| CPU virtualization | VT-x or AMD-V **exposed to the OS** | On AWS this means a **bare-metal** instance family (`*.metal`). Regular EC2 instances will not work — VirtualBox cannot nest under the Xen/Nitro hypervisor. |
| VirtualBox | 7.x | Installed by `make bootstrap` (`apt-get install virtualbox`) |
| Python 3 | 3.9+ | Plus `python3-yaml`, `python3-jinja2` (installed by bootstrap) |

Everything else is installed automatically by `make bootstrap`.

---

## Launching on AWS (from your laptop)

`aws/ec2_lab.sh` standardizes the EC2 side: it launches an Ubuntu 24.04
`*.metal` host (60 GB gp3 root, SSH open only to your current IP, auto power-off
4 h after each boot), syncs this `x86/` directory to it, and runs `make` targets
there. Needs AWS CLI v2 configured (`aws configure` or `aws sso login`).

```bash
cd x86
aws/ec2_lab.sh up                          # launch + make bootstrap on the host (~15–25 min)
aws/ec2_lab.sh run up test                 # build the 3-VM lab and validate it
aws/ec2_lab.sh run install-zeek demo       # Zeek capture demo
aws/ec2_lab.sh fetch-logs                  # → build/zeek-logs-aws/
aws/ec2_lab.sh stop                        # stop paying for compute (~$4/h for c5.metal)
```

Override defaults with env vars, e.g. `INSTANCE_TYPE=m5zn.metal AWS_REGION=us-east-2 aws/ec2_lab.sh up`.
New AWS accounts usually have a vCPU quota below what a metal instance needs
(c5.metal = 96, m5zn.metal = 48); the script checks and prints the quota-increase
command. `aws/ec2_lab.sh --help` lists all commands.

## First-Time Setup (on the Linux host)

```bash
cd /path/to/Capstone/x86

# Install host deps, verify VT-x, download Ubuntu 24.04 amd64 cloud image,
# convert it to a resized base VDI, generate an ed25519 SSH key.
make bootstrap

# Create all three VMs, boot them headless, wait until SSH is reachable
make up
```

`make up` finishes in roughly 1–2 minutes on a `.metal` host — all three VMs
run natively under VT-x, so there's no cross-arch emulation penalty. Default
cloud-init skips `apt` upgrades and does not reboot; `wait-ssh` waits until
`cloud-init status` reports `done` so SSH is stable. When it's ready:

```
All VMs are up and reachable via SSH.
  make ssh-client   make ssh-router   make ssh-server
```

Run the validation suite:

```bash
make test
```

### Installing Zeek (one-time)

```bash
make install-zeek
```

Adds the Zeek OBS APT repo and installs Zeek on the router VM. Much faster
than the arm/UTM variant because the router is native x86_64 — expect
**1–2 minutes** instead of 5–10.

---

## Day-to-Day Usage

### Starting and stopping

```bash
make start          # boot router first, then client + server (headless)
make wait-ssh       # block until SSH is reachable on all three
make up             # == create + start + wait-ssh, idempotent
make down           # graceful ACPI shutdown of all VMs
```

### SSH access

```bash
make ssh-client     # SSH into client  (127.0.0.1:2201)
make ssh-router     # SSH into router  (127.0.0.1:2202)
make ssh-server     # SSH into server  (127.0.0.1:2203)
```

Or include the generated config:

```
Include /path/to/Capstone/x86/host-ssh/config.generated
```

Then: `ssh client`, `ssh router`, `ssh server`.

### Status

```bash
make status
```

```
VM           STATUS
---          ------
router       running
client       running
server       running
```

### Zeek demo (end-to-end)

After `make install-zeek`, run the full pipeline:

```bash
make demo
```

Which executes:

1. `deploy` — SCP `server/app.py` and `client/client_demo.py` to the VMs
2. `start-server` — launch the HTTP server on the server VM (port 8080)
3. `start-zeek` — start Zeek live capture on the router (`-i any`)
4. `run-client` — send GET /hello, POST /submit, GET /missing through the router
5. `stop-zeek` — stop Zeek and flush logs
6. `collect-logs` — SCP Zeek logs to `build/zeek-logs/`
7. `verify` — parse JSON logs, confirm expected traffic is present

Each step is also available as a standalone target.

### Rebuilding from scratch

```bash
make rebuild        # destroy + up
```

---

## Make Targets

| Target | Description |
|--------|-------------|
| `make help` | Show all targets |
| `make bootstrap` | Install deps, download image, build base VDI |
| `make validate` | Check host readiness |
| `make create` | Create all VMs (idempotent) |
| `make start` | Start all VMs (router first) |
| `make stop` / `make down` | ACPI shutdown |
| `make up` | Create + start + wait for SSH |
| `make destroy` | Delete all VMs and build artifacts |
| `make rebuild` | Destroy then recreate |
| `make ssh-client` / `ssh-router` / `ssh-server` | SSH into a VM |
| `make ssh-config` | Regenerate host SSH config |
| `make status` | Show VM states (via `VBoxManage`) |
| `make test` | Connectivity + routes + forwarding checks |
| **Zeek demo** | |
| `make install-zeek` | Install Zeek on router (one-time) |
| `make deploy` | SCP apps to VMs |
| `make start-server` / `start-zeek` / `run-client` / `stop-zeek` | Individual steps |
| `make collect-logs` / `verify` | Retrieve & verify Zeek logs |
| `make demo` | Full end-to-end Zeek pipeline |

---

## VM Details

| VM | Lab IP(s) | SSH Port | Role | Arch |
|----|-----------|----------|------|------|
| **client** | 10.10.1.2 (netA) | 2201 | End host on netA | amd64 |
| **router** | 10.10.1.1 (netA), 10.10.2.1 (netB) | 2202 | Gateway + Zeek observer | amd64 |
| **server** | 10.10.2.2 (netB) | 2203 | End host on netB | amd64 |

- **Username:** `labuser`
- **Auth:** SSH key (`~/.ssh/id_ed25519`)
- **OS:** Ubuntu Server 24.04 amd64
- **Specs:** 2 vCPU, 2 GB RAM, 20 GB disk — scale up by editing
  `config/lab.yaml` or per-VM overrides in `config/vm/<name>.yaml`
- **Router extras:** IP forwarding enabled; `tcpdump`, `nftables`, `iptables`
  pre-installed; Zeek via `make install-zeek`

### Routing model

- **Management (`mgmt`)** — VirtualBox **NAT** on NIC1, with a host-port
  forward (`--natpf1 "ssh,tcp,127.0.0.1,220x,,22"`). Carries host→guest SSH
  and the guest's **default route** (so `apt` works).
- **Lab NICs (`netA` / `netB`)** — VirtualBox **internal networks** (`intnet`)
  named `lab-netA` / `lab-netB`. Client and server get **static** lab
  addresses and **only static routes to the other lab subnet via the router**
  (see `config/lab.yaml`). No second default route on a lab NIC — that pattern
  breaks netplan on Ubuntu 24.04.

---

## Project Layout

| Path | Role |
|------|------|
| `Makefile` | Entry points: `bootstrap`, `up`, `start`, `test`, `destroy`, `demo`, … |
| `bootstrap.sh` | Installs apt deps, verifies VT-x, downloads cloud image, converts to VDI |
| `config/lab.yaml` | Lab-wide defaults, networks, VM definitions (IPs, MACs, routes, ports) |
| `config/vm/<name>.yaml` | Optional per-VM overrides (CPU, RAM, disk) |
| `cloud-init/templates/*.j2` | Jinja templates for `user-data`, `meta-data`, `network-config` |
| `scripts/` | Bash + Python automation (see below) |
| `build/` | **Generated / gitignored** — rendered cloud-init, seed ISOs, VM VDIs, Zeek logs |
| `build/images/` | Downloaded cloud image (`.img`) + converted base VDI (`.vdi`) |
| `host-ssh/config.generated` | SSH client config for `ssh {client,router,server}` |
| `client/client_demo.py` | HTTP client script (deployed to client VM) |
| `server/app.py` | HTTP server (deployed to server VM) |
| `zeek/policy/json-logs.zeek` | Zeek policy — JSON logs, load HTTP + DNS |

### Scripts

| Script | Purpose |
|--------|---------|
| `lib.sh` | Shared helpers: paths, logging, YAML parsing, VBoxManage wrappers |
| `validate_host_env.sh` | Checks VT-x, VirtualBox, vboxdrv, qemu-img, genisoimage, Python deps |
| `create_vm.sh` | Full VBoxManage VM creation sequence |
| `create_seed_iso.sh` | Builds NoCloud seed ISO with `genisoimage` |
| `start_vm.sh` / `stop_vm.sh` / `delete_vm.sh` | Lifecycle (headless start, ACPI shutdown, `unregistervm --delete`) |
| `render_cloud_init.py` | Renders Jinja templates from `lab.yaml` → `build/<vm>/` |
| `generate_ssh_config.sh` | Writes `host-ssh/config.generated` |
| `wait_for_ssh.sh` | Waits until SSH + cloud-init are both ready |
| `ssh_vm.sh` | SSH into a VM via the generated config |
| `run_tests.sh` | Connectivity / hostname / ping / routes / forwarding tests |
| `install_zeek_router.sh` | Adds Zeek APT repo and installs on router (via SSH) |
| `run_zeek_router.sh` | Starts Zeek live capture on router |
| `stop_zeek_router.sh` | Stops Zeek and flushes logs |
| `collect_zeek_logs.sh` | SCPs Zeek logs from router → `build/zeek-logs/` |
| `verify_logs.py` | Parses JSON Zeek logs; checks for expected client→server traffic |

---

## Architecture (summary)

- **Hypervisor** — VirtualBox with VT-x / AMD-V. All three VMs run natively
  x86_64 (no cross-arch emulation like the arm/UTM variant needs).
- **Disk** — Ubuntu 24.04 amd64 cloud image converted once to VDI
  (`qemu-img convert -O vdi`), resized to the configured disk size, and then
  per-VM cloned with `VBoxManage clonemedium`.
- **NICs** — NIC1 is `nat` with a `--natpf1` SSH port forward (host
  `127.0.0.1:220x` → guest port 22). NIC2 (and NIC3 on the router) are
  `intnet`, giving each lab segment an isolated L2 with no host bridging and
  no IP on the host side.
- **Provisioning** — NoCloud seed ISO built by `genisoimage` from
  `render_cloud_init.py` output; attached as a SATA DVD drive alongside the
  boot VDI. `wait_for_ssh.sh` waits for `cloud-init status: done`.
- **VM lifecycle** — `VBoxManage createvm / modifyvm / storageattach` for
  create; `VBoxManage startvm --type headless` for boot; `controlvm
  acpipowerbutton` for graceful stop; `unregistervm --delete` for destroy.

---

## Configuration

All settings live in `config/lab.yaml`:

- **`lab.defaults`** — CPU, RAM, disk, OS image, SSH key, default packages,
  cloud-init flags
- **`lab.networks`** — Network segments (`nat` for mgmt, `intnet` for lab,
  with `intnet_name`, subnet, gateway)
- **`lab.vms`** — Per-VM interfaces (network + MAC + IP), routes, SSH port
  forward, extra packages, `ip_forwarding`

Per-VM overrides go in `config/vm/<name>.yaml`.

After any config change that affects VM hardware, cloud-init, or networking,
run `make rebuild` to apply.

### Cloud-init flags (`lab.defaults.cloud_init`)

| Key | Default | Effect |
|-----|---------|--------|
| `package_update` | `false` | Run `apt update` on first boot |
| `package_upgrade` | `false` | Run full upgrade (slower) |
| `reboot_after_provision` | `false` | Reboot after cloud-init |

---

## Troubleshooting

Quick checks:

```bash
# VirtualBox installed and kernel module loaded?
VBoxManage --version
lsmod | grep vboxdrv

# CPU virtualization exposed?
grep -E 'vmx|svm' /proc/cpuinfo | head -1   # empty → not on a .metal instance

# List VirtualBox VMs
VBoxManage list vms
VBoxManage list runningvms

# SSH port forwards bound?
ss -ltn | grep -E ':(2201|2202|2203)\b'

# Serial/VM state inspection
VBoxManage showvminfo <vm> --machinereadable | grep -E 'VMState|natnet|intnet'

# Guest cloud-init status
make ssh-<vm>
sudo cat /var/log/cloud-init-output.log
cloud-init status
```

### Common issues

- **`vboxdrv` not loaded** — run `sudo /sbin/vboxconfig` after installing
  `linux-headers-$(uname -r)` and `dkms`. Kernel upgrades sometimes detach the
  module; rebuild with the same command.
- **`VBoxManage: VT-x is disabled`** — you're not on a bare-metal host.
  Regular EC2 instances expose no VT-x to the guest. Switch to a `*.metal`
  instance family.
- **`VERR_VMX_IN_VMX_ROOT_MODE` / "VirtualBox can't operate in VMX root
  mode"** — the KVM module is loaded (kernels ≥ 6.12 grab VT-x as soon as
  `kvm_intel` loads). `sudo modprobe -r kvm_intel kvm`; `make bootstrap` does
  this and blacklists it.
- **`make up` hangs on `wait-ssh`** — check the serial console log first:
  `tail -f build/vms/<vm>/console.log`. The VM may have booted but cloud-init
  failed. `VBoxManage startvm <vm> --type gui` on a workstation, or use
  `VBoxManage controlvm <vm> screenshotpng /tmp/s.png` on a headless host to
  see the console.
- **`make demo` → `verify` FAIL** — confirm the router actually forwards:
  `make ssh-router` then `sudo tcpdump -n -i any host 10.10.1.2 and host 10.10.2.2`
  while running `make run-client`.

---

## Attack Scenarios (labeled dataset generation)

Beyond the plain Zeek demo, the lab can run **attack scenarios** that generate
labeled traffic for ML training. Each scenario pairs a malicious generator with
a **benign twin** (legitimate traffic that looks similar), runs both across the
Zeek sensor on the router, and labels the resulting flows from an out-of-band
ground-truth manifest — never from the traffic itself, so the labels can't leak
into the features.

Topology for scenarios adds an external segment `netC` (10.10.3.0/24) and a `c2`
endpoint (10.10.3.2); the `client` VM doubles as the compromised workstation.
Rebuild after pulling these changes so the new VM/segment exist:

```bash
aws/ec2_lab.sh run rebuild            # or: make rebuild   (on the host)
```

**Protocol tunneling** (ATT&CK T1571/T1572/T1095), using `chisel`:

```bash
make install-chisel                   # one-time, installs chisel on client + c2
make scenario-tunneling               # → build/datasets/tunnel-<ts>/
#   labeled.csv        behavioral features + label (benign | protocol_tunneling)
#   ground_truth.json  attacker/endpoint/port/time window used for labeling
#   zeek/*.log         raw Zeek logs for the run
```

The tunnel is **intermittent**: the implant checks in on an interval, each
check-in opening a chisel tunnel, moving a little data, and tearing it down — so
every check-in is a distinct labeled flow (dozens per host per episode), which is
both realistic and what gives enough samples to train on. Knobs live in
`config/scenarios/tunneling.yaml` (`check_in_interval_s`, `jitter_pct`,
`payload_bytes`, `requests_per_checkin`, and `service_port_match` — the
reality-gap lever that makes the tunnel blend into the benign twin). Randomize
them per episode for a diverse attacker population.

Layout: `config/scenarios/` (parameterized scenarios), `activities/benign` and
`activities/malicious` (generators), `labeling/label_flows.py` (manifest↔Zeek
join). Lateral movement needs per-host segmentation (it's east-west, so a single
router-sensor can't see it) and is a later milestone.

## Known Limitations

1. **Bare-metal required on AWS.** VirtualBox needs VT-x / AMD-V. Use
   `*.metal`, with a root EBS volume of at least 40 GB (the AMI default of
   8 GB is too small for the base VDI plus three clones). Since Feb 2026 AWS
   exposes nested VT-x on C8i/M8i/R8i virtual instances, but that path is
   only documented for KVM/Hyper-V and has not been tested with this lab.
2. **Ubuntu/Debian only in `bootstrap.sh`.** Other distros work but you'll
   install packages manually (`VirtualBox`, `qemu-utils`, `genisoimage`,
   `python3-yaml`, `python3-jinja2`).
3. **VirtualBox kernel module is DKMS-built.** Kernel upgrades may require
   `sudo /sbin/vboxconfig` before VMs will start again.
4. **Internal networks are host-local.** Lab traffic never leaves the host;
   you cannot bridge `lab-netA` / `lab-netB` to a physical NIC without
   reconfiguring the network type.

## Differences vs the arm/UTM variant

| Aspect | `arm/` (macOS + UTM) | `x86/` (Linux + VirtualBox) |
|--------|----------------------|-----------------------------|
| Host | macOS Apple Silicon | x86_64 Linux (bare metal) |
| Hypervisor | UTM + QEMU (Apple Hypervisor for arm64, TCG for amd64 router) | VirtualBox + VT-x/AMD-V |
| VM arch | Mixed (arm64 client/server, amd64 router) | All amd64 |
| Lab links | QEMU TCP socket netdevs (listen/connect on loopback) | VirtualBox internal networks (`intnet`) |
| Mgmt access | QEMU user net + `hostfwd` | VirtualBox NAT + `--natpf1` |
| VM creation | AppleScript (UTM has no create CLI) | `VBoxManage createvm/modifyvm` |
| Router speed | ~5–10× slowdown (TCG emulation) | Native (no slowdown) |
| Cloud-init | NoCloud seed ISO attached as UTM drive | NoCloud seed ISO attached as SATA DVD |
| Start-order coupling | Router must start first to open socket listeners | Router starts first by convention (gateway ready); not strictly required |
