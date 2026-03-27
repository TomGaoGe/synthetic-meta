# Architecture

## Overview

This project automates a three-VM routed network lab on macOS Apple Silicon
using **UTM** with the **QEMU** backend. Goals: CLI-first automation,
reproducible topology, and almost no GUI interaction.

## Repository structure

```
Capstone/
├── Makefile                 # make up, start, wait-ssh, test, destroy, …
├── bootstrap.sh             # Homebrew deps, cloud image download, utmctl symlink
├── config/
│   ├── lab.yaml             # Networks, defaults, VM definitions (MACs, IPs, routes)
│   └── vm/*.yaml            # Optional per-VM overrides
├── cloud-init/templates/      # user-data.j2, meta-data.j2, network-config.j2
├── scripts/
│   ├── lib.sh               # Paths, yaml_get, UTM helpers, logging
│   ├── create_vm.sh         # Disk + seed + AppleScript VM creation
│   ├── create_seed_iso.sh   # mkisofs / xorriso / hdiutil → seed.iso
│   ├── render_cloud_init.py # lab.yaml → build/<vm>/{user-data,meta-data,network-config}
│   ├── start_vm.sh / stop_vm.sh / delete_vm.sh
│   ├── wait_for_ssh.sh      # SSH up, then cloud-init done, then stability check
│   ├── generate_ssh_config.sh → host-ssh/config.generated
│   ├── ssh_vm.sh, run_tests.sh, validate_host_env.sh
├── build/                   # Generated (gitignored): images/, <vm>/disk.qcow2, seed.iso, …
├── host-ssh/                # Generated SSH client config
└── docs/                    # This file + troubleshooting.md
```

**Source of truth:** `config/lab.yaml` (plus `config/vm/<name>.yaml`). Everything
under `build/` is derived and safe to delete (`make destroy`).

## Data flow (high level)

```
lab.yaml  ──► render_cloud_init.py  ──► build/<vm>/user-data, meta-data, network-config
                │
                └──► Jinja templates in cloud-init/templates/

build/<vm>/*.yaml text  ──► create_seed_iso.sh  ──► build/<vm>/seed.iso  (volid cidata)

Ubuntu cloud img  ──► cp + qemu-img resize  ──► build/<vm>/disk.qcow2

disk.qcow2 + seed.iso  ──► UTM AppleScript  ──► VM (two registered drives)
QEMU netdev args       ──► UTM AppleScript  ──► VM (additional QEMU arguments)
```

## Component diagram (runtime)

```
┌─────────────────────────────────────────────────────────────────────────────┐
│  Host (macOS Apple Silicon)                                                 │
│                                                                             │
│  config/lab.yaml ──► render_cloud_init.py ──► build/<vm>/{user-data,…}     │
│                              │                                              │
│                              └──► create_seed_iso.sh ──► build/<vm>/seed.iso │
│                                                                             │
│  create_vm.sh ──► osascript ──► UTM.app  ◄──► utmctl (start/stop/status)     │
│                       │                                                     │
│                       └── VM: drive A = disk.qcow2, drive B = seed.iso       │
│                           QEMU extra args = all NICs (user + socket TCP)     │
│                                                                             │
│  SSH: localhost:2201/2202/2203 ──hostfwd──► guest :22                       │
│  Lab: router LISTEN :10001,:10002 ◄──connect── client / server               │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Backend choice: QEMU (UTM)

We use QEMU (not Apple Virtualization–only Linux) because:

1. **Custom netdevs** — We need `-netdev user` with explicit `hostfwd` and
   `-netdev socket` for lab segments. Apple Virtualization’s Linux path does
   not expose equivalent hooks.
2. **Hypervisor.framework** — UTM still enables hardware acceleration for
   aarch64 guests when `hypervisor: true` is set on the VM.
3. **Deterministic lab topology** — Inter-VM links do not depend on vmnet or
   bridge quirks on Apple Silicon.

## Networking

### UTM vs QEMU

For each VM, **UTM’s configured network interface list is empty**. All NICs are
added only through **QEMU additional arguments** (set in AppleScript). This
works around an AppleScript bug where port-forward fields on UTM’s network
objects fail to coerce (error -1700).

### Management / SSH (every VM)

- **QEMU** `-netdev user,id=mgmt,hostfwd=tcp::<ssh_port>-:22` and matching
  `virtio-net-pci` with the MAC from `lab.yaml` for the `mgmt` interface.
- Guests get DHCP on this NIC (typical user-networking 10.0.2.x space).
- **Default IPv4 route** for apt and traffic to the Mac should stay on this
  NIC. Do not add a competing `to: default` on lab interfaces (see
  `docs/troubleshooting.md`).

### Lab segments netA / netB

Lab links use **TCP socket** netdevs on the **host loopback**, not multicast:

| Segment | Host side | Router | Client / server |
|---------|-----------|--------|-----------------|
| netA | TCP port `10001` | `socket,listen=:10001` | `socket,connect=127.0.0.1:10001` |
| netB | TCP port `10002` | `socket,listen=:10002` | `socket,connect=127.0.0.1:10002` |

The **router must start first** so listeners exist before clients connect.
`make start` enforces order; `Makefile` also waits until ports `10001`/`10002`
are listening before starting client and server.

### Why not vmnet-only?

Shared / bridged vmnet on Apple Silicon has had issues with inter-VM L2
behavior in some setups. Socket TCP netdevs keep the lab entirely in userspace
and match the ports defined in `lab.networks` (`listen_port`, `listener`).

## Guest provisioning (cloud-init)

1. **Image:** Ubuntu Server 24.04 ARM64 cloud image (qcow2), downloaded to
   `build/images/` by `bootstrap.sh`.
2. **Templates:** `cloud-init/templates/*.j2` rendered by `render_cloud_init.py`
   using `lab.yaml` and optional `config/vm/<vm>.yaml`.
3. **NoCloud:** `create_seed_iso.sh` builds `build/<vm>/seed.iso` with volume
   label **`cidata`** containing `user-data`, `meta-data`, `network-config`.
4. **Netplan:** `network-config` matches interfaces by **MAC address** (from
   `lab.yaml`), not by kernel names, so PCI order does not matter.
5. **`lab.defaults.cloud_init`:** Defaults disable `apt` dist-upgrade and
   optional reboot; see README for keys. `user-data` can add `sshd` keepalive
   drop-ins to reduce idle disconnects.

## Disks and macOS sandbox

Each VM has **two drives registered in UTM** at creation time:

1. **Boot:** `build/<vm>/disk.qcow2` (resized cloud image).
2. **Seed:** `build/<vm>/seed.iso` (NoCloud).

Both paths must remain valid while the VM exists. Passing the seed **only** as a
raw `-drive` in QEMU extras (or copying it into the `.utm` bundle without UTM
registering it) often fails with **Operation not permitted** under the app
sandbox. Registering the ISO as a normal UTM drive fixes that.

## VM creation sequence (`create_vm.sh`)

1. Copy base cloud image → `build/<vm>/disk.qcow2`, `qemu-img resize`.
2. Run `render_cloud_init.py` → `build/<vm>/user-data`, `meta-data`,
   `network-config`.
3. Run `create_seed_iso.sh` → `build/<vm>/seed.iso`.
4. Build QEMU argument list for **networking only** (mgmt + socket TCP lab NICs).
5. AppleScript: `make new virtual machine` with `drives:` boot qcow2 **and**
   seed ISO (`POSIX file` paths).
6. Update configuration: RAM, CPU, hypervisor, UEFI; clear UTM network list;
   set QEMU additional arguments to the netdev/device lines from step 4.
7. Confirm VM appears in `utmctl list`.

Generated AppleScript is saved under `build/<vm>/create_vm.applescript` for
debugging.

## Bring-up: `wait_for_ssh.sh`

Used by `make wait-ssh` / `make up`:

1. Poll until SSH accepts connections (`BatchMode=yes`, key auth).
2. Poll until `cloud-init status` reports `status: done` (or fail on `error`).
3. Short second SSH check to catch obvious flaps.

Default timeout is 600 seconds (optional second CLI argument).

## Idempotency and teardown

- `create_vm.sh` skips if `utmctl list` already contains the VM name.
- `start_vm.sh` / `stop_vm.sh` no-op or warn based on current status.
- `delete_vm.sh` stops the VM, removes it from UTM, deletes `build/<vm>/`.
- `bootstrap.sh` skips installed brew packages and existing cloud image file.

## Router observability

The router image includes extra packages and files for future lab work:

- `tcpdump`, `iptables`, `nftables`
- `packet-logger.service` (tcpdump placeholder; not enabled by default)
- `nftables-logging.conf` sample ruleset (load manually if desired)

IP forwarding is enabled via `sysctl.d` when `ip_forwarding: true` on the VM in
`lab.yaml`.
