# Platform Notes: Mixed-Architecture Lab

## Why the Router Must Be AMD64/x86_64

Zeek does not provide ARM64 (aarch64) packages for Linux. Since Zeek must
run on the router to observe forwarded traffic between client and server,
the router VM must use an AMD64/x86_64 Linux image.

The client and server VMs remain on ARM64 for native performance, as they
do not need Zeek.

## How Mixed Architecture Works

The per-VM architecture is configured in `config/lab.yaml`:

```yaml
# Default (used by client, server)
defaults:
  os:
    arch: arm64
    cloud_image_file: ubuntu-24.04-server-cloudimg-arm64.img

# Router override
vms:
  router:
    os:
      arch: amd64
      cloud_image_file: ubuntu-24.04-server-cloudimg-amd64.img
```

`scripts/create_vm.sh` reads the per-VM arch and:

- Sets the UTM/QEMU architecture (`aarch64` or `x86_64`)
- Enables Apple Hypervisor only for native-arch VMs (`arm64` on `arm64` host)
- Uses QEMU TCG software emulation for cross-arch VMs (`amd64` on `arm64` host)

## Performance Implications

QEMU TCG emulation is approximately 5-10x slower than native execution.
Expected timings on Apple Silicon:

| Operation             | ARM64 VM (native) | AMD64 VM (emulated) |
|-----------------------|--------------------|--------------------|
| VM boot               | ~30 seconds        | ~3-5 minutes       |
| Zeek installation     | N/A                | ~5-10 minutes      |
| Running demo traffic  | Instant            | Instant (network)  |

The AMD64 penalty applies to CPU-bound operations on the router.
Network traffic forwarding and Zeek packet capture remain responsive
because the bottleneck is the virtual network, not CPU emulation speed.

## Bootstrap

`make bootstrap` automatically downloads both cloud images:

- `ubuntu-24.04-server-cloudimg-arm64.img` (client, server)
- `ubuntu-24.04-server-cloudimg-amd64.img` (router)

## Architecture Verification

Run `make check-platform` to verify the router is running x86_64:

```
$ make check-platform
[OK]   Router architecture: x86_64
```

If the router was accidentally created with the wrong architecture,
destroy and recreate it:

```
make destroy
make up
```

## Adapting the Demo

### Switching from HTTP to Raw TCP

To observe raw TCP traffic instead of HTTP:

1. Replace `server/app.py` with a simple TCP echo server
2. Replace `client/client_demo.py` with a TCP client that sends fixed data
3. Update `scripts/verify_logs.py` to check only `conn.log` (no `http.log`)
4. Optionally remove `@load base/protocols/http` from `zeek/policy/json-logs.zeek`

Zeek will still generate `conn.log` entries for raw TCP connections.

### Running All VMs as AMD64

If mixed architecture causes issues, set the default arch to `amd64`:

```yaml
defaults:
  os:
    arch: amd64
    cloud_image_url: "https://cloud-images.ubuntu.com/releases/24.04/release/ubuntu-24.04-server-cloudimg-amd64.img"
    cloud_image_file: "ubuntu-24.04-server-cloudimg-amd64.img"
```

All three VMs will use TCG emulation, which is slower but eliminates
any mixed-architecture edge cases.

## Common Failure Modes

| Symptom | Cause | Fix |
|---------|-------|-----|
| Router boot hangs or is very slow | AMD64 emulation on ARM host | Wait longer; increase SSH timeout |
| `make check-platform` reports `aarch64` | Router created before AMD64 config change | `make destroy && make up` |
| Zeek install fails with package errors | APT repo not reachable or arch mismatch | Check internet on router; verify x86_64 |
| No `http.log` in Zeek output | HTTP analyzer not loaded or traffic not seen | Verify `json-logs.zeek` is deployed; check Zeek is running |
| `conn.log` has no demo traffic | Zeek running on wrong interface or not running | Verify with `make check-platform`; check Zeek PID |
| SCP fails during deploy/collect | SSH config not generated | Run `make ssh-config` first |
