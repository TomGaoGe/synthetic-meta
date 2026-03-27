# Troubleshooting

This file complements the [README](../README.md) (quick start, layout, routing
model) and [architecture.md](architecture.md) (QEMU networking, cloud-init,
sandbox drives).

## UTM Not Found / utmctl Not Working

**Symptom**: `utmctl: command not found` or `utmctl list` returns nothing.

**Fix**:
```bash
# Ensure UTM.app is installed
ls /Applications/UTM.app

# Create symlink
sudo ln -sf /Applications/UTM.app/Contents/MacOS/utmctl /usr/local/bin/utmctl

# UTM.app must be running for utmctl to work
open -a UTM
```

## VM Creation Fails via AppleScript

**Symptom**: `osascript` exits with error; VM not created.

**Check**:
1. Is UTM running? `pgrep -x UTM || open -a UTM`
2. Look at the error log: `cat build/<vm>/create_vm_err.log`
3. Does the cloud image exist? `ls -la build/images/`
4. Does the seed ISO exist? `ls -la build/<vm>/seed.iso`

**Common causes**:
- UTM not running when osascript executes
- Cloud image path contains spaces (use absolute paths)
- Disk image is corrupt — re-download: `rm build/images/*.img && make bootstrap`

## QEMU: `Could not open '.../seed.iso': Operation not permitted`

**Symptom**: VM fails to start; QEMU logs show EPERM when opening the NoCloud
seed (path may mention `.utm/Data/` or `build/.../seed.iso` depending on setup).

**Cause**: On macOS, UTM’s sandbox only reliably allows disk images that UTM
registered as **VM drives**. A seed ISO referenced **only** as a raw `-drive`
in “QEMU additional arguments” (or copied into the bundle without being a
registered drive) is often blocked.

**Fix**: Current `scripts/create_vm.sh` registers **two** drives: boot
`disk.qcow2` and `build/<vm>/seed.iso`. Recreate VMs from the repo root:

```bash
make destroy
make up
```

Keep `build/<vm>/seed.iso` in place (and avoid moving the repo) while VMs exist;
otherwise update the second drive path in UTM or regenerate with `make rebuild`.

## SSH Connection Refused

**Symptom**: `make ssh-client` says "Connection refused".

**Check**:
```bash
# Is the VM running?
utmctl status client

# Is the port forwarding active?
lsof -iTCP:2201 -sTCP:LISTEN

# Is cloud-init still running? (with default lab.yaml often ~1–2 min; longer if
# package_upgrade / reboot_after_provision are enabled)
utmctl attach client
# Watch console for cloud-init progress
```

**Fix**: Wait for cloud-init to finish. If it has finished and SSH still
fails:
```bash
# Attach to serial console
utmctl attach client
# Login as labuser (check cloud-init logs)
sudo systemctl status ssh
sudo cat /var/log/cloud-init-output.log
```

## Ping Between VMs Fails

**Symptom**: `ping 10.10.2.2` from client times out.

**Check on each VM**:
```bash
# Interfaces up?
ip addr show

# Routes correct?
ip route show

# On router — is forwarding enabled?
sysctl net.ipv4.ip_forward
# Should be 1

# Check if the multicast NICs are visible
ip link show
```

**Common causes**:
- Cloud-init network config didn't apply — check `/etc/netplan/` on each VM
- IP forwarding not enabled on router — `sudo sysctl -w net.ipv4.ip_forward=1`
- Wrong routes — verify with `ip route show` on client and server

## `cloud-init status: error` on client/server (router OK)

**Common cause**: Two **default IPv4 routes** — one from DHCP on the management
NIC (QEMU user networking) and another `to: default` on a lab interface via the
router. Ubuntu 24.04’s netplan/systemd-networkd often rejects that, so the
network stage fails and cloud-init ends in `error`.

**Fix**: The stock `config/lab.yaml` only installs **lab subnet** routes on
client/server; the default route for apt/SSH to the host stays on `mgmt`. If you
added a lab `default` route, remove it or use policy routing (advanced).

After changing routes, regenerate seeds and recreate VMs: `make rebuild`.

## Cloud-init Didn't Run / Ran Partially

**Check**:
```bash
# Status
cloud-init status

# Logs
sudo cat /var/log/cloud-init.log
sudo cat /var/log/cloud-init-output.log

# Re-run (force)
sudo cloud-init clean --logs
sudo cloud-init init
sudo cloud-init modules --mode=config
sudo cloud-init modules --mode=final
```

**Common cause**: The seed ISO volume label is not `cidata`. Regenerate with
`make destroy && make up`.

## Port Already in Use

**Symptom**: `make validate` shows port 2201/2202/2203 in use.

**Fix**:
```bash
# Find what's using the port
lsof -iTCP:2201 -sTCP:LISTEN

# If it's a stale UTM process, stop the VM
utmctl stop client

# Or change the port in config/lab.yaml and recreate
```

## VM Boots But Gets Wrong IP

**Symptom**: `ip addr` inside VM shows unexpected addresses.

**Check**: Cloud-init's network-config matches by MAC address. Verify that the
MAC addresses in `config/lab.yaml` match what UTM assigned:

```bash
# From host — check UTM config
utmctl ip-address <vm_name>

# From guest
ip link show
```

If MACs don't match, the QEMU additional arguments may not have been applied.
Check `build/<vm>/create_vm.applescript` for the generated script.

## Lab TCP sockets (10001 / 10002) not connected

**Symptom**: VMs on the same segment cannot ping each other; lab NICs look down
or never get link.

**Context**: Lab links use **QEMU `-netdev socket`** over **localhost TCP**:
the router **listens** on ports `10001` (netA) and `10002` (netB); client and
server **connect** to those ports. This is not UDP multicast.

**Check**:
```bash
# Router must be up first — listeners on the host
lsof -nP -iTCP:10001 -sTCP:LISTEN
lsof -nP -iTCP:10002 -sTCP:LISTEN

# In guests: extra virtio NICs for netA/netB
ip link show
```

**Fix**: Start the router before client/server (`make start` does this). If you
start VMs manually, boot the router first and wait until both ports are
listening.

## Serial Console

If SSH is not working, use the serial console for debugging:

```bash
utmctl start <vm_name>
utmctl attach <vm_name>
# Press Enter to get a login prompt
# Login with credentials from cloud-init (labuser)
```

Press `Ctrl+A` then `D` to detach from the serial console.
