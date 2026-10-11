# Benign traffic with GHOSTS (closed-range integration)

The hand-written benign twin (`activities/benign/web_browse.sh`) is enough to
prove the pipeline, but it is too uniform to make detection hard. For realistic
benign user activity we use [GHOSTS Lite](https://github.com/cmu-sei/GHOSTS)
(CMU SEI) — a lightweight NPC client that generates browser-less HTTP traffic
with human-like timing, driven by a local timeline.

## The closed-range problem and the fix

GHOSTS normally browses the real internet. Our lab segments have no internet
(only a management NAT that bypasses the Zeek sensor), and benign traffic **must
cross the router** to be captured and labeled. So we **repoint GHOSTS at an
internal content target** on the external segment:

```
workstation (client, 10.10.1.2)  ──►  router + Zeek  ──►  content server (c2, 10.10.3.2:8080)
  GHOSTS Lite: LiteHttp handler         sees the flows        content_server.py (varied page sizes)
```

The same `c2` host serves this benign content and hosts the tunnel endpoint, so
benign and C2 traffic go to the same place and differ only in behavior — which
is what makes the per-IP classification honest.

## Pieces

| File | Role |
|------|------|
| `scripts/install_ghosts.sh` | Builds GHOSTS Lite from source on a VM (.NET 8 SDK → `dotnet publish`, pinned v9.3.0). GHOSTS ships no prebuilt Lite binary. |
| `activities/benign/ghosts_timeline.py` | Generates `application.json` (standalone: API/sockets/telemetry off) + `timeline.json` (one `LiteHttp` handler browsing the internal target, randomized `DelayAfter`). Schema verified against the GHOSTS source. |
| `activities/benign/content_server.py` | Internal web target with path-deterministic, **varied** response sizes (512 B–64 KB) so benign flows have realistic spread. |
| `activities/benign/run_ghosts.sh` | Start/stop the Lite client on the workstation (`dotnet Ghosts.Client.Lite.dll` from `~/ghosts-lite`). |

## Using it

Set the benign generator in the scenario:

```yaml
benign_twin:
  generator: ghosts        # or: web_browse (default, no build needed)
```

`make scenario-tunneling` then builds GHOSTS Lite on the workstation, pushes a
timeline pointing at the content server, and runs it as the benign population.
`make install-ghosts` pre-builds it (the build takes a few minutes).

## Status and scope

- **Verified locally:** timeline/application JSON match the GHOSTS Lite schema;
  the content server serves varied sizes and handles GET/POST.
- **Pending a VM run:** the from-source build and the end-to-end GHOSTS benign
  capture have not yet run on the metal host. `web_browse` stays the default
  until that passes.
- **Scope:** this wires up **one** realistic GHOSTS benign host. Scaling to many
  distinct benign hosts (IP aliases / network namespaces, several NPCs) belongs
  to the episode runner — see the project notes.
