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
| `activities/benign/ghosts_timeline.py` | Generates `application.json` (standalone: API/sockets/telemetry off) + `timeline.json` (one HTTP handler — serialized as `BrowserFirefox`, which is GHOSTS Lite's browser-less LiteHttp handler — browsing the internal target). Takes a burst interval in real seconds and converts it to the GHOSTS `DelayAfter` unit. |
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

## Cadence (important)

GHOSTS Lite's HTTP handler fires a **burst of 1–9 page requests per scheduled
run** (back to back, no inter-request delay), then the Quartz scheduler waits
and repeats forever. The repeat interval in **seconds** is `DelayAfter / 10`
(GHOSTS divides the `DelayAfter` value by 10 and passes it to
`WithIntervalInSeconds`, plus an internal ±10% jitter). `ghosts_timeline.py`
therefore takes the burst interval in real seconds and writes
`DelayAfter = interval_s * 10`; the orchestrator models the benign rate as
bursts-per-minute (≈5 requests/burst) rather than single requests.

## Status and scope

- **Validated on metal (2026-10-11):** from-source build, timeline parse, and a
  full end-to-end capture all pass. A scenario run produced 82 benign GHOSTS
  flows + 10 tunnel flows, cleanly separable (benign: `http`, ~14 s sessions,
  varied 2–64 KB; tunnel: `http,websocket` on 8443, ~180 KB bursts). GHOSTS is
  now the default benign generator; `web_browse` remains available as a
  no-build fallback.
- **Known cosmetic issue:** the client logs `Sockets enabled. Connecting...`
  despite `application.json` disabling sockets. It is harmless — `ApiRootUrl` is
  empty so no lab-segment traffic is generated and nothing is captured/labeled.
- **Scope:** this wires up **one** realistic GHOSTS benign host. Scaling to many
  distinct benign hosts (IP aliases / network namespaces, several NPCs) belongs
  to the episode runner — see the project notes.
