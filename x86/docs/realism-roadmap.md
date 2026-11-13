# Realism Roadmap — Synthetic Cyber Range

**Status:** planning · **Date:** 2026-11-07 · **Branch context:** `feat/aws-and-attack-scenarios`

A prioritized plan for raising the range's realism *where it actually strengthens the
detection thesis*, and explicitly **not** where it only adds fidelity theater.

---

## The thesis this plan serves

> Benign twins erase the easy per-flow tells, so the detectable signal for a modern
> attacker lives at the **host level** (fan-out, new-peer fraction, volume, rhythm),
> not in any single connection — and a network sensor must find it from a realistic
> vantage point under realistic visibility.

Every improvement below is judged by one question: **does it change the detection
numbers (per-IP PR-AUC, FPR@0.9) or the credibility of those numbers?** If it doesn't,
it's out of scope.

### Current baseline (for reference)

Grouped-by-episode, seed 0, test 0.30. PR-AUC at three aggregation levels:

| Attack | per flow | per source IP | per IP / min | no-skill |
|---|---|---|---|---|
| Protocol tunneling (quiet beacon) | 0.983 | 0.634 | 0.984 | 0.114 |
| Reconnaissance | 0.479 | **1.000** | 0.961 | 0.216 |
| Lateral movement | 0.345 | **0.765** | 0.374 | 0.076 |
| Exfiltration to cloud | 0.235 | **0.814** | 0.324 | 0.013 |

These rest on a **small sample** (65 host-rows/attack, ~6 test positives) and a
**fully-visible** topology — the two things this roadmap most directly addresses.

---

## Guiding principle: sequence by payoff-per-effort

The gaps are *not* equally hard, and the hard part is never the code — it's
statistical realism. **Do Phase 0 first**: it may prove that two of the later phases
don't move your numbers, and save weeks.

| Phase | Gap | Difficulty | Payoff | Depends on |
|---|---|---|---|---|
| 0 | Sensitivity baseline sweep | **Trivial** | Highest (tells you what matters) | — |
| 1 | Scale the host/target population | **Easy–moderate** | High | 0 |
| 2 | Model partial visibility (east-west blind spot) | **Easy** (placement knob) | High + novel | 1 |
| 3 | Widen benign diversity | **Hard** (do by sampling) | Highest for FPR credibility | 0 |
| 4 | Time realism (diurnal / longer) | **Moderate** (compute cost) | Medium | 0 |

### Implementation status (2026-11-07)

Built + offline-validated; results pending one batched metal run.

- **Phase 0 — DONE (tooling).** `ml/sweep_levels.py` (the shared three-level
  scorer; reproduces every current baseline number) + `scripts/sweep_sensitivity.sh`
  (generates variant configs, runs an episode per variant×seed, assembles + scores
  into one table). `--dry-run` validates the grid offline.
- **Phase 1 — DONE (no code).** Population/target counts are existing config knobs;
  the sweep varies them (`base/pop25/pop50/tgt30/tgt60`).
- **Phase 2 — DONE (code).** `visible_fraction` knob in `plan_episode.py`:
  invisible targets are placed on the client segment (IP counts down from .254) and
  hosted as netns on the client by `episode_netns.sh`, so their hops never cross the
  router. `server_netns.sh` builds only visible targets; `run_episode.sh` gates
  server ops on the visible count; the labeler needs no change. Default
  `visible_fraction=1.0` reproduces existing seeded plans byte-for-byte (verified).
  The sweep's optional 5th variant field sweeps it (e.g. `vis50:10:3:30:0.5`).
- **Phase 3 — increment 1 DONE (code).** Benign *archetypes* in `plan_episode.py`:
  an optional `randomize.benign.archetypes` list (office / developer / service /
  admin / backup, each a weighted bundle of distributions over the existing
  host_agent knobs — browse rate, uploads, peer fan-out/push). Opt-in and
  backward-compatible (absent ⇒ existing seeded plans byte-for-byte unchanged,
  verified). No host_agent/netns change (archetype knobs reuse existing key names).
  Example config `config/episodes/recon-diverse.yaml`: turns the uniform
  health-check twin into a realistic **bimodal** benign fan-out (most hosts quiet,
  a few developer/admin fan out, admins push files = near-miss cover). Host's
  `archetype` is recorded for provenance only, never a model feature.
  - *Increment 2 — DONE (code).* The benign world is now **constant across
    scenarios**: a config `extends:` mechanism (`plan_episode.py`) lets every
    scenario share one substrate — `config/episodes/_benign_world.yaml` (pool +
    cloud sink + archetypes, always on) — with `world-{tunnel,recon,lateral,exfil}.yaml`
    adding only their attack. Every host (incl. compromised) gets an archetype
    benign baseline; the attack is overlaid, and for a peer attack the benign peer
    cover is stripped so it isn't mislabeled. `host_agent.sh` now runs benign peer
    cover for compromised non-peer-attack hosts too. The labeler is already
    class-aware, so a compromised host's cover (browse/upload/peer) labels benign and
    only its attack channel is positive — verified on a synthetic conn.log. So a
    tunnel/recon episode now contains legitimate backup hosts (≈exfil) and admin
    fan-out (≈recon/lateral) as near-miss cover. `run_episode.sh` + the sweep resolve
    `extends`. Needs no run_episode change beyond that (pool/sinks already plan-driven).
  - *Increment 3 (next):* fit the archetype parameter ranges to `gan/143.88.1.18.parquet`.
- **Phase 4 — not started.**

---

## Phase 0 — Sensitivity baseline sweep *(do first)*

**Goal.** Before improving anything, measure which gaps actually move the detection
numbers. This reorders every phase below.

**Why it matters.** A recon per-IP PR-AUC of 1.00 may be an artifact of a 12-target
world; an FPR of ~0 may mean the benign side is too clean. You can't tell until you
vary the inputs and watch the outputs.

**What to do.** Pure config sweep on the existing pipeline — no new code:

- Sweep **population**: hosts 13 → 25 → 50; targets 12 → 30 → 60
  (`population.benign_count`, `targets.count` in `config/episodes/*.yaml`).
- Sweep **benign intensity**: `managed_count`, request rates.
- Re-run the three-level baseline per variant and collect per-IP **PR-AUC** and
  **FPR@0.9** into one table.

**Tooling.** Reuse `scripts/run_episode.sh` + the three `train_baseline.py` tasks
(`flow` / `host` / `interval`); a thin wrapper collects metrics across variants
(same shape as the sweep that produced the current baseline).

**Decision rule.**
- Recon per-IP PR-AUC falls toward "human" as targets grow → **scale matters →
  prioritize Phase 1.**
- FPR stays ~0 regardless of population → **benign side too clean → prioritize
  Phase 3.**
- Numbers barely move → that gap was cosmetic; deprioritize it.

**Effort:** ~1 day. **Output:** a sensitivity table that sets the order of 1–4.

---

## Phase 1 — Scale the host / target population

**Goal.** Test host-level features against a believable "normal" baseline instead of
12 peers.

**Why it matters.** Fan-out signals (distinct-dst, new-peer fraction) behave very
differently at scale. A scanner is obvious against 12 targets; against hundreds, the
*normal* fan-out baseline is itself large, so the task gets honestly harder. Current
per-IP scores are partly inflated by the tiny world.

**What to do.**
- Raise `population.benign_count` and `targets.count` in the episode configs; the
  netns + proxy-ARP/`/32` machinery (`scripts/episode_netns.sh`,
  `scripts/server_netns.sh`) already scales by parameter.
- Keep the compromised fraction realistic (a handful out of many).

**The real ceiling (document it, don't fight it).** All host namespaces live on one
client VM and all targets on one server VM; Zeek on the router is single-box. Expect a
CPU / packet-rate wall somewhere around **50–150 simulated hosts** on the c5.metal.
State that limit as a known bound rather than re-architecting.

**Measure.** Per-IP PR-AUC and FPR@0.9 vs population size (the Phase 0 curve, extended).

**Effort:** easy–moderate (mostly parameters + a throughput check).

---

## Phase 2 — Model partial visibility (the east-west blind spot)

**Goal.** Stop assuming every attack hop crosses the sensor. Model the real-world fact
that **same-subnet traffic is switched at Layer 2 and never reaches an L3 sensor.**

**Why it matters (the realism argument).** In a real company there is no vantage point
that sees all traffic:

- **East-west, same VLAN** → switched → **invisible** to any network sensor. This is the
  famous "east-west blind spot," and it's exactly why EDR / host agents and
  microsegmentation exist.
- **East-west, cross-subnet** → routed → visible at the routing point.
- **North-south (egress)** → firewall choke → visible, and normally monitored.

The current range places **every** target on the far segment, so **100% of attack hops
cross the sensor** — the *best case* for a defender. Real lateral movement is a mix:
many hops stay local (invisible), some cross a boundary (visible). Our numbers are
therefore optimistic.

```
Current range:   attacker ──(always crosses router)──> target        [100% visible]
Real company:    attacker ──(same VLAN, switched)────> target         [INVISIBLE]
                 attacker ──(crosses core/router)────> target         [visible]
```

**What to do — add a `visible_fraction` knob.** It controls *placement*, not new
infrastructure:

```yaml
# config/episodes/lateral-movement.yaml (and recon.yaml)
targets:
  count: 30
  visible_fraction: 0.6   # 60% on the far (server) segment → cross the router → seen
                          # 40% on the attacker's own segment → switched → INVISIBLE
```

- Targets drawn as **visible** live on the server segment (as today) → their hops cross
  the router → Zeek sees them.
- Targets drawn as **invisible** live on the **client/attacker segment** → the hop is
  same-L2 → never crosses the router → **absent from `conn.log` by construction.**
- The attacker still *attempts* the full fan-out; the sensor simply only records the
  visible subset — which is precisely what a real NDR experiences.

**Wiring.** `scripts/plan_episode.py` tags each target visible/invisible from the seed
and emits placement; `episode_netns.sh` / `server_netns.sh` host invisible targets on
the client segment; the labeler already keys off the target set, so no labeler change —
invisible hops simply produce no flows to label.

**Measure — this is the interesting result.** Score detection as `visible_fraction`
drops 1.0 → 0.75 → 0.5 → 0.25:

- Plot per-IP PR-AUC and recall vs visible fraction.
- The real question answered: *"Can we still flag a laterally-moving host when we only
  see the hops that happen to cross a boundary?"*

**Framing for the writeup.** "A single L3 sensor models the real east-west blind spot;
we study detection under **partial visibility**." That turns the topology's main
simplification into a strength and a measured result.

**Effort:** easy (a placement knob + a plotting pass). **Highest novelty-per-effort in
the plan.**

---

## Phase 3 — Widen benign diversity *(the hard one — do it by sampling)*

**Goal.** Make the false-positive rate *mean* something by testing against diverse,
messy-but-legitimate traffic.

**Why it matters.** FPR is only credible against varied normal behavior. Three scripted
twins can't produce the weird-but-legitimate activity that causes real false positives,
so a low FPR today may just mean "the benign side is too tidy."

**The reframe that makes it tractable.** Diversity is **not** the number of benign
scripts — it's the *shape of the benign distribution in feature space*. The goal is to
**surround the attack from all sides, especially the near-miss regions**, so the
host-level signal must survive against realistic normal behavior instead of sitting
alone in an empty corner (which is why recon scores 1.00 today). So: make a few
generators *sample* from distributions, and aim that spread deliberately.

### Four levers (cheapest first)

1. **Randomize every parameter per host.** Turn each benign twin's fixed constants
   (rate, jitter, session length, upload size, peer count, active/idle duty cycle) into
   per-host seeded draws. No two benign hosts alike. Fills the bulk of the benign cloud;
   biggest gain for least work.
2. **A handful of archetypes, not a zoo.** Define ~5 roles, each a *distribution* over
   those parameters, and sample hosts into roles in realistic proportions:

   | Archetype | Shape | Proportion |
   |---|---|---|
   | office browser | light, bursty web (today's browsing twin) | ~60% |
   | developer | many peers, bursty pulls/pushes | ~15% |
   | service host | steady, few peers, inbound-heavy | ~10% |
   | admin / orchestration | fan-out + file pushes (exists) | ~10% |
   | backup / sync | periodic, large transfers | ~5% |

   Five generators, unlimited variety from the draws.
3. **Near-miss benign (the tails — where FPR gets its meaning).** Deliberately inject
   *legitimate* hosts that look like each attack: a backup host that fans out and pushes
   big files (looks like exfil/lateral), a monitoring host that probes many peers (looks
   like recon), a dev pulling from dozens of repos (benign fan-out). If the detector
   survives these, its FPR is credible; if it can't tell a backup job from exfil, that's
   a **real finding**, not a bug. Today there is almost no benign mass in these corners.
4. **Realistic peer structure + timing.** Benign hosts shouldn't all hit one endpoint.
   Add popular shared destinations (proxy, file server) + a long tail of rare ones;
   legitimate **peer churn** (so "new-peer fraction" isn't a free tell); and periodic
   benign activity — health checks, cron, sync — so a tunnel's beacon *rhythm* isn't
   automatically suspicious.

### Aim the diversity at each attack's host feature

Spread must be *targeted*, not generic — add benign mass on the exact axis each attack
relies on, or the attacks stay trivially separable:

| Attack's host-level tell | Benign diversity to add |
|---|---|
| distinct-dst / fan-out (recon, lateral) | benign hosts with naturally high, variable fan-out |
| new-peer fraction (recon, lateral) | legitimate peer churn |
| upload volume / asymmetry (exfil) | benign hosts with occasional large uploads |
| check-in rhythm (tunnel) | benign periodic activity (sync, monitoring) |

### Ground the parameters in real data

Fit the benign parameter distributions (connection sizes, durations, fan-out,
inter-arrival) to measured traffic — the UWF Zeek slice (`gan/143.88.1.18.parquet`) and
public flow datasets — rather than inventing numbers. Turns "I think this looks normal"
into "drawn from measured normal traffic."

**Deliberately skip.** Real AD / SaaS / DNS protocol fidelity — it changes flow
*content*, not the flow *statistics* the model reads.

### Validate that diversity actually arrived (don't just trust it)

- Plot per-host **feature histograms, benign vs attack** — the attack should no longer
  occupy an empty region; benign tails should reach into it.
- Watch **FPR@0.9 rise to a realistic non-zero** as near-miss benign is added.
- Confirm per-IP **PR-AUC drops to something human** on recon/lateral — that is the
  goal, not a regression.

**Effort:** hard, but bounded by the sampling approach (5 data-fitted generators, not
30 scripts).

---

## Phase 4 — Time realism (diurnal / longer captures)

**Goal.** Give rhythm and earliness features real temporal structure.

**Why it matters.** Episodes are minutes long; the per-minute level and any future
earliness metric need activity that rises and falls over time.

**What to do.**
- Add a **diurnal rate multiplier** to the schedule so benign intensity waxes/wanes over
  the capture; stretch episodes 10–20×.
- Cheaper alternative: **time compression** — simulate a "day" in ~30 minutes by scaling
  inter-arrival rhythms, so rhythm features have shape without a 24-hour run.

**Cost.** Mostly metal-hours (longer runs = more \$). **Gate behind Phase 0** confirming
rhythm features actually help.

**Measure.** Per-IP/min PR-AUC with cleaned window labels (see below) under diurnal vs
flat traffic.

> **Companion fix (cheap, independent):** the per-minute level currently labels a
> compromised host's quiet minutes as positive, which depresses its score. Switch to an
> `activity` label (a window is positive only if it contains attack flows). Already
> supported in `train_baseline.py --label activity`; make it the default for the interval
> task and re-report.

---

## Out of scope (state as limitations, don't build)

These are high-effort and Phase 0 will almost certainly show they don't move the
detection numbers:

- **Multi-tier core / spine-leaf** — one routing boundary is a fair abstraction of where
  a sensor sits; Phase 2 captures the realism that matters (visibility), not Phase-count.
- **Real Active Directory / Samba / Kerberos** — matters for *exploit* fidelity, not the
  flow-shape signal being learned. Keep the lightweight listeners.
- **VPN, cloud control planes, remote workers** — fidelity theater unless they change the
  flow statistics the sensor sees.

Put these in a "Limitations / Future Work" section, argued — not silently omitted.

---

## Suggested execution order

1. **Phase 0** sweep → read the sensitivity table.
2. **Phase 1** (scale) and **Phase 2** (visibility) — both are cheap param/placement
   knobs and together produce the two most defensible new results.
3. **Phase 3** (benign diversity) — the one worth real time, scoped by sampling.
4. **Phase 4** (time) + the interval-label fix — only if Phase 0 shows rhythm helps.

**Definition of done for the realism milestone:** per-IP PR-AUC and FPR@0.9 reported as
curves against (a) population size, (b) visible fraction, and (c) benign diversity —
with confidence from a multi-seed sweep, not single points.
