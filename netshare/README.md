# NetShare baseline

[NetShare](https://github.com/netsharecmu/NetShare) (SIGCOMM '22) is the
sequence-aware GAN compared against STAN: a DoppelGANger time-series GAN that
groups rows by a key and learns each group as one series. Only rows inside a
group depend on each other, so the key is the modelling decision.

This folder takes STAN's per-anchor traces (`../stan/build/traces`, from
`make traces` in `stan/`) and produces NetShare twins of them in the same
canonical schema, so the two generators compare directly. It shares no code
with `stan/`; the trace files are the interface.

| file | runs in | does |
|---|---|---|
| `bridge.py` | any env with pandas/numpy/pyarrow (STAN's works) | `export`: traces -> NetShare inputs + config; `import`: NetShare output -> canonical twins |
| `driver.py` | NetShare's env | train + generate, one run per exported trace folder |
| `setup_env.sh` | — | build NetShare's conda env; clones NetShare + SDMetrics into `build/vendor/` |
| `aws_run.sh` | a fresh Linux box | Miniforge + env + parallel workers + pack results |
| `tests/test_bridge.py` | any env | round-trip and config checks; no NetShare needed |

## Running locally

```bash
make env                      # once: NetShare's conda env (NETSHARE_ENV=netshare)
make export                   # ../stan/build/traces -> build/inputs/<anchor>/{raw.csv, config.json} (STEPS=10000)
make train                    # train + generate in NetShare's env
make import                   # -> build/twins/<anchor>.parquet + manifest.json
make test
```

On an M3 laptop, CPU only, a large trace takes ~95 minutes at the default
10,000 steps and a small one ~70; all nine one after another is ~12 hours.

## Running on EC2

```bash
make export && make bundle    # -> build/bundle.tgz (~6 MB)
scp -i key.pem build/bundle.tgz ubuntu@<ip>:~
ssh -i key.pem ubuntu@<ip>
  tar xzf bundle.tgz && cd netshare
  tmux new -s ns
  PARALLEL=9 bash aws_run.sh 2>&1 | tee run.log      # -> build/results.tgz
scp -i key.pem ubuntu@<ip>:~/netshare/build/results.tgz build/
tar xzf build/results.tgz && make import
```

`aws_run.sh` installs Miniforge and NetShare's env, deals traces out
largest-first to `PARALLEL` workers with `nproc / PARALLEL` threads each, skips
traces that already have output (so a rerun resumes), and packs only the
synthetic CSVs and logs. A g4dn.xlarge (1 GPU, `PARALLEL=2`) or a c7i.8xlarge
(32 vCPU, `PARALLEL=9`) both finish in a few hours for a few dollars; the
October 2026 run took 1.7-3.5 h per trace. Terminate the instance afterwards.

## Design

**Key = (dst_ip, label, window of 20 flows); the source is always the anchor**
and is written back on import rather than generated. NetShare's default
five-tuple does not work on Zeek conn logs: every connection has a fresh source
port, so 93-97% of five-tuple series are one flow long and the GAN becomes a
row-by-row generator. Keying on the destination makes each series a
conversation, with port, protocol and volume as series columns. Destinations
alone give a host ~6-23 series, too few samples for a GAN, so each
destination's flows are cut into windows (`WINDOW`, a multiple of 10 because of
NetShare's `sample_len`); the window index joins the key on export and is
dropped on import.

**The label is in the key**, so every series is one class: DoppelGANger
generates the label once, as metadata, and conditions every flow in the series
on it. The first run (October 2026, results below) had the label as a per-flow
series column instead, and the GAN matched each column's distribution without
tying label to port. Only 4.8% of real windows mix classes (3-5% on the large
traces, up to 72% on the small ones, which lose that within-window switching).
`python bridge.py export --label-in-series` reproduces the old layout.

**Destination ports are one-hot**, not word2vec, whenever a trace has at most
64 distinct ones (every trace here has 6-10). NetShare's word2vec encoding has
the GAN emit a 10-d vector that is snapped to the nearest known port; with it,
port stayed unrelated to the series it sat in even once the label was in the
key. Source ports are ephemeral (up to ~24k distinct) and stay word2vec.

| anchor | flows | destinations | series, label in series (Oct run) | series, label in key | epochs at 10k steps |
|---|---|---|---|---|---|
| `143.88.7.11` | 87442 | 6 | 4375 | 4376 | 233 |
| `143.88.9.12` | 68763 | 6 | 3442 | 3442 | 295 |
| `143.88.8.12` | 68314 | 6 | 3418 | 3419 | 295 |
| `143.88.5.14` | 63208 | 7 | 3164 | 3166 | 323 |
| `143.88.1.18` | 1769 | 23 | 99 | 106 | 10000 |
| `143.88.6.11` | 1612 | 23 | 88 | 94 | 10000 |
| `143.88.12.12` | 1463 | 23 | 83 | 91 | 10000 |
| `143.88.11.10` | 1197 | 8 | 63 | 63 | 10000 |
| `143.88.10.12` | 1138 | 23 | 67 | 80 | 10000 |

**What this baseline cannot do, by construction.** Windows are generated
independently, so nothing links one 20-flow window to the next or one
destination to another: a scan across many destinations is many unrelated
series, and the ~20-minute burst cycle survives only where it fits inside a
window. STAN conditions every flow on the host's preceding flows; that
difference is the comparison. The five small traces give NetShare 63-106 series,
which is thin for a GAN — check them for near-copies of real windows before
reading their scores as fidelity.

**Training length is a step budget, not epochs.** A DoppelGANger epoch is one
pass over the series in whole batches — 1 step for a 63-series trace, 34 for a
3,418-series one — so `STEPS` sets each trace's epochs to match. Batch size is
`min(100, series)`: DoppelGANger's loader drops the last partial batch, so at
NetShare's default of 100 the five small traces trained on nothing at all.

**Flow count is not matched.** NetShare generates as many series as it trained
on, each with a generated length, and trims flows outside the real time range.
Upstream it also drops a generated series whose key repeats an earlier one —
right for five-tuples, wrong for a key carrying a synthetic window index, where
it discarded ~30% of the output. `setup_env.sh` patches that into an opt-out
(`NETSHARE_KEEP_DUPLICATE_KEYS`), which the driver sets. `build/twins/manifest.json`
records generated and real counts side by side.

**Exports are portable.** The driver resolves each trace folder by anchor under
the root it is given and rewrites the config to that folder's `raw.csv`, so an
export made on one machine trains on another; import likewise finds output by
anchor under `build/inputs`.

## Results: NetShare vs STAN

These are from the October 2026 run, **with the label as a per-flow series
column** — before the label moved into the key. One run of each on the nine
traces (NetShare at 10,000 steps on EC2; STAN twins
from `stan/build/traces_synth`, row budget 350k, no attack memory). One seed
per generator, so a few points on any single metric are noise; the label-port,
tactic and switching gaps below are not.

**Detector utility does not separate them.** A gradient-boosted classifier
trained on each twin and scored (PR-AUC) on the second half of the real trace:

| trained on | with dst_port | without dst_port |
|---|---|---|
| real (first half) | 0.993 | 0.992 |
| STAN twin | 0.990 | 0.987 |
| NetShare twin | 0.977 | 0.971 |

Attack and benign flows on UWF separate on volume alone, so the task saturates
— the same finding as `x86/ml` on the lab data. The choice therefore rests on
fidelity:

| property | STAN | NetShare | better |
|---|---|---|---|
| benign/attack share | off 3-38 pts on DNS-loop hosts | within 0.4-3.7 pts on all 9 | NetShare |
| **label stays with its traffic** | port-only acc. 99.7% (real 100%) | 66-84%; on `143.88.8.12` half of 4848 flows labelled benign, 23% of DNS labelled attack | **STAN** |
| rare tactics | all kept (bar 3 C2 flows on one host) | large hosts keep 2 of 4-5 | STAN |
| per-column distributions | closer on dst_port, bytes | closer on label, dst_ip, duration | mixed |
| benign<->attack switches | ~real (1,309 vs 1,354 on `143.88.8.12`) | 10-20x too many | STAN |
| ~20-min, ~7-flow burst rhythm | bursts late (~40 min) and fragmented | median gap right, but bursts merge into 34-60-flow blocks | neither |
| DNS loop pace (real 30 s) | 24-45 s, run-to-run variance | 13-18 s, consistently ~2x fast | neither |
| timeline span | 270-628 h vs real 336-363 | matches — partly by construction (trimmed to the real range) | NetShare |
| flow count | exact (an input) | 86-100% of real | STAN |
| copying on small traces | `143.88.10.12`: 62% of flows match a real one | 47% | both poor |
| cost | ~20 min/host, laptop CPU | 1.7-3.5 h/host on EC2; fragile env | STAN |
| privacy | none built in | differential privacy available (not used here) | NetShare |

**Why NetShare loses the label.** Ports are word2vec embeddings and the label is
a separate categorical in each time step; the GAN matches each column's
distribution without tying them together. Its windows are also generated
independently, which is why attack and benign interleave far more often than
in any real trace.

### When to use which

- **STAN — when labels must mean something:** training or evaluating a
  detector, augmenting attack classes, rare tactics, per-host detection (a
  host's flows are one sequence), or when length / start time must be chosen.
  Also the cheap option.
- **NetShare — when aggregate statistics matter, not individual flows:** class
  mix and per-column distributions for capacity planning, dashboards, or
  telemetry testing; privacy-preserving sharing via its DP mode; traffic that
  is many independent conversations (a server or gateway) rather than one
  host's story.
- **Neither:** burst-timing studies; traces of ~1-2k flows (both copy); judging
  detector difficulty on UWF (saturated).

### The fix: label in the key, one-hot destination ports

Measured on `143.88.8.12`, the host where the October run broke worst. The two
new runs are 1,000-step local checks, not full runs; the full 10,000-step
rerun of all nine is pending.

| run | port-only | attack flows on | benign flows on | tactics |
|---|---|---|---|---|
| real | 1.000 | 4848 94%, 111 4% | 53 100% | 4 |
| October: label per flow, word2vec ports, 10k steps | 0.657 | 4848 48%, **53 33%** | 53 57%, **4848 25%** | 2 |
| label in key, word2vec ports, 1k steps | 0.675 | scattered (4848 20%, 80 13%) | scattered (80 16%, 445 15%) | **4** |
| **label in key, one-hot ports, 1k steps** | **0.994** | **4848 99%** | **53 99%** | **4** |

Each change fixed one thing: the label in the key brought back the rare tactics
(Reconnaissance 1,014 flows vs a real 1,009, against 60 in October); one-hot
ports tied port to label. Destination given label was already right in every
run — it is series metadata, generated with the label.

## Environment

NetShare pins `gensim==3.8.3`, `annoy==1.17.1` and `config_io==0.4.0`, so it
gets its own conda env. gensim 3.8.3 does not install from pip on a current
toolchain; `setup_env.sh` builds it from a one-line-patched sdist against numpy
1.23.5 / Cython < 3 and pins scipy 1.10.1 (the script says why). NetShare is
cloned at a pinned commit (`af02603`). Tested on macOS arm64 and on
the EC2 Linux x86_64 run. It uses CUDA when present and CPU otherwise; it cannot use Apple's GPU.

## Layout

```
build/                 (gitignored)
  inputs/<anchor>/     raw.csv, config.json; work/ = NetShare's work folder
  inputs/export.json   what was exported, with window and step budget
  twins/               <anchor>.parquet + manifest.json (canonical schema)
  vendor/              NetShare, SDMetrics_timeseries, patched gensim sdist
```
