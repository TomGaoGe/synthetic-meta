# Detector: training on synthetic traffic, testing on real

This folder holds the attack detectors and every evaluation in the project. It consumes the data
the other folders produce: real UWF-ZeekData24 traffic, STAN and NetShare synthetic traces
(`../stan`, `../netshare`) and the lab's recorded episodes (`../x86`). Quick start: section 10.

**Question:** if a network has no recorded attacks yet (a new company, a new deployment), can a sequence
classifier trained only on **synthetic** traffic detect real attacks: quickly, correctly, and without
flooding analysts with false alarms?

**Approach**
1. Build a real-data baseline on UWF-ZeekData24. It is the target to **match**, not to beat.
2. Train the same four sequence models on synthetic traffic from STAN, NetShare and the team's lab.
3. Test every model on the **same held-out real machines** and compare.

---

## 1. The final model

**`models/final_transformer.pt`**: a Transformer trained on **STAN v2 + NetShare v2 + lab data**, the
only training mix that detects attacks well on both test networks (section 8):

| Test network | PR-AUC | Bursts caught within 5 connections |
|---|---|---|
| Real UWF (clean test) | 0.960 | 64% |
| Lab (held-out seed 53) | 0.890 | 84% |

Mean over 3 seeds, alarm threshold at 0.1% false positives on each network's own normal traffic. The
saved file is the seed with the best validation score; its own scores are in `results/final/final_model.md`.
Both are produced by `make final`, which needs the lab runs in `../x86/build/final/` (section 10).
Load it with:

```python
from modeling.sequence import SeqClassifier
model, ckpt = SeqClassifier.load("models/final_transformer.pt")
probs = model.predict_proba(table)          # table: a data/processed/ frame, sorted by trace and time
alarm = 1 - probs[:, 0] > ckpt["thresholds"]["UWF"]
```

---

## 2. Data

### 2.1 Folder layout

```
data/
├── uwf_baseline/                   UWF-ZeekData24 download (scripts/get_uwf.sh): attack/ 5 weeks, benign/ 2 weeks
├── stan/
│   ├── v1/training_input/          real traces STAN v1 learned from (6 near-idle machines)
│   ├── v1/synthetic_output/        STAN v1 synthetic data (5 machines; 1 failed)
│   ├── v2/training_input/          real traces STAN v2 learned from (9 machines, 4 busy)
│   └── v2/synthetic_output/        STAN v2 synthetic data (9 machines, plus 4 STAN itself dropped)
├── netshare/
│   ├── v2/training_input/          real traces NetShare learned from (same 9 machines; copy of stan/v2/training_input)
│   └── v2/synthetic_output/        NetShare v2 synthetic data (9 machines)
├── (lab)                           read from ../x86/build/final/world-*/ (the lab runs; not in git)
└── processed/                      model-ready tables (built by `make build`; not in git)
models/                             final_transformer.pt (built by `make final`)
scripts/get_uwf.sh                  downloads the UWF weeks used here
```

Round **v1** = first generation run (STAN only, small). Round **v2** = second run (STAN and NetShare,
both trained on the same 9 real machines). NetShare has no v1. Trace folders use the team's 10-column
flow format, one Parquet file per machine plus a `manifest.json`. The synthetic traces are the outputs of
`../stan` and `../netshare`, kept here so the experiments run without retraining the generators.

### Code and results layout

```
pipeline/                     data preparation
├── uwf.py                    load UWF and convert it to the 10-column flow format
├── traces.py                 build one machine's trace (attack week shifted onto a normal week)
├── lablike.py                lab-like traces: attack bursts dropped into busy-workstation traffic
├── features.py               the 16 model features (+ port features, unused) and attack bursts
├── build_baseline.py         -> data/processed/uwf_lablike.parquet
├── build_synthetic.py        -> data/processed/{stan_v1, stan_v2, netshare_v2, real_v2}.parquet
├── lab.py, build_lab.py      lab episodes -> data/processed/lab.parquet (not in this repository)
└── check_stan_repro.py       checks our conversion matches the STAN input traces row for row
modeling/                     models and evaluation
├── data.py                   load tables, the clean test set, feature list, seeds
├── sequence.py               the four models (GRU, TCN, Transformer, Bag) and training loop
├── evaluate.py               alarm cutoff and all metrics
├── runner.py                 results folder and table formatting
├── train_baseline.py         baseline: train on real data         -> results/baseline/
├── train_synthetic.py        train on each synthetic source        -> results/synthetic/
├── feature_importance.py     which features the baseline relies on -> results/baseline/
└── train_final.py            final model on STAN + NetShare + Lab   -> models/, results/final/
experiments/                  lab and cross-network experiments
├── common.py                 shared loading, features and cutoffs for both test networks
├── fidelity.py               how closely STAN / NetShare reproduce their real source -> results/plan/fidelity.md
└── matrix.py                 train on each source, test on UWF and on the lab   -> results/plan/matrix.md
results/
├── baseline/                 results.md, selection.md, chosen.json, feature_importance_transformer.md, runs/
├── synthetic/                results.md, runs/
├── plan/                     README.md, matrix.md, fidelity.md, runs/ (lab and cross-network results)
└── final/                    final_model.md (the saved model's scores)
```

### 2.2 How the real data was prepared

- **Source.** UWF-ZeekData24 Zeek connection logs: 1.92M rows. 18K rows are duplicate copies of
  connections tagged with more than one tactic, and these are removed, leaving 1.90M connections.
- **Format.** Each connection becomes one row: `ts, src_ip, dst_ip, src_port, dst_port, proto, duration,
  bytes, pkts, label`. Here `label` is the MITRE ATT&CK tactic, or `none` for normal traffic. The
  conversion reproduces the STAN team's input traces row-for-row (`pipeline/check_stan_repro.py`).
- **Lab-like traces.** UWF recorded attacks (Feb–Mar 2024) and normal traffic (Oct–Nov 2024) in
  different weeks. For each attacking machine we take a real busy workstation's normal traffic
  (about 100 connections per hour) and drop randomly chosen attack bursts into it, at random times,
  keeping each burst's internal timing. Attacks end up as about 2–3% of traffic, which is close to
  what a real network or our lab would look like. See `pipeline/lablike.py`.
- **Split by machine.** No machine is in more than one of train, validation and test.
- **Leak removed.** Three test machines (`143.88.5.14`, `7.11`, `8.12`) were also used to train the v2
  generators. They are removed from the test set for **every** model, which gives the "clean test set".

### 2.3 Dataset statistics

**Real baseline data (`uwf_lablike`):**

| Split | Connections | Machines | Attack connections | Attack bursts | Attack types present |
|---|---|---|---|---|---|
| Train | 761,456 | 34 | 11,860 (1.6%) | 335 | Recon, Credential Access, Defense Evasion, Initial Access, Exfiltration |
| Validation | 266,664 | 12 | 7,209 (2.7%) | 125 | Recon, Credential Access, Defense Evasion, Initial Access |
| **Clean test** | **804,059** | **46 (6 attacking)** | **21,362 (2.7%)** | **160** | Recon, Credential Access, Defense Evasion, Initial Access |

Test attack mix: Credential Access 19,742 · Reconnaissance 1,324 · Defense Evasion 178 · Initial Access 118.

**Synthetic data and its source (training sets; validation = machines `10.12` and `12.12`):**

| Source | Generator | Train connections | Train machines | Attack connections | Validation connections |
|---|---|---|---|---|---|
| STAN v1 | STAN (autoregressive), idle-machine traces | 3,953 | 3 | 3,089 | 2,601 |
| STAN v2 | STAN, v2 traces | 292,305 | 7 | 112,242 | 2,601 |
| NetShare v2 | NetShare (GAN, DoppelGANger) | 283,491 | 7 | 111,220 | 2,399 |
| Real v2 | none: the real traces both v2 generators learned from | 292,302 | 7 | 115,321 | 2,601 |

### 2.4 What a model sees

- **Input.** For each connection, the machine's **last 32 connections**: the current one plus the 31
  before it, in time order. Each connection is described by 16 features:
  - **Connection** (7): duration, bytes, packets, bytes per packet, protocol (TCP/UDP/other).
  - **Recent behaviour** (9): time since the previous connection, connection rate, how many distinct
    destinations and ports, whether this destination or port was seen recently, whether the
    destination is on the same network.
- **Left out on purpose:** IP addresses and timestamps, which would let a model memorise specific
  machines, and port numbers, which are specific to one network and did not carry over between machines.
- **Targets.**
  1. Is this connection an attack?
  2. Which tactic is it?

  A model only ever sees the current connection and earlier ones, never later ones, as a live
  detector would.

---

## 3. Models

| Model | How it reads the last 32 connections | Why we chose it |
|---|---|---|
| **GRU** | One at a time, oldest to newest, keeping a running memory | The classic sequence model; fits "what happened before this" |
| **TCN** | Slides small pattern detectors along the timeline | Fast, and good at short local bursts such as rapid login attempts |
| **Transformer** | Every connection can look directly at every earlier one | Links related events even when other traffic sits between them |
| **Bag** | Sees all 32 connections but ignores their order | Control experiment: shows how much the *order* of connections matters |

---

## 4. Metrics

**Threshold.** Every model outputs a probability that a connection is an attack. The alarm cutoff is
set so that **1 in 1,000 normal connections** raises an alarm (0.1% false positives), and it is never
chosen on the test set.

**Seeds.** Each model is trained 3 times with different random seeds. Results are mean ± spread.

| Metric | What it shows |
|---|---|
| **PR-AUC** | How well attacks are ranked above normal traffic across all cutoffs (1.0 = perfect; random ≈ 0.03 here) |
| **Recall** | Share of attack connections caught |
| **Precision** | Share of alarms that were real attacks |
| **FPR** (false-positive rate) | Share of normal connections wrongly flagged |
| **Tactic macro-F1** | How well the attack type is named, with every type weighted equally so the common type cannot hide failures on rare ones |
| **Recall per tactic** | Share labelled correctly for each attack type (Reconnaissance is the hardest) |
| **Bursts detected** | Share of attack bursts with at least one alarm (a burst = attack connections no more than 30 min apart) |
| **Within 1 / 5 / 10** | Share of bursts caught within their first 1, 5 or 10 connections: **how quickly** |
| **Median connections / seconds to detect** | Typical delay before the first alarm |

Accuracy is not used. Only about 3% of traffic is attack, so a model that always says "normal" would
score 97% while catching nothing.

---

## 5. Training and how we fixed overfitting

**The problem.** With only a few attacking machines to learn from, the models memorised those machines
within 1–2 passes over the data. They then did worse on new machines and varied a lot from run to run.

**The fixes:**

| Fix | In simple terms |
|---|---|
| Dropout | Randomly switch off parts of the model while training, so it cannot rely on memorised details |
| Weight decay | Penalise complicated solutions, nudging the model towards simpler, general patterns |
| Feature noise | Add small random jitter to the inputs, so the model cannot latch onto exact values |
| Shortened windows | Half the time, show only the last few connections; this also practises catching an attack at its very start |
| Better stopping rule | Stop training when attack-type accuracy on validation machines stops improving, not when loss rises |
| Choosing settings on validation, averaged over 3 runs | Each model tries 5 settings (including no regularisation) × 3 runs; the best *average* validation score wins. Choosing from a single run was too noisy: it once picked settings that made TCN and Bag worse. |

**Chosen settings** (`results/baseline/selection.md`):

| Model | Size | Dropout | Validation macro-F1 (avg of 3) |
|---|---|---|---|
| GRU | 32 | 0.3 | 0.683 (no regularisation: 0.613) |
| TCN | 32 | 0.3 | 0.656 (all settings within 0.644–0.656) |
| Transformer | 64 | 0.1 | 0.633 (no regularisation: 0.622) |
| Bag | 64 | 0.1 | 0.623 (no regularisation: 0.588) |

---

## 6. Baseline results: trained on real data

Trained on real UWF lab-like data and scored on the clean test set (`results/baseline/results.md`).

| Metric | GRU | TCN | Transformer | Bag |
|---|---|---|---|---|
| PR-AUC | 0.999 | 0.999 | 0.998 | 0.999 |
| Recall | 0.991 | 0.984 | 0.988 | 0.986 |
| Precision | 0.978 | 0.978 | 0.975 | 0.984 |
| FPR | 0.06% | 0.06% | 0.07% | 0.05% |
| Tactic macro-F1 | 0.83 ± 0.02 | 0.80 ± 0.04 | **0.84 ± 0.05** | 0.83 ± 0.03 |
| Recall: Reconnaissance | 0.81 | 0.75 | 0.78 | **0.83** |
| Recall: Credential Access | 0.99 | 0.99 | 1.00 | 0.99 |
| Recall: Defense Evasion | 0.76 | 0.59 | **0.88** | 0.83 |
| Recall: Initial Access | 0.94 | 0.95 | 0.94 | 0.93 |
| Bursts detected | 97.5% | 92.5% | **98.8%** | 98.1% |
| Caught on 1st connection | 94% ± 4 | 81% ± 20 | **98% ± 0.4** | 94% ± 4 |
| Caught within 5 connections | 97% | 93% | **99%** | 98% |
| Median delay | 1 connection, 0 s | 1, 0 s | 1, 0 s | 1, 0 s |

**Best model: the Transformer.** It catches 98% of attack bursts on their very first connection, the
most consistently of the four (± 0.4), and it has the best tactic macro-F1. Bag is close behind, so
the order of connections helps mainly with **how early** an attack is caught and with Defense Evasion.
Reconnaissance (short scans) is the hardest attack type for every model.

### 6.1 Which feature matters most

We shuffled one feature at a time on the test set and measured how much the Transformer got worse
(`results/baseline/feature_importance_transformer.md`):

| Feature shuffled | Attacks caught | Tactic macro-F1 |
|---|---|---|
| None | 98% | 0.83 |
| **Packets per connection** | **5%** | 0.32 |
| Share of recent connections to the same port | 98% | 0.64 |
| Duration | 98% | 0.67 |
| Any other single feature | ≥ 96% | ≥ 0.70 |

- **Packet count decides whether something is an attack.** 93% of test attacks are brute-force
  logins, about 100 packets each, while a typical normal connection (a DNS lookup) is about 2 packets.
  This is a real property of the traffic, not a leak of the label.
- **The sequence features decide which attack it is.** Shuffling them leaves detection intact but
  lowers macro-F1 by up to 0.19.
- Quiet attacks such as reconnaissance scans (2–3 packets) look like normal traffic on packet count,
  which is why Reconnaissance is the hardest type.

---

## 7. Synthetic results: trained on synthetic data, tested on real

Each model is trained only on the named source, early-stopped on that source's own validation machines,
and scored on the **same clean real test set** as the baseline (`results/synthetic/results.md`).

Two ways to set the alarm cutoff are compared:
- **A. Synthetic only:** cutoff set on synthetic normal traffic. No real data is used at all.
- **B. Real normal traffic:** cutoff set on real *normal* traffic only, with no attack labels. A new
  network has this from day one. This is our recommended setting, and the main tables use it.

### 7.1 Main results (cutoff B)

**PR-AUC** (ranking quality; does not depend on the cutoff):

| Trained on | GRU | TCN | Transformer | Bag |
|---|---|---|---|---|
| Real baseline (UWF lab-like) | 0.999 | 0.999 | 0.998 | 0.999 |
| Real v2 (generators' source) | 0.960 | 0.948 | 0.938 | 0.864 |
| **STAN v2** | **0.982** | 0.894 | **0.985** | **0.942** |
| NetShare v2 | 0.232 | 0.476 | 0.175 | 0.496 |
| STAN v1 | 0.649 | 0.920 | 0.911 | 0.630 |

**Tactic macro-F1:**

| Trained on | GRU | TCN | Transformer | Bag |
|---|---|---|---|---|
| Real baseline | 0.83 | 0.80 | 0.84 | 0.83 |
| Real v2 | 0.50 | 0.53 | 0.53 | 0.51 |
| **STAN v2** | **0.54** | 0.45 | **0.65** | 0.43 |
| NetShare v2 | 0.32 | 0.35 | 0.24 | 0.27 |
| STAN v1 | 0.34 | 0.40 | 0.40 | 0.29 |

**How quickly: bursts caught within 5 connections:**

| Trained on | GRU | TCN | Transformer | Bag |
|---|---|---|---|---|
| Real baseline | 97% | 93% | 99% | 98% |
| Real v2 | 49% | 52% | 56% | 69% |
| **STAN v2** | **75%** | 55% | **79%** | **82%** |
| NetShare v2 | 72% | 58% | 11% | 44% |
| STAN v1 | 12% | 3% | 1% | 6% |

All rows run at about 0.1% false positives with cutoff B.

**Best synthetic setup: Transformer trained on STAN v2.**

| Metric | Value |
|---|---|
| PR-AUC | 0.985 |
| Recall | 94.5% |
| Precision | 96.7% |
| FPR | 0.09% |
| Tactic macro-F1 | 0.65 |
| Recall: Reconnaissance | 0.41 |
| Bursts detected | 79% |
| Caught within 5 connections | 79% |

### 7.2 Setting the cutoff on synthetic data only (cutoff A)

| Trained on | Transformer FPR | Transformer recall | Note |
|---|---|---|---|
| STAN v2 | **0.02%** | 92.7% | Works: STAN v2's normal traffic is realistic enough to set the cutoff |
| Real v2 | 11.4% | 94.3% | Fails: v2 validation machines are idle, so the cutoff is far too low for busy machines |
| NetShare v2 | 3.8% | 11.9% | Fails |
| STAN v1 | 0.00% | 18.7% | Fails: the cutoff is too high, so almost nothing is caught |

### 7.3 Findings

1. **STAN v2 synthetic data is as good as the real data it was made from.** On the matched comparison
   (STAN v2 vs real v2, the same 9 machines), STAN-trained models score equal or better on PR-AUC
   (Transformer 0.985 vs 0.938), attack type (0.65 vs 0.53) and early detection (79% vs 56% within
   5 connections). For this question, STAN's synthesis loses nothing.
2. **The limit is the source data, not the generator.** Real v2 and STAN v2 both fall well short of
   the full real baseline on attack type (about 0.5–0.65 vs 0.84) and early detection (about 50–80% vs
   99% within 5 connections). Nine machines simply contain less variety than the baseline's training
   data. To get closer, the generators need more and more varied source machines.
3. **NetShare v2 fails because it gets the timing wrong.** Its individual connections look right:
   packet count alone still separates attack from normal in NetShare data (AUC 0.98, vs 0.99 on real
   test traffic). But consecutive connections within an attack burst come out a median of **about 14 s apart instead of about 0.04 s**, with
   a connection rate more than 100× too low. NetShare generates chunks of 20 connections independently,
   so the burst structure of attacks is lost. The models learn timing patterns that do not exist in
   real traffic, and their PR-AUC drops to 0.18–0.50.
   **Lesson: synthetic network data must reproduce the timing between connections, not just each
   connection's statistics.**
4. **Quantity matters.** STAN v1 (about 4K connections, idle machines only) never learns attack types
   or early detection: 0% of bursts caught on the first connection, and Reconnaissance recall about 0.
   STAN v2 (290K connections, including busy machines) fixes most of this.
5. **Set the cutoff on real normal traffic.** Synthetic validation data gives unreliable cutoffs, with
   false-positive rates anywhere from 0% to 11%. A small sample of real normal traffic, which needs no
   attack labels, fixes false positives at about 0.1% for every source.
6. **Reconnaissance is the hardest thing to learn from synthetic data**: recall 0.41 at best, vs about
   0.8 on real data.

---

## 8. Lab-generated data and the second test network

Full results: `results/plan/README.md` and `results/plan/matrix.md`.

**The lab data.** The team ran 6 attack scenarios (recon, tunnel, lateral movement, exfiltration,
evasion, and a chained attack) 3 times each, with seeds 51–53, on a virtual network of 100 hosts with
5 compromised per episode. Zeek recorded attacks and normal traffic **together**, so their timing is
real. Episodes are split by seed: 51 train, 52 validation, 53 test.

| | Connections | Attack connections | Attack bursts |
|---|---|---|---|
| Lab (all splits) | 791,783 | 7,648 (1.0%) | 90 |

**The test.** Every source is now tested on **both** networks: the clean UWF test set and the lab
test seed. Transformer, last 32 connections, 3 seeds, cutoff at 0.1% false positives on each test
network's own normal traffic. Two features that cannot carry over between networks
(`dst_same_net`, `host_is_src`) are dropped, so these numbers differ slightly from section 7.

| Trained on | PR-AUC, test UWF | PR-AUC, test Lab | Within 5, test UWF | Within 5, test Lab |
|---|---|---|---|---|
| UWF (real) | 0.999 | 0.021 | 94% | 0% |
| Real v2 | 0.956 | 0.031 | 67% | 1% |
| STAN v2 | 0.985 | 0.011 | 89% | 0% |
| NetShare v2 | 0.240 | 0.010 | 38% | 2% |
| Lab | 0.707 ± 0.30 | 0.927 | 12% | 79% |
| **STAN + NetShare + Lab** | **0.960** | **0.890** | **64%** | **84%** |
| STAN + NetShare + UWF | 0.999 | 0.010 | 93% | 1% |

No-skill PR-AUC is 0.027 on UWF and 0.010 on the lab.

**Findings**
1. **Nothing trained on UWF-family data transfers to the lab.** UWF, real v2, STAN and NetShare all
   score at no-skill level on the lab. Adding UWF to the generated data does not help.
2. **The lab transfers partly to UWF.** The lab-trained Transformer ranks UWF attacks reasonably
   (0.71) but is unstable across seeds and slow (12% of bursts within 5 connections).
3. **Combining generated and lab data gives the only detector that works on both networks**:
   0.960 on UWF and 0.890 on the lab, catching 64% and 84% of bursts within 5 connections.
4. **STAN v2 is still the better generator**, matching or beating its real source on UWF; NetShare does not.
   `results/plan/fidelity.md` confirms why: both generators reproduce single connections far better
   than timing, and NetShare's timing is the furthest off.

---

## 9. Caveats

- **The timing between attack and normal traffic is constructed.** In UWF, attacks and normal traffic
  were recorded in different weeks, so their interleaving is constructed in every dataset (baseline
  and v1/v2 traces alike). The timing *within* an attack burst is real. The lab data records both together.
- **Validation is small.** It has 2 attacking machines, which is why settings are chosen on the average
  of 3 runs.
- **Five of the 9 v2 machines are idle-style**, including both validation machines. Their STAN v2 files
  are the same as STAN v1.
- **STAN v2 chose different normal/attack mixes for some machines** than the real traces (for example
  88% normal vs 50% for `7.11`). NetShare matched the mix closely but lost the timing.
- **Model settings were chosen on the real baseline's validation machines**, then reused unchanged for
  the synthetic runs.
- **The lab test is small:** 6 test episodes with 30 compromised hosts, and its difficulty is set by
  the lab's own design choices.
- **Detection leans on one feature.** The baseline detects attacks mainly from packet count
  (section 6.1), which works because brute-force logins dominate the test set.

---

## 10. How to reproduce

Requires Python 3.10+. Run from this folder:

```bash
make setup        # .venv with numpy, pandas, pyarrow, scikit-learn, torch, tabulate
make get-data     # UWF-ZeekData24 weeks used here (~140 MB) -> data/uwf_baseline/
make check        # our UWF conversion matches the STAN input traces row for row
make build        # data/processed/: uwf_lablike + stan_v1, stan_v2, netshare_v2, real_v2
make baseline     # 4 models x 5 settings x 3 seeds on real UWF             (~40 min)
make synthetic    # 4 models trained on each synthetic source, tested on UWF  (~45 min)
make importance   # which features the baseline relies on                    (~5 min)
```

The lab steps need the lab runs in `../x86/build/final/world-*/` (produced by `../x86`, see its README;
they are not in git because they come from a bare-metal run):

```bash
make build-lab    # data/processed/lab.parquet
make fidelity     # how closely STAN / NetShare match their real source      (~5 min)
make matrix       # every source tested on UWF and on the lab                (~20 min)
make final        # trains and saves models/final_transformer.pt             (~15 min)
```

`make all` runs everything in order. Times are on an Apple M-series laptop (PyTorch MPS); CPU works too.
Runs are cached in `results/*/runs/`, so an interrupted run resumes where it stopped and rerunning a step
whose runs exist only rebuilds its tables. See `data/processed/README.md` for the table columns.

## 11. Future work

The project is complete. These are directions beyond its scope:

1. **Train the generators on lab data**, so synthetic traffic covers the lab's attack types and timing.
2. **More source machines for the generators.** Section 7.3 shows variety in the source data is the
   bottleneck.
3. **NetShare: generate longer, connected sequences**, so that burst timing survives.
4. **Newer generators** (for example diffusion models) and **whole-network generation**, so attacks that
   move between machines can be synthesised.
