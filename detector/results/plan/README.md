# Four-part evaluation plan: results

| Part | Question | Output |
|---|---|---|
| 1 | How closely do STAN v2 / NetShare v2 reproduce the real traces they learned from? | `fidelity.md` |
| 2 | Within-dataset reference: train and test on UWF, on the lab, on each generated source | diagonal cells of `matrix.md` |
| 3 | UWF as the real test set: train on generated, lab, generated + lab | `matrix.md`, "Part 3" |
| 4 | Lab as the real test set: train on UWF, generated, generated + UWF | `matrix.md`, "Part 4" |

Not run: generators trained on lab data (needs STAN / NetShare retrained on lab episodes).

## Reproduce

```bash
.venv/bin/python -m pipeline.build_lab          # x86/build/final/world-* -> data/processed/lab.parquet
.venv/bin/python -m experiments.fidelity        # part 1 (~5 min)
.venv/bin/python -m experiments.matrix          # parts 2-4: gbt + transformer, 7 sources x 3 seeds (~20 min)
```

## Set-up

- **Lab data:** the 18 `world-*` episodes (recon, tunnel, lateral, exfil, evasion, chain; seeds 51-53),
  100 hosts each, 5 compromised. Labels mapped onto MITRE names (`pipeline/lab.py`), tunneling = Command
  and Control. Split by seed: 51 train, 52 val, 53 test. About 1% of flows are attacks.
- **Features:** Capstone's model features minus `dst_same_net` and `host_is_src`, which cannot transfer
  between the two networks (`experiments/common.py`). Same 10-column flow format for every source.
- **Levels:** flow (every connection), interval (one host, 60 s window, positive if it has any attack
  flow), host (one host's whole trace; flagged if any window/flow alarms).
- **Models:** gradient-boosted trees (flow and interval) and Capstone's Transformer (flow, last 32 flows).
- **Cutoff:** 0.1% false positives on the *test target's* normal traffic (its validation split).
  3 seeds each.

## Main findings

1. **The generators reproduce single-flow statistics far better than timing.** A classifier tells
   generated from real traffic almost perfectly (ROC-AUC 0.999 STAN, 1.000 NetShare; real vs real 0.52).
   STAN's biggest gaps are burst structure (median 5 flows per burst vs 152 real) and connection rate.
   NetShare's are timing: 8.8 s between attack flows instead of 0.04 s.
2. **Nothing trained on UWF-family data transfers to the lab.** UWF, STAN, NetShare and real v2 all score
   flow PR-AUC 0.01-0.14 on the lab (no-skill 0.010), against 0.87 (GBT) / 0.93 (Transformer) for lab → lab.
   Adding UWF to the generated data does not help (0.01).
3. **The lab transfers partly to UWF.** Lab-trained GBT ranks UWF attacks well (ROC-AUC 0.99, PR-AUC 0.61)
   but catches almost nothing at the 0.1% cutoff. Lab-trained Transformer: PR-AUC 0.71 ± 0.30, unstable.
   Lab + STAN + NetShare reaches 0.96-0.97 on UWF while keeping lab performance (0.86-0.89).
4. **UWF is easy at every level; the lab is not.** On UWF every source reaches host-level ROC-AUC 1.000:
   every compromised host has a minute with 110 or more flows, and no benign host goes above about 90. On the lab the
   best host-level ROC-AUC is 0.98 (Transformer) and interval PR-AUC is 0.70.
5. **STAN v2 is still the better generator.** On UWF it matches or beats its real source (Transformer
   PR-AUC 0.985 vs 0.956; tactic F1 0.57 vs 0.43); NetShare does not (0.24).

## Caveats

- Lab test = 6 episodes / 30 compromised hosts; UWF clean test = 30 attack traces. Host-level numbers are
  coarse.
- Lab tactics overlap UWF only partly; cross-dataset tactic F1 uses shared tactics only.
- Lab difficulty is set by the lab's realism knobs, so "hard" reflects those choices, not real networks.
