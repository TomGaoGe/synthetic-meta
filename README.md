# Meta-analysis of synthetic network data for attack detection

**Question.** A new network has plenty of normal traffic but no recorded attacks, so it cannot train an
attack detector on its own data. Can a detector trained only on **synthetic** attack traffic catch
**real** attacks as well as one trained on real data?

**What we built.**
1. A **lab cyber range** that records attacks and normal traffic on a virtual network (`x86/`).
2. Two **generators** that learn from real traffic and produce synthetic traffic: STAN (`stan/`) and
   NetShare (`netshare/`), trained on real UWF-ZeekData24 traces (`gan/`).
3. **Sequence-model detectors** (GRU, TCN, Transformer, Bag) trained on each source and tested on two
   real networks: UWF-ZeekData24 and the lab (`detector/`).

Carnegie Mellon University, Master of Computational Data Science capstone.

---

## Repository layout

| Folder | What it does | Start with |
|---|---|---|
| `x86/` | Three-VM lab network with a Zeek sensor; runs scripted attack scenarios among benign hosts and labels every flow | `x86/README.md` |
| `gan/` | Landing zone and data dictionary for the real UWF-ZeekData24 dataset | `gan/README.md` |
| `stan/` | STAN synthesizer: preprocess → train → generate synthetic flows per host | `stan/README.md` |
| `netshare/` | NetShare (GAN) twins of STAN's traces, for comparison | `netshare/README.md` |
| `detector/` | Detectors, every evaluation, results and the **final model** | `detector/README.md` |

All five share one **flow format**: `ts, src_ip, dst_ip, src_port, dst_port, proto, duration, bytes,
pkts, label`, with `label` a MITRE ATT&CK tactic or `none`. Each folder is self-contained with its own
README and a `Makefile` (`gan/` is just a download script and a data dictionary).

```
x86/  lab runs ───────────────────────────────┐
                                              ├──► detector/  train on each source,
gan/  UWF real traffic ──► stan/     STAN ────┤               test on UWF and on the lab
                       └─► netshare/ NetShare ┘
```

---

## Results in brief

Transformer, alarm threshold at 0.1% false positives, mean over 3 seeds (`detector/results/plan/matrix.md`).

| Trained on | PR-AUC on real UWF | PR-AUC on lab | Bursts caught within 5 connections (UWF / lab) |
|---|---|---|---|
| Real UWF (reference) | 0.999 | 0.021 | 94% / 0% |
| STAN | 0.985 | 0.011 | 89% / 0% |
| NetShare | 0.240 | 0.010 | 38% / 2% |
| Lab | 0.707 | 0.927 | 12% / 79% |
| **STAN + NetShare + Lab (final model)** | **0.960** | **0.890** | **64% / 84%** |

- **STAN** synthetic data trains a detector almost as good as real data on the network it came from.
- **NetShare** gets single connections right but loses the timing between them, so its detectors fail.
- **No single source works on both networks.** Combining synthetic and lab data gives the only detector
  that does: the final model, saved as `detector/models/final_transformer.pt` by `make final` (step 3 below).

Full write-up, including the fidelity study and how overfitting was handled: `detector/README.md`.

---

## How to reproduce

Each stage feeds the next, but the generated traces are committed in `detector/data/`, so the detector
results can be reproduced without rerunning the generators.

**1. Detector results (laptop, about 2 hours).** From `detector/`:

```bash
make setup       # Python environment
make get-data    # UWF-ZeekData24 weeks (~140 MB)
make build       # model-ready tables
make baseline    # detectors trained on real UWF
make synthetic   # detectors trained on STAN / NetShare, tested on real UWF
```

**2. Lab data (bare-metal x86 host, about 8 hours of capture).** From `x86/` on an AWS `*.metal`
instance (`x86/README.md`, "Launching on AWS"): `make bootstrap`, then
`FINAL_SEEDS="51 52 53" bash scripts/final_run.sh`. Copy the resulting `x86/build/final/` back to the
same place in your checkout.

**3. Lab and cross-network results, and the final model.** From `detector/`, once step 2 is done:

```bash
make build-lab   # lab table from x86/build/final/
make fidelity    # how realistic STAN / NetShare are
make matrix      # every source tested on UWF and on the lab
make final       # trains and saves models/final_transformer.pt
```

**Optional: regenerate the synthetic data.** `stan/` and `netshare/` rebuild the traces in
`detector/data/stan/` and `detector/data/netshare/` from UWF (GPU recommended; see their READMEs). The
`manifest.json` in each trace folder records the hosts and weeks used.
