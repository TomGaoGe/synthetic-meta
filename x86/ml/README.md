# ML baseline

A reference model + honest metrics over the collected episodes, to answer: *is
there a learnable, generalizable signal, and how strong is simple?* Everything
fancier (sequence models, GAN-augmented data) must beat this baseline.

## Run

```bash
python3 -m venv .venv && .venv/bin/pip install -r ml/requirements.txt

# 1) merge all episodes into one leakage-safe dataset
.venv/bin/python ml/assemble_dataset.py --datasets-dir build/episodes-quiet-beacon --out build/dataset

# 2a) per-flow: benign vs protocol_tunneling, tested on UNSEEN episodes
.venv/bin/python ml/train_baseline.py --flows build/dataset/flows.csv --task flow --group-by episode

# 2b) per-IP (the project goal): benign vs compromised host, from aggregated flows
.venv/bin/python ml/train_baseline.py --flows build/dataset/flows.csv --task host --group-by episode

# 2c) per-interval: one IP's traffic in a 60s window (between flow and host).
#     --label host = window inherits its IP's role; --label activity = positive
#     only if the window actually contains beacon flows.
.venv/bin/python ml/train_baseline.py --flows build/dataset/flows.csv --task interval --group-by episode
```

- **Grouped split** (`--group-by host|episode`): all of a host's / episode's rows
  stay on one side, so the test set is *unseen* IPs/episodes — the thing you
  actually care about for a deployable detector, not memorized ones.
- **Metrics**: PR-AUC (not accuracy — the attack class is rare), ROC-AUC, and
  **FPR at ≥90% recall** (a false positive blocks a real user in the "block the
  IP" setting). Permutation importance shows which behavioral features matter.
- IPs, ports, `uid`, `ts`, `episode_id`, `host_id` are **never** features.

## Current finding (7 episodes, 4972 flows, 79 hosts / 18 compromised)

Both tasks score **PR-AUC 1.000, FPR 0.000 on unseen episodes.** The pipeline
produces a genuinely learnable, generalizable dataset — but the flow task is
carried almost entirely by `service` (the tunnel shows `http,websocket` on 8443,
a service↔port mismatch). **The task is too easy at the current reality gap.**

That is the baseline doing its job: it says *add difficulty, not VMs*. The next
levers, in order of impact:

1. `service_port_match: true` — tunnel reuses the benign port so there is no
   service↔port giveaway (needs a separate inner service on c2; 8080 is the
   content server today). This removes the `service` shortcut.
2. Benign sessions with keep-alive and more varied attacker payload/cadence, so
   byte/packet/duration shapes overlap between classes.
3. Re-measure after each change — the goal is a baseline that is good but *not*
   perfect, leaving headroom that a better model or more data can close.
