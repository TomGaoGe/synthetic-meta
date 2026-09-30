# STAN — Synthetic Network Flow Generation

Trains an autoregressive neural synthesizer ([STAN][paper]) on real network flow
records and generates synthetic traffic in the same schema.

Three steps, each a separate command:

```
raw dataset files  --preprocess-->  train.csv + encoding.json
                   --train------->  per-column checkpoints
                   --generate---->  synthetic flows (source schema)
```

The dataset is a named option. Adding another means writing one adapter file.

---

## Quick start

```bash
make bootstrap                   # install Python dependencies
make get-data                    # download UWF Zeek datasets into data/ (~1.6 GB)
make datasets                    # see what is on disk

make preprocess TAG=zd24-w1 SELECT='release=UWF-ZeekData24 "week=2024-03-03 - 2024-03-10"'
make train      TAG=zd24-w1 EPOCHS=50
make generate   TAG=zd24-w1 ROWS=10000
# -> build/generated/zd24-w1.parquet
```

Selector values containing spaces need inner quotes, as with `week=` above —
`SELECT` is passed through to the shell. The equivalent direct invocation:

```bash
python -m stanlab preprocess --dataset uwf_zeek --tag zd24-w1 \
    --select release=UWF-ZeekData24 "week=2024-03-03 - 2024-03-10"
```

`make all` runs all three. Every target maps to `python -m stanlab <command>`,
which has more options than the Makefile exposes — see `python -m stanlab -h`.

Artifacts land in `build/`: `prepared/<tag>/`, `runs/<tag>/`, `generated/<tag>.parquet`.
Both `data/` and `build/` are gitignored.

---

## Single-host modelling, and mixing benign with attack

Two things about this data shape the workflow.

**STAN models one host.** Its feature vector carries a single IP — the *remote*
end — plus a direction flag. The other endpoint is always the anchor host,
implicitly. Feed it multi-host traffic and the destination IP is silently
discarded for every flow the anchor isn't part of. So pass `--anchor-ip` and
model one host at a time. `--anchor-mode source` (default) keeps flows the anchor
originated; `either` keeps every flow it takes part in. These mirror the two
modes of upstream's `extract()`.

**UWF weekly captures are ~100% one class.** Benign and attack traffic were
recorded in separate exercises, so a single week is either all attack or all
benign — `label_binary` on the 2024-03-03 week is `True` for all 49,436 rows,
and `False` for all 454,846 rows of 2024-10-27.

### Interleaving schema

To model a host that does both, one capture is shifted onto the other's
timeline:

```
  primary (benign)   defines the timeline, untouched
  overlay (attack)   ts += shift, then merged and re-sorted by ts

  shift = round( median(primary.ts) - median(overlay.ts) / 86400 ) * 86400
```

The shift is snapped to a **whole number of days** (`--snap day`, the default).
Feature 0 of the encoding is hour-of-day, and it is the only thing carrying
diurnal structure; an arbitrary offset would move 03:00 traffic to 11:47 and
destroy it. `--snap none` uses the raw median offset if you do not care.

```bash
python -m stanlab preprocess --tag mixed118 --anchor-ip 143.88.1.18 \
    --select release=UWF-ZeekData24 "week=2024-10-27 - 2024-11-03" \
    --overlay "week=2024-03-03 - 2024-03-10"
```

Both selections pass through the anchor filter **before** merging, so the result
is one host's traffic across both exercises rather than two different
populations stacked together. For `143.88.1.18` the shift is +243 days exactly
and produces a quiet day, an attack day, then a quiet day:

```
                     attack  benign
2024-10-31 12:00          0      14
2024-11-01 00:00        511      18     <- attack day
2024-11-01 12:00        512      15
2024-11-02 00:00          0      19
```

`align_onto` in [stanlab/overlay.py](stanlab/overlay.py) records the full result
in `selection.json`: the shift applied, whether hour-of-day was preserved, and
whether the overlay actually landed **inside** the primary window. If it did
not, the two captures sit end to end rather than interleaving, and you get a
warning — the merge still succeeds, so check the flag rather than assuming.

The class balance is whatever the two slices give you. Here it is 2051 attack +
123 benign = **94% attack**, which is a property of this host, not something the
overlay balances. Pick a different anchor if you want a different mix.

Picking an anchor is a real choice. `python -m stanlab datasets` shows what is on
disk, but flow counts per host vary hugely, and the most frequent source is often
a poor pick — on the 03-03 week it is `143.88.3.11`, which does nothing but
credential-access against 2 destinations. `preprocess` logs the retained flow
count and distinct-destination count, and warns below 500 flows.

---

## Visualizing real vs generated

```bash
make visualize TAG=mixed118          # or: python -m stanlab visualize --tag mixed118
```

Writes four PNGs to `build/figures/<tag>/`. The real side is rebuilt by
replaying `selection.json` — same selection, anchor filter and overlay — so a
run is always compared against the data it was actually trained on, with no
second set of flags to keep in sync. If the replay produces a different row
count than the run recorded, it errors rather than charting the wrong
population.

| File | Panels |
|---|---|
| `distributions.png` | ECDFs of bytes, packets, duration, inter-arrival gap |
| `categoricals.png` | Top-N destination ports, destination IPs, protocol mix, benign vs malicious |
| `timeline.png` | Cumulative share vs elapsed time; hour-of-day profile |
| `timeline_by_class.png` | The same two clocks, split into malicious and benign |

**Continuous columns are ECDFs on a log x-axis, not histograms.** Flow features
span six orders of magnitude — sub-millisecond gaps next to multi-hour idle
periods — and a histogram of that either bins the bulk into a single bar or
strands the tail in empty space. On an ECDF the whole range is visible at once
and the difference between two distributions reads as a vertical gap.

**The benign/malicious panel is a real comparison**, because the label is a
modelled column — see [The class label is a modelled column](#the-class-label-is-a-modelled-column).
Bars are shares, so the two series stay comparable at different row counts, with
the raw count written at the bar end. A gap here is a genuine failure to
reproduce the class balance, not a labelling artifact.

It was not always. Before the label was modelled, `emit` resampled
`label_tactic` from the template, and since the template came from the primary
(benign) week, generated traffic came out 100% benign no matter what the model
had produced — attack flows on port 4848 carrying `label_binary: False`. The
panel is what made that visible.

**Timing uses elapsed hours from the first flow, never wall-clock.** Real and
generated cover different absolute spans; plotting them against one date axis
would imply an alignment that does not exist. Cumulative *share* against
elapsed time puts both series in the same units on one scale, so a generated
timeline that runs too long reads as a shallower curve reaching 1.0 later — no
second y-axis. Share rather than raw count, because the number of generated
flows is a command-line argument: plotting absolute counts would make the two
curves differ partly because of a flag.

**`timeline_by_class.png` exists because the two clocks disagree.** Rows are
the class, columns are the clock, and reading only one column gives the
opposite impression of which class is bursty:

| | elapsed time | folded onto 24h |
|---|---|---|
| malicious | one burst inside the capture — all 2,051 flows on 2024-11-01 | **flat**: 84–89 flows in every hour, CV 0.01 |
| benign | spread across all three days (33 / 50 / 40) | **spiky**: only 15/24 hours, CV 1.50, period 4h |

The attack is a credential brute-force that ran continuously for 23.8 hours, so
mod-24 it covers every hour evenly. The benign traffic is a simulated-user
script firing every four hours — 109 of its 123 flows sit at hours 1/5/9/13/17/21
on ports 80/443/445, and the remaining 14 are NTP and DHCP keepalives. Colour
still means real vs generated and nothing else; class is carried by position, so
no second hue competes with the one comparison every panel is making. The dashed
guide marks 1/24, because on these panels a flat line is the target rather than
a baseline.

What the charts are good at showing:

- **Bytes and packets** overlap closely — the volume model is sound.
- **Duration and gap** show the real curve with a sharp step where half the mass
  sits at one value, and the generated curve smoothing it out. That is the
  binned-likelihood resolution limit described above, visible directly.
- **Hour-of-day** exposes something the summary statistics hide. Split by class
  it is sharper still: the real attack sits exactly on 1/24 (CV 0.01) while the
  generated attack swings between 0.005 and 0.10 (CV 0.88). The class balance
  and the port mix are right; the *pacing* is not. The cause is the gap tail —
  generated attack gaps reach 37,736s where the real attack never exceeds
  2,421s, and one such gap empties an entire hour bucket.
- **The benign 4-hour period is not learned.** The generated benign profile is
  spiky, but spiky at the wrong hours. 123 training examples of a six-times-a-day
  cron is not enough to recover the phase, which is a data-volume limit rather
  than a modelling bug.

Colors are categorical slots 1 and 2 of a palette validated for lightness band,
chroma floor, protan/deutan separation, normal-vision separation and contrast
against both light and dark surfaces. Real is always blue and generated always
orange, in every panel — identity never moves between charts.

---

## Commands

| Command | What it does |
|---|---|
| `datasets` | List registered datasets and the releases/weeks found on disk |
| `preprocess` | Load a selection, fit the encoder, write the windowed training CSV |
| `train` | Train one network per modelled column, checkpointing into the run dir |
| `generate` | Sample flows from a run and write them in the source dataset's schema |
| `visualize` | Chart generated flows against the real ones the run was trained on |

Useful flags:

- `preprocess --anchor-ip IP` — model one host (see below). Without it, all flows are
  used and the anchor is guessed as the most frequent source — rarely what you want.
- `preprocess --anchor-mode source|either` — flows the anchor originated, or all flows it is part of.
- `preprocess --overlay KEY=VALUE...` — shift a second selection onto the first's timeline.
- `preprocess --snap day|none` — whether the overlay shift preserves hour-of-day. Default `day`.
- `preprocess --max-rows N` — cap the training set, for fast experiments.
- `generate --duration SECONDS` — generate a span of traffic time instead of a row count.
- `generate --raw` — emit the canonical schema rather than the dataset's native one.
- `generate --checkpoint ep19` — sample from a specific epoch instead of `latest`.

Defaults for epochs, learning rates, batch size and the model layout live in
[config/stan.yaml](config/stan.yaml). CLI flags override them.

Training loads the whole prepared CSV into memory as float32 — roughly
`rows × 112 × 4` bytes, so ~450 MB per million flows. Use `preprocess --max-rows`
if a selection is larger than comfortable.

---

## Adding a dataset

1. Write `stanlab/datasets/<name>.py` with a `DatasetAdapter` subclass implementing
   `discover`, `load`, and `emit`.
2. Register it in [stanlab/datasets/\_\_init\_\_.py](stanlab/datasets/__init__.py).
3. Optionally add a `datasets.<name>` block to `config/stan.yaml`.

`load()` returns the **canonical flow frame** — the contract that keeps the rest of
the pipeline dataset-agnostic:

| column | type | notes |
|---|---|---|
| `ts` | float | Unix epoch seconds, ascending |
| `src_ip`, `dst_ip` | str | dotted IPv4 |
| `src_port`, `dst_port` | int | 0–65535 |
| `proto` | str | `tcp` / `udp` / `other` |
| `duration` | float | seconds |
| `bytes`, `pkts` | int | totals across both directions, ≥ 1 |
| `label` | str | class name, or `none` |

Return `self.finalize(df)` and the base class handles coercion, null policy and
sorting. `emit()` is the inverse: generated canonical flows back to the native
schema, using a template file to fill columns the model does not produce
(identifiers, connection state, labels).

---

## Data format

The model consumes a headerless CSV where each line is `(window + 2) × D` floats
reshaped to a `(window + 2) × D` matrix. `D` is **not a constant**: it is 16 fixed
core features plus one column per class label the encoder fitted. With the
default `window: 5` and the six tactics in the `mixed118` run, that is 22 columns
and 154 values as 7 × 22:

```
row 0  ─┐
row 1   │  context: flow[t-5] … flow[t-1], then flow[t] itself.
row 2   │  Zero-padded at the start of the stream. Each model masks off the
row 3   │  columns it has not predicted yet, so column 6 can condition on
row 4   │  column 5 of the same flow.
row 5  ─┘
row 6      flow[t] again, with integer class ids — the training target
```

The features per flow:

| idx | feature | context rows | target row |
|---|---|---|---|
| 0 | hour of day | `hour / 24` | same |
| 1 | inter-arrival gap | `log1p(gap) / log1p(gap_max)` | same |
| 2 | bytes | `log1p(bytes) / logb_max` | same |
| 3 | packets | `log1p(pkts) / logp_max` | same |
| 4 | duration | `duration / dur_max` | same |
| 5 | **local** port | `class / 1670` | class id `0–1669` |
| 6 | **remote** port | `class / 1670` | class id |
| 7–10 | **remote** IP octets | `octet / 256` | octet `0–255` |
| 11–12 | direction one-hot | `[1,0]` outbound / `[0,1]` inbound | same |
| 13–15 | protocol one-hot | `[tcp, udp, other]` | same |
| 16… | class label one-hot | fitted, index 0 is always `none` | same |

"Local" is the anchor host; "remote" is the other end. Which of src/dst is which
is recorded by the direction one-hot, so the encoding round-trips exactly.

Ports are bucketed: below 1024 they keep their identity (the service matters),
above that they are grouped in blocks of 100 (the exact ephemeral port is noise).
Decoding a bucket draws from the port distribution **actually observed in
training** (`port_vocab` in `encoding.json`), not uniformly across the 100. A
dominant service port above 1024 would otherwise come back diluted a
hundredfold: on one of these captures port 4848 is 82% of all traffic, and
uniform resampling turned that into 1.1% spread over 4824-4923 even though the
model had predicted the bucket essentially perfectly (0.838 vs 0.817).

### The class label is a modelled column

The label is generated, not stamped on afterwards. `encoding.json` records the
label vocabulary fitted from the training slice — for `mixed118`:

```
["none", "Credential Access", "Defense Evasion",
 "Exfiltration", "Initial Access", "Reconnaissance"]
```

`none` is pinned to index 0, so "not an attack" means the same column in every
run; the rest are sorted so the block's column order is stable across re-runs of
the same selection, which matters because checkpoints are indexed by column
number. A label outside the vocabulary encodes as `none` **with a warning** —
that case means the encoder was fitted on a slice that does not cover the data.

Three consequences worth knowing:

**Width is fitted, so `config/stan.yaml` only describes the core.** `model.dim_in`
there is 16 and must stay 16; `Config.model_kwargs(encoder)` appends the label
block and returns the real width. Everything that needs the total asks the
encoder (`encoder.dim`), which is why `train` loads `encoding.json` before it
builds the loader.

**It is a one-hot block, not a scaled class id.** Ports and IP octets are single
columns holding `class / n_classes` because they are genuinely ordered and far
too wide to one-hot. Tactics are neither. A lone `class / 6` column would tell
the context CNN that Exfiltration sits numerically between Defense Evasion and
Initial Access, which is meaningless.

**It is generated early.** `_label_position` inserts it into `execute_order`
directly after hour-of-day, giving `[0, 16, 1, 13, 11, 5, 6, 7, 8, 9, 10, 3, 2,
4]`. The mask is progressive — a column may only condition on columns generated
before it — so putting the label second means port, protocol, volume and
duration are all drawn *given* whether the flow is attack traffic. That
conditioning is the entire point. It goes after hour-of-day rather than first
because `time_series_sample` does not sample the hour, it writes it from elapsed
time when its turn comes up; a label ahead of it would be generated against a
context whose hour is still zero on every flow.

On the emit side `label_tactic` is taken straight from the generated flow, and
`label_binary` derived from it. `label_technique` and `label_cve` are still
resampled, but **conditioned on the generated tactic** rather than drawn beside
it — sampling independently pairs a Reconnaissance technique with a Credential
Access tactic. For that to work the template has to contain the attack traffic,
so `load_template` samples both captures of an overlaid run, not just the
primary.

### Why the gap is log-scaled

The GMM heads are trained with a *binned* likelihood — `nets.py` asks for the
probability mass inside a window of +/-0.0025 **normalized** units, not for an
exact value. What that window means in seconds depends on the scale you divide by.

Under upstream's linear `gap / gap_max`, with a fitted `gap_max` of 14321s, one
bin spans **35.8 real seconds** — and 93.6% of real gaps are shorter than that.
The model cannot distinguish a 4ms gap from a 30s one; they are the same target.
At sampling time it spreads density across that bin and draws roughly uniformly,
giving a median gap of ~17.9s against a real 0.053s. (Measured: 19.6s.) Because
`ts` is a cumulative sum, the error compounds — 5000 generated flows spanned 11.5
days instead of 4.4 minutes.

Log-scaling makes the bin a constant *ratio* instead: `exp(0.0025 * log1p(gap_max))`
= 1.0242, so ~2.4% relative resolution at every scale. Bytes and packets were
already `log1p`'d; the gap was the one continuous column that kept the linear form.

A residual limit worth knowing: the first bin still spans 0-24ms, holding ~48% of
real gaps. The remaining knob is `binwidth` itself, hardcoded at `1/400` in
`nets.py`. Narrowing it trades against the GMM instability described below —
smaller CDF differences underflow, and `-log(1e-10)` saturation is what made
training diverge in the first place — so it needs its own evaluation.

**Normalization constants are fitted, not hardcoded.** `preprocess` computes
`gap_max`, `logb_max`, `logp_max` and `dur_max` from the actual data at the 99.9th
percentile and writes them to `encoding.json`, which `train` copies into the run
directory and `generate` reads back. A checkpoint therefore cannot be decoded with
mismatched statistics.

This matters more than it sounds. Upstream baked in UGR'16 statistics; on
UWF-ZeekData24 the fitted values are `dur_max ≈ 15.2` against a hardcoded `363`,
and `logb_max ≈ 11.3` against `20.1`. Encoding with the wrong constants squashes
every feature into a fraction of `[0, 1]`, which is where the mixture-density heads
destabilize and sampling starts throwing `Normal(scale=inf)`.

---

## Per-anchor traces for downstream classification

```bash
make traces                  # or: python -m stanlab traces --select release=UWF-ZeekData24 release=UWF-ZeekDataFall24-2
```

Writes one interleaved benign/attack trace per qualifying anchor host to
`build/traces/`, in the canonical schema, plus a `manifest.json`. These are for
training a downstream classifier — they are **real** traffic, not generated.

One file per host, because STAN models a single host and the canonical frame is
single-host; mixing hosts would put one machine's benign chatter next to
another's attack traffic on a shared clock.

**Weeks come from every selected release.** `make traces` reads
`UWF-ZeekData24` and `UWF-ZeekDataFall24-2` (override with `RELEASES=`). A week
is classed by its *majority* label: Fall24-2's Nov 24 week is 516k benign flows
plus 3 C2 flows, and an any-attack rule would discard it. Off-class rows are kept
as recorded. A week present in both releases is read from each and de-duplicated.

**The attack week is a knob on class balance.** Attack volume for the same host
varies ~7x across weeks, so `traces` picks, per host, the week whose mix is
closest to 50/50 that still clears `--min-flows`.

**The benign side is one contiguous run of weeks.** The benign weeks form two
back-to-back runs — Oct 27 – Nov 10 and Nov 24 – Dec 15 — with attack weeks
between them. Each host takes the run holding most of its benign flows. Pooling
both, as an earlier version did, left a ~480-hour stretch with no traffic at all
inside every DNS-loop trace; a sequence model reads that as one inter-arrival it
cannot reproduce, and it was most of what looked like timeline compression in
the twins. No gap in any trace now exceeds 27 hours.

**An attack week must hold at least 20 separate attack episodes**
(`--min-bursts`; an episode ends after `--burst-gap` = 600 s of silence). Some
hosts' whole attack is one burst — `143.88.11.11`'s Defense Evasion is 8,309
flows in under two minutes — and a per-host sequence model sees a single
transition into it; STAN then generates one class only (see the twins below).
The filter runs per week, before the balance pick, so a host can still qualify
through another week. Hosts it drops are listed under `excluded` in the manifest.

| anchor | benign weeks | attack week | flows | benign | benign that is DNS | attack bursts | tactics | switches | span h | port-only acc |
|---|---|---|---|---|---|---|---|---|---|---|
| `143.88.7.11` | 2024-11-24 – 12-15 | 2024-03-17 | 87442 | 50.1% | 99.8% | 394 | 4 | 1426 | 336 | 100.0% |
| `143.88.9.12` | 2024-11-24 – 12-15 | 2024-03-17 | 68763 | 63.9% | 99.8% | 385 | 4 | 1352 | 336 | 100.0% |
| `143.88.8.12` | 2024-11-24 – 12-15 | 2024-03-17 | 68314 | 64.4% | 99.8% | 390 | 4 | 1354 | 336 | 100.0% |
| `143.88.5.14` | 2024-11-24 – 12-15 | 2024-02-25 | 63208 | 69.5% | 99.8% | 217 | 5 | 775 | 363 | 100.0% |
| `143.88.11.10` | 2024-11-24 – 12-15 | 2024-02-25 | 1197 | 53.9% | 13.6% | 152 | 2 | 192 | 334 | 92.7% |
| `143.88.10.12` | 2024-10-27 – 11-10 | 2024-03-03 | 1138 | 23.8% | 1.1% | 23 | 1 | 20 | 133 | 93.2% |
| `143.88.6.11` | 2024-10-27 – 11-10 | 2024-03-03 | 1612 | 19.9% | 1.2% | 60 | 4 | 26 | 132 | 97.6% |
| `143.88.12.12` | 2024-10-27 – 11-10 | 2024-03-03 | 1463 | 18.0% | 0.8% | 57 | 4 | 20 | 134 | 97.3% |
| `143.88.1.18` | 2024-10-27 – 11-10 | 2024-03-24 | 1769 | 14.9% | 1.1% | 80 | 5 | 42 | 133 | 97.6% |

Excluded, at most this many bursts in any attack week: `143.88.11.11` (9),
`143.88.3.12` (3), `143.88.5.11` (3), `143.88.10.10` (1).

**The large traces are large because of a DNS loop.** In the Nov 24 – Dec 15
weeks every host queries its own gateway about every 30 s (~3,100 flows/day).
That is ~99.8% of the benign side of every trace above 60k flows. It is kept as
real benign behaviour — a strictly periodic process is a direct test of whether
a sequence model learns pacing — but it makes benign-vs-attack trivially
separable (port-only 100%), and outside it no attacker host has more than ~800
benign flows. The last four traces come from ZeekData24 alone and are unchanged
by Fall24-2.

"switches" is how often the trace alternates benign<->attack; a trace that
merely concatenated the two captures would show 1.

**Two things to know before training on these.**

*The interleaving is constructed.* Every week in this dataset is 100% one class,
so no host was ever recorded doing both at once. `align_onto` shifts the attack
half onto the benign timeline, snapped to whole days so hour-of-day survives,
and now slides to the nearest whole-day offset that lands it *inside* the benign
window — traffic hanging off one end is concatenated, not interleaved. Say so in
anything published from these traces.

*`port_only_accuracy` is the baseline to beat.* Attack traffic sits on ports
benign traffic never touches — 4848 above all — so a majority-class lookup on
`dst_port` alone already scores **93-99%** per flow, and only two or three ports
appear in both classes. A sequence model that merely matches that number has
learned the port, not the traffic. Either report the baseline alongside any
result, or drop `dst_port` to force the model onto pacing and burst structure.
The manifest records the figure per trace so it cannot be quietly omitted.

Selecting several specific weeks (what pools the two benign captures) works by
repeating the key:

```bash
python -m stanlab preprocess --tag x --select release=UWF-ZeekData24 \
  'week=2024-10-27 - 2024-11-03' 'week=2024-11-03 - 2024-11-10' \
  --overlay 'week=2024-03-24 - 2024-03-31' --anchor-ip 143.88.1.18
```

Omitting `week` still means *every* week, which on this dataset pulls the attack
weeks in alongside the benign ones.

---

### Synthetic twins of the traces

```bash
make synth-traces EPOCHS=200 ROW_BUDGET=350000
# or: python -m stanlab synth-traces --epochs 200 --row-budget 350000
```

Trains one model per anchor and writes a synthetic counterpart of each real
trace to `build/traces_synth/`, same anchor, same schema, same flow count, same
start timestamp — so a classifier can train on one and test on the other with no
further alignment. One model per anchor is a constraint, not a choice: STAN
bakes a single anchor IP and one set of fitted normalization constants into the
encoding.

Generation is count-matched on purpose. `--rows` makes flow count an input, and
asking for more flows than the model saw forces a proportionally longer invented
timeline (see below).

**Training is budgeted, not flat.** Traces run from 1.1k to 112k flows, so a
flat epoch count would spend 100x more on the largest. `--row-budget` sets each
trace's epochs to budget / flows, capped at `--epochs`: with the values above,
the small traces train 181-200 epochs and the large ones 3-8, so every model
sees about 350k training rows. The whole run took ~6.5 h on an M3 laptop.

**Runs merge into the twins manifest.** `--anchor 143.88.5.14` retrains one host
and keeps every other twin. A kept twin whose real trace changed since it was
trained is flagged `"stale": true` (and logged); one whose anchor has left the
real manifest — e.g. excluded by `--min-bursts` — moves to `dropped`. Files are
never deleted.

| anchor | flows | epochs | benign real → synth | switches real → synth | burst gap median (min) real → synth | flows/burst real → synth | span h real → synth | tactics real → synth |
|---|---|---|---|---|---|---|---|---|
| `143.88.7.11` | 87442 | 4 | 50.1% → **87.8%** | 1426 → 1513 | 19.8 → 44.2 | 7 → 1 | 336 → 628 | 4 → 4 |
| `143.88.9.12` | 68763 | 5 | 63.9% → **36.2%** | 1352 → 947 | 20.9 → 38.6 | 7 → 2 | 336 → 270 | 4 → 4 |
| `143.88.8.12` | 68314 | 5 | 64.4% → 51.1% | 1354 → 1309 | 19.6 → 41.1 | 7 → 5 | 336 → 435 | 4 → 4 |
| `143.88.5.14` | 63208 | 6 | 69.5% → 66.8% | 775 → 939 | 20.1 → 43.5 | 7 → 1 | 363 → 342 | 5 → 4 |
| `143.88.11.10` | 1197 | 200 | 53.9% → 47.6% | 192 → 236 | 32.2 → 27.6 | 5 → 2 | 334 → 323 | 2 → 2 |
| `143.88.10.12` | 1138 | 200 | 23.8% → 15.2% | 20 → 27 | 53.9 → 57.0 | 36 → 35 | 133 → 62 | 1 → 1 |
| `143.88.6.11` | 1612 | 200 | 19.9% → 34.1% | 26 → 65 | 18.5 → 28.5 | 6.5 → 9 | 132 → 153 | 4 → 4 |
| `143.88.12.12` | 1463 | 200 | 18.0% → 4.4% | 20 → 27 | 19.6 → 19.6 | 9 → 7.5 | 134 → 49 | 4 → 4 |
| `143.88.1.18` | 1769 | 198 | 14.9% → 7.3% | 42 → 46 | 21.0 → 29.3 | 7 → 3 | 133 → 119 | 5 → 5 |

A burst is a run of attack flows with no gap over 600 s. Figures for every row
are in `build/figures/trace-<anchor>/`.

**What transfers.** Every twin keeps the real trace's tactics except
`143.88.5.14`, which drops `Command and Control` (3 real flows).
`port_only_accuracy` stays within ~2 points. None of the nine collapses to one
class. With the capture hole gone, synthetic spans scatter either side of the
real one on the large traces (270-628 h against 336-363) instead of all falling
short.

**What does not.**

*Benign share on the DNS-loop traces is set by the loop's pace, and the pace is
noisy.* Benign share is off by 3-38 points on the large traces, in both
directions. It tracks how fast each twin runs the ~30 s DNS loop — `143.88.8.12`
generates it at 45 s and loses benign share at an unchanged attack rate;
`143.88.9.12` keeps the loop but doubles the attack rate; `143.88.5.14` gets
both roughly right and lands within 3 points. That is the high-variance pacing
described under Known defects, showing up in the one process that is 99% of the
benign side.

*Attack bursts come too late and too broken.* The real attacks run on a
~20-minute cycle of ~7-flow bursts, on every large trace and most small ones. The large
twins space bursts 39-44 minutes apart and split them into 1-5 flows. With a
5-flow context and a DNS loop filling the gaps, the previous burst is a median
45 flows back when the next one starts, so burst onset is effectively
memoryless. Real attacks also sit in one ~7-day window of the 14-day benign run
(the shifted attack week); the twins spread them over the whole timeline.

**How the earlier failures were found.** The first multi-release twins, before
`--min-bursts` and before the benign side was made contiguous, collapsed to one
class on five hosts (`143.88.11.11`, `143.88.3.12`, `143.88.5.14` on its old
week, `143.88.10.10`, `143.88.5.11`): each attack was 1-4 bursts, so the model
saw only a handful of transitions into it in 45k-112k flows and never generated
one. The same runs showed spans at 36-67% of the real 950 hours, which turned out
to be the 480-hour capture hole rather than a pacing effect.

#### Experiment: attack memory on `143.88.8.12`

`--memory` appends two derived columns — log time since the last attack flow,
and log attack flows in the last hour — so burst onset is no longer memoryless
(see `AttackMemory` in `stanlab/encoding.py`). One run each, same seed, same
trace:

| | real | baseline | memory |
|---|---|---|---|
| burst gap median | 19.6 min | 41.1 | **33.1** |
| burst gaps in the real 12-35 min band | 80% | 39% | **46%** |
| burst gaps over 1 h | 0% | 30% | 28% |
| flows per burst | 7 | 5 | 5 |
| benign share | 64.4% | 51.1% | 82.0% |
| DNS loop interval | 30.2 s | 45.1 | 24.6 |

Memory moves the burst rhythm toward the real one, but modestly; the long tail
of late bursts is untouched, and benign share swings the other way because this
run paced the DNS loop fast. On the earlier trace that still had the capture
hole, the same change gave a larger improvement (median 54 → 29 min, flows per
burst 2 → 6). With one seed per arm the two runs do not separate a real effect
from pacing noise; `since_attack` is also log-scaled to a one-day cap, which
leaves 20 and 35 minutes only 0.04 apart in normalized units. Both are open.

---

## NetShare baseline

[NetShare](https://github.com/netsharecmu/NetShare) (SIGCOMM '22) is the
sequence-aware GAN compared against STAN: a DoppelGANger time-series GAN that
groups rows by a key and learns each group as one series. Only rows inside a
group depend on each other, so the key is the modelling decision.

```bash
make netshare-env                       # once: NetShare's own conda env (Linux x86_64 recommended)
make netshare-export                    # traces -> build/netshare/<anchor>/{raw.csv, config.json} (NS_STEPS=10000)
make netshare-train                     # train + generate in NetShare's env (NETSHARE_ENV=netshare)
make netshare-import                    # -> build/traces_netshare/<anchor>.parquet + manifest.json
```

**Key = (dst_ip, window of 20 flows); the source is always the anchor** and is
written back on import rather than generated. NetShare's default five-tuple
does not work on Zeek conn logs: every connection has a fresh source port, so
93-97% of five-tuple series are one flow long and the GAN becomes a row-by-row
generator. Keying on the address pair makes each series a conversation — port,
protocol, volume and the **label** are series columns, so e.g. SMB recon
followed by a 4848 brute force is learnable. Pairs alone give a host ~6-23
series, too few samples for a GAN, so each pair's flows are cut into windows
(`NS_WINDOW`, a multiple of 10 because of NetShare's `sample_len`); the window
index joins the key on export and is dropped on import.

| anchor | flows | destinations | series (windows of 20) |
|---|---|---|---|
| `143.88.7.11` | 87442 | 6 | 4375 |
| `143.88.9.12` | 68763 | 6 | 3442 |
| `143.88.8.12` | 68314 | 6 | 3418 |
| `143.88.5.14` | 63208 | 7 | 3164 |
| `143.88.1.18` | 1769 | 23 | 99 |
| `143.88.6.11` | 1612 | 23 | 88 |
| `143.88.12.12` | 1463 | 23 | 83 |
| `143.88.10.12` | 1138 | 23 | 67 |
| `143.88.11.10` | 1197 | 8 | 63 |

**What this baseline cannot do, by construction.** Windows are generated
independently, so nothing links one 20-flow window to the next or one address
pair to another: a scan across many destinations is many unrelated series, and
the ~20-minute burst cycle survives only where it fits inside a window. STAN
conditions every flow on the host's preceding flows; that difference is the
comparison. The five small traces give NetShare 63-99 series, which is thin for
a GAN — check them for near-copies of real windows before reading their scores
as fidelity.

**Training length is a step budget, not epochs.** A DoppelGANger epoch is one
pass over the series in whole batches — 1 step for a 63-series trace, 34 for a
3,418-series one — so `NS_STEPS` sets each trace's epochs to match. Batch size
is `min(100, series)`: DoppelGANger's loader drops the last partial batch, so at
NetShare's default of 100 the five small traces trained on nothing at all. On
`143.88.11.10` at 1,000 steps NetShare reproduces the real top destinations and
ports (53/138/137/445) and 1,150 of 1,197 flows, but drops `Defense Evasion`.
On an M3 laptop, CPU only, 1,000 steps take ~7 minutes (three `sample_len`
models each), so the default 10,000 steps is roughly 70 minutes per trace.

**Flow count is not matched.** NetShare generates as many series as it trained
on, each with a generated length, and trims flows outside the real time range.
Upstream it also drops a generated series whose key repeats an earlier one —
right for five-tuples, wrong for a key carrying a synthetic window index, where
it discarded ~30% of the output. `setup_netshare_env.sh` patches that into an
opt-out (`NETSHARE_KEEP_DUPLICATE_KEYS`), which the driver sets.
`build/traces_netshare/manifest.json` records generated and real counts side by
side.

**Environment.** Export and import run in STAN's env and never import NetShare.
Training runs in a separate conda env (`baselines/setup_netshare_env.sh`, sources
cloned into `build/vendor/` at a pinned commit): NetShare pins `gensim==3.8.3`,
`annoy==1.17.1` and `config_io==0.4.0`. gensim 3.8.3 does not install from pip
on a current toolchain; the script builds it from a one-line-patched sdist
against numpy 1.23.5 / Cython < 3 and pins scipy 1.10.1 (see the script for
why). Tested on macOS arm64. It uses CUDA when present and CPU otherwise; it
cannot use Apple's GPU.

---

## Known defects

### Choose the generation length before reading any of this

`--rows N` makes flow count an *input*, which quietly biases every timing
comparison: ask for more flows than the model was trained on and it must invent
a proportionally longer timeline. Two honest settings:

```bash
# count-matched: same number of flows as the real trace, for distribution plots
python -m stanlab generate --tag mixed118 --rows 2174

# time-matched: same elapsed span, so flow count becomes an OUTPUT
python -m stanlab generate --tag mixed118 --duration 218771
```

Time-matched is the better test of pacing: if the rate were right you would get
~2174 flows back. It returns **3018 (+39%)**.

### Pacing is unbiased but high-variance

Measured at matched flow count across four seeds, on the middle 80% of attack
traffic (full span is outlier-sensitive and overstates the problem):

| | attack flows | p10-p90 span | flows/hour | benign share |
|---|---|---|---|---|
| real | 2051 | 19.2h | **85** | **5.7%** |
| seed 1 | 2096 | 28.9h | 58 | 3.6% |
| seed 7 | 2134 | 23.0h | 74 | 1.8% |
| seed 42 | 2159 | 21.0h | 82 | 0.7% |
| seed 99 | 2144 | 13.8h | 124 | 1.4% |

The mean rate (84.5) lands on the real one (85), so there is **no systematic
slowdown** — the defect is spread, roughly +-40% per run. The hour-of-day
profile shows the same thing: the real attack is flat at 1/24 (CV 0.02) because
it ran continuously for a day; the generated one is noisy.

Benign traffic is a separate and *consistent* defect: 0.7-3.6% against a real
5.7%, under-produced in every seed. Shorter runs are worse and noisier.

### Why: an unbounded mixture on bounded features

Every continuous feature is normalized into [0, 1] and several pile against the
lower bound — the normalized median inter-arrival gap is **0.005** — but the GMM
heads are unbounded, so **26.8%** of the gap head's fitted mass falls outside
the range. `STANSynthesizer._draw` rejects out-of-range draws and retries, which
is truncation, and truncating a component straddling zero pushes its mass right.

Four fixes were tried. All were worse than doing nothing:

| variant | s/flow | hour CV |
|---|---|---|
| current code | 70.2 | 0.60 |
| 4x training epochs (800) | 127.6 | 0.67 |
| + out-of-support penalty | 88.6 | 0.78 |
| truncated likelihood | 377.1 | 0.48 |
| truncated + penalty | 213.5 | 0.48 |

> Those runs all generated 5000 flows — 2.3x the training set — so the absolute
> numbers sit in the over-generation regime and overstate the defect. They share
> that setting, so the ranking between them holds; the 26.8% figure is measured
> on training contexts and does not depend on generation length at all.

Worth knowing *why*, so none gets retried:

- **More epochs made it worse** while the likelihood improved. `bin_loss` is
  evaluated only at observed targets, so mass drifting out of range is free;
  sharper components spill more.
- **Truncating the likelihood** is the principled correction, and it did fix the
  median inflation (0.121 -> 0.083 against a real 0.053). But dividing by the
  mass a component keeps inside [0, 1] *rewards* components that leave the range
  and keep a sliver inside, because the divisor tends to zero.
- **The out-of-support penalty** was meant to stop that flight. Alone it drags
  components off a boundary the data genuinely occupies; with truncation it is
  worse than either.

A Gaussian mixture is the wrong family for [0, 1] data massed at a boundary. A
**Beta or logit-normal mixture** is the natural one — a modelling change rather
than a loss tweak, and not implemented. `out_of_support_mass()` survives as the
diagnostic that located this, and `support_penalty` as an option defaulting to 0.

### Other

**The `arch_mode: B` CNN encoder is dead code.** `forward` computes `out_window`
and the next line re-flattens `out` instead, so the encoder runs on every pass
and is discarded. "B" therefore means "masked context, flattened". Wiring it in
would *enlarge* the model rather than shrink it — the stack has two max-pools
and 128 output channels, so its output is 4.8x the flattened context at
`window=5` and 6.8x at `window=50`. A long window needs adaptive pooling added,
which upstream never had.

**`dim_window: 5` spans very little history.** At a median malicious gap of
0.028 s, only **15%** of 5-flow training contexts contain a pause >60s, and
pauses are what structure the timeline. `W=50` would reach 71%. Untested; it
addresses what the model can *see*, not the boundary problem above.

---

## Provenance

`stanlab/model/` is vendored from [ShengzheXu/stan][repo]
(`stannetflow/synthesizers/`), trimmed to the netflow path. Changes:

- `sample()` routes every draw through `_fill_variable_i`, as `time_series_sample`
  always did. Upstream wrote the raw softmax class index straight into the
  context, so generated ports, protocol and direction all decoded wrong — and UDP
  could never be produced at all.
- Encode and decode live together in `stanlab/encoding.py` and are round-trip
  tested. Upstream's two halves had drifted: IP octets were reversed going in and
  not coming out, ports were scaled by 65535 in and 1670 out.
- The training CSV is read with `header=None`. Upstream wrote headerless but read
  with header inference, silently consuming the first flow of every dataset.
- `get_batch_loss()` averages the epoch instead of only its first batch.
- `SingleTaskNet.__init__` derives the decoder's input width instead of
  hardcoding `curr_in = 96`. That constant is not the CNN encoder's output size
  — `forward` computes `out_window` and then discards it, so the decoder is fed
  the flattened masked context, whose width is `dim_in * (dim_window + 1)`. 96
  is just `16 * 6`. Any feature width other than 16 raised a shape error inside
  `nn.Linear`, which is exactly what adding the label block hit.
- **Still unfixed, deliberately:** in `arch_mode: B` the CNN encoder is built,
  run on every forward pass, and its output thrown away (see the note in
  `nets.py:forward`). So "B" currently means "masked context, flattened", not
  "CNN encoder". Wiring it in is an architecture change rather than a bug fix,
  and would make results incomparable with every run recorded here.
- Gradient-norm clipping, and out-of-range continuous draws clamped rather than
  zeroed after retries.
- Checkpoints and logs go to an explicit run directory instead of `./saved_model`
  relative to the working directory.

Not ported: the UGR'16 preprocessing, the evaluation suite, and the artificial
data generator.

---

## How this format differs from upstream STAN

STAN was built for **UGR'16, which is NetFlow** — upstream reads
`['te','td','sa','da','sp','dp','pr','flg','fwd','stos','pkt','byt','lable']`.
Zeek is a different shape, and three of the alterations below exist because of
that; the rest are corrections.

| | upstream (UGR'16 / NetFlow) | here (UWF Zeek) |
|---|---|---|
| bytes / packets | one counter each — NetFlow records are **unidirectional** | summed from Zeek's `orig_*`/`resp_*`, which are **bidirectional** |
| inter-arrival gap | `gap / 1430` (linear) | `log1p(gap) / log1p(gap_max)` |
| duration | `duration / 363` (linear) | `log1p(duration) / log1p(dur_max)` |
| normalization constants | hardcoded UGR'16 statistics | fitted per dataset, persisted to `encoding.json` |
| IP octets | reversed on encode, **not** un-reversed on decode | natural order `o1..o4`, symmetric |
| port decode | `int(emb * 1670)`, then uniform within the bucket | empirical within-bucket distribution from `port_vocab` |
| port scaling | `/65535` encode, `/1670` decode | `/1670` both ways |
| CSV header | written headerless, read with header inference | headerless both ways |
| class label | carried in the data, **not modelled** | modelled as a fitted one-hot block, generated before every other column |
| feature width | fixed 16 | `16 + len(labels)`, fitted per dataset |

**The unidirectional/bidirectional mismatch is the one that still costs
information.** Zeek gives four volume counters; STAN's vector has room for two,
so `load()` sums them and `emit()` re-splits using a single global ratio. On this
data the two directions differ ~16x at the median, so per-flow asymmetry — the
thing that separates a scan from a download — is discarded at encode and
fabricated at decode. Widening the vector to four volume columns is the obvious
fix and is not implemented.

Fields with no counterpart are simply not modelled. `flg`, `fwd`, `stos` are
NetFlow concepts absent from Zeek; `conn_state`, `history`, `service`,
`missed_bytes`, `local_orig`/`local_resp` and the `label_*` columns are Zeek/UWF
concepts absent from NetFlow. Upstream models none of them, and neither do we,
with one exception: the **class label is modelled** here (see above). The rest —
`conn_state`, `history`, `service`, `missed_bytes`, `local_orig`/`local_resp` —
`emit()` resamples from the template's marginal distribution. **Their marginals
are right and their correlation with the flow is absent**, so generated rows can
carry `service=dns` on a TCP:4848 flow. Do not feed those columns to anything
that keys on them. `label_technique` and `label_cve` are a middle case: still
resampled, but conditioned on the generated tactic.

One more: the UWF parquet schema is itself a renaming of Zeek `conn.log`
(`id.orig_h` -> `src_ip_zeek`, and three more), plus `community_id`, `datetime`
and the labels. Live Zeek output will not load unmapped — that is a second
adapter, not a config change.

`make test` exercises the encoding and windowing layers — the round-trip check is
what catches encode/decode drift.

[paper]: https://arxiv.org/abs/2009.12740
[repo]: https://github.com/ShengzheXu/stan
