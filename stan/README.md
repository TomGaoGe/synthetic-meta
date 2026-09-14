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

**STAN models one host.** Its 16-feature vector carries a single IP — the *remote*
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

Writes three PNGs to `build/figures/<tag>/`. The real side is rebuilt by
replaying `selection.json` — same selection, anchor filter and overlay — so a
run is always compared against the data it was actually trained on, with no
second set of flags to keep in sync. If the replay produces a different row
count than the run recorded, it errors rather than charting the wrong
population.

| File | Panels |
|---|---|
| `distributions.png` | ECDFs of bytes, packets, duration, inter-arrival gap |
| `categoricals.png` | Top-N destination ports, destination IPs, protocol mix |
| `timeline.png` | Cumulative flows vs elapsed time; hour-of-day profile |

**Continuous columns are ECDFs on a log x-axis, not histograms.** Flow features
span six orders of magnitude — sub-millisecond gaps next to multi-hour idle
periods — and a histogram of that either bins the bulk into a single bar or
strands the tail in empty space. On an ECDF the whole range is visible at once
and the difference between two distributions reads as a vertical gap.

**Timing uses elapsed hours from the first flow, never wall-clock.** Real and
generated cover different absolute spans; plotting them against one date axis
would imply an alignment that does not exist. Cumulative-flows-vs-elapsed-time
puts both series in the same units on one scale, so a generated timeline that
runs too long shows up as a shallower curve — no second y-axis.

What the charts are good at showing:

- **Bytes and packets** overlap closely — the volume model is sound.
- **Duration and gap** show the real curve with a sharp step where half the mass
  sits at one value, and the generated curve smoothing it out. That is the
  binned-likelihood resolution limit described above, visible directly.
- **Hour-of-day** exposes something the summary statistics hide: the real profile
  is nearly flat at ~0.04, the generated one swings between 0.015 and 0.108.
  The marginal looks fine while the shape is noisy.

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

The model consumes a headerless CSV where each line is `(window + 2) × 16` floats
reshaped to a `(window + 2) × 16` matrix — with the default `window: 5`, that is
112 values as 7 × 16:

```
row 0  ─┐
row 1   │  context: flow[t-5] … flow[t-1], then flow[t] itself.
row 2   │  Zero-padded at the start of the stream. Each model masks off the
row 3   │  columns it has not predicted yet, so column 6 can condition on
row 4   │  column 5 of the same flow.
row 5  ─┘
row 6      flow[t] again, with integer class ids — the training target
```

The 16 features per flow:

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
concepts absent from NetFlow. Upstream models none of them and neither do we —
`emit()` resamples them from the template's marginal distribution. **Their
marginals are right and their correlation with the flow is absent**, so
generated rows can carry `service=dns` on a TCP:4848 flow. Do not feed those
columns to anything that keys on them.

One more: the UWF parquet schema is itself a renaming of Zeek `conn.log`
(`id.orig_h` -> `src_ip_zeek`, and three more), plus `community_id`, `datetime`
and the labels. Live Zeek output will not load unmapped — that is a second
adapter, not a config change.

`make test` exercises the encoding and windowing layers — the round-trip check is
what catches encode/decode drift.

[paper]: https://arxiv.org/abs/2009.12740
[repo]: https://github.com/ShengzheXu/stan
