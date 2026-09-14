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
benign. To model a host that does both, overlay one week onto the other:

```bash
python -m stanlab preprocess --tag mixed118 --anchor-ip 143.88.1.18 \
    --select release=UWF-ZeekData24 "week=2024-10-27 - 2024-11-03" \
    --overlay "week=2024-03-03 - 2024-03-10"
```

The first selection defines the timeline; the overlay is shifted onto it. The
shift is snapped to whole days (`--snap day`, the default) because feature 0 is
hour-of-day — an arbitrary offset would scramble the only diurnal structure the
encoding carries. The full shift report is written to `selection.json`.

For `143.88.1.18` that produces a quiet day, an attack day, then a quiet day:

```
                     attack  benign
2024-10-31 12:00          0      14
2024-11-01 00:00        511      18     <- attack day
2024-11-01 12:00        512      15
2024-11-02 00:00          0      19
```

Picking an anchor is a real choice. `python -m stanlab datasets` shows what is on
disk, but flow counts per host vary hugely, and the most frequent source is often
a poor pick — on the 03-03 week it is `143.88.3.11`, which does nothing but
credential-access against 2 destinations. `preprocess` logs the retained flow
count and distinct-destination count, and warns below 500 flows.

---

## Commands

| Command | What it does |
|---|---|
| `datasets` | List registered datasets and the releases/weeks found on disk |
| `preprocess` | Load a selection, fit the encoder, write the windowed training CSV |
| `train` | Train one network per modelled column, checkpointing into the run dir |
| `generate` | Sample flows from a run and write them in the source dataset's schema |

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

`make test` exercises the encoding and windowing layers — the round-trip check is
what catches encode/decode drift.

[paper]: https://arxiv.org/abs/2009.12740
[repo]: https://github.com/ShengzheXu/stan
