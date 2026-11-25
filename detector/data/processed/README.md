# Processed datasets

Model-ready tables, one row per connection. See the project `README.md` for the full write-up.

| File | Built by | What it is | Connections | Split |
|---|---|---|---|---|
| `uwf_lablike.parquet` | `pipeline.build_baseline` | **Real baseline data.** Attack bursts injected into busy-workstation normal traffic (about 2–3% attack). See `pipeline/lablike.py`. | 2.05M | `train` / `val` / `test` by machine |
| `stan_v1.parquet` | `pipeline.build_synthetic` | STAN v1 synthetic (`data/stan/v1/synthetic_output`) | 6.6K | `train` / `val` |
| `stan_v2.parquet` | `pipeline.build_synthetic` | STAN v2 synthetic (`data/stan/v2/synthetic_output`) | 295K | `train` / `val` |
| `netshare_v2.parquet` | `pipeline.build_synthetic` | NetShare v2 synthetic (`data/netshare/v2/synthetic_output`) | 286K | `train` / `val` |
| `real_v2.parquet` | `pipeline.build_synthetic` | The real traces the v2 generators learned from (`data/stan/v2/training_input`, same as `data/netshare/v2/training_input`) | 295K | `train` / `val` |
| `lab.parquet` | `pipeline.build_lab` | Lab-generated episodes, the second test network. **Not in this repository.** | 792K | `train` / `val` / `test` by seed |
| `summary.json`, `summary_synth.json`, `summary_lab.json` | | Connection, machine, attack and burst counts per file and split | | |

`pipeline.check_stan_repro` confirms that the UWF conversion rebuilds `data/stan/v1/training_input` row for row.

## Columns (same in every file)

- **Keys and metadata:** `dataset`, `trace_id`, `host`, `seq`, `ts`, `src_ip`, `dst_ip`, `dst_port`, `split`.
  These are not model inputs.
- **Targets:**
  - `y_attack` (0/1).
  - `label`: MITRE tactic, or `none`.
  - `episode_id`: attack burst number within a trace (-1 for normal). A burst ends at a gap of more than 30 minutes.
- **Features** (`pipeline/features.py:FEATURE_GROUPS`):
  - `flow` (7): the connection's size, duration and protocol.
  - `context` (9): the machine's recent behaviour over its last 32 connections.
  - `port` (22): port identity. Not used by the models, because port numbers are specific to one network.

  Every feature uses only the current connection and earlier ones.

## Splits

- **`uwf_lablike`:**
  - **Train:** 4 attacking machines plus normal-only machines.
  - **Val:** attacking machines `143.88.10.12` and `143.88.12.12`, plus their own normal-only machines.
  - **Test:** the 9 other attacking machines plus the remaining normal-only machines.
  - No machine is in more than one split.
- **Clean test** (`modeling.data.load_test`): the test split minus every machine a synthetic generator
  learned from (`5.14`, `7.11`, `8.12`). All models are scored on it.
- **Synthetic tables:** machines `10.12` and `12.12` are `val`, the rest are `train`. Synthetic-trained
  models never train or early-stop on real traffic.

## Caveats

- UWF recorded attacks and normal traffic in different weeks, so where attacks sit relative to normal
  traffic is constructed in every table. The timing *within* each attack burst is real.
- Attacking machines' own normal traffic is only about 2 connections an hour, which would make attacks
  trivial to spot. That is why `uwf_lablike` places attacks inside busy workstations' traffic instead.
- Exfiltration appears only on a training machine (`143.88.1.18`), so the test split has none.
