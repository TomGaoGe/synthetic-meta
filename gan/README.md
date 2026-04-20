# GAN — Data Directory

This directory contains UWF Zeek network traffic datasets used for ML-based attack detection research.  
Raw data is downloaded via `get_data.sh` and lives under `data/`.

---

## Downloading the Data

```bash
bash gan/get_data.sh
```

This recursively mirrors `https://datasets.uwf.edu/data/` into `gan/data/`.

---

## Directory Structure

```
gan/data/
├── UWF-ZeekData22/          # Spring 2022  (~957 MB)
├── UWF-ZeekDataFall22/      # Fall 2022    (~ 50 MB)
├── UWF-ZeekData24/          # Spring 2024  (~155 MB)
├── UWF-ZeekDataFall24-2/    # Fall 2024    (~235 MB)
├── UWF-ZeekDataSum25-1/     # Summer 2025  (~ 97 MB)
└── UWF-ZeekDataSum25-2/     # Summer 2025  (~148 MB)
```

Each dataset release contains:

```
<dataset>/
├── csv/
│   ├── Benign/              part-00000-*.csv
│   ├── Reconnaissance/      part-00000-*.csv
│   ├── Credential_Access/
│   ├── Defense_Evasion/
│   ├── Discovery/
│   ├── Execution/
│   ├── Exfiltration/
│   ├── Initial_Access/
│   ├── Lateral_Movement/
│   ├── Persistence/
│   ├── Privilege_Escalation/
│   ├── Resource_Development/
│   └── ...                  # varies by release
└── parquet/
    ├── YYYY-MM-DD - YYYY-MM-DD/
    │   └── part-00000-*.snappy.parquet   # one file per 7-day window
    ├── _parquet_binary_metrics_/         # True/False row counts per week
    ├── _parquet_tactic_metrics_/         # per-MITRE-tactic counts per week
    ├── _parquet_technique_metrics_/      # per-technique (Txxx) counts per week
    └── _parquet_cve_metrics_/            # CVE counts per week (ZeekData24+)
```

> **Note — `UWF-ZeekData22` (legacy):** CSVs are flat (no per-tactic subfolders) and
> use a slightly different column schema (see below). Parquet metric files are named
> `_parquet_file_metrics_` instead of the binary/tactic/technique split.

---

## Schema Reference

All records represent a single **Zeek `conn.log` flow** — one row per completed (or
attempted) network connection. Three schema versions exist across releases.

### Schema V1 — `UWF-ZeekData22` only

| Column | Type | Description |
|---|---|---|
| `ts` | float | Unix epoch timestamp (seconds, sub-second precision) |
| `datetime` | string | ISO-8601 human-readable timestamp (`2022-02-10T03:58:29.979Z`) |
| `uid` | string | Zeek unique connection identifier |
| `src_ip` | string | Source IP address |
| `dest_ip` | string | Destination IP address |
| `src_port` | int | Source port |
| `dest_port` | int | Destination port |
| `protocol` | string | Transport protocol: `tcp`, `udp`, `icmp` |
| `service` | string | Application-layer service: `dns`, `http`, `ssl`, `ftp`, `dhcp`, `ntp`, or empty |
| `duration` | float | Connection duration in seconds (null for incomplete flows) |
| `orig_bytes` | int | Bytes sent by originator (null for incomplete flows) |
| `resp_bytes` | int | Bytes sent by responder (null for incomplete flows) |
| `conn_state` | string | Zeek connection state code (e.g. `SF`, `S0`, `REJ`, `RSTO`) |
| `local_orig` | bool | Whether the originator is a local host |
| `local_resp` | bool | Whether the responder is a local host |
| `missed_bytes` | int | Bytes missed due to packet capture loss |
| `history` | string | Zeek history string encoding flag sequence (e.g. `Dd`, `ShADafF`) |
| `orig_pkts` | int | Packets sent by originator |
| `orig_ip_bytes` | int | IP-level bytes sent by originator (includes headers) |
| `resp_pkts` | int | Packets sent by responder |
| `resp_ip_bytes` | int | IP-level bytes sent by responder (includes headers) |
| `community_id` | string | IANA Community ID flow hash (for cross-log correlation) |
| `mitre_attack_tactics` | string | Tactic name (e.g. `Reconnaissance`) or `"none"` for benign |

### Schema V2 — `ZeekDataFall22`, `ZeekData24`, `ZeekDataFall24-2`

Same traffic fields as V1 but with **renamed IP/port columns** and **three separate label
columns** replacing the single `mitre_attack_tactics` field.

| Column | Type | Description |
|---|---|---|
| `ts` | float | Unix epoch timestamp |
| `datetime` | string | ISO-8601 timestamp |
| `uid` | string | Zeek connection ID |
| `community_id` | string | IANA Community ID hash |
| `src_ip_zeek` | string | Source IP (`src_ip` in V1) |
| `dest_ip_zeek` | string | Destination IP (`dest_ip` in V1) |
| `src_port_zeek` | int | Source port (`src_port` in V1) |
| `dest_port_zeek` | int | Destination port (`dest_port` in V1) |
| `proto` | string | Transport protocol (`protocol` in V1) |
| `service` | string | Application-layer service |
| `duration` | float | Connection duration in seconds (nullable) |
| `orig_bytes` | int | Originator payload bytes (nullable) |
| `resp_bytes` | int | Responder payload bytes (nullable) |
| `orig_ip_bytes` | int | Originator IP-level bytes |
| `resp_ip_bytes` | int | Responder IP-level bytes |
| `orig_pkts` | int | Originator packet count |
| `resp_pkts` | int | Responder packet count |
| `missed_bytes` | int | Capture-loss bytes |
| `conn_state` | string | Zeek connection state |
| `history` | string | Zeek flag history string (nullable) |
| `local_orig` | bool | Source is local |
| `local_resp` | bool | Destination is local |
| `label_binary` | string | `"True"` (attack), `"False"` (benign), or `"Duplicate"` |
| `label_tactic` | string | MITRE ATT&CK tactic name, `"none"`, or `"Duplicate"` |
| `label_technique` | string | MITRE technique ID (`T1595`, `T1110`, …), `"none"`, or `"Duplicate"` |

### Schema V3 — `ZeekDataFall24-2` (CSV), `ZeekDataSum25-1`, `ZeekDataSum25-2`

All V2 fields plus:

| Column | Type | Description |
|---|---|---|
| `vlan` | int | VLAN segment ID of the originating host |
| `label_cve` | string | CVE identifier if the attack exploited a known CVE, otherwise `"none"` |

> **`ZeekDataFall24-2` CSV caveat:** The `csv/` subfolders contain rows with only
> the raw Zeek fields + `vlan` — no `label_*` columns. Labels are only present in
> the `parquet/` files for this release. The folder name (e.g. `Reconnaissance/`)
> still implies the tactic for all rows in that CSV.

---

## Label Columns

| Column | Values | Purpose |
|---|---|---|
| `label_binary` | `"True"` / `"False"` / `"Duplicate"` | Binary attack detection |
| `label_tactic` | MITRE tactic name / `"none"` / `"Duplicate"` | Multi-class tactic classification |
| `label_technique` | Technique ID (`T1595`, etc.) / `"none"` / `"Duplicate"` | Technique-level classification |
| `label_cve` | CVE ID / `"none"` / `"Duplicate"` | CVE-specific attribution (V3+ only) |
| `mitre_attack_tactics` | Tactic name / `"none"` | V1 schema equivalent of `label_tactic` |

**"Duplicate" rows** are flows that fell inside multiple overlapping attack windows
during data collection. Their label is ambiguous — filter them before training:

```python
df = df[df['label_binary'] != 'Duplicate']
```

**Label distribution:** All releases are engineered to approximately 50% benign /
50% attack across the full dataset. However, individual weekly parquet files are
typically 100% one class or the other — benign and attack traffic were captured in
separate exercises.

---

## Nullable Fields

Several fields are structurally null for connections that never completed (e.g.
`conn_state == "S0"` or `"REJ"`). Safe to impute with `0`:

| Column | Null rate (approx.) |
|---|---|
| `duration` | 5–18% |
| `orig_bytes` | 5–18% |
| `resp_bytes` | 5–18% |
| `service` | 5–18% (impute with `"unknown"`) |
| `history` | 1–10% |

---

## V1 → V2 Column Rename Map

When combining `UWF-ZeekData22` with later releases, rename these columns:

```python
rename_map = {
    'src_ip':    'src_ip_zeek',
    'dest_ip':   'dest_ip_zeek',
    'src_port':  'src_port_zeek',
    'dest_port': 'dest_port_zeek',
    'protocol':  'proto',
}
df.rename(columns=rename_map, inplace=True)

# Derive label_binary from V1's single label column:
df['label_binary'] = df['mitre_attack_tactics'].apply(
    lambda x: 'False' if x == 'none' else 'True'
)
```

---

## Timestamp Format

```python
import pandas as pd

# ts is a Unix epoch float (scientific notation in CSV, e.g. 1.662065289107669E9)
df['ts_dt'] = pd.to_datetime(df['ts'].astype(float), unit='s', utc=True)

# datetime is a redundant ISO-8601 string — use ts for computation
```

---

## Tactic Coverage by Dataset

| Tactic | ZeekData22 | Fall22 | ZeekData24 | Fall24-2 | Sum25-1 | Sum25-2 |
|---|:---:|:---:|:---:|:---:|:---:|:---:|
| Reconnaissance | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Discovery | ✓ | ✓ | — | ✓ | ✓ | ✓ |
| Credential Access | ✓ | ✓ | ✓ | — | — | — |
| Defense Evasion | ✓ | ✓ | ✓ | ✓ | ✓ | — |
| Initial Access | ✓ | ✓ | ✓ | ✓ | ✓ | — |
| Privilege Escalation | ✓ | ✓ | ✓ | ✓ | ✓ | — |
| Persistence | ✓ | ✓ | ✓ | — | — | — |
| Lateral Movement | ✓ | ✓ | — | ✓ | ✓ | — |
| Exfiltration | ✓ | — | ✓ | — | — | — |
| Resource Development | ✓ | ✓ | — | — | — | — |
| Collection | — | ✓ | — | — | — | — |
| Command and Control | — | ✓ | — | ✓ | — | — |
| Execution | — | ✓ | — | ✓ | — | — |
