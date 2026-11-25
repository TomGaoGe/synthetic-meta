"""Shared helpers for the training scripts: the results folder and the mean ± std table."""
from pathlib import Path

import pandas as pd

RESULTS = Path(__file__).resolve().parent.parent / "results"


def compact_table(rows: list[dict], label: str, columns: list[str]) -> str:
    """Markdown table, one row per distinct `label` value, mean ± std over its runs for `columns`."""
    df = pd.DataFrame(rows)
    order = list(dict.fromkeys(df[label]))
    g = df.groupby(label)
    mean, std = g[columns].mean().loc[order], g[columns].std().loc[order].fillna(0)
    fmt = {c: (".1f" if c.startswith("median") else ".4f" if c == "FPR" else ".3f") for c in columns}
    cells = pd.DataFrame({c: [f"{m:{fmt[c]}} ± {s:{fmt[c]}}" if pd.notna(m) else "–"
                              for m, s in zip(mean[c], std[c])] for c in columns}, index=order)
    return cells.rename_axis(label).to_markdown()
