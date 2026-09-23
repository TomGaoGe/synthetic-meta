"""Zeek conn.log adapter: read both wire formats, and emit valid Zeek back.

Run with: python tests/test_zeek_adapter.py   (from stan/)
"""

import json
import sys
import tempfile
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from stanlab.datasets import get_adapter  # noqa: E402
from stanlab.datasets.zeek_conn import ZEEK_FIELDS  # noqa: E402
from stanlab.encoding import CANONICAL_COLUMNS  # noqa: E402

FAILURES = []


def check(name, cond, detail=""):
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + ("" if cond else f"  {detail}"))
    if not cond:
        FAILURES.append(name)


# Two completed connections and one that never did (S0 -> unset byte counts),
# which is the case that must not be confused with zero bytes.
JSON_ROWS = [
    {"ts": 1709424000.1, "uid": "CAbc1", "id.orig_h": "10.0.0.1", "id.orig_p": 51000,
     "id.resp_h": "10.0.0.2", "id.resp_p": 443, "proto": "tcp", "service": "ssl",
     "duration": 0.42, "orig_bytes": 1200, "resp_bytes": 8400, "conn_state": "SF",
     "local_orig": True, "local_resp": True, "missed_bytes": 0, "history": "ShADadFf",
     "orig_pkts": 12, "orig_ip_bytes": 1840, "resp_pkts": 14, "resp_ip_bytes": 9000},
    {"ts": 1709424001.6, "uid": "CAbc2", "id.orig_h": "10.0.0.1", "id.orig_p": 51001,
     "id.resp_h": "10.0.0.3", "id.resp_p": 53, "proto": "udp", "service": "dns",
     "duration": 0.003, "orig_bytes": 40, "resp_bytes": 96, "conn_state": "SF",
     "local_orig": True, "local_resp": False, "missed_bytes": 0, "history": "Dd",
     "orig_pkts": 1, "orig_ip_bytes": 68, "resp_pkts": 1, "resp_ip_bytes": 124},
    # unset duration/orig_bytes/resp_bytes/service: the key is simply absent
    {"ts": 1709424002.9, "uid": "CAbc3", "id.orig_h": "10.0.0.1", "id.orig_p": 51002,
     "id.resp_h": "10.0.0.4", "id.resp_p": 445, "proto": "tcp", "conn_state": "S0",
     "local_orig": True, "local_resp": True, "missed_bytes": 0, "history": "S",
     "orig_pkts": 3, "orig_ip_bytes": 180, "resp_pkts": 0, "resp_ip_bytes": 0},
]

TSV = "\n".join([
    "#separator \\x09", "#set_separator\t,", "#empty_field\t(empty)",
    "#unset_field\t-", "#path\tconn",
    "#fields\t" + "\t".join(ZEEK_FIELDS),
    "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount"
    "\tstring\tbool\tbool\tcount\tstring\tcount\tcount\tcount\tcount\tset[string]",
    "1709424000.1\tCAbc1\t10.0.0.1\t51000\t10.0.0.2\t443\ttcp\tssl\t0.42\t1200\t8400"
    "\tSF\tT\tT\t0\tShADadFf\t12\t1840\t14\t9000\t(empty)",
    # '-' marks unset, exactly as the ASCII writer emits it
    "1709424002.9\tCAbc3\t10.0.0.1\t51002\t10.0.0.4\t445\ttcp\t-\t-\t-\t-"
    "\tS0\tT\tT\t0\tS\t3\t180\t0\t0\t(empty)",
]) + "\n"


def test_read_json():
    print("\nread Zeek JSON lines")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "conn.log").write_text("\n".join(json.dumps(r) for r in JSON_ROWS) + "\n")
        df = get_adapter("zeek_conn").load(root)

    check("all rows read", len(df) == 3, f"{len(df)}")
    check("canonical schema", list(df.columns) == CANONICAL_COLUMNS, str(list(df.columns)))
    check("id.orig_h -> src_ip", bool((df["src_ip"] == "10.0.0.1").all()))
    check("id.resp_p -> dst_port", sorted(df["dst_port"]) == [53, 443, 445])
    check("proto preserved", sorted(df["proto"]) == ["tcp", "tcp", "udp"])
    check("bytes summed across directions", float(df.loc[0, "bytes"]) == 9600,
          str(df.loc[0, "bytes"]))
    check("unset bytes floored, not fabricated", float(df.loc[2, "bytes"]) == 1,
          str(df.loc[2, "bytes"]))
    check("live capture has no labels", set(df["label"]) == {"none"})


def test_read_tsv():
    print("\nread Zeek TSV (ASCII writer)")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "conn.log").write_text(TSV)
        df = get_adapter("zeek_conn").load(root)

    check("header block skipped, rows read", len(df) == 2, f"{len(df)}")
    check("'-' read as unset, not the string '-'",
          float(df.loc[1, "duration"]) == 0.0, str(df.loc[1, "duration"]))
    check("same canonical shape as JSON", list(df.columns) == CANONICAL_COLUMNS)
    check("ports parsed as ints", sorted(df["dst_port"]) == [443, 445])


def test_emit_roundtrip():
    print("\nemit -> Zeek, then read it back")
    adapter = get_adapter("zeek_conn")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "conn.log").write_text("\n".join(json.dumps(r) for r in JSON_ROWS) + "\n")
        canonical = adapter.load(root)
        template = adapter.template(root)

        native = adapter.emit(canonical, template)
        check("emits Zeek field names",
              list(native.columns) == [c for c in ZEEK_FIELDS if c in native.columns],
              str(list(native.columns)))
        check("no UWF names leak", not any("_zeek" in c for c in native.columns))
        check("no label columns", not any(c.startswith("label") for c in native.columns))

        out = root / "generated.log"
        adapter.write(native, out)
        lines = out.read_text().strip().split("\n")
        check("one JSON object per line", len(lines) == len(canonical), f"{len(lines)}")
        first = json.loads(lines[0])
        check("keys are Zeek's", "id.orig_h" in first and "id.resp_p" in first,
              str(sorted(first)[:5]))
        check("unset fields omitted, not null",
              all(v is not None for v in first.values()))

        back = adapter.load(root, path="generated.log")
        check("round-trips through the adapter", len(back) == len(canonical))
        check("IPs survive", set(back["src_ip"]) == set(canonical["src_ip"]))
        check("ports survive", sorted(back["dst_port"]) == sorted(canonical["dst_port"]))
        check("protocols survive", sorted(back["proto"]) == sorted(canonical["proto"]))


def test_rejects_wrong_schema():
    print("\nrejects a non-Zeek file")
    adapter = get_adapter("zeek_conn")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "conn.log").write_text(json.dumps({"src_ip_zeek": "1.2.3.4", "ts": 1}) + "\n")
        try:
            adapter.load(root)
            check("UWF-shaped input is rejected", False, "loaded without error")
        except ValueError as exc:
            check("UWF-shaped input is rejected", "id.orig_h" in str(exc), str(exc)[:60])


if __name__ == "__main__":
    test_read_json()
    test_read_tsv()
    test_emit_roundtrip()
    test_rejects_wrong_schema()
    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILED: {', '.join(FAILURES)}")
        sys.exit(1)
    print("All checks passed.")
