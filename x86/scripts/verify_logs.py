#!/usr/bin/env python3
"""Verify that Zeek logs reflect the expected demo interaction.

Reads JSON-formatted Zeek conn.log and http.log from build/zeek-logs/
and checks for the expected client→server traffic.

Exit code 0 if all checks pass, 1 otherwise.
"""

import json
import os
import sys
from pathlib import Path

# ── Configuration ─────────────────────────────────────────────────────────────
REPO_ROOT = Path(__file__).resolve().parent.parent
LOG_DIR = Path(os.environ.get("ZEEK_LOG_DIR", REPO_ROOT / "build" / "zeek-logs"))

CLIENT_IP = os.environ.get("CLIENT_IP", "10.10.1.2")
SERVER_IP = os.environ.get("SERVER_IP", "10.10.2.2")
SERVER_PORT = int(os.environ.get("SERVER_PORT", "8080"))


def load_json_log(path):
    """Load a Zeek JSON log file (one JSON object per line, skip # comments)."""
    entries = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return entries


def check(label, condition, detail=""):
    status = "PASS" if condition else "FAIL"
    msg = f"  [{status}] {label}"
    if detail:
        msg += f"  ({detail})"
    print(msg)
    return condition


def verify_conn_log(log_dir):
    """Verify conn.log contains expected TCP connections."""
    path = log_dir / "conn.log"
    if not path.exists():
        print(f"\n  [FAIL] conn.log not found at {path}")
        return False

    entries = load_json_log(path)
    print(f"\n  conn.log: {len(entries)} total entries")

    # Filter to client→server connections on the demo port
    demo_conns = [
        e for e in entries
        if e.get("id.orig_h") == CLIENT_IP
        and e.get("id.resp_h") == SERVER_IP
        and e.get("id.resp_p") == SERVER_PORT
        and e.get("proto") == "tcp"
    ]

    ok = True
    ok &= check(
        "TCP connections client→server:8080",
        len(demo_conns) >= 1,
        f"found {len(demo_conns)}",
    )

    return ok


def verify_http_log(log_dir):
    """Verify http.log contains the expected HTTP requests."""
    path = log_dir / "http.log"
    if not path.exists():
        print(f"\n  [FAIL] http.log not found at {path}")
        return False

    entries = load_json_log(path)
    print(f"\n  http.log: {len(entries)} total entries")

    # Filter to our demo traffic
    demo_http = [
        e for e in entries
        if e.get("id.orig_h") == CLIENT_IP
        and e.get("id.resp_h") == SERVER_IP
        and e.get("id.resp_p") == SERVER_PORT
    ]

    ok = True
    ok &= check(
        "HTTP entries for demo traffic",
        len(demo_http) >= 1,
        f"found {len(demo_http)}",
    )

    # Check for GET /hello → 200
    get_hello = [
        e for e in demo_http
        if e.get("method") == "GET" and e.get("uri") == "/hello"
    ]
    ok &= check(
        "GET /hello request",
        len(get_hello) >= 1,
        f"found {len(get_hello)}",
    )
    if get_hello:
        ok &= check(
            "GET /hello status 200",
            any(e.get("status_code") == 200 for e in get_hello),
        )

    # Check for POST /submit → 200
    post_submit = [
        e for e in demo_http
        if e.get("method") == "POST" and e.get("uri") == "/submit"
    ]
    ok &= check(
        "POST /submit request",
        len(post_submit) >= 1,
        f"found {len(post_submit)}",
    )
    if post_submit:
        ok &= check(
            "POST /submit status 200",
            any(e.get("status_code") == 200 for e in post_submit),
        )

    # Check for GET /missing → 404
    get_missing = [
        e for e in demo_http
        if e.get("method") == "GET" and e.get("uri") == "/missing"
    ]
    ok &= check(
        "GET /missing request",
        len(get_missing) >= 1,
        f"found {len(get_missing)}",
    )
    if get_missing:
        ok &= check(
            "GET /missing status 404",
            any(e.get("status_code") == 404 for e in get_missing),
        )

    return ok


def main():
    print(f"Verifying Zeek logs in {LOG_DIR}")
    print(f"  Expected: {CLIENT_IP} → {SERVER_IP}:{SERVER_PORT}")

    if not LOG_DIR.exists():
        print(f"\nERROR: Log directory does not exist: {LOG_DIR}")
        return 1

    all_ok = True
    all_ok &= verify_conn_log(LOG_DIR)
    all_ok &= verify_http_log(LOG_DIR)

    print("\n" + "=" * 50)
    if all_ok:
        print("RESULT: ALL CHECKS PASSED")
    else:
        print("RESULT: SOME CHECKS FAILED")
    print("=" * 50)

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
