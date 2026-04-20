#!/usr/bin/env python3
"""Client script for the Zeek network observation demo.

Sends a fixed sequence of HTTP requests to the demo server so that Zeek
can observe predictable traffic on the router.

Environment variables (optional):
    SERVER_HOST  default 10.10.2.2
    SERVER_PORT  default 8080
"""

import json
import os
import sys
import time
import urllib.request
import urllib.error

SERVER_HOST = os.environ.get("SERVER_HOST", "10.10.2.2")
SERVER_PORT = os.environ.get("SERVER_PORT", "8080")
BASE_URL = f"http://{SERVER_HOST}:{SERVER_PORT}"

REQUESTS = [
    {
        "method": "GET",
        "path": "/hello",
        "body": None,
        "expect_status": 200,
    },
    {
        "method": "POST",
        "path": "/submit",
        "body": {"name": "demo", "value": 42},
        "expect_status": 200,
    },
    {
        "method": "GET",
        "path": "/missing",
        "body": None,
        "expect_status": 404,
    },
]


def run():
    results = []
    for i, req in enumerate(REQUESTS, 1):
        url = f"{BASE_URL}{req['path']}"
        method = req["method"]
        print(f"\n[{i}/{len(REQUESTS)}] {method} {url}")

        data = None
        headers = {}
        if req["body"] is not None:
            data = json.dumps(req["body"]).encode()
            headers["Content-Type"] = "application/json"

        request = urllib.request.Request(url, data=data, headers=headers, method=method)

        try:
            resp = urllib.request.urlopen(request)
            status = resp.status
            body = resp.read().decode()
        except urllib.error.HTTPError as e:
            status = e.code
            body = e.read().decode()

        ok = status == req["expect_status"]
        tag = "PASS" if ok else "FAIL"
        print(f"  Status: {status} (expected {req['expect_status']}) [{tag}]")
        print(f"  Body:   {body}")
        results.append(ok)

        # Small delay between requests so Zeek timestamps are distinguishable
        if i < len(REQUESTS):
            time.sleep(0.5)

    print("\n--- Summary ---")
    passed = sum(results)
    total = len(results)
    print(f"{passed}/{total} requests matched expected status")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(run())
