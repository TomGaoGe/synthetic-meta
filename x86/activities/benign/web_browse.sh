#!/usr/bin/env bash
# Runs ON the attacker (client) VM: the BENIGN TWIN for the tunneling scenario.
# Makes ordinary, direct HTTP requests to the c2 endpoint's web target at a
# human-like cadence — the legitimate lookalike the classifier must separate
# from the tunnel. Deployed + invoked by scripts/run_tunneling.sh.
#
# Usage: web_browse.sh <c2_ip> <benign_port>
# Env: REQUESTS_PER_MIN, JITTER_PCT
# Stops when /tmp/benign_stop exists (the orchestrator touches it).

set -uo pipefail

C2_IP="${1:?c2_ip}"
BENIGN_PORT="${2:?benign_port}"
REQUESTS_PER_MIN="${REQUESTS_PER_MIN:-12}"
JITTER_PCT="${JITTER_PCT:-40}"
STOP_FILE="/tmp/benign_stop"

rm -f "$STOP_FILE"

C2_IP="$C2_IP" BENIGN_PORT="$BENIGN_PORT" REQUESTS_PER_MIN="$REQUESTS_PER_MIN" \
JITTER_PCT="$JITTER_PCT" STOP_FILE="$STOP_FILE" python3 - <<'PY'
import os, time, json, random, urllib.request, urllib.error
host = os.environ["C2_IP"]; port = os.environ["BENIGN_PORT"]
rpm = float(os.environ["REQUESTS_PER_MIN"])
jitter = float(os.environ["JITTER_PCT"]) / 100.0
stop = os.environ["STOP_FILE"]
base = f"http://{host}:{port}"
interval = 60.0 / rpm if rpm > 0 else 5.0
# A small mix of ordinary requests so the benign flows vary like real browsing.
paths = [("GET", "/hello", None),
         ("GET", "/hello", None),
         ("POST", "/submit", {"q": "search", "n": 3})]
n = 0
while not os.path.exists(stop):
    method, path, body = random.choice(paths)
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if data else {}
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    try:
        urllib.request.urlopen(req, timeout=10).read()
        n += 1
    except (urllib.error.URLError, OSError) as e:
        print(f"benign error: {e}", flush=True)
    wait = interval * (1 + random.uniform(-jitter, jitter))
    time.sleep(max(0.2, wait))
print(f"benign twin made {n} requests", flush=True)
PY
