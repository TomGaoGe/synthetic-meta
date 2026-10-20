#!/usr/bin/env bash
# Runs ON the c2 (endpoint) VM. Starts the benign web target and the chisel
# tunnel server, or stops them. Deployed + invoked by scripts/run_tunneling.sh.
#
# Usage:
#   c2_endpoint.sh start <benign_port> <tunnel_port>
#   c2_endpoint.sh stop
#
# The benign web target (app.py) serves ordinary HTTP for the benign twin, and
# also acts as the inner service the tunnel forwards to. chisel server terminates
# the tunnel; the sensor sees the client<->c2 tunnel session, not what is inside.

set -uo pipefail

APP="${HOME}/content_server.py"
APP_PID="/tmp/c2_app.pid"
SINK_PID="/tmp/c2_sink.pid"
CHISEL_PID="/tmp/c2_chisel.pid"

start() {
    local benign_port="$1" tunnel_port="$2" match_port="${3:-}"
    stop
    nohup python3 "$APP" "$benign_port" >/tmp/c2_app.log 2>&1 &
    echo $! > "$APP_PID"
    # Plain-HTTP C2 sink for quiet beacons (service_port_match). Same content
    # server, different port, so the sensor records service=http like benign web.
    if [[ -n "$match_port" ]]; then
        nohup python3 "$APP" "$match_port" >/tmp/c2_sink.log 2>&1 &
        echo $! > "$SINK_PID"
    fi
    # Plain forward server; the client supplies the remote mapping. --reverse is
    # not needed. Bind all interfaces so the client on netC can reach it.
    nohup chisel server --host 0.0.0.0 --port "$tunnel_port" \
        >/tmp/c2_chisel.log 2>&1 &
    echo $! > "$CHISEL_PID"
    sleep 1
    echo "c2 endpoint up: benign http :${benign_port}, chisel server :${tunnel_port}${match_port:+, http sink :${match_port}}"
}

stop() {
    for pf in "$APP_PID" "$SINK_PID" "$CHISEL_PID"; do
        [[ -f "$pf" ]] && kill "$(cat "$pf")" 2>/dev/null || true
        rm -f "$pf"
    done
    # belt-and-suspenders for stray processes
    pkill -f "${APP}" 2>/dev/null || true
    pkill -x chisel 2>/dev/null || true
}

case "${1:-}" in
    start) start "${2:?benign_port}" "${3:?tunnel_port}" "${4:-}" ;;
    stop)  stop ;;
    *)     echo "Usage: $0 start <benign_port> <tunnel_port> [match_port] | stop" >&2; exit 1 ;;
esac
