#!/usr/bin/env bash
# Runs ON the c2 (endpoint) VM. Starts the benign web target and the chisel
# tunnel server, or stops them. Deployed + invoked by scripts/run_tunneling.sh.
#
# Usage:
#   c2_endpoint.sh start <benign_port> <tunnel_port> [match_port] [cloud_upload_port] [cloud_exfil_port]
#   c2_endpoint.sh stop
#
# The benign web target (app.py) serves ordinary HTTP for the benign twin, and
# also acts as the inner service the tunnel forwards to. chisel server terminates
# the tunnel; the sensor sees the client<->c2 tunnel session, not what is inside.
#
# cloud_upload_port / cloud_exfil_port: two identical upload sinks standing in
# for a cloud-storage service (Exfiltration to Cloud, T1567.002). Both run the
# same content server; POST /upload returns a tiny ack so flows are
# upload-asymmetric. One carries the benign twin, one carries the labeled exfil.

set -uo pipefail

APP="${HOME}/content_server.py"
APP_PID="/tmp/c2_app.pid"
SINK_PID="/tmp/c2_sink.pid"
CLOUD_UP_PID="/tmp/c2_cloud_up.pid"
CLOUD_EX_PID="/tmp/c2_cloud_ex.pid"
PAYLOAD_PID="/tmp/c2_payload.pid"
CHISEL_PID="/tmp/c2_chisel.pid"
CLOUD_CERT="/tmp/c2_cloud.crt"
CLOUD_KEY="/tmp/c2_cloud.key"

start() {
    local benign_port="$1" tunnel_port="$2" match_port="${3:-}"
    local cloud_upload_port="${4:-}" cloud_exfil_port="${5:-}" payload_port="${6:-}"
    stop
    nohup python3 "$APP" "$benign_port" >/tmp/c2_app.log 2>&1 &
    echo $! > "$APP_PID"
    # Plain-HTTP C2 sink for quiet beacons (service_port_match). Same content
    # server, different port, so the sensor records service=http like benign web.
    if [[ -n "$match_port" && "$match_port" != "0" ]]; then
        nohup python3 "$APP" "$match_port" >/tmp/c2_sink.log 2>&1 &
        echo $! > "$SINK_PID"
    fi
    # Cloud-storage stand-in sinks (identical) for the exfil scenario. Served
    # over TLS (self-signed) so the sensor records service=ssl, like real cloud
    # exfil. A short-lived cert is generated once per start.
    if [[ ( -n "$cloud_upload_port" && "$cloud_upload_port" != "0" ) \
       || ( -n "$cloud_exfil_port" && "$cloud_exfil_port" != "0" ) ]]; then
        openssl req -x509 -newkey rsa:2048 -nodes -keyout "$CLOUD_KEY" \
            -out "$CLOUD_CERT" -days 7 -subj "/CN=cloud-storage.local" >/dev/null 2>&1
    fi
    if [[ -n "$cloud_upload_port" && "$cloud_upload_port" != "0" ]]; then
        nohup python3 "$APP" "$cloud_upload_port" "$CLOUD_CERT" "$CLOUD_KEY" >/tmp/c2_cloud_up.log 2>&1 &
        echo $! > "$CLOUD_UP_PID"
    fi
    if [[ -n "$cloud_exfil_port" && "$cloud_exfil_port" != "0" ]]; then
        nohup python3 "$APP" "$cloud_exfil_port" "$CLOUD_CERT" "$CLOUD_KEY" >/tmp/c2_cloud_ex.log 2>&1 &
        echo $! > "$CLOUD_EX_PID"
    fi
    # Attacker web host for the full_chain phishing click: a plain-HTTP content
    # server that serves GET /download/<n> as an n-byte payload (initial_access).
    if [[ -n "$payload_port" && "$payload_port" != "0" ]]; then
        nohup python3 "$APP" "$payload_port" >/tmp/c2_payload.log 2>&1 &
        echo $! > "$PAYLOAD_PID"
    fi
    # Plain forward server; the client supplies the remote mapping. --reverse is
    # not needed. Bind all interfaces so the client on netC can reach it.
    nohup chisel server --host 0.0.0.0 --port "$tunnel_port" \
        >/tmp/c2_chisel.log 2>&1 &
    echo $! > "$CHISEL_PID"
    sleep 1
    echo "c2 endpoint up: benign http :${benign_port}, chisel server :${tunnel_port}${match_port:+, http sink :${match_port}}${cloud_upload_port:+, cloud-upload :${cloud_upload_port}}${cloud_exfil_port:+, cloud-exfil :${cloud_exfil_port}}"
}

stop() {
    for pf in "$APP_PID" "$SINK_PID" "$CLOUD_UP_PID" "$CLOUD_EX_PID" "$PAYLOAD_PID" "$CHISEL_PID"; do
        [[ -f "$pf" ]] && kill "$(cat "$pf")" 2>/dev/null || true
        rm -f "$pf"
    done
    # belt-and-suspenders for stray processes
    pkill -f "${APP}" 2>/dev/null || true
    pkill -x chisel 2>/dev/null || true
}

case "${1:-}" in
    start) start "${2:?benign_port}" "${3:?tunnel_port}" "${4:-}" "${5:-}" "${6:-}" "${7:-}" ;;
    stop)  stop ;;
    *)     echo "Usage: $0 start <benign_port> <tunnel_port> [match_port] [cloud_upload_port] [cloud_exfil_port] [payload_port] | stop" >&2; exit 1 ;;
esac
