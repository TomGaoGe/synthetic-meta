#!/usr/bin/env python3
"""Minimal TCP service for a lateral-movement / recon TARGET host.

Runs INSIDE a target's network namespace on the server (one process per open
port). Accepts a connection, sends a tiny banner, drains a little input, and
closes — enough for the sensor to record a completed flow (conn_state SF) to an
"open" port. Ports with no listener answer with RST, which the sensor records as
REJ — so a scan across a mix of open/closed ports produces the conn_state spread
that real reconnaissance leaves behind.

Deliberately NOT a real SMB/SSH implementation: the point is the conn.log flow
shape (a short admin-protocol session), not application semantics. Dependency-free.

Usage: target_listener.py <port> [banner]
"""

import socket
import sys

PORT = int(sys.argv[1])
BANNER = (sys.argv[2] if len(sys.argv) > 2 else "svc-ready\n").encode()


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    s.listen(64)
    print(f"target listener on :{PORT}", flush=True)
    while True:
        try:
            conn, _ = s.accept()
        except OSError:
            break
        try:
            conn.settimeout(5)
            conn.sendall(BANNER)
            try:
                conn.recv(4096)  # drain a little, if the client sends anything
            except OSError:
                pass
        except OSError:
            pass
        finally:
            conn.close()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
