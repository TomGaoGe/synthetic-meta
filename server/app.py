#!/usr/bin/env python3
"""Minimal HTTP server for the Zeek network observation demo.

Endpoints:
    GET  /hello  → {"message": "hello from server"}
    POST /submit → {"status": "accepted", "received": <body>}
    *    *       → {"error": "not found"} (404)
"""

import json
import sys
from datetime import datetime, timezone
from http.server import HTTPServer, BaseHTTPRequestHandler

HOST = "0.0.0.0"
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8080


class DemoHandler(BaseHTTPRequestHandler):

    def _send_json(self, status_code, data):
        body = json.dumps(data).encode()
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self._log_request(status_code)

    def _log_request(self, status_code):
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        print(f"[{ts}] {self.command} {self.path} → {status_code}", flush=True)

    def do_GET(self):
        if self.path == "/hello":
            self._send_json(200, {"message": "hello from server"})
        else:
            self._send_json(404, {"error": "not found"})

    def do_POST(self):
        if self.path == "/submit":
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(length)
            try:
                payload = json.loads(raw)
            except (json.JSONDecodeError, ValueError):
                payload = raw.decode(errors="replace")
            self._send_json(200, {"status": "accepted", "received": payload})
        else:
            self._send_json(404, {"error": "not found"})


if __name__ == "__main__":
    server = HTTPServer((HOST, PORT), DemoHandler)
    print(f"Server listening on {HOST}:{PORT}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    server.server_close()
    print("Server stopped.", flush=True)
