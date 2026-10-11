#!/usr/bin/env python3
"""Internal web content target for the benign GHOSTS traffic (closed range).

In a closed lab there is no real internet on the lab segments, so GHOSTS Lite
browses this server on the external segment instead. It serves many paths with
*varied* response sizes so the benign flows have realistic spread — if every
benign response were identical, a classifier could separate benign traffic by
its uniformity, which would be a shortcut rather than real learning.

Deterministic: a given path always yields the same size, so runs are
reproducible. Usage: content_server.py [port]  (default 8080)
"""

import hashlib
import sys
from http.server import HTTPServer, BaseHTTPRequestHandler

HOST = "0.0.0.0"
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8080


def page_size_for(path: str) -> int:
    """Stable pseudo-size in [512, 64KB] derived from the path."""
    h = int(hashlib.sha256(path.encode()).hexdigest(), 16)
    return 512 + (h % (64 * 1024 - 512))


class ContentHandler(BaseHTTPRequestHandler):
    def _serve(self):
        size = page_size_for(self.path)
        body = (f"<html><head><title>{self.path}</title></head><body>"
                + "x" * size + "</body></html>").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        self._serve()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        if length:
            self.rfile.read(length)
        self._serve()

    def log_message(self, *args):
        pass  # quiet; the sensor is the record of truth, not this access log


if __name__ == "__main__":
    server = HTTPServer((HOST, PORT), ContentHandler)
    print(f"Content server listening on {HOST}:{PORT}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    server.server_close()
