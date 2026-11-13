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
import ssl
import sys
from http.server import HTTPServer, BaseHTTPRequestHandler

HOST = "0.0.0.0"
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
# Optional TLS: content_server.py <port> [certfile] [keyfile]. When a cert is
# given the listener serves HTTPS, so the sensor records service=ssl (the cloud
# sinks for the exfil scenario use this — real cloud exfil is over TLS).
CERTFILE = sys.argv[2] if len(sys.argv) > 2 else None
KEYFILE = sys.argv[3] if len(sys.argv) > 3 else None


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

    def _serve_sized(self, size: int):
        """Return a body of exactly `size` bytes — used by /download/<n> so the
        full_chain 'click + payload download' (initial_access) can fetch a
        multi-MB, response-heavy object (resp_bytes >> orig_bytes), the inverse of
        an upload. Ordinary GETs are path-sized and capped; this is explicit."""
        size = max(1, min(size, 512 * 1024 * 1024))
        body = b"x" * size
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        # /download/<n> -> an n-byte object (payload fetch); everything else is a
        # normal path-sized page.
        if self.path.startswith("/download/"):
            try:
                n = int(self.path.rsplit("/", 1)[1].split("?")[0])
            except (ValueError, IndexError):
                n = 0
            if n > 0:
                self._serve_sized(n)
                return
        self._serve()

    def _ack(self):
        """Tiny fixed 200 for uploads, so an upload flow is asymmetric
        (orig_bytes >> resp_bytes) like a real PUT/POST to object storage."""
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        if length:
            self.rfile.read(length)
        # Upload sinks (cloud-storage stand-in) ack small; everything else
        # returns a path-sized body like ordinary web traffic.
        if self.path.startswith("/upload"):
            self._ack()
        else:
            self._serve()

    def log_message(self, *args):
        pass  # quiet; the sensor is the record of truth, not this access log


if __name__ == "__main__":
    server = HTTPServer((HOST, PORT), ContentHandler)
    scheme = "http"
    if CERTFILE and KEYFILE:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=CERTFILE, keyfile=KEYFILE)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        scheme = "https"
    print(f"Content server listening on {scheme}://{HOST}:{PORT}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    server.server_close()
