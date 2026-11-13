#!/usr/bin/env python3
"""Minimal UDP DNS responder for the benign DNS substrate.

Runs INSIDE the resolver's network namespace on the server segment (UDP/53).
Parses each incoming query, echoes the question, and answers every A query with a
canned address. The point is NOT real resolution — it is to put well-formed DNS
transactions on the wire so the router's Zeek sensor records them as
proto=udp, service=dns (the backbone protocol every real network carries, and the
one our otherwise all-HTTP/TCP capture was missing). Dependency-free (stdlib only,
hand-rolled DNS wire format), like target_listener.py.

Usage: dns_resolver.py [port]   (default 53)
"""

import socket
import struct
import sys

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 53
# Canned answer address (TEST-NET-3, a documentation range — clearly synthetic).
ANSWER_IP = "203.0.113.10"


def parse_qname(data, offset):
    """Read a DNS QNAME (sequence of length-prefixed labels) starting at offset.
    Returns (end_offset). We don't need the decoded name to answer."""
    while offset < len(data):
        length = data[offset]
        if length == 0:
            return offset + 1
        offset += 1 + length
    return offset


def build_response(query):
    if len(query) < 12:
        return None
    txn_id = query[:2]
    # question section starts at byte 12; find where it ends (qname + qtype + qclass)
    qend = parse_qname(query, 12) + 4
    question = query[12:qend]
    # Header: id, flags=0x8180 (response, recursion avail), QD=1, AN=1, NS=0, AR=0
    header = txn_id + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0)
    # Answer: name pointer to the question (0xC00C), type A, class IN, TTL, RDLENGTH, RDATA
    answer = (b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4)
              + socket.inet_aton(ANSWER_IP))
    return header + question + answer


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    print(f"dns resolver on :{PORT}", flush=True)
    while True:
        try:
            data, addr = s.recvfrom(4096)
        except OSError:
            break
        resp = build_response(data)
        if resp:
            try:
                s.sendto(resp, addr)
            except OSError:
                pass


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
