"""Tiny ``dig`` replacement using dnslib, for the trial run inside a container.

Usage::

    python -m app.dig @127.0.0.1 -t A host.intranet.local
    python -m app.dig @127.0.0.1 -t PTR 1.10.10.in-addr.arpa
"""

from __future__ import annotations

import argparse
import sys

from dnslib import QTYPE, RCODE, DNSRecord


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Minimal DNS query client")
    parser.add_argument("server", help="DNS server, e.g. @127.0.0.1")
    parser.add_argument("name", help="query name")
    parser.add_argument("-t", "--type", default="A", help="query type (A, PTR, SOA, NS, ANY)")
    parser.add_argument("-p", "--port", type=int, default=53)
    args = parser.parse_args(argv)

    host = args.server.lstrip("@")
    qtype = QTYPE.reverse.get(args.type.upper())
    if qtype is None:
        print(f"unsupported query type {args.type}", file=sys.stderr)
        return 2

    question = DNSRecord.question(args.name, qtype=args.type.upper())
    try:
        raw = question.send(host, port=args.port, timeout=3)
    except OSError as exc:
        print(f"query failed: {exc}", file=sys.stderr)
        return 1
    reply = DNSRecord.parse(raw)

    print(f";; ->>HEADER<<- rcode={RCODE[reply.header.rcode]} "
          f"aa={reply.header.aa} ancount={len(reply.rr)}")
    print(f";; QUESTION: {reply.q.qname} {QTYPE[reply.q.qtype]}")
    if reply.rr:
        print(";; ANSWERS:")
        for rr in reply.rr:
            print(f"{rr.rname} {rr.ttl} IN {QTYPE[rr.rtype]} {rr.rdata}")
    else:
        print(";; (no answers)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
