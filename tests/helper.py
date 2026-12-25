"""Shared test helpers, with a DNS server that does its own encoding (no code from the skill)."""
import contextlib
import datetime
import io
import os
import socket
import struct
import sys
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "skills", "dns-move", "scripts"))
sys.dont_write_bytecode = True

import dns_move  # noqa: E402
import zonefile  # noqa: E402
import zonelint  # noqa: E402
import plan  # noqa: E402

NOW = datetime.datetime(2026, 12, 24, 12, tzinfo=datetime.timezone.utc)
plan.now = lambda: NOW        # so that results do not depend on the day the tests run

T = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33, "DS": 43, "DNSKEY": 48,
     "HTTPS": 65, "CAA": 257}


def parse(text, origin=None):
    return zonefile.parse_zone(text.encode("utf-8"), "test", zonefile.domain(origin) if origin else None)


def lint(text, origin=None):
    zone = parse(text, origin)
    zonelint.lint(zone)
    return zone


def codes(text, origin=None, info=False):
    return sorted({f.code for f in lint(text, origin).findings if info or f.severity != "info"})


def run(*argv, address_map=None):
    """Run the command line in this process. Returns (exit code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = dns_move.main(list(argv), address_map)
        except SystemExit as stop:
            code = stop.code
    return code, out.getvalue(), err.getvalue()


def name(text):
    text = text.rstrip(".")
    return b"".join(bytes([len(p)]) + p.encode() for p in text.split(".")) + b"\0" if text else b"\0"


def rd(kind, value):
    """Record data from simple Python values."""
    if kind == "A":
        return socket.inet_aton(value)
    if kind == "AAAA":
        return bytes.fromhex(value)
    if kind in ("NS", "CNAME"):
        return name(value)
    if kind == "MX":
        return struct.pack("!H", value[0]) + name(value[1])
    if kind == "TXT":
        return b"".join(bytes([len(s)]) + s for s in value)
    if kind == "SOA":
        return name(value[0]) + name(value[1]) + struct.pack("!5I", *value[2:])
    return value


class FakeDNS:
    """UDP and TCP on one local port. `zone` maps (name, type) to [(ttl, value)]."""

    def __init__(self, zone=None, apex="example.com", handler=None, udp_limit=None):
        self.zone = {(n.lower().rstrip("."), k): v for (n, k), v in (zone or {}).items()}
        self.apex, self.handler, self.udp_limit = apex, handler, udp_limit
        self.log, self.idents = [], []
        for _ in range(20):
            self.tcp = socket.socket()
            self.tcp.bind(("127.0.0.1", 0))
            self.port = self.tcp.getsockname()[1]
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                self.udp.bind(("127.0.0.1", self.port))
                break
            except OSError:
                self.udp.close()
                self.tcp.close()
        self.tcp.listen(16)
        self.running = True
        for target in (self.serve_udp, self.serve_tcp):
            threading.Thread(target=target, daemon=True).start()

    @property
    def spec(self):
        return "127.0.0.1:%d" % self.port

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.running = False
        self.udp.close()
        self.tcp.close()

    def serve_udp(self):
        while self.running:
            try:
                data, peer = self.udp.recvfrom(4096)
            except ConnectionResetError:
                continue
            except OSError:
                return
            for reply in self.reply(data, "udp"):
                try:
                    self.udp.sendto(reply, peer)
                except OSError:
                    pass

    def serve_tcp(self):
        while self.running:
            try:
                conn, _ = self.tcp.accept()
            except OSError:
                return
            with conn:
                try:
                    size = struct.unpack("!H", conn.recv(2))[0]
                    for reply in self.reply(conn.recv(size), "tcp"):
                        conn.sendall(struct.pack("!H", len(reply)) + reply)
                except (OSError, struct.error):
                    pass

    def reply(self, query, transport):
        offset, labels = 12, []
        while query[offset]:
            labels.append(query[offset + 1:offset + 1 + query[offset]].decode())
            offset += 1 + query[offset]
        qtype = struct.unpack("!H", query[offset + 1:offset + 3])[0]
        question = query[12:offset + 5]
        qname = ".".join(labels).lower()
        self.log.append((qname, qtype, transport))
        self.idents.append(query[:2])
        if self.handler:
            custom = self.handler(qname, qtype, query, question, transport)
            if custom is not None:
                return custom if isinstance(custom, list) else [custom]
        reply = self.answer(qname, qtype, query[:2], question)
        if transport == "udp" and self.udp_limit and len(reply) > self.udp_limit:
            reply = message(query[:2], question, tc=True)
        return [reply]

    def answer(self, qname, qtype, ident, question):
        inside = qname == self.apex or qname.endswith("." + self.apex)
        if not inside:
            return message(ident, question, rcode=5, aa=False)
        parts = qname.split(".")
        for i in range(len(parts)):
            cut = ".".join(parts[i:])
            if cut != self.apex and (cut, "NS") in self.zone:
                hosts = self.zone[(cut, "NS")]
                extra = [(h.rstrip("."), "A", t, v) for _, h in hosts for t, v in
                         self.zone.get((h.rstrip("."), "A"), [])]
                if not (cut == qname and qtype == T["DS"]):
                    return message(ident, question, aa=False,
                                   authority=[(cut, "NS", t, v) for t, v in hosts], additional=extra)
        names = {n for n, _ in self.zone}
        source = qname
        if not any(n == qname or n.endswith("." + qname) for n in names):
            source = "*." + ".".join(parts[1:])
        kinds = {k for n, k in self.zone if n == source}
        want = [k for k in kinds if T[k] == qtype] or [k for k in kinds if k == "CNAME"]
        answers = [(qname, k, t, v) for k in want for t, v in self.zone[(source, k)]]
        missing = not kinds and source != qname
        return message(ident, question, answers, rcode=3 if missing else 0)


def message(ident, question, answer=(), authority=(), additional=(), rcode=0, aa=True, tc=False):
    out = ident + struct.pack("!5H", 0x8000 | (0x400 if aa else 0) | (0x200 if tc else 0) | rcode,
                              1, len(answer), len(authority), len(additional)) + question
    qname = question[:-4]
    for owner, kind, ttl, value in list(answer) + list(authority) + list(additional):
        wire = name(owner)
        data = rd(kind, value)
        # Compress the owner back to the question when they match, as real servers do.
        out += (b"\xc0\x0c" if wire.lower() == qname.lower() else wire) + struct.pack("!2HI", T[kind], 1, ttl)
        out += struct.pack("!H", len(data)) + data
    return out
