"""A small DNS client: UDP, TCP when an answer is truncated, no caching and no recursion.

It talks only to the servers it is given, or, for the delegation walk, to the root, TLD and
parent servers that lead to one domain.
"""
import ipaddress
import re
import secrets
import socket
import struct
import time

from zonefile import (InputError, is_meta, NUMBERS, Record, TYPES, ZoneError, expand, lower,
                      name_text, name_wire, printable, read_name, within)

RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED", 9: "NOTAUTH"}
MAX_RRS = 5000
# https://www.internic.net/domain/named.root
ROOTS = ["198.41.0.4", "170.247.170.2", "192.33.4.12", "199.7.91.13", "192.203.230.10", "192.5.5.241",
         "192.112.36.4", "198.97.190.53", "192.36.148.17", "192.58.128.30", "193.0.14.129",
         "199.7.83.42", "202.12.27.33"]


INTERCEPTED = ("%s, a server of %s, did not answer with authority. A router, VPN or firewall may be answering DNS "
               "queries itself; try another network.")


class QueryError(Exception):
    """No usable answer. This means unknown, never "no such record"."""


class Server:
    def __init__(self, label, addresses):
        self.label, self.addresses = label, addresses


def parse_server(text):
    """'192.0.2.1', '192.0.2.1:5353', '[2001:db8::1]:53', 'ns1.example.net', 'ns1.example.net:53'."""
    host, port = text.strip(), 53
    match = re.match(r"^\[([^\]]+)\](?::([0-9]{1,5}))?$", host) or re.match(r"^([^:]+):([0-9]{1,5})$", host)
    if match:
        host, port = match.group(1), int(match.group(2) or 53)
    if not 0 < port < 65536:
        raise InputError("%s has an invalid port" % printable(text))
    try:
        ipaddress.ip_address(host)
        return Server(text, [(host, port)])
    except ValueError:
        pass
    if not re.match(r"^[A-Za-z0-9_.-]+$", host):
        raise InputError("%s is not a server name or address" % printable(text))
    addresses = resolve_host(host, port)
    if not addresses:
        raise InputError("the server name %s does not resolve" % printable(host))
    return Server(text, addresses)


def resolve_host(host, port=53):
    """Addresses of a name server, from the system resolver. IPv4 first."""
    try:
        found = socket.getaddrinfo(host.rstrip("."), port, type=socket.SOCK_DGRAM)
    except (OSError, UnicodeError):
        return []
    found.sort(key=lambda item: item[0] != socket.AF_INET)
    out = []
    for item in found:
        if item[4][:2] not in out:
            out.append(item[4][:2])
    return out


def build_query(labels, number, ident, recurse=False, edns=True):
    header = struct.pack("!6H", ident, 0x0100 if recurse else 0, 1, 0, 0, 1 if edns else 0)
    question = name_wire(labels) + struct.pack("!2H", number, 1)
    return header + question + (b"\0" + struct.pack("!HHIH", 41, 1232, 0, 0) if edns else b"")


class Answer:
    """One decoded reply. Sections hold (labels, type name, ttl, wire or None)."""

    def __init__(self, data):
        if len(data) < 12:
            raise ZoneError("the reply is shorter than a DNS header")
        self.ident, flags, questions, *counts = struct.unpack("!6H", data[:12])
        self.is_reply, self.aa = bool(flags & 0x8000), bool(flags & 0x0400)
        self.truncated, self.ra = bool(flags & 0x0200), bool(flags & 0x0080)
        self.rcode = flags & 15
        self.question = None
        self.sections = [[], [], []]
        if questions > 1 or sum(counts) > MAX_RRS:
            raise ZoneError("the reply claims too many records")
        offset = 12
        if questions:
            labels, offset = read_name(data, offset)
            if offset + 4 > len(data):
                raise ZoneError("the question is cut off")
            self.question = (lower(labels),) + struct.unpack("!2H", data[offset:offset + 4])
            offset += 4
        if self.truncated:
            return                  # The rest is incomplete by definition; it is asked again over TCP.
        for section, count in zip(self.sections, counts):
            for _ in range(count):
                labels, offset = read_name(data, offset)
                if offset + 10 > len(data):
                    raise ZoneError("a record header is cut off")
                number, cls, ttl, size = struct.unpack("!2HIH", data[offset:offset + 10])
                offset += 10
                if offset + size > len(data):
                    raise ZoneError("record data is cut off")
                if number != 41 and cls == 1:
                    name = NUMBERS.get(number, "TYPE%d" % number)
                    wire = expand(name, data, offset, size)
                    section.append(Record(labels, 0 if ttl > 0x7FFFFFFF else ttl, name, wire))
                offset += size

    @property
    def status(self):
        return RCODES.get(self.rcode, "RCODE%d" % self.rcode)

    def records(self, labels, rtype, section=0):
        return [r for r in self.sections[section] if r.owner == lower(labels) and r.rtype == rtype]


class Client:
    def __init__(self, timeout=3.0, tries=2, address_map=None):
        self.timeout, self.tries = timeout, tries
        self.address_map = address_map or {}     # tests only: send a public address to a local port
        self.contacted = set()

    def ask(self, server, labels, rtype, recurse=False):
        """Ask one server. Raises QueryError when there is no valid reply."""
        number = TYPES.get(rtype)
        if number is None:
            match = re.match(r"^TYPE([0-9]{1,5})$", rtype)
            if not match or not 0 < int(match.group(1)) < 65536:
                raise InputError("%s is not a type that can be queried" % printable(rtype))
            number = int(match.group(1))
        if is_meta(number):
            raise InputError("%s is a transfer, ANY or message type; this tool does not send those" % printable(rtype))
        problem = "no reply"
        for address in server.addresses[:3]:
            for attempt in range(self.tries):
                try:
                    answer = self.exchange(address, labels, number, recurse, True)
                    if answer.rcode in (1, 4):       # an old server that rejects EDNS
                        answer = self.exchange(address, labels, number, recurse, False)
                    return answer
                except socket.timeout:
                    problem = "no reply within %g s" % self.timeout
                except ZoneError as error:
                    problem = "malformed reply: %s" % error
                    break
                except OSError as error:
                    problem = error.strerror or str(error)
                    break
        raise QueryError(problem)

    def exchange(self, address, labels, number, recurse, edns):
        address = tuple(self.address_map.get(address[0], address))
        self.contacted.add(address)
        ident = secrets.randbits(16)
        query = build_query(labels, number, ident, recurse, edns)
        expected = (lower(labels), number, 1)
        family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
        deadline = time.monotonic() + self.timeout
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.connect(address)         # the kernel then drops packets from other senders
            sock.send(query)
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise socket.timeout()
                sock.settimeout(left)
                data = sock.recv(65535)
                if len(data) < 12 or data[:2] != query[:2] or not data[2] & 0x80:
                    continue              # not the reply to this question; keep waiting
                answer = Answer(data)
                if answer.question == expected or (answer.question is None and answer.rcode):
                    break
        if not answer.truncated:
            return answer
        with socket.create_connection(address, timeout=self.timeout) as sock:
            deadline = time.monotonic() + self.timeout * 2
            sock.sendall(struct.pack("!H", len(query)) + query)
            size = struct.unpack("!H", self.read_exact(sock, 2, deadline))[0]
            answer = Answer(self.read_exact(sock, size, deadline))
        if answer.ident != ident or not answer.is_reply or answer.question != expected:
            raise ZoneError("the TCP reply is for a different question")
        if answer.truncated:
            raise ZoneError("the TCP reply is marked truncated")
        return answer

    @staticmethod
    def read_exact(sock, size, deadline):
        data = b""
        while len(data) < size:
            left = deadline - time.monotonic()
            if left <= 0:
                raise socket.timeout()
            sock.settimeout(left)
            part = sock.recv(size - len(data))
            if not part:
                raise ZoneError("the TCP connection closed early")
            data += part
        return data

    def ask_any(self, servers, labels, rtype):
        """The first server that gives a definite answer."""
        problems = []
        for server in servers[:4]:
            try:
                answer = self.ask(server, labels, rtype)
                if answer.rcode in (0, 3):
                    return server, answer
                problems.append("%s: %s" % (server.label, answer.status))
            except QueryError as error:
                problems.append("%s: %s" % (server.label, error))
        raise QueryError("; ".join(problems) or "no servers to ask")


class Delegation:
    def __init__(self, name):
        self.name, self.parent, self.parent_servers = name, None, []
        self.ns, self.ns_ttl = [], None
        self.ds, self.ds_ttl, self.ds_known = [], None, False
        self.child_ns, self.child_ttl, self.negative_ttl = [], None, None
        self.signed = None            # whether the domain's own servers have a DNSKEY; None is unknown
        self.status, self.notes = "unknown", []

    @property
    def mismatch(self):
        return bool(self.ns and self.child_ns and self.ns != self.child_ns)

    def as_dict(self):
        return {"domain": name_text(self.name), "status": self.status,
                "parent_zone": name_text(self.parent) if self.parent is not None else None,
                "parent_ns": self.ns, "parent_ns_ttl": self.ns_ttl,
                "ds": self.ds if self.ds_known else None, "ds_ttl": self.ds_ttl,
                "child_ns": self.child_ns, "child_ns_ttl": self.child_ttl,
                "negative_ttl": self.negative_ttl, "ns_mismatch": self.mismatch,
                "signed": self.signed, "notes": self.notes}


def shown(zone):
    return name_text(zone) if zone else "the root zone"


def walk(client, labels):
    """Follow the delegation from the root to the parent of `labels`, and read NS and DS there."""
    result = Delegation(labels)
    target = lower(labels)
    if not target:
        raise InputError("the root zone cannot be moved")
    zone = ()
    start = secrets.randbelow(len(ROOTS))
    servers = [Server(ip, [(ip, 53)]) for ip in ROOTS[start:] + ROOTS[:start]]
    for _ in range(12):
        try:
            server, answer = client.ask_any(servers, target, "NS")
        except QueryError as error:
            result.notes.append("The servers of %s gave no answer (%s)." % (shown(zone), error))
            return result
        referrals = [r for r in answer.sections[1] if r.rtype == "NS" and within(target, r.owner)
                     and len(r.owner) > len(zone) and within(r.owner, zone)]
        if not answer.aa and (not referrals or answer.rcode or answer.sections[0]):
            result.notes.append(INTERCEPTED % (server.label, shown(zone)))
            return result
        if answer.rcode == 3:
            result.status = "not registered"
            result.notes.append("The servers of %s say this name does not exist." % shown(zone))
            return result
        if answer.records(target, "NS"):
            result.parent = None
            result.status = "shared"
            result.notes.append("The parent's servers also host this domain, so the TTL at the parent cannot be seen "
                                "from outside.")
            read_child(client, result, servers)
            return result
        if answer.aa:
            result.status = "not delegated"
            result.notes.append("%s is not a zone of its own; it is part of %s" % (name_text(target), shown(zone)))
            return result
        cut = max((r.owner for r in referrals), key=len)
        found = [r for r in referrals if r.owner == cut]
        children = []
        for record in found:
            host = record.fields()[0]
            glue = [r for r in answer.sections[2] if r.owner == lower(host) and r.rtype in ("A", "AAAA")]
            glue.sort(key=lambda r: r.rtype)
            children.append((name_text(host), [(r.value(), 53) for r in glue]))
        if cut == target:
            result.status = "delegated"
            result.parent = zone
            result.parent_servers = [server] + [s for s in servers if s is not server]
            result.ns = sorted(host.lower() for host, _ in children)
            result.ns_ttl = min(r.ttl for r in found)
            read_ds(client, result)
            read_child(client, result, as_servers(children))
            return result
        zone, servers = cut, as_servers(children)
    result.notes.append("The delegation chain is unexpectedly long; stopped.")
    return result


def as_servers(children):
    """Servers with glue first. Names without glue go through the system resolver."""
    out = [Server(host, glue) for host, glue in children if glue]
    for host, glue in children:
        if len(out) >= 2:
            break
        if not glue:
            addresses = resolve_host(host)
            if addresses:
                out.append(Server(host, addresses))
    return out


def read_ds(client, result):
    try:
        _, answer = client.ask_any(result.parent_servers, result.name, "DS")
    except QueryError as error:
        result.notes.append("DS at the parent is unknown (%s)." % error)
        return
    records = answer.records(result.name, "DS")
    if not records and not answer.aa:
        result.notes.append("DS at the parent is unknown (the answer was not authoritative).")
        return
    result.ds_known = True
    result.ds = [r.value() for r in records]
    result.ds_ttl = min((r.ttl for r in records), default=None)


def read_child(client, result, servers):
    try:
        _, answer = client.ask_any(servers, result.name, "NS")
        records = answer.records(result.name, "NS")
        if not answer.aa or not records:
            result.notes.append("The domain's own servers do not answer for it with authority.")
            return
        result.child_ns = sorted(name_text(r.fields()[0]).lower() for r in records)
        result.child_ttl = min(r.ttl for r in records)
        _, answer = client.ask_any(servers, result.name, "SOA")
        for record in answer.records(result.name, "SOA"):
            result.negative_ttl = min(record.ttl, record.fields()[6])
        _, answer = client.ask_any(servers, result.name, "DNSKEY")
        if answer.aa:
            result.signed = bool(answer.records(result.name, "DNSKEY"))
    except QueryError as error:
        result.notes.append("The domain's own servers gave no answer (%s)." % error)
