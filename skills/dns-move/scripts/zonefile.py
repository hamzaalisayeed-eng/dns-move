"""RFC 1035 zone files and DNS record data.

Every record is stored in wire form, so a record read from a file and the same record
received from a server are compared as the same bytes.
"""
import base64
import binascii
import gc
import ipaddress
import re
import struct

MAX_BYTES = 10 * 1024 * 1024
MAX_RECORDS = 200000

TYPES = {
    "A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "HINFO": 13, "MX": 15, "TXT": 16,
    "RP": 17, "AFSDB": 18, "AAAA": 28, "SRV": 33, "NAPTR": 35, "DNAME": 39, "DS": 43,
    "SSHFP": 44, "DNSKEY": 48, "TLSA": 52, "SMIMEA": 53, "CDS": 59, "CDNSKEY": 60,
    "OPENPGPKEY": 61, "SVCB": 64, "HTTPS": 65, "SPF": 99, "URI": 256, "CAA": 257,
    # Known types that are kept as text and never compared on the wire.
    "MB": 7, "MG": 8, "MR": 9, "NULL": 10, "WKS": 11, "MINFO": 14, "X25": 19, "ISDN": 20,
    "RT": 21, "SIG": 24, "KEY": 25, "PX": 26, "LOC": 29, "CERT": 37, "APL": 42,
    "IPSECKEY": 45, "RRSIG": 46, "NSEC": 47, "DHCID": 49, "NSEC3": 50, "NSEC3PARAM": 51,
    "HIP": 55, "CSYNC": 62, "ZONEMD": 63, "NID": 104, "L32": 105, "L64": 106, "LP": 107,
    "EUI48": 108, "EUI64": 109,
}
NUMBERS = {number: name for name, number in TYPES.items()}

# Not real DNS types: each provider turns them into A/AAAA answers in its own way.
PSEUDO_TYPES = {"ALIAS", "ANAME", "FLATTEN", "URL", "REDIRECT", "FRAME", "FORWARD", "WEB"}
# Written by the signer of a zone; a new provider makes its own.
DNSSEC_TYPES = {"RRSIG", "NSEC", "NSEC3", "NSEC3PARAM", "DNSKEY", "CDS", "CDNSKEY", "ZONEMD", "SIG"}

SCHEMA = {
    "A": ["ip4"], "AAAA": ["ip6"], "NS": ["name"], "CNAME": ["name"], "PTR": ["name"],
    "DNAME": ["name"], "MX": ["u16", "name"], "TXT": ["strings"], "SPF": ["strings"],
    "SRV": ["u16", "u16", "u16", "name"], "CAA": ["u8", "tag", "rest"],
    "SOA": ["name", "name", "u32", "time", "time", "time", "time"],
    "DS": ["u16", "alg", "u8", "hex"], "CDS": ["u16", "alg", "u8", "hex"],
    "DNSKEY": ["u16", "u8", "alg", "b64"], "CDNSKEY": ["u16", "u8", "alg", "b64"],
    "TLSA": ["u8", "u8", "u8", "hex"], "SMIMEA": ["u8", "u8", "u8", "hex"],
    "SSHFP": ["u8", "u8", "hex"], "NAPTR": ["u16", "u16", "cs", "cs", "cs", "name"],
    "URI": ["u16", "u16", "rest"], "HINFO": ["cs", "cs"], "RP": ["name", "name"],
    "AFSDB": ["u16", "name"], "OPENPGPKEY": ["b64"], "SVCB": ["u16", "name", "svc"],
    "HTTPS": ["u16", "name", "svc"],
    "CERT": ["cert", "u16", "alg", "b64"], "MB": ["name"], "MG": ["name"], "MR": ["name"],
    "MINFO": ["name", "name"], "RT": ["u16", "name"], "PX": ["u16", "name", "name"], "LP": ["u16", "name"],
}
INT = {"u8": (1, "!B"), "alg": (1, "!B"), "cert": (2, "!H"), "u16": (2, "!H"), "u32": (4, "!I"), "time": (4, "!I")}
ALGORITHMS = {
    "RSAMD5": 1, "DH": 2, "DSA": 3, "RSASHA1": 5, "NSEC3DSA": 6, "DSA-NSEC3-SHA1": 6,
    "NSEC3RSASHA1": 7, "RSASHA1-NSEC3-SHA1": 7, "RSASHA256": 8, "RSASHA512": 10,
    "ECCGOST": 12, "ECC-GOST": 12, "ECDSAP256SHA256": 13, "ECDSAP384SHA384": 14,
    "ED25519": 15, "ED448": 16,
}
CERT_TYPES = {"PKIX": 1, "SPKI": 2, "PGP": 3, "IPKIX": 4, "ISPKI": 5, "IPGP": 6, "ACPKIX": 7, "IACPKIX": 8,
              "URI": 253, "OID": 254}
SVC_KEYS = {"mandatory": 0, "alpn": 1, "no-default-alpn": 2, "port": 3, "ipv4hint": 4,
            "ech": 5, "ipv6hint": 6, "dohpath": 7, "ohttp": 8}
SVC_NAMES = {number: name for name, number in SVC_KEYS.items()}


class ZoneError(ValueError):
    def __init__(self, message, code="BAD_RECORD"):
        super().__init__(message)
        self.code = code


class InputError(Exception):
    """The input cannot be used at all."""


class Finding:
    def __init__(self, code, severity, message, fix="", line=None, name=None, rtype=None):
        self.code, self.severity, self.message, self.fix = code, severity, message, fix
        self.line, self.name, self.rtype = line, name, rtype

    def as_dict(self):
        return {"code": self.code, "severity": self.severity, "line": self.line,
                "name": self.name, "type": self.rtype, "message": self.message, "fix": self.fix}


# --- names -------------------------------------------------------------------------------

def unescape(raw):
    """Presentation text to bytes, following the \\X and \\DDD rules."""
    if "\\" not in raw:
        return raw.encode("utf-8")
    out, i = bytearray(), 0
    while i < len(raw):
        ch = raw[i]
        if ch != "\\":
            out += ch.encode("utf-8")
            i += 1
        elif re.match(r"[0-9]{3}", raw[i + 1:i + 4]):
            value = int(raw[i + 1:i + 4])
            if value > 255:
                raise ZoneError("escape \\%s is over 255" % raw[i + 1:i + 4])
            out.append(value)
            i += 4
        elif raw[i + 1:i + 2].isdigit():
            raise ZoneError("a backslash before a digit needs three digits (\\DDD)")
        elif i + 1 < len(raw):
            out += raw[i + 1].encode("utf-8")
            i += 2
        else:
            raise ZoneError("nothing follows the final backslash")
    return bytes(out)


def split_labels(raw):
    """Split at unescaped dots."""
    if "\\" not in raw:
        return raw.split(".")
    parts, current, i = [], "", 0
    while i < len(raw):
        if raw[i] == "\\":
            current += raw[i:i + 2]
            i += 2
        elif raw[i] == ".":
            parts.append(current)
            current = ""
            i += 1
        else:
            current += raw[i]
            i += 1
    parts.append(current)
    return parts


def check_name(labels):
    lengths = list(map(len, labels))
    for label in labels if max(lengths, default=0) > 63 else ():
        if len(label) > 63:
            raise ZoneError("a label is %d bytes long; the limit is 63" % len(label), "BAD_NAME")
    if sum(lengths) + len(lengths) + 1 > 255:
        raise ZoneError("the full name is longer than 255 bytes", "BAD_NAME")
    return labels


def parse_name(raw, origin=()):
    """Return a tuple of labels. origin=None means that no origin is known."""
    if raw == "@":
        if origin is None:
            raise ZoneError("@ is used but no origin is known", "NO_ORIGIN")
        return origin
    if raw == ".":
        return ()
    if raw == "":
        raise ZoneError("the name is empty", "BAD_NAME")
    parts = split_labels(raw)
    absolute = parts[-1] == ""
    if absolute:
        parts.pop()
    if "" in parts:
        raise ZoneError("the name %s has an empty label" % printable(raw), "BAD_NAME")
    labels = tuple([part.encode("utf-8") for part in parts] if "\\" not in raw else map(unescape, parts))
    if not absolute:
        if origin is None:
            raise ZoneError("the relative name %s has no origin to complete it" % printable(raw), "NO_ORIGIN")
        labels += origin
    return check_name(labels)


def domain(text):
    """A domain typed by a person: always taken as absolute."""
    try:
        text.encode("ascii")
        return parse_name(text.strip().rstrip(".") + ".")
    except UnicodeEncodeError:
        raise InputError("%s is not ASCII; give the xn-- (punycode) form" % printable(text))
    except ZoneError as error:
        raise InputError("%s is not a domain name: %s" % (printable(text), error))


def is_relative(raw):
    return raw != "@" and split_labels(raw)[-1] != ""


def name_text(labels):
    if not labels:
        return "."
    out = []
    for label in labels:
        text = ""
        for byte in label:
            ch = chr(byte)
            if ch in '.\\"();@$':
                text += "\\" + ch
            elif 33 <= byte <= 126:
                text += ch
            else:
                text += "\\%03d" % byte
        out.append(text)
    return ".".join(out) + "."


def lower(labels):
    return tuple(label.lower() for label in labels)


def within(name, parent):
    """True when name equals parent or is below it. Both must be lower case."""
    return not parent or name[-len(parent):] == parent


def name_wire(labels):
    return b"".join(bytes([len(label)]) + label for label in labels) + b"\0"


def quote(data):
    out = ""
    for byte in data:
        ch = chr(byte)
        out += "\\" + ch if ch in '"\\' else ch if 32 <= byte <= 126 else "\\%03d" % byte
    return '"' + out + '"'


def printable(text, limit=80):
    """Untrusted text made safe for a terminal."""
    text = "".join(ch if ch.isprintable() else "?" for ch in str(text))
    return text if len(text) <= limit else text[:limit] + "..."


def read_name(data, offset, end=None):
    """Read a possibly compressed name. Pointers must go strictly backwards, so this ends."""
    labels, after, total, lowest = [], None, 1, offset
    while True:
        if offset >= len(data) or (after is None and end is not None and offset >= end):
            raise ZoneError("a name runs past the end of the message")
        size = data[offset]
        if size & 0xC0 == 0xC0:
            if offset + 2 > len(data):
                raise ZoneError("a compression pointer is cut off")
            target = ((size & 0x3F) << 8) | data[offset + 1]
            if after is None:
                after = offset + 2
            if target >= lowest:
                raise ZoneError("a compression pointer does not point backwards")
            offset = lowest = target
        elif size & 0xC0:
            raise ZoneError("unknown label type")
        elif size == 0:
            return tuple(labels), (offset + 1 if after is None else after)
        else:
            label = data[offset + 1:offset + 1 + size]
            total += size + 1
            if len(label) != size:
                raise ZoneError("a label runs past the end of the message")
            if total > 255:
                raise ZoneError("a name is longer than 255 bytes")
            labels.append(label)
            offset += 1 + size


# --- record data -------------------------------------------------------------------------

def parse_ttl(raw):
    """Seconds, or the 1h30m form that BIND accepts. None if it is not a TTL."""
    if not raw[:1].isdigit():
        return None
    if re.match(r"^[0-9]{1,12}$", raw):
        return int(raw)
    if not re.match(r"^([0-9]{1,10}[smhdwSMHDW])+$", raw):
        return None
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
    return sum(int(n) * units[u.lower()] for n, u in re.findall(r"([0-9]+)([a-zA-Z])", raw))


def integer(raw, kind):
    size, fmt = INT[kind]
    value = None
    if kind == "alg":
        value = ALGORITHMS.get(raw.upper())
    if kind == "cert":
        value = CERT_TYPES.get(raw.upper())
    if kind == "time":
        value = parse_ttl(raw)
    if value is None:
        if not re.match(r"^[0-9]{1,10}$", raw):
            raise ZoneError("%s is not a number" % printable(raw))
        value = int(raw)
    if value >= 1 << (8 * size):
        raise ZoneError("%s is too large for this field" % printable(raw))
    return struct.pack(fmt, value)


OCTET = "(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
IPV4 = re.compile(r"\.".join([OCTET] * 4) + r"\Z")


def ipv4(raw):
    match = IPV4.match(raw)
    if match:
        return bytes(map(int, match.groups()))
    return ipaddress.IPv4Address(raw).packed          # raises, with the reason


def char_string(data):
    if len(data) > 255:
        raise ZoneError("a string is %d bytes long; the limit is 255" % len(data))
    return bytes([len(data)]) + data


def split_commas(data):
    """RFC 9460 appendix A.1: comma list with backslash escapes, after normal decoding."""
    items, current, i = [], bytearray(), 0
    while i < len(data):
        if data[i] == 0x5C and i + 1 < len(data):
            current.append(data[i + 1])
            i += 2
            continue
        if data[i] == 0x2C:
            items.append(bytes(current))
            current = bytearray()
        else:
            current.append(data[i])
        i += 1
    items.append(bytes(current))
    if any(not item for item in items):
        raise ZoneError("a comma-separated list has an empty item")
    return items


def svc_key(text):
    if text in SVC_KEYS:
        return SVC_KEYS[text]
    match = re.match(r"^key([0-9]{1,5})$", text)
    if not match or int(match.group(1)) > 65535:
        raise ZoneError("unknown service parameter %s" % printable(text))
    return int(match.group(1))


def encode_svc(tokens):
    params = {}
    for token in tokens:
        key_text, equals, raw = token.raw.partition("=")
        key, value = svc_key(key_text.lower()), unescape(raw)
        if key in params:
            raise ZoneError("service parameter %s is repeated" % printable(key_text))
        if key == 0:
            value = b"".join(struct.pack("!H", k) for k in sorted(
                svc_key(item.decode("ascii", "replace")) for item in split_commas(value)))
        elif key == 1:
            value = b"".join(char_string(item) for item in split_commas(value))
        elif key == 2 and equals:
            raise ZoneError("no-default-alpn takes no value")
        elif key == 3:
            value = integer(raw, "u16")
        elif key == 4:
            value = b"".join(ipaddress.IPv4Address(i.decode("ascii", "replace")).packed
                             for i in split_commas(value))
        elif key == 6:
            value = b"".join(ipaddress.IPv6Address(i.decode("ascii", "replace")).packed
                             for i in split_commas(value))
        elif key == 5:
            value = base64.b64decode(value, validate=True)
        params[key] = value
    if 0 in params:
        listed = struct.unpack("!%dH" % (len(params[0]) // 2), params[0])
        if any(k not in params for k in listed):
            raise ZoneError("mandatory= lists a parameter that is not present")
    return b"".join(struct.pack("!HH", k, len(params[k])) + params[k] for k in sorted(params))


def merge_params(tokens):
    """Join key= with a quoted value that touches it: alpn="h2,h3"."""
    out = []
    for token in tokens:
        if token.quoted and token.touching and out and out[-1].raw.endswith("=") and not out[-1].quoted:
            out[-1] = Token(out[-1].raw + token.raw, False, out[-1].line, False)
        else:
            out.append(token)
    return out


def encode_rdata(rtype, tokens, origin, notes=None):
    """Tokens to wire form. `notes` collects long strings that had to be split."""
    if tokens and tokens[0].raw == "\\#" and not tokens[0].quoted:
        return encode_generic(rtype, tokens[1:])
    out, rest = b"", list(tokens)
    for field in SCHEMA[rtype]:
        if field == "svc":
            return out + encode_svc(merge_params(rest))
        if not rest:
            raise ZoneError("%s data is incomplete" % rtype)
        if field in ("hex", "b64"):
            text = "".join(token.raw for token in rest)
            data = binascii.unhexlify(text) if field == "hex" else base64.b64decode(text, validate=True)
            return out + data
        if field == "strings":
            for token in rest:
                data = unescape(token.raw)
                if len(data) > 255 and notes is not None:
                    notes.append(len(data))
                    out += b"".join(char_string(data[i:i + 255]) for i in range(0, len(data), 255))
                else:
                    out += char_string(data)
            return out
        token = rest.pop(0)
        if field == "ip4":
            out += ipv4(token.raw)
        elif field == "ip6":
            if "%" in token.raw:
                raise ZoneError("an AAAA address cannot have a zone index")
            out += ipaddress.IPv6Address(token.raw).packed
        elif field == "name":
            out += name_wire(parse_name(token.raw, origin))
        elif field in INT:
            out += integer(token.raw, field)
        elif field == "tag":
            tag = unescape(token.raw)
            if not re.match(rb"^[A-Za-z0-9]+$", tag):
                raise ZoneError("the CAA tag %s is not letters and digits" % printable(token.raw))
            out += char_string(tag)
        elif field == "cs":
            out += char_string(unescape(token.raw))
        elif field == "rest":
            out += unescape(token.raw)
    if rest:
        raise ZoneError("unexpected extra data after the %s value: %s" % (rtype, printable(rest[0].raw)))
    return out


def encode_generic(rtype, tokens):
    """RFC 3597: \\# length hex."""
    if not tokens or not re.match(r"^[0-9]{1,5}$", tokens[0].raw):
        raise ZoneError("\\# must be followed by a length")
    data = binascii.unhexlify("".join(token.raw for token in tokens[1:]))
    if len(data) != int(tokens[0].raw):
        raise ZoneError("\\# says %s bytes but %d are given" % (tokens[0].raw, len(data)))
    if rtype in SCHEMA:
        decode_rdata(rtype, data)
    return data


def decode_rdata(rtype, data, offset=0, end=None):
    """Wire form to a list of (field kind, value). Works inside a message too."""
    end = len(data) if end is None else end
    out = []

    def take(size):
        nonlocal offset
        if offset + size > end:
            raise ZoneError("%s data is cut off" % rtype)
        offset += size
        return data[offset - size:offset]

    for field in SCHEMA[rtype]:
        if field in INT:
            size, fmt = INT[field]
            out.append((field, struct.unpack(fmt, take(size))[0]))
        elif field == "ip4":
            out.append((field, take(4)))
        elif field == "ip6":
            out.append((field, take(16)))
        elif field == "name":
            labels, offset = read_name(data, offset, end)
            out.append((field, labels))
        elif field in ("tag", "cs"):
            out.append((field, take(take(1)[0])))
        elif field == "strings":
            items = []
            while offset < end:
                items.append(take(take(1)[0]))
            if not items:
                raise ZoneError("%s has no strings" % rtype)
            out.append((field, items))
        elif field == "svc":
            params = []
            while offset < end:
                key, size = struct.unpack("!HH", take(4))
                params.append((key, take(size)))
            out.append((field, params))
        else:
            out.append((field, take(end - offset)))
    if offset != end:
        raise ZoneError("%s data has %d extra bytes" % (rtype, end - offset))
    return out


def expand(rtype, message, offset, size):
    """Record data copied out of a message with any compressed names written in full."""
    raw = message[offset:offset + size]
    if len(raw) != size:
        raise ZoneError("record data runs past the end of the message")
    fields = SCHEMA.get(rtype, [])
    if "name" not in fields:
        if rtype in SCHEMA:
            decode_rdata(rtype, raw)
        return raw
    out = b""
    for field, value in decode_rdata(rtype, message, offset, offset + size):
        if field == "name":
            out += name_wire(value)
        elif field in INT:
            out += struct.pack(INT[field][1], value)
        elif field == "cs":
            out += char_string(value)
        else:
            out += b"".join(struct.pack("!HH", k, len(v)) + v for k, v in value)
    return out


def svc_text(key, value):
    name = SVC_NAMES.get(key, "key%d" % key)
    try:
        if key == 0:
            keys = struct.unpack("!%dH" % (len(value) // 2), value)
            return "mandatory=" + ",".join(SVC_NAMES.get(k, "key%d" % k) for k in keys)
        if key == 1:
            items, i = [], 0
            while i < len(value):
                items.append(value[i + 1:i + 1 + value[i]].replace(b"\\", b"\\\\").replace(b",", b"\\,"))
                i += 1 + value[i]
            return "alpn=" + quote(b",".join(items))
        if key == 2:
            return name
        if key == 3:
            return "port=%d" % struct.unpack("!H", value)
        if key in (4, 6):
            size, kind = (4, ipaddress.IPv4Address) if key == 4 else (16, ipaddress.IPv6Address)
            return name + "=" + ",".join(str(kind(value[i:i + size])) for i in range(0, len(value), size))
        if key == 5:
            return "ech=" + base64.b64encode(value).decode()
    except (struct.error, ValueError, IndexError):
        name = "key%d" % key
    return name + "=" + quote(value)


def rdata_text(rtype, wire):
    if rtype not in SCHEMA:
        return "\\# %d %s" % (len(wire), wire.hex())
    out = []
    for field, value in decode_rdata(rtype, wire):
        if field in INT:
            out.append(str(value))
        elif field in ("ip4", "ip6"):
            out.append(str(ipaddress.ip_address(value)))
        elif field == "name":
            out.append(name_text(value))
        elif field == "tag":
            out.append(value.decode("latin-1") if re.match(rb"^[A-Za-z0-9]+$", value) else quote(value))
        elif field in ("cs", "rest"):
            out.append(quote(value))
        elif field == "strings":
            out.extend(quote(item) for item in value)
        elif field == "hex":
            out.append(value.hex().upper())
        elif field == "b64":
            out.append(base64.b64encode(value).decode())
        else:
            out.extend(svc_text(key, item) for key, item in value)
    return " ".join(out)


def rdata_key(rtype, wire):
    """What two records must share to mean the same: names without case, TXT strings joined."""
    if rtype not in SCHEMA:
        return wire
    if "name" not in SCHEMA[rtype] and rtype not in ("TXT", "SPF", "CAA"):
        return wire
    out = []
    for field, value in decode_rdata(rtype, wire):
        if field == "name":
            value = lower(value)
        elif field == "tag":
            value = value.lower()
        elif field == "strings":
            value = b"".join(value)
        elif field == "svc":
            value = tuple(sorted(value))
        out.append(value)
    return tuple(out)


def plain_text(raw):
    """A token as it was written, with anything a terminal could act on turned into \\DDD. Nothing is cut."""
    if raw.isascii() and raw.isprintable():
        return raw
    return "".join(ch if ch.isascii() and ch.isprintable() else "".join("\\%03d" % b for b in ch.encode("utf-8"))
                   for ch in raw)


def text_rdata(rtype, tokens, origin):
    """(text, comparison key) for types without a wire form here. Host names in them are written in full."""
    names = [0] if rtype in ("ALIAS", "ANAME", "FLATTEN") and len(tokens) == 1 else []
    if rtype == "IPSECKEY" and len(tokens) > 3 and tokens[1].raw == "3":
        names = [3]
    if rtype == "HIP":
        names = list(range(3, len(tokens)))
    text, key = [], []
    for i, token in enumerate(tokens):
        if i in names and not token.quoted:
            labels = parse_name(token.raw, origin)
            text.append(name_text(labels))
            key.append(name_text(lower(labels)))
        else:
            text.append('"%s"' % plain_text(token.raw) if token.quoted else plain_text(token.raw))
            key.append(text[-1])
    return " ".join(text), " ".join(key)


# --- records and zones -------------------------------------------------------------------

class Token:
    __slots__ = ("raw", "quoted", "line", "touching", "cut")

    def __init__(self, raw, quoted, line, touching):
        self.raw, self.quoted, self.line, self.touching = raw, quoted, line, touching
        self.cut = False      # a ';' follows directly, so text may have been lost to a comment


class Record:
    def __init__(self, name, ttl, rtype, wire, line=None, text=None, comment="", tokens=(),
                 text_key=None):
        self.name, self.ttl, self.rtype, self.wire = name, ttl, rtype, wire
        self.line, self.comment, self.tokens = line, comment, tokens
        self.opaque = text
        self.owner = lower(name)
        self.key = ("text", text_key or text) if wire is None else rdata_key(rtype, wire)

    def fields(self):
        return [value for _, value in decode_rdata(self.rtype, self.wire)]

    def value(self):
        return self.opaque if self.wire is None else rdata_text(self.rtype, self.wire)

    def text(self):
        return b"".join(self.fields()[0]).decode("utf-8", "replace")

    def line_text(self):
        ttl = "" if self.ttl is None else "%d " % self.ttl
        return "%s %sIN %s %s" % (name_text(self.name), ttl, self.rtype, self.value())

    @property
    def proxied(self):
        """Cloudflare marks proxied records in the comment of its export."""
        return "cf-proxied:true" in self.comment

    def as_dict(self):
        return {"name": name_text(self.name), "ttl": self.ttl, "type": self.rtype,
                "value": self.value(), "line": self.line}


class Zone:
    def __init__(self, label):
        self.label, self.apex, self.records, self.findings = label, None, [], []
        self.incomplete = []      # reasons why part of the file is not represented
        self.has_soa = False

    def note(self, code, severity, message, fix="", line=None, name=None, rtype=None):
        if isinstance(name, tuple):
            name = name_text(name)
        self.findings.append(Finding(code, severity, message, fix, line, name, rtype))

    def lost(self, code, message, fix="", line=None):
        self.note(code, "error", message, fix, line)
        self.incomplete.append("line %s: %s" % (line, message))

    def rrsets(self):
        sets = {}
        for record in self.records:
            sets.setdefault((record.owner, record.rtype), []).append(record)
        return sets


LEX = re.compile(r'(?P<space>[ \t\r\f\v]+)|(?P<comment>;.*)|(?P<paren>[()])'
                 r'|"(?P<quoted>(?:[^"\\]|\\.)*)"|(?P<plain>(?:[^\s;()"\\]|\\.)+)|(?P<bad>.)', re.S)


SIMPLE = re.compile(r"[ \t!#-'*-:<-\[\]-~]*\Z")      # a line with no quotes, brackets, comments or escapes


def decode_bytes(data, zone):
    if len(data) > MAX_BYTES:
        raise InputError("the file is over %d MB" % (MAX_BYTES // 1048576))
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError:
            raise InputError("the file starts like UTF-16 but does not decode")
    if b"\0" in data:
        raise InputError("this is a binary file, not a zone file")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        zone.note("ENCODING", "warning", "The file is not UTF-8; it was read as Latin-1, so accented "
                  "characters may be wrong.", "Save it as UTF-8 and check any TXT text with accents.")
        return data.decode("latin-1")


def entries(text, zone):
    """Yield (starts with blank, tokens, comment, broken) for each logical line.

    broken is the line number when the line could not be read, otherwise None."""
    tokens, depth, opened, blank, comment, broken = [], 0, None, False, "", None
    for number, line in enumerate(text.replace("\r\n", "\n").replace("\r", "\n").split("\n"), 1):
        if depth == 0:
            tokens, comment, broken, started = [], "", None, number
            blank = line[:1] in (" ", "\t")
        position = 0
        if SIMPLE.match(line):
            tokens += [Token(raw, False, number, False) for raw in line.split()]
            position = len(line)
        while position < len(line):
            match = LEX.match(line, position)
            kind = match.lastgroup
            if kind == "paren":
                if match.group() == "(":
                    depth += 1
                    opened = opened if depth > 1 else number
                elif depth == 0:
                    zone.lost("UNBALANCED_PAREN", "A ')' has no matching '('.", "Remove it.", number)
                    broken = started
                else:
                    depth -= 1
            elif kind in ("quoted", "plain"):
                touching = position > 0 and line[position - 1] not in " \t();"
                tokens.append(Token(match.group(kind), kind == "quoted", number, touching))
            elif kind == "comment":
                comment = match.group()
                if tokens and position and tokens[-1].line == number and line[position - 1] not in " \t()":
                    tokens[-1].cut = not tokens[-1].quoted
            elif kind == "bad":
                broken = started
                if match.group() == '"':
                    zone.lost("UNTERMINATED_QUOTE", "A quoted string is not closed on this line.",
                              "Add the closing quote. Long TXT values are written as several quoted "
                              "strings, not one string over several lines.", number)
                    break
                zone.lost("SYNTAX", "Unexpected character U+%04X." % ord(match.group()),
                          "Remove it. Text copied from a web page often has non-breaking spaces.", number)
            position = match.end()
        if depth == 0 and (tokens or broken):
            yield blank, tokens, comment, broken
    if depth:
        zone.lost("UNBALANCED_PAREN", "The '(' opened on this line is never closed, so nothing after it was read.",
                  "Add the missing ')'.", opened)


def soa_without_dot(raw, rest, origin):
    """The apex, when an SOA line names the full domain but leaves out the final dot."""
    if not is_relative(raw) or "." not in raw or not any(t.raw.upper() == "SOA" for t in rest[:3]):
        return None
    labels = parse_name(raw + ".")
    return labels if origin is None or lower(labels) == lower(origin) else None


def is_meta(number):
    """Types that are only questions, such as AXFR and ANY, or belong to a message (RFC 6895)."""
    return number in (0, 41) or 128 <= number <= 255


def parse_type(raw):
    name = raw.upper()
    match = re.match(r"^TYPE([0-9]{1,5})$", name) if name.startswith("TYPE") else None
    if match and int(match.group(1)) < 65536:
        number = int(match.group(1))
        return NUMBERS.get(number, "TYPE%d" % number)
    return name


def parse_zone(data, label="zone", origin=None):
    """Parse bytes. Never raises for bad lines: they become findings and zone.incomplete.

    A line that cannot be read may have set the owner, the origin or the TTL for the lines after it. Those are then
    unknown until the file states them again; the previous value is never carried over.
    """
    collecting = gc.isenabled()
    gc.disable()                      # many small objects and no cycles, so collection only costs time
    try:
        return read_zone(data, label, origin)
    finally:
        if collecting:
            gc.enable()


def read_zone(data, label, origin):
    zone = Zone(label)
    text = decode_bytes(data, zone)
    given = origin
    default_ttl = last_ttl = soa_minimum = None
    first_origin = owner = None
    origin_lost = owner_lost = None   # line numbers of the line that made them unknown
    default_lost = last_lost = False  # $TTL, and the TTL of the record before
    first_origin_known = True         # False when a line that could have set the first origin was not read
    untimed_for_sure = []

    for blank, tokens, comment, broken in entries(text, zone):
        if broken:
            word = tokens[0].raw.upper() if tokens and not blank else ""
            if word == "$ORIGIN":
                origin, origin_lost, first_origin_known = None, broken, first_origin is not None
            elif word == "$TTL":
                default_ttl, default_lost = None, True
            else:
                owner, owner_lost = None, broken
                last_ttl, last_lost = None, True
            continue
        line, first = tokens[0].line, tokens[0].raw
        ttl_read = False
        try:
            if first.startswith("$") and not blank and not tokens[0].quoted:
                word = first.upper()
                ttl_read = True
                if word == "$ORIGIN":
                    before, origin = origin, None
                    if len(tokens) != 2:
                        origin_lost, first_origin_known = line, first_origin is not None
                        raise ZoneError("$ORIGIN takes exactly one name")
                    if origin_lost and before is None and is_relative(tokens[1].raw):
                        raise ZoneError("the relative $ORIGIN depends on line %s, which was not read" % origin_lost,
                                        "UNCERTAIN")
                    try:
                        origin = parse_name(tokens[1].raw, before)
                    except ZoneError:
                        origin_lost, first_origin_known = line, first_origin is not None
                        raise
                    if first_origin is None and first_origin_known:
                        first_origin = origin
                    origin_lost = None
                elif word == "$TTL":
                    default_ttl = parse_ttl(tokens[1].raw) if len(tokens) == 2 else None
                    default_lost = default_ttl is None
                    if default_lost:
                        raise ZoneError("$TTL takes exactly one time")
                elif word == "$INCLUDE":
                    zone.lost("INCLUDE_SKIPPED", "$INCLUDE %s was not followed, so its records are missing here."
                              % printable(tokens[1].raw if len(tokens) > 1 else ""),
                              "Paste that file's content in place, or lint it separately with --origin.", line)
                    owner, owner_lost = None, line
                    last_ttl, last_lost = None, True
                elif word == "$GENERATE":
                    zone.lost("GENERATE_SKIPPED", "$GENERATE is a BIND extension and was not expanded, so its "
                              "records are missing here.", "Export the zone from the running server, which "
                              "writes the records out.", line)
                    owner, owner_lost = None, line
                    last_ttl, last_lost = None, True
                else:
                    raise ZoneError("unknown or incomplete directive %s" % printable(first))
                continue

            rest = list(tokens)
            if not blank:
                owner, raw = None, rest.pop(0).raw
                bare = soa_without_dot(raw, rest, origin)
                if bare and zone.apex is None:
                    zone.note("SOA_NO_DOT", "info", "The SOA name %s has no trailing dot. It was read as the domain "
                              "itself, as Cloudflare exports mean it; a BIND server would double it."
                              % printable(raw), "Add the dot if a server loads this file directly.", line)
                owner_lost = line     # until the name has been read
                owner = bare or parse_name(raw, origin)
                owner_lost = None
                if raw.startswith("\\052"):
                    zone.note("WILDCARD_OCTAL", "error", "\\052 means the digit 4 in a zone file. Route 53 tools write "
                              "\"*\" that way (octal), so this wildcard would be lost.", "Write * instead of \\052.",
                              line, owner)
            elif owner_lost:
                raise ZoneError("this record belongs to the name above it, but line %s was not read, so the name is "
                                "not certain" % owner_lost, "UNCERTAIN")
            elif owner is None:
                raise ZoneError("the line starts with a space, so it continues the previous owner name, "
                                "but there is none")
            ttl = None
            seen_class = False
            if rest and rest[0].raw[0:1] == "[" and re.match(r"^\[AGE:[0-9]+\]$", rest[0].raw, re.I):
                rest.pop(0)           # time stamp in Windows DNS exports
            while rest and not rest[0].quoted:
                word = rest[0].raw
                seconds = parse_ttl(word) if ttl is None else None
                if seconds is not None:
                    ttl = seconds
                elif not seen_class and word.upper() in ("IN", "CH", "HS", "CS"):
                    seen_class = True
                    if word.upper() != "IN":
                        raise ZoneError("class %s is not supported; only IN is" % word.upper(), "OTHER_CLASS")
                else:
                    break
                rest.pop(0)
            ttl_read = True
            uncertain_ttl = False
            if ttl is not None:
                last_ttl, last_lost = ttl, False
            elif default_ttl is not None:
                ttl = default_ttl
            else:
                uncertain_ttl = default_lost or last_lost
                ttl = None if uncertain_ttl else last_ttl
            if not rest:
                raise ZoneError("the record has no type")
            rtype = parse_type(rest.pop(0).raw)
            if rtype not in TYPES and re.match(r"^TYPE[0-9]+$", rtype) and is_meta(int(rtype[4:])):
                raise ZoneError("%s cannot be stored in a zone" % rtype, "UNKNOWN_TYPE")
            if ttl is not None and ttl > 2147483647:
                zone.note("TTL_RANGE", "error", "TTL %d is over 2147483647; resolvers treat it as 0." % ttl,
                          "Use a sane value such as 3600.", line, owner, rtype)
            record = make_record(zone, owner, ttl, rtype, rest, origin, line, comment)
            if rtype == "SOA" and record.wire is not None:
                zone.has_soa = True
                soa_minimum = record.fields()[6] if soa_minimum is None else soa_minimum
                if zone.apex is None:
                    zone.apex = record.owner
            zone.records.append(record)
            if ttl is None and not uncertain_ttl:
                untimed_for_sure.append(record)
            if len(zone.records) > MAX_RECORDS:
                raise InputError("the file has more than %d records" % MAX_RECORDS)
        except (ZoneError, ValueError, struct.error) as error:
            reason, code = str(error), getattr(error, "code", "BAD_RECORD")
            if not ttl_read:
                last_ttl, last_lost = None, True
            if code == "NO_ORIGIN" and origin_lost:
                code = "UNCERTAIN"
                reason = "the name is relative, and the $ORIGIN on line %s was not read" % origin_lost
            fix = "Pass --origin with the domain name." if code == "NO_ORIGIN" else \
                "Correct the earlier line first." if code == "UNCERTAIN" else \
                "Correct the line. Until then the record is not part of any check here."
            zone.lost(code, reason[:1].upper() + reason[1:] + ".", fix, line)

    if zone.apex is None:
        zone.apex = lower(given) if given else lower(first_origin) if first_origin else None
    elif given is not None and lower(given) != zone.apex:
        zone.note("ORIGIN_DIFFERS", "warning", "--origin is %s but the SOA is at %s, which was used."
                  % (name_text(given), name_text(zone.apex)), "Check that this is the right file.")
    if len(zone.records) > 1:
        first, last = zone.records[0], zone.records[-1]
        if first.rtype == last.rtype == "SOA" and (first.owner, first.key) == (last.owner, last.key):
            zone.records.pop()        # a zone transfer ends with the SOA it began with
    if soa_minimum is not None:
        for record in untimed_for_sure:
            record.ttl = soa_minimum
    untimed = [r for r in zone.records if r.ttl is None]
    if untimed:
        zone.note("NO_TTL", "warning", "%d records have no TTL that can be known from the file." % len(untimed),
                  "Add a $TTL line. The importing provider will pick one otherwise.", untimed[0].line)
    return zone


def make_record(zone, owner, ttl, rtype, tokens, origin, line, comment):
    if rtype in SCHEMA or (tokens and tokens[0].raw == "\\#" and not tokens[0].quoted):
        long_strings = []
        try:
            wire = encode_rdata(rtype, tokens, origin, long_strings)
        except (ValueError, struct.error) as error:
            raise ZoneError("%s record is not valid: %s" % (rtype, error), getattr(error, "code", "BAD_RECORD"))
        for size in long_strings:
            zone.note("STRING_TOO_LONG", "error", "One quoted string is %d bytes; the limit is 255. Some servers "
                      "refuse the whole zone, others split it, others cut it." % size,
                      "Split it into several quoted strings on the same record. "
                      "'parse --canonical' writes it that way.", line, owner, rtype)
        return Record(owner, ttl, rtype, wire, line, comment=comment, tokens=tokens)
    if rtype in TYPES or rtype in PSEUDO_TYPES:
        text, key = text_rdata(rtype, tokens, origin)
        return Record(owner, ttl, rtype, None, line, text, comment, tokens, key)
    raise ZoneError("%s is not a known record type" % printable(rtype), "UNKNOWN_TYPE")


def load(path, origin=None):
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_BYTES + 1)
    except OSError as error:
        raise InputError("cannot read %s: %s" % (path, error.strerror or error))
    zone = parse_zone(data, path, origin)
    if not zone.records and not zone.incomplete:
        raise InputError("%s has no DNS records" % path)
    if zone.apex is None:
        raise InputError("%s does not say which domain it is for; pass --origin with the domain name" % path)
    return zone
