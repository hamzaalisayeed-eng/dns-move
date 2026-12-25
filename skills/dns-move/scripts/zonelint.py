"""Checks on a parsed zone. Each finding has a stable code; see references/findings.md."""
import base64
import re

from zonefile import DNSSEC_TYPES, PSEUDO_TYPES, is_relative, lower, name_text, printable, within

IPV4 = re.compile(rb"^[0-9]{1,3}(\.[0-9]{1,3}){3}$")
SPF_LOOKUPS = ("include", "a", "mx", "ptr", "exists")
TAG_COMMENT = re.compile(r"^;[ \t]*[A-Za-z]+[ \t]*=")
CAA_COMMENT = re.compile(r"^;[ \t]*(validationmethods|accounturi)[ \t]*=", re.I)
SPF_JOIN = re.compile(rb"^[+?~-]?(include:|a[:/ ]|mx[:/ ]|ip4:|ip6:|exists:|ptr|all\b|redirect=|exp=)", re.I)


class Index:
    """Answers "what does this zone hold at a name", as an authoritative server would."""

    def __init__(self, zone):
        self.apex, self.sets = zone.apex, zone.rrsets()
        self.types, self.nodes = {}, set()
        self.spf = {}             # lookups per included record, worked out once
        for owner, rtype in self.sets:
            self.types.setdefault(owner, set()).add(rtype)
            for i in range(len(owner) - len(self.apex) + 1):
                self.nodes.add(owner[i:])
        self.cuts = {o for o, t in self.sets if t == "NS" and o != self.apex and within(o, self.apex)}

    def cut_above(self, name):
        for i in range(len(name) - len(self.apex) - 1, -1, -1):
            if name[i:] in self.cuts:
                return name[i:]
        return None

    def lookup(self, name):
        """'outside', 'delegated', 'unknown', or the set of types at the name (empty = none)."""
        if not within(name, self.apex):
            return "outside"
        if self.cut_above(name):
            return "delegated"
        for i in range(1, len(name) - len(self.apex) + 1):
            if "DNAME" in self.types.get(name[i:], ()):
                return "unknown"
        if name in self.nodes:
            return self.types.get(name, set())
        for i in range(1, len(name) - len(self.apex) + 1):
            if name[i:] in self.nodes:
                return self.types.get((b"*",) + name[i:], set())
        return set()


def lint(zone):
    """Append findings to zone.findings and return them all, in file order."""
    index = Index(zone)
    check_structure(zone, index)
    check_targets(zone, index)
    check_text(zone, index)
    check_caa(zone, index)
    order = {"error": 0, "warning": 1, "info": 2}
    zone.findings.sort(key=lambda f: (order[f.severity], f.line or 0))
    return zone.findings


def check_structure(zone, index):
    apex = zone.apex
    doubled = apex + apex
    glue_names = {lower(r.fields()[0]) for cut in index.cuts for r in index.sets[(cut, "NS")] if r.wire is not None}
    for (owner, rtype), records in index.sets.items():
        first = records[0]
        if any(max(label, default=0) > 127 for label in owner):
            not_ascii(zone, first, first.name)
        if apex and within(owner, doubled):
            zone.note("DOUBLED_ORIGIN", "error", "The name contains the domain twice.",
                      "Add the trailing dot in the file, or use the short name.", first.line, first.name, rtype)
        elif not within(owner, apex):
            zone.note("OUT_OF_ZONE", "error", "The name is outside %s, so a server ignores or refuses it."
                      % name_text(apex), "Move it to its own zone or correct the name.",
                      first.line, first.name, rtype)
        values = {}
        for record in records:
            if record.key in values:
                zone.note("DUPLICATE", "info", "Same record as line %s." % values[record.key],
                          "Remove one; some importers stop on duplicates.", record.line, record.name, rtype)
            values.setdefault(record.key, record.line)
        ttls = sorted({r.ttl for r in records if r.ttl is not None})
        if len(ttls) > 1 and rtype not in DNSSEC_TYPES:
            zone.note("TTL_MISMATCH", "warning", "Records of one name and type have different TTLs (%s). Servers "
                      "must send one TTL, so one of these is dropped." % ", ".join(map(str, ttls)),
                      "Give them the same TTL.", first.line, first.name, rtype)
        if rtype in PSEUDO_TYPES:
            zone.note("PSEUDO_TYPE", "warning", "%s is a provider feature, not a DNS type. It does not import "
                      "elsewhere and cannot be checked over DNS." % rtype,
                      "Recreate it with the new provider's equivalent, or use A/AAAA records.",
                      first.line, first.name, rtype)
        if rtype == "SPF":
            zone.note("SPF_TYPE99", "warning", "The SPF record type was dropped by RFC 7208; receivers read TXT only.",
                      "Make sure the same policy exists as TXT.", first.line, first.name, rtype)
        if rtype == "SOA" and (len(records) > 1 or owner != apex):
            zone.note("SOA_PLACE", "error", "A zone has exactly one SOA, at its apex.",
                      "Keep only the SOA at %s." % name_text(apex), records[-1].line, first.name, rtype)
        if rtype == "CNAME" and len(values) > 1:
            zone.note("CNAME_MULTIPLE", "error", "A name can have only one CNAME.", "Keep the right one.",
                      first.line, first.name, rtype)
        cut = index.cut_above(owner)
        if cut and rtype not in DNSSEC_TYPES:
            glue = rtype in ("A", "AAAA") and owner in glue_names
            if not glue and not (owner == cut and rtype in ("NS", "DS")):
                zone.note("BELOW_DELEGATION", "warning", "%s is delegated to other name servers, so this record is "
                          "never served from here." % name_text(cut),
                          "Remove it here, or check whether the delegation is meant to exist.",
                          first.line, first.name, rtype)
    loops = cname_loops(index)
    for owner, types in index.types.items():
        others = types - {"CNAME", "RRSIG", "NSEC", "KEY", "SIG"}
        if "CNAME" not in types:
            continue
        record = index.sets[(owner, "CNAME")][0]
        if owner == apex:
            zone.note("CNAME_AT_APEX", "error", "A CNAME cannot sit at the domain itself, which always has SOA and "
                      "NS records. Some providers accept it and answer with addresses instead (flattening).",
                      "Use A/AAAA, or the new provider's ALIAS/flattening feature if it has one.",
                      record.line, record.name, "CNAME")
        elif others:
            zone.note("CNAME_CONFLICT", "error", "The name has a CNAME and also %s. Servers refuse this or answer "
                      "unpredictably." % ", ".join(sorted(others)),
                      "Keep the CNAME alone, or replace it with the records it stands for.",
                      record.line, record.name, "CNAME")
        if owner in loops:
            zone.note("CNAME_LOOP", "error", "The CNAME leads back to itself.", "Point it at the real host.",
                      record.line, record.name, "CNAME")
    if not zone.has_soa:
        zone.note("NO_SOA", "info", "The file has no SOA record. Hosted providers create their own; "
                  "a self-run server needs one.")
    auto = [r for r in zone.records if r.ttl == 1]
    if auto:
        zone.note("TTL_AUTO", "info", "%d records have TTL 1. In a Cloudflare export this means \"automatic\"; "
                  "any other importer takes it as one second." % len(auto),
                  "Set a real TTL such as 300 before importing elsewhere.", auto[0].line)
    proxied = [r for r in zone.records if r.proxied]
    if proxied:
        zone.note("PROXIED", "warning", "%d records were behind the Cloudflare proxy. Moving away exposes the origin "
                  "address and removes its TLS certificate, caching, firewall and redirect rules." % len(proxied),
                  "Check that each origin serves the site itself, with a valid certificate, before the change.",
                  proxied[0].line, proxied[0].name, proxied[0].rtype)


def cname_loops(index):
    """The names that lie on a CNAME loop. Each name is followed once."""
    following = {owner: lower(records[0].fields()[0]) for (owner, rtype), records in index.sets.items()
                 if rtype == "CNAME" and records[0].wire is not None}
    loops, done = set(), set()
    for start in following:
        path, current = {}, start
        while current in following and current not in done and current not in path:
            path[current] = len(path)
            current = following[current]
        if current in path:
            loops.update(name for name, position in path.items() if position >= path[current])
        done.update(path)
    return loops


def check_targets(zone, index):
    apex = zone.apex
    for record in zone.records:
        if record.rtype not in ("MX", "NS", "CNAME", "SRV", "PTR", "DNAME") or record.wire is None:
            continue
        target = record.fields()[-1]
        if any(max(label, default=0) > 127 for label in target):
            not_ascii(zone, record, target)
            continue
        if record.rtype in ("PTR", "DNAME"):
            continue
        low, where = lower(target), (record.line, record.name, record.rtype)
        raw = record.tokens[-1].raw if record.tokens and record.tokens[0].raw != "\\#" else "."
        head = target[:len(target) - len(apex)] if apex and within(low, apex) else target
        if IPV4.match(b".".join(head)) and apex[-1:] != (b"arpa",):
            zone.note("TARGET_IS_IP", "error", "%s points at an IP address. It must point at a host name."
                      % record.rtype, "Create an A record for the host and point here at that name.", *where)
            continue
        if not target:
            if record.rtype == "MX" and len(index.sets[(record.owner, "MX")]) > 1:
                zone.note("NULL_MX_MIXED", "error", "\"MX 0 .\" means the domain takes no mail, but other MX records "
                          "exist too.", "Remove one or the other.", *where)
            continue
        if apex and within(low, apex + apex):
            zone.note("DOUBLED_ORIGIN", "error", "The target reads %s, with the domain in it twice." % name_text(target),
                      "Add the trailing dot after the target.", *where)
            continue
        if record.rtype == "NS" and record.owner != apex and within(low, record.owner):
            if not ({"A", "AAAA"} & index.types.get(low, set())):
                zone.note("GLUE_MISSING", "error", "%s is inside the delegated zone but has no address here, so the "
                          "delegation cannot be followed." % name_text(target), "Add its A/AAAA record.", *where)
            continue
        found = index.lookup(low)
        if isinstance(found, str) or zone.incomplete:
            continue
        if "CNAME" in found and record.rtype != "CNAME":
            rule = {"MX": "RFC 2181", "NS": "RFC 2181", "SRV": "RFC 2782"}[record.rtype]
            zone.note(record.rtype + "_TO_CNAME", "warning" if record.rtype == "SRV" else "error",
                      "The target %s is a CNAME, which %s forbids. Some senders or resolvers refuse it."
                      % (name_text(target), rule), "Point at the final host name.", *where)
        elif record.rtype == "CNAME" and not found or record.rtype != "CNAME" and not (
                found & ({"A", "AAAA"} | PSEUDO_TYPES)):
            hint = " \"%s\" has no trailing dot, so the domain was added to it." % printable(raw) \
                if is_relative(raw) and "." in raw else ""
            zone.note("TARGET_MISSING", "warning", "The target %s has no %srecords in this file.%s"
                      % (name_text(target), "" if record.rtype == "CNAME" else "address ", hint),
                      "Add the trailing dot if the target is outside this domain; otherwise add the missing record.",
                      *where)


def not_ascii(zone, record, name):
    if any(label.lower() in (b"_tcp", b"_udp") and max(max(part) for part in name[i + 1:]) < 128
           for i, label in enumerate(name[:-1])):
        return                        # service instance names are UTF-8 text (RFC 6763 section 4.1.1)
    zone.note("NAME_NOT_ASCII", "error", "The name %s has characters outside ASCII. Browsers and mail programs ask for the "
              "xn-- form, so this record is never found." % name_text(name),
              "Write the name in its xn-- (punycode) form.", record.line, record.name, record.rtype)


# --- TXT, SPF, DMARC, DKIM ---------------------------------------------------------------

def check_text(zone, index):
    for (owner, rtype), records in index.sets.items():
        if rtype != "TXT":
            continue
        spf, dmarc = [], []
        for record in records:
            where = (record.line, record.name, "TXT")
            strings = record.fields()[0]
            joined = b"".join(strings)
            text = joined.decode("utf-8", "replace")
            plain = [t for t in record.tokens if not t.quoted]
            if plain and plain[0].raw != "\\#":
                if len(strings) > 1:
                    zone.note("TXT_UNQUOTED", "warning", "The text is not quoted, so each word became a separate "
                              "string and readers join them without spaces.", "Put quotes around the whole value.",
                              *where)
                elif record.tokens[-1].cut or low_tag(strings[0]) and TAG_COMMENT.match(record.comment):
                    zone.note("TXT_CUT_AT_SEMICOLON", "error", "The text is not quoted, so everything from the ';' is "
                              "a comment and was dropped.", "Put quotes around the whole value.", *where)
            if len(text) > 2 and text[0] == text[-1] == '"':
                zone.note("TXT_LITERAL_QUOTES", "warning", "The value itself starts and ends with a quote character. "
                          "Usually an export was escaped twice.", "Remove the inner \\\" quotes.", *where)
            low = text.lower()
            if low.startswith("v=spf1") and (len(text) == 6 or text[6] == " "):
                spf.append(record)
                check_spf(zone, index, record, text)
                for left, right in zip(strings, strings[1:]):
                    if left[-1:] != b" " and SPF_JOIN.match(right) and len(left) < 255:
                        zone.note("SPF_JOIN", "error", "Two strings join without a space: ...%s%s..." % (
                            printable(left[-15:].decode("latin-1")), printable(right[:15].decode("latin-1"))),
                            "End the first string with a space.", *where)
            elif low.lstrip().startswith(("v=spf1", "spf1 ", "v=spf ", "v=spf2")):
                zone.note("SPF_SYNTAX", "error", "This looks like SPF but does not start with \"v=spf1 \", so "
                          "receivers ignore it.", "Correct the start of the record.", *where)
            labels = record.owner or (b"",)
            if low.lstrip().startswith("v=dmarc1") or labels[0] == b"_dmarc":
                reporting = b"_report" in labels
                if labels[0] != b"_dmarc" and not reporting:
                    zone.note("DMARC_PLACE", "warning", "A DMARC policy is only read at _dmarc.<domain>.",
                              "Move it to the name _dmarc.", *where)
                elif not reporting:
                    if check_dmarc(zone, text, where):
                        dmarc.append(record)
            # Names such as _adsp._domainkey hold policies. Selectors do not start with an underscore.
            if b"_domainkey" in labels[1:] and not labels[labels.index(b"_domainkey", 1) - 1].startswith(b"_"):
                check_dkim(zone, text, where)
        if len(spf) > 1:
            zone.note("SPF_MULTIPLE", "error", "There are %d SPF records at this name. Receivers return permerror, as "
                      "if SPF were broken (RFC 7208 section 4.5)." % len(spf), "Merge them into one record.",
                      spf[1].line, spf[1].name, "TXT")
        if len(dmarc) > 1:
            zone.note("DMARC_MULTIPLE", "error", "There are %d DMARC policies at this name, so receivers use none of "
                      "them." % len(dmarc), "Keep one.", dmarc[1].line, dmarc[1].name, "TXT")


def low_tag(data):
    """True for text like v=DMARC1 that is the start of a tag list."""
    return re.match(rb"^[vVkKpP][ \t]*=", data) is not None


def spf_terms(text):
    """(qualifier, name, separator and value) for each term after v=spf1."""
    out = []
    for term in text.split(" ")[1:]:
        if term:
            match = re.match(r"^([+?~-]?)([A-Za-z][A-Za-z0-9_.-]*)([:=/].*)?$", term)
            out.append((term,) + ((match.group(1), match.group(2).lower(), match.group(3) or "") if match
                                  else ("", None, "")))
    return out


def spf_follow(index, text):
    """(own lookups, targets of include and redirect) of one record; both cut off just over the limit."""
    count, targets, terms = 0, [], spf_terms(text)
    has_all = any(name == "all" for _, _, name, _ in terms)
    for _, _, name, value in terms:
        if name in SPF_LOOKUPS and not value.startswith("="):
            count += 1
            if name == "include":
                targets.append(value[1:])
        elif name == "redirect" and value.startswith("=") and not has_all:
            count += 1
            targets.append(value[1:])
        if count > 10:
            break
    return count, targets


def spf_count(index, text):
    """(lookups that are certain from this file, names that would have to be asked).

    Every step into another record has cost a lookup, so stopping above 10 also ends loops.
    """
    count, targets = spf_follow(index, text)
    waiting, unknown = list(targets), []
    while waiting and count <= 10:
        follow = waiting.pop()
        target = tuple(p.encode("utf-8") for p in follow.lower().rstrip(".").split("."))
        if target not in index.spf:
            records = [r for r in index.sets.get((target, "TXT"), []) if r.text().lower().startswith("v=spf1")]
            index.spf[target] = spf_follow(index, records[0].text()) if len(records) == 1 else None
        if index.spf[target] is None:
            if follow and follow not in unknown:
                unknown.append(follow)
            continue
        count += index.spf[target][0]
        waiting += index.spf[target][1]
    return count, unknown


def check_spf(zone, index, record, text):
    where = (record.line, record.name, "TXT")
    terms = spf_terms(text)
    after_all = False
    for term, qualifier, name, value in terms:
        ok = name is not None
        if ok and value.startswith("="):
            ok = not qualifier
        elif ok:
            ok = {"all": value == "", "include": value.startswith(":") and len(value) > 1,
                  "exists": value.startswith(":") and len(value) > 1,
                  "ip4": bool(re.match(r"^:[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$", value)),
                  "ip6": bool(re.match(r"^:[0-9A-Fa-f:.]+(/[0-9]{1,3})?$", value)),
                  "a": not value.startswith("=") and value != ":",
                  "mx": not value.startswith("=") and value != ":",
                  "ptr": value == "" or value.startswith(":")}.get(name, False)
        if not ok:
            zone.note("SPF_SYNTAX", "error", "\"%s\" is not a valid SPF term, so the whole record is a permerror."
                      % printable(term), "Correct or remove it.", *where)
        if name == "all" and value == "":
            if qualifier in ("", "+"):
                zone.note("SPF_PASS_ALL", "warning", "\"%s\" lets any server send as this domain." % term,
                          "End with ~all or -all.", *where)
            after_all = True
        elif after_all and ok and not value.startswith("="):
            zone.note("SPF_AFTER_ALL", "warning", "\"%s\" comes after \"all\" and is never reached."
                      % printable(term), "Move it before \"all\".", *where)
    count, unknown = spf_count(index, text)
    if count > 10:
        zone.note("SPF_LOOKUPS", "error", "SPF needs at least %d DNS lookups; over 10 is a permerror." % count,
                  "Remove unused include: terms or replace them with ip4:/ip6:.", *where)
    elif unknown:
        names = ", ".join(printable(n, 60) for n in unknown[:6])
        zone.note("SPF_LOOKUPS_UNKNOWN", "info", "%d of 10 SPF lookups are visible here. What %s add%s was not looked "
                  "up, so the total is not known." % (count, names, "s" if len(unknown) == 1 else ""),
                  "Check the full count with an online SPF checker.", *where)


def tag_list(text):
    """[(name, value)] in order; name is None for a part without '='."""
    out = []
    for part in text.split(";"):
        if part.strip():
            name, equals, value = part.partition("=")
            out.append((name.strip() if equals else None, value.strip()))
    return out


def check_dmarc(zone, text, where):
    tags = tag_list(text)
    if not tags or tags[0] != ("v", "DMARC1"):
        zone.note("DMARC_SYNTAX", "error", "A DMARC record must start with v=DMARC1 exactly, or it is ignored.",
                  "Correct the start of the record.", *where)
        return False
    values = {(name or "").lower(): value for name, value in tags}
    if any(name is None for name, _ in tags):
        zone.note("DMARC_SYNTAX", "error", "One part of the DMARC record has no \"=\".",
                  "Separate the tags with semicolons.", *where)
    for name in ("p", "sp", "np"):
        if name in values and values[name].lower() not in ("none", "quarantine", "reject"):
            zone.note("DMARC_SYNTAX", "error", "%s=%s is not none, quarantine or reject, so it is not applied."
                      % (name, printable(values[name])), "Use one of the three.", *where)
    if "p" not in values:
        zone.note("DMARC_NO_POLICY", "warning", "There is no p= tag; RFC 9989 reads that as p=none.",
                  "State the policy.", *where)
    for name in ("rua", "ruf"):
        for uri in values.get(name, "").split(",") if name in values else []:
            if not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", uri.strip()):
                zone.note("DMARC_SYNTAX", "error", "%s address \"%s\" has no mailto:, so no reports arrive."
                          % (name, printable(uri.strip())), "Write mailto:address.", *where)
    if "pct" in values:
        zone.note("DMARC_PCT", "info", "The pct tag was removed by RFC 9989 (2026); newer receivers ignore it.",
                  "Leave it alone during the move.", *where)
    return True


def der_item(data, offset):
    """(tag, content start, content end) of one DER item; ValueError if it is cut off."""
    if offset + 2 > len(data):
        raise ValueError("cut off")
    size, start = data[offset + 1], offset + 2
    if size & 0x80:
        width = size & 0x7F
        if not 1 <= width <= 4 or start + width > len(data):
            raise ValueError("bad length")
        size = int.from_bytes(data[start:start + width], "big")
        start += width
    if start + size > len(data):
        raise ValueError("cut off")
    return data[offset], start, start + size


def rsa_bits(data):
    """Key size from SubjectPublicKeyInfo or a bare RSAPublicKey."""
    tag, start, end = der_item(data, 0)
    if tag != 0x30:
        raise ValueError("not a key")
    if end != len(data):
        raise ValueError("extra data")
    tag, first, stop = der_item(data, start)
    if tag == 0x30:
        tag, first, stop = der_item(data, stop)
        if tag != 0x03:
            raise ValueError("not a key")
        tag, inner, _ = der_item(data, first + 1)
        tag, first, stop = der_item(data, inner)
    if tag != 0x02:
        raise ValueError("not a key")
    return int.from_bytes(data[first:stop], "big").bit_length()


def check_dkim(zone, text, where):
    tags = tag_list(text)
    values = {name: value for name, value in tags if name}
    if "v" in values and (values["v"] != "DKIM1" or tags[0][0] != "v"):
        zone.note("DKIM_SYNTAX", "error", "The v= tag must be v=DKIM1 and come first.", "Correct it.", *where)
    if "p" not in values:
        zone.note("DKIM_SYNTAX", "error", "A DKIM key record needs a p= tag.",
                  "Copy the full value from the mail provider.", *where)
        return
    raw = re.sub(r"\s+", "", values["p"])
    if not raw:
        zone.note("DKIM_REVOKED", "info", "p= is empty, which marks this key as revoked.", "", *where)
        return
    kind = values.get("k", "rsa").lower()
    try:
        data = base64.b64decode(raw, validate=True)
        if kind == "ed25519":
            if len(data) != 32:
                raise ValueError("wrong size")
            return
        if kind != "rsa":
            return
        bits = rsa_bits(data)
    except ValueError:
        zone.note("DKIM_KEY_BROKEN", "error", "The p= key does not decode as a complete %s key. It was probably cut "
                  "at 255 characters or damaged when copied." % kind,
                  "Copy the full value from the mail provider again.", *where)
        return
    if bits < 1024:
        zone.note("DKIM_KEY_WEAK", "warning", "The key has %d bits; receivers may ignore keys under 1024." % bits,
                  "Create a 2048-bit key with the mail provider, separately from this move.", *where)


ISSUE = re.compile(r"^[ \t]*([A-Za-z0-9]+(-+[A-Za-z0-9]+)*(\.[A-Za-z0-9]+(-+[A-Za-z0-9]+)*)*)?[ \t]*"
                   r"(;[ \t]*([A-Za-z0-9]+(-+[A-Za-z0-9]+)*[ \t]*=[ \t]*[!-:<-~]*[ \t]*"
                   r"(;[ \t]*[A-Za-z0-9]+(-+[A-Za-z0-9]+)*[ \t]*=[ \t]*[!-:<-~]*[ \t]*)*)?)?$")


def check_caa(zone, index):
    for record in zone.records:
        if record.rtype != "CAA" or record.wire is None:
            continue
        flags, tag, value = record.fields()
        tag, value = tag.decode("latin-1").lower(), value.decode("latin-1")
        where = (record.line, record.name, "CAA")
        if record.tokens and not record.tokens[-1].quoted and (
                CAA_COMMENT.match(record.comment)
                or record.tokens[-1].cut and TAG_COMMENT.match(record.comment)):
            zone.note("CAA_CUT_AT_SEMICOLON", "error", "The value is not quoted, so \"%s\" is a comment and that "
                      "restriction is lost." % printable(record.comment), "Put quotes around the whole value.", *where)
        if tag in ("issue", "issuewild"):
            if len(value) > 1000 or not ISSUE.match(value):
                zone.note("CAA_SYNTAX", "error", "\"%s\" is not a valid issuer, and a malformed value forbids "
                          "all certificates (RFC 8659 section 4.2)." % printable(value),
                          "Write the CA's domain only, such as letsencrypt.org, without a final dot.", *where)
        elif tag == "iodef":
            if not re.match(r"^(mailto:|https?://)", value, re.I):
                zone.note("CAA_SYNTAX", "warning", "iodef needs a mailto: or http(s) address.",
                          "Write mailto:address.", *where)
        elif tag not in ("issuemail", "issuevmc", "contactemail", "contactphone"):
            critical = flags & 128
            zone.note("CAA_TAG", "error" if critical else "warning", "\"%s\" is not a known CAA tag%s."
                      % (printable(tag), ", and the critical flag makes CAs refuse to issue" if critical else ""),
                      "Check the spelling: issue, issuewild, iodef.", *where)
