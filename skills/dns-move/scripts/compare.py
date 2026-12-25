"""Comparing two zone files, and comparing a zone file with what servers answer."""
import secrets
from concurrent.futures import ThreadPoolExecutor

from dnsclient import QueryError
from zonefile import DNSSEC_TYPES, Record, Zone, lower, name_text
from zonelint import Index

# Names that domains often use. Finding none of them proves nothing: a zone cannot be listed from outside.
COMMON_NAMES = """www mail smtp imap pop pop3 webmail email mx mx1 mx2 autodiscover autoconfig lyncdiscover sip
enterpriseregistration enterpriseenrollment msoid ftp sftp ssh vpn remote api app apps admin portal login auth sso
account accounts dashboard dev staging stage test beta demo preview blog shop store pay billing help support docs
status cdn static assets img images media files download git gitlab ci jenkins grafana monitor db ns1 ns2 m mobile
go link links click track email.mg mg em calendar drive intranet internal server host cpanel whm plesk panel office
crm erp wiki forum community news careers jobs events about www2 old new origin direct""".split()
COMMON_TXT = ["_dmarc", "_mta-sts", "_smtp._tls", "default._bimi", "_acme-challenge", "_github-challenge", "_atproto"]
COMMON_SELECTORS = """default google selector1 selector2 k1 k2 k3 s1 s2 mail dkim smtp mandrill mxvault everlytickey1
everlytickey2 fm1 fm2 fm3 protonmail protonmail2 protonmail3 zoho zmail sig1 pm mailjet krs amazonses cm
turbo-smtp hs1 hs2 dk key1 key2""".split()
COMMON_SRV = ["_sip._tls", "_sipfederationtls._tcp", "_autodiscover._tcp", "_imaps._tcp", "_submission._tcp",
              "_caldavs._tcp", "_carddavs._tcp", "_xmpp-client._tcp", "_xmpp-server._tcp", "_minecraft._tcp",
              "_matrix._tcp"]
APEX_TYPES = ["A", "AAAA", "MX", "TXT", "CAA", "HTTPS"]
NAME_TYPES = ["A", "AAAA", "CNAME", "MX", "TXT", "CAA", "HTTPS"]


def area(owner, rtype, apex):
    """What a person would notice breaking."""
    labels = owner[:len(owner) - len(apex)]
    if rtype in ("MX", "SPF") or any(l in (b"_domainkey", b"_dmarc", b"_mta-sts", b"_bimi") for l in labels):
        return "mail"
    if labels and (labels[0] in (b"mail", b"smtp", b"imap", b"pop", b"pop3", b"webmail", b"autodiscover",
                                 b"autoconfig", b"_smtp") or b"_autodiscover" in labels):
        return "mail"
    if rtype in ("A", "AAAA", "CNAME", "HTTPS", "ALIAS", "ANAME"):
        return "web"
    return "certificates" if rtype == "CAA" else "other"


def set_area(records, owner, rtype, apex):
    if rtype == "TXT" and any(r.wire is not None and r.text().lower().startswith("v=spf1") for r in records):
        return "mail"
    return area(owner, rtype, apex)


def provider_owned(owner, rtype, apex):
    """Records that each provider writes for itself."""
    return rtype in DNSSEC_TYPES or owner == apex and rtype in ("SOA", "NS")


def ttl_of(records):
    ttls = [r.ttl for r in records if r.ttl is not None]
    return min(ttls) if ttls else None


def diff(old, new):
    """Compare by RRset. TTL differences are kept apart from differences in content."""
    before, after = old.rrsets(), new.rrsets()
    result = {"only_old": [], "only_new": [], "changed": [], "ttl": [], "provider": [], "same": 0}
    for owner, rtype in sorted(set(before) | set(after)):
        a, b = before.get((owner, rtype), []), after.get((owner, rtype), [])
        left, right = {r.key: r for r in a}, {r.key: r for r in b}
        item = {"name": name_text(owner), "type": rtype, "area": set_area(a or b, owner, rtype, old.apex),
                "old": [r.value() for r in a], "new": [r.value() for r in b],
                "old_ttl": ttl_of(a), "new_ttl": ttl_of(b)}
        item["removed"] = [left[k].value() for k in left if k not in right]
        item["added"] = [right[k].value() for k in right if k not in left]
        differs = left.keys() != right.keys()
        if provider_owned(owner, rtype, old.apex):
            if differs:
                result["provider"].append(item)
        elif not b:
            result["only_old"].append(item)
        elif not a:
            result["only_new"].append(item)
        elif differs:
            result["changed"].append(item)
        else:
            result["same"] += 1
            if item["old_ttl"] != item["new_ttl"]:
                result["ttl"].append(item)
    return result


def apex_name_servers(zone):
    return {name_text(lower(r.fields()[0])) for r in zone.rrsets().get((zone.apex, "NS"), []) if r.wire is not None}


def kept_nameservers(old, new):
    """NS targets of the old zone that the new zone's apex still lists."""
    return sorted(apex_name_servers(old) & apex_name_servers(new))


# --- live comparison ---------------------------------------------------------------------

class Probe:
    """Asks one server about one zone, and stops early when the server does not serve it."""

    def __init__(self, client, server, apex):
        self.client, self.server, self.apex = client, server, apex
        self.failures, self.last = 0, ""
        self.problem = None
        self.nxdomain_honest = False
        self.wildcards = {}

    def start(self):
        try:
            answer = self.client.ask(self.server, self.apex, "SOA")
        except QueryError as error:
            self.problem = "%s" % error
            return
        if answer.rcode:
            self.problem = "answers %s for the domain; it does not serve this zone" % answer.status
        elif not answer.aa:
            self.problem = ("does not answer with authority; it is a resolver, the zone is not active there yet, or "
                            "something in between answers DNS itself")
        elif not answer.records(self.apex, "SOA"):
            self.problem = "has no SOA for the domain"
        if self.problem:
            return
        for rtype in ("A", "AAAA", "MX", "TXT"):
            self.nxdomain_honest |= self.made_up(self.apex, rtype)[0] == "nxdomain"

    def made_up(self, parent, rtype):
        """The answer for a random name below `parent`: only a wildcard can answer it. Asked once per type."""
        if (parent, rtype) not in self.wildcards:
            name = (b"dns-move-" + secrets.token_hex(6).encode(),) + parent
            self.wildcards[(parent, rtype)] = self.fetch(name, rtype)[:2]
        return self.wildcards[(parent, rtype)]

    def wildcard_types(self, parent):
        return sorted({"CNAME" if state == "cname" else rtype for (where, rtype), (state, _) in
                       list(self.wildcards.items()) if where == parent and state in ("found", "cname")})

    def fetch(self, owner, rtype, cut=False):
        """(state, records, detail). States: found, cname, nodata, nxdomain, unknown."""
        if self.problem:
            return "unknown", [], self.problem
        if self.failures >= 5:
            return "unknown", [], "not asked after 5 failures in a row (%s)" % self.last
        try:
            answer = self.client.ask(self.server, owner, rtype)
        except QueryError as error:
            self.failures += 1
            self.last = str(error)
            return "unknown", [], str(error)
        self.failures = 0
        if answer.rcode not in (0, 3):
            return "unknown", [], answer.status
        if cut and not answer.aa:
            for section in (1, 2, 0):
                records = answer.records(owner, rtype, section)
                if records:
                    return "found", records, ""
            referred = any(r.rtype == "NS" for r in answer.sections[1])
            if rtype == "NS" and referred:
                return "nodata", [], ""
            return "unknown", [], "not visible in the referral"
        if not answer.aa:
            return "unknown", [], "the answer is not authoritative"
        records = answer.records(owner, rtype)
        if records:
            return "found", records, ""
        records = answer.records(owner, "CNAME")
        if records:
            return "cname", records, ""
        return ("nxdomain" if answer.rcode == 3 else "nodata"), [], ""


def judge(expected, state, records, detail):
    """Compare the file's records with one server's answer."""
    if state == "unknown":
        return {"status": "unknown", "detail": detail, "got": []}
    got = [r.value() for r in records]
    if state == "cname":
        return {"status": "mismatch", "detail": "answers with a CNAME", "got": got}
    if state in ("nodata", "nxdomain"):
        return {"status": "missing", "detail": "the name does not exist" if state == "nxdomain"
                else "the name exists without this type", "got": []}
    if {r.key for r in expected} != {r.key for r in records}:
        return {"status": "mismatch", "detail": "", "got": got}
    ttl, want = ttl_of(records), ttl_of(expected)
    if want is not None and ttl != want:
        return {"status": "ttl", "detail": "TTL %s, file has %s" % (ttl, want), "got": got}
    return {"status": "match", "detail": "", "got": got}


def flattened(probe, owner, detail):
    """A proxied CNAME is normally answered with addresses. Without any, the name really is missing."""
    states = [probe.fetch(owner, t)[0] for t in ("A", "AAAA")]
    return {"status": "missing", "detail": detail, "got": [], "addresses": "found" in states}


def verify_zone(client, zone, servers, workers=8, thorough=False):
    """Ask every server for every RRset in the file, plus types at known names that the file lacks."""
    sets, index = zone.rrsets(), Index(zone)
    probes = [Probe(client, server, zone.apex) for server in servers]
    result = {"checks": [], "extra": [], "servers": [], "skipped": [], "wildcards": [],
              "not_compared": []}
    jobs = []
    for (owner, rtype), records in sorted(sets.items()):
        if provider_owned(owner, rtype, zone.apex):
            result["not_compared"].append({"name": name_text(owner), "type": rtype})
            continue
        cut = index.cut_above(owner)
        if any(r.wire is None for r in records):
            result["skipped"].append({"name": name_text(owner), "type": rtype, "reason": "type cannot be compared"})
        elif owner[-len(zone.apex):] != zone.apex:
            result["skipped"].append({"name": name_text(owner), "type": rtype, "reason": "outside the zone"})
        elif cut and rtype not in ("NS", "DS", "A", "AAAA"):
            result["skipped"].append({"name": name_text(owner), "type": rtype, "reason": "below a delegation"})
        else:
            jobs.append((owner, rtype, records, bool(cut) and rtype != "DS"))
    known = set(sets)
    extras = [(zone.apex, t) for t in APEX_TYPES]
    if thorough:
        extras += [(o, t) for o in sorted(index.types) if not index.cut_above(o) and o != zone.apex
                   and "CNAME" not in index.types[o] for t in NAME_TYPES]
    extras = [e for e in extras if e not in known]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(Probe.start, probes))
        for probe in probes:
            state, records, detail = probe.fetch(zone.apex, "NS")
            result["servers"].append({
                "server": probe.server.label, "problem": probe.problem, "ns_state": state, "ns_detail": detail,
                "ns": sorted(name_text(lower(r.fields()[0])) for r in records) if state == "found" else []})
            listed = index.types.get((b"*",) + zone.apex, set())
            covered = any(r.proxied for t in listed for r in sets[((b"*",) + zone.apex, t)])
            result["wildcards"] += [{"server": probe.server.label, "type": t, "proxied": covered}
                                    for t in probe.wildcard_types(zone.apex) if t not in listed]
        answers = [pool.submit(probe.fetch, owner, rtype, cut)
                   for owner, rtype, _, cut in jobs for probe in probes]
        extra_answers = [(probe, owner, rtype, pool.submit(probe.fetch, owner, rtype))
                         for owner, rtype in extras for probe in probes]
        position = 0
        for owner, rtype, records, _ in jobs:
            check = {"name": name_text(owner), "type": rtype, "area": set_area(records, owner, rtype, zone.apex),
                     "expected": [r.value() for r in records], "servers": {}}
            if any(r.proxied for r in records):
                check["proxied"] = True
            for probe in probes:
                state, got, detail = answers[position].result()
                item = judge(records, state, got, detail)
                if check.get("proxied") and rtype == "CNAME" and state == "nodata":
                    item = flattened(probe, owner, item["detail"])
                check["servers"][probe.server.label] = item
                position += 1
            result["checks"].append(check)
        for probe, owner, rtype, future in extra_answers:
            state, records, detail = future.result()
            if state in ("found", "cname"):
                result["extra"].append({"name": name_text(owner), "type": rtype, "server": probe.server.label,
                                        "got": [r.value() for r in records]})
            elif state == "unknown" and probe.problem is None:
                result["skipped"].append({"name": name_text(owner), "type": rtype,
                                          "reason": "%s: %s" % (probe.server.label, detail)})
    return result


def guess_list(apex):
    out = [(apex, t) for t in APEX_TYPES]
    for name in COMMON_NAMES:
        labels = tuple(p.encode() for p in name.split("."))
        out += [(labels + apex, t) for t in ("A", "AAAA")]
    out += [(tuple(p.encode() for p in n.split(".")) + apex, "TXT")
            for n in COMMON_TXT + [s + "._domainkey" for s in COMMON_SELECTORS]]
    out += [(tuple(p.encode() for p in n.split(".")) + apex, "SRV") for n in COMMON_SRV]
    return out


def probe_names(client, apex, server, extra_names=(), known=(), workers=8):
    """Try likely names. Returns found records, names with something below them, and unknowns."""
    probe = Probe(client, server, apex)
    probe.start()
    # "records" holds the hits as a zone, for comparing them with another server.
    result = {"server": server.label, "problem": probe.problem, "wildcard": bool(probe.wildcard_types(apex)),
              "records": Zone("found"), "found": [], "below": [], "unknown": 0, "asked": 0}
    result["records"].apex = apex
    if probe.problem:
        return result
    jobs = guess_list(apex) + [(name, t) for name in extra_names for t in NAME_TYPES]
    jobs = list(dict.fromkeys(jobs))
    parents = [(b"_domainkey",) + apex, (b"_tcp",) + apex, (b"_tls",) + apex, (b"_udp",) + apex]
    result["asked"] = len(jobs)
    seen = set()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for (owner, rtype), (state, records, _) in zip(jobs, pool.map(lambda j: probe.fetch(*j), jobs)):
            if state == "unknown":
                result["unknown"] += 1
            if state not in ("found", "cname"):
                continue
            real = "CNAME" if state == "cname" else rtype
            if owner != apex and (owner, real) not in known:
                # Would a made-up name beside it get the same answer? Then report the wildcard, once.
                wild_state, wild = probe.made_up(owner[1:], rtype)
                if wild_state == "unknown":
                    result["unknown"] += 1
                elif wild_state == state and {r.key for r in wild} == {r.key for r in records}:
                    owner = (b"*",) + owner[1:]
                    records = [Record(owner, r.ttl, r.rtype, r.wire) for r in wild]
            if (owner, real) in seen:
                continue
            seen.add((owner, real))
            result["records"].records.extend(records)
            result["found"].append({"name": name_text(owner), "type": real, "ttl": ttl_of(records),
                                    "values": [r.value() for r in records],
                                    "in_file": (owner, real) in known if known else None})
        if probe.nxdomain_honest:
            for owner, (state, _, _) in zip(parents, pool.map(lambda o: probe.fetch(o, "TXT"), parents)):
                if state == "nodata":
                    result["below"].append(name_text(owner))
    return result
