#!/usr/bin/env python3
"""dns-move: check a DNS provider move. Reads and advises only; it cannot change DNS anywhere."""
import argparse
import json
import re
import sys

import compare
import plan as planning
from dnsclient import Client, QueryError, parse_server, walk
from zonefile import InputError, domain, load, lower, name_text, parse_type, printable
from zonelint import lint

SCOPE = ("Covers only the records in the file. A DNS zone cannot be listed from outside, so a record that was missing "
         "from the export is not noticed here.")
GUESSED = ("PARTIAL: these are guesses at likely names, not an inventory. A zone cannot be listed from outside, and "
           "zone transfers (AXFR) are normally refused. Only an export from the old provider is complete.")
PROXY_TYPES = ("A", "AAAA", "HTTPS")
TIPS = """Tips for a DNS move
- Start from an export made in the old provider's panel. Looking names up from outside always misses some.
- Look for features that are not DNS records: ALIAS, proxying, URL or mail forwarding, geo routing. They do not export.
- If DNSSEC is on, remove the DS at the registrar and wait its TTL before changing name servers.
- Keep the old zone running, unchanged, until the plan's last date."""


def emit(args, data, text):
    if args.json:
        print(json.dumps(data, indent=2, ensure_ascii=True))
    else:
        print("\n".join(text))


def finding_lines(findings, limit):
    out = []
    for item in findings[:limit]:
        place = " ".join(filter(None, ["line %s" % item.line if item.line else "", item.name or "", item.rtype or ""]))
        out.append("%-7s %s  %s" % (item.severity.upper(), item.code, place))
        out.append("        " + item.message)
        if item.fix:
            out.append("        Fix: " + item.fix)
    if len(findings) > limit:
        out.append("... %d more; use --max 0 or --json for all" % (len(findings) - limit))
    return out


def origin(args):
    return domain(args.origin) if getattr(args, "origin", None) else None


def incomplete_lines(zone):
    return ["INCOMPLETE: %d lines of %s could not be read, and are not part of the result:"
            % (len(zone.incomplete), zone.label)] + ["  " + x for x in zone.incomplete[:10]] if zone.incomplete else []


def cmd_parse(args):
    zone = load(args.file, origin(args))
    records = zone.records
    if args.type:
        records = [r for r in records if r.rtype == parse_type(args.type)]
    data = {"domain": name_text(zone.apex), "count": len(records), "complete": not zone.incomplete,
            "incomplete": zone.incomplete, "records": [r.as_dict() for r in records]}
    if args.canonical and not args.json:
        for reason in incomplete_lines(zone):
            print(reason, file=sys.stderr)
        records = sorted(records, key=lambda r: (r.rtype != "SOA" or r.owner != zone.apex, r.owner[::-1], r.rtype))
        # Records without a TTL go first: a reader gives them the TTL of the record before, if there is one.
        records.sort(key=lambda r: r.ttl is not None)
        print("$ORIGIN %s" % name_text(zone.apex))
        print("\n".join(r.line_text() for r in records))
    else:
        emit(args, data, ["%s: %d records" % (data["domain"], len(records))]
             + ["%5s  %s" % (r.line, r.line_text()) for r in records] + incomplete_lines(zone))
    return 3 if zone.incomplete else 0


def cmd_lint(args):
    zone = load(args.file, origin(args))
    findings = lint(zone)
    counts = {s: sum(f.severity == s for f in findings) for s in ("error", "warning", "info")}
    data = {"domain": name_text(zone.apex), "records": len(zone.records), "counts": counts,
            "complete": not zone.incomplete, "findings": [f.as_dict() for f in findings]}
    text = finding_lines(findings, args.max or len(findings))
    text.append("%s: %d records, %d errors, %d warnings, %d notes" % (
        data["domain"], len(zone.records), counts["error"], counts["warning"], counts["info"]))
    emit(args, data, text + incomplete_lines(zone)[:1])
    return 1 if counts["error"] or counts["warning"] else 0


def cmd_diff(args):
    given = origin(args)
    old, new = load(args.old, given), load(args.new, given)
    if old.apex != new.apex:
        raise InputError("the files are for different domains: %s and %s" % (name_text(old.apex), name_text(new.apex)))
    data = compare.diff(old, new)
    kept = compare.kept_nameservers(old, new)
    data.update(domain=name_text(old.apex), nameservers_kept=kept,
                complete=not (old.incomplete or new.incomplete), incomplete=old.incomplete + new.incomplete)
    different = bool(data["only_old"] or data["only_new"] or data["changed"] or args.strict_ttl and data["ttl"])
    text = []
    for key, title in (("only_old", "MISSING from the new zone"), ("changed", "CHANGED"),
                       ("only_new", "ONLY in the new zone")):
        if data[key]:
            text.append("%s (%d)" % (title, len(data[key])))
        for item in data[key]:
            text.append("  %s %s  [%s]" % (item["name"], item["type"], item["area"]))
            text += ["    - " + v for v in item["removed"]] + ["    + " + v for v in item["added"]]
    if data["ttl"]:
        text.append("TTL only (%d)" % len(data["ttl"]))
        text += ["  %s %s  %s -> %s" % (i["name"], i["type"], i["old_ttl"], i["new_ttl"]) for i in data["ttl"]]
    if data["provider"]:
        text.append("Provider's own records, expected to differ: "
                    + ", ".join("%s %s" % (i["name"], i["type"]) for i in data["provider"]))
    if kept:
        text.append("WARNING: these old name servers are still listed in the new zone: %s  Remove them there, or "
                    "resolvers keep asking the old provider." % ", ".join(kept))
    text += incomplete_lines(old) + incomplete_lines(new)
    text.append("%s: %d record sets the same, %d missing, %d changed, %d new, %d TTL only" % (
        data["domain"], data["same"], len(data["only_old"]), len(data["changed"]), len(data["only_new"]),
        len(data["ttl"])))
    emit(args, data, text)
    return 1 if different else 3 if not data["complete"] else 4 if kept else 0


def client_for(args):
    if not 0.1 <= args.timeout <= 60:
        raise InputError("--timeout must be between 0.1 and 60 seconds")
    return Client(args.timeout, address_map=getattr(args, "address_map", None))


def cmd_query(args):
    client, labels = client_for(args), domain(args.name)
    rtype = parse_type(args.type)
    rows, failed = [], False
    for name in args.server:
        server = parse_server(name)
        try:
            answer = client.ask(server, labels, rtype, recurse=args.recurse)
            rows.append({"server": name, "status": answer.status, "authoritative": answer.aa,
                         "answers": [r.line_text() for r in answer.sections[0]],
                         "authority": [r.line_text() for r in answer.sections[1]]})
            failed = failed or answer.rcode not in (0, 3)
        except QueryError as error:
            failed = True
            rows.append({"server": name, "status": "UNKNOWN", "error": str(error)})
    text = []
    for row in rows:
        text.append("%s: %s%s" % (row["server"], row["status"], " (%s)" % row["error"] if "error" in row else
                                  "" if row["authoritative"] else " (not authoritative)"))
        text += ["  " + line for line in row.get("answers", [])]
        if not row.get("answers"):
            text += ["  authority: " + line for line in row.get("authority", [])]
    emit(args, {"name": name_text(labels), "type": rtype, "results": rows}, text)
    return 3 if failed else 0


def summarise(result, roles):
    """Count results, treating what the old provider's proxy changes as expected."""
    counts = {"match": 0, "ttl": 0, "mismatch": 0, "missing": 0, "unknown": 0, "proxied": 0}
    proxied_names = set()
    for check in result["checks"]:
        for server, item in check["servers"].items():
            behind_proxy = roles[server] == "old" and check.get("proxied")
            if behind_proxy and (item["status"] == "mismatch" or item.pop("addresses", False)):
                item["status"], item["detail"] = "proxied", "the old provider's proxy answers with its own addresses"
                proxied_names.add(check["name"])
            counts[item["status"]] += 1
    result["wildcards"] = [w for w in result["wildcards"] if not (
        roles[w["server"]] == "old" and w["proxied"] and w["type"] in PROXY_TYPES)]
    result["extra"] = [e for e in result["extra"] if not (
        roles[e["server"]] == "old" and e["name"] in proxied_names and e["type"] in PROXY_TYPES)]
    return counts


def check_name_servers(result, roles, file_ns, ns_ok):
    """Old name servers listed by a new server, and new servers whose list could not be judged."""
    old = set() if ns_ok else set(file_ns)
    if not ns_ok:
        for row in result["servers"]:
            old |= set(row["ns"]) if roles[row["server"]] == "old" else set()
    found, open_questions = [], []
    for row in result["servers"]:
        if roles[row["server"]] != "new" or row["problem"]:
            continue
        kept = sorted(old & set(row["ns"]))
        if kept:
            found.append({"server": row["server"], "names": kept})
        if not row["ns"]:
            open_questions.append("%s gave no NS records for the domain%s" % (
                row["server"], ": " + row["ns_detail"] if row["ns_detail"] else ""))
        elif not old and not ns_ok:
            open_questions.append("the file has no NS records and no --old server answered, so old name servers on %s "
                                  "cannot be recognised" % row["server"])
    return found, open_questions


def report_verify(result, roles, counts):
    text = []
    for row in result["servers"]:
        text.append("%s server %s: %s" % (roles[row["server"]], row["server"],
                                          "UNKNOWN, " + row["problem"] if row["problem"] else "serves the zone"))
        if row["ns"]:
            text.append("  name servers it lists: " + " ".join(row["ns"]))
    for item in result.get("old_ns_on_new", []):
        text.append("OLD NAME SERVERS on %s: %s" % (item["server"], " ".join(item["names"])))
        text.append("    Remove these NS records from the new zone, or resolvers keep asking the old provider. If they "
                    "belong there (the file is the new provider's own export, or the names stay the same), use --ns-ok.")
    broken = {row["server"] for row in result["servers"] if row["problem"]}
    for check in result["checks"]:
        for server, item in check["servers"].items():
            if item["status"] in ("match", "ttl") or server in broken:
                continue
            text.append("%s %s %s  [%s]  on %s%s" % (item["status"].upper(), check["name"], check["type"],
                        check["area"], server, ": " + item["detail"] if item["detail"] else ""))
            if item["status"] in ("mismatch", "missing"):
                text += ["    file:   " + v for v in check["expected"]] + ["    server: " + v for v in item["got"]]
    ttl = [(c["name"], c["type"], s, i["detail"]) for c in result["checks"] for s, i in c["servers"].items()
           if i["status"] == "ttl"]
    if ttl:
        text.append("TTL differs, content is right (%d):" % len(ttl))
        text += ["  %s %s on %s: %s" % row for row in ttl[:20]]
        if len(ttl) > 20:
            text.append("  ... %d more in --json" % (len(ttl) - 20))
    for item in result["extra"]:
        text.append("NOT IN FILE %s %s on %s: %s" % (item["name"], item["type"], item["server"],
                                                    "; ".join(item["got"])))
    for item in result["wildcards"]:
        text.append("NOT IN FILE *.%s on %s: it answers for made-up names, so it has a wildcard record."
                    % (item["type"], item["server"]))
    if result["skipped"]:
        text.append("NOT CHECKED (%d):" % len(result["skipped"]))
        text += ["  %s %s: %s" % (s["name"], s["type"], s["reason"]) for s in result["skipped"][:20]]
    if result["not_compared"]:
        text.append("NOT COMPARED, each provider writes its own: " + ", ".join(
            "%s %s" % (n["name"], n["type"]) for n in result["not_compared"][:20]))
    text += ["NOT CHECKED: " + q for q in result.get("ns_questions", [])]
    text.append("%(match)d match, %(ttl)d TTL only, %(mismatch)d mismatch, %(missing)d missing, %(unknown)d unknown"
                % counts + (", %d changed by the old proxy" % counts["proxied"] if counts["proxied"] else ""))
    return text


def gather(args, *groups):
    """Resolve servers and remember which side each is on."""
    servers, roles = [], {}
    for role, names in groups:
        for name in names or []:
            if name in roles:
                raise InputError("%s is given twice" % name)
            roles[name] = role
            servers.append(parse_server(name))
    return servers, roles


def verdict(problem, unknown, good):
    return "DIFFERENCES FOUND" if problem else "INCOMPLETE: some checks gave no answer" if unknown else good


def cmd_verify(args):
    zone = load(args.file, origin(args))
    servers, roles = gather(args, ("new", args.new), ("old", args.old))
    if not servers:
        raise InputError("give at least one server with --new or --old")
    client = client_for(args)
    result = compare.verify_zone(client, zone, servers, args.workers, args.thorough)
    counts = summarise(result, roles)
    old_ns, questions = check_name_servers(result, roles, compare.apex_name_servers(zone), args.ns_ok)
    result.update(old_ns_on_new=old_ns, ns_questions=questions)
    problem = bool(counts["mismatch"] or counts["missing"] or result["extra"] or result["wildcards"]
                   or old_ns or args.strict_ttl and counts["ttl"])
    unknown = bool(counts["unknown"] or questions or zone.incomplete or result["skipped"]
                   or any(s["problem"] for s in result["servers"]) or not result["checks"])
    text = report_verify(result, roles, counts) + incomplete_lines(zone)
    final = verdict(problem, unknown, "VERIFIED: every record set compared is the same on every server asked")
    data = {"domain": name_text(zone.apex), "verdict": final, "counts": counts, "roles": roles,
            "complete": not unknown, "scope": SCOPE, "incomplete": zone.incomplete}
    data.update(result)
    emit(args, data, text + [final, SCOPE])
    return 1 if problem else 3 if unknown else 0


def cmd_probe(args):
    apex = lower(domain(args.domain))
    client = client_for(args)
    servers, roles = gather(args, ("old", [args.server]), ("new", args.compare))
    known = set()
    if args.zone:
        zone = load(args.zone, apex)
        if zone.apex != apex:
            raise InputError("%s is a zone file for %s" % (args.zone, name_text(zone.apex)))
        known = set(zone.rrsets())
        # The old proxy answers with its own addresses, of these types, for names that it covers.
        known |= {(r.owner, t) for r in zone.records if r.proxied for t in PROXY_TYPES}
    names = []
    for text in args.name or []:
        labels = lower(domain(text))
        names.append(labels if labels[-len(apex):] == apex else labels + apex)
    result = compare.probe_names(client, apex, servers[0], names, known, args.workers)
    found = result.pop("records")
    text = ["%s: %s" % (args.server, "UNKNOWN, " + result["problem"] if result["problem"] else "serves the zone")]
    for item in result["found"]:
        mark = "NOT IN FILE  " if item["in_file"] is False else ""
        text += ["%s%s %s %s %s" % (mark, item["name"], item["ttl"], item["type"], v) for v in item["values"]]
    if result["below"]:
        text.append("More names exist below these; look for them in the old panel: %s" % ", ".join(result["below"]))
    if result["wildcard"]:
        text.append("The server has a wildcard record. Guessed names that only match it are not listed one by one.")
    if result["unknown"]:
        text.append("%d questions gave no answer." % result["unknown"])
    missing = [i for i in result["found"] if i["in_file"] is False]
    problem, unknown = bool(missing), bool(result["problem"] or result["unknown"])
    if args.compare and found.records:
        checked = compare.verify_zone(client, found, servers[1:], args.workers)
        counts = summarise(checked, roles)
        result["compared"] = {"counts": counts, "checks": checked["checks"], "servers": checked["servers"]}
        checked["extra"], checked["wildcards"], checked["not_compared"] = [], [], []
        text += ["", "The same names on the new servers:"] + report_verify(checked, roles, counts)
        problem = problem or bool(counts["mismatch"] or counts["missing"])
        unknown = unknown or bool(counts["unknown"])
    text.append("%d questions asked, %d record sets found%s" % (
        result["asked"], len(result["found"]), ", %d not in the file" % len(missing) if args.zone else ""))
    data = dict(result, domain=name_text(apex), complete=False, scope=GUESSED)
    emit(args, data, text + [GUESSED])
    return 1 if problem else 3 if unknown else 0


def cmd_delegation(args):
    result = walk(client_for(args), domain(args.domain))
    data = result.as_dict()
    text = ["%s: %s" % (data["domain"], result.status)]
    if result.ns:
        text += ["At the parent %s" % data["parent_zone"],
                 "  NS  TTL %s (%s): %s" % (result.ns_ttl, planning.duration(result.ns_ttl), " ".join(result.ns)),
                 "  DS  " + ("unknown" if not result.ds_known else "none, DNSSEC is not active" if not result.ds else
                             "TTL %s (%s), DNSSEC is active: %s" % (
                                 result.ds_ttl, planning.duration(result.ds_ttl), " | ".join(result.ds)))]
    if result.child_ns:
        text += ["On the domain's own servers",
                 "  NS  TTL %s (%s): %s" % (result.child_ttl, planning.duration(result.child_ttl),
                                            " ".join(result.child_ns)),
                 "  \"No such record\" answers are kept for %s" % planning.duration(result.negative_ttl)]
    text += ["Note: " + n for n in result.notes]
    code = 0 if result.status == "delegated" and result.ds_known and result.child_ns else 3
    if result.mismatch:
        code = 1
        text.append("DIFFERENT: the NS list at the parent is not the list on the domain's own servers. During a switch "
                    "this means it is not finished; otherwise correct the side that is wrong.")
    if args.expect_ns:
        want = sorted({name_text(lower(domain(n))) for item in args.expect_ns for n in re.split(r"[,\s]+", item) if n})
        data["expected_ns"], data["ns_as_expected"] = want, want == result.ns if result.ns else None
        if result.ns:
            text.append("Name servers at the parent %s." % ("are as expected" if want == result.ns else
                        "are NOT the expected set: " + " ".join(want)))
            code = 1 if want != result.ns else code
    emit(args, data, text)
    return code


def settle(name, given, live, conflicts):
    """Use the longer of a given and a live TTL, and say so when they disagree."""
    if given is None or live is None or given == live:
        return live if given is None else given
    conflicts.append("%s was given as %s s, but the servers say %s s. The longer one is used." % (name, given, live))
    return max(given, live)


RECENT_DS = ("No DS record is at the parent now. If one was removed recently, resolvers may keep it for its whole old TTL, "
             "often a day, and a switch in that time makes the domain fail for them. In that case add --ds-removed TIME "
             "--ds-ttl SECONDS.")
SIGNED_NO_DS = ("whether a DS record was removed recently: the old zone is still signed (it has a DNSKEY) but the parent has "
                "no DS, which is what it looks like just after a removal. If so, give --ds-removed TIME --ds-ttl SECONDS. "
                "If there never was one, or it left longer ago than its TTL, give --ds no")


def rerun_command(args, data):
    """The command to repeat this plan later. It keeps the DS facts, which --live cannot see once the DS is gone."""
    known, words = data["inputs"], ["plan", args.file, "--live", "--start", data["start"]]
    if args.origin:
        words += ["--origin", args.origin]
    if known["ds"]:
        words += ["--ds", "yes"]
        words += ["--ds-ttl", known["ds_ttl"]] if known["ds_ttl"] is not None else []
        words += ["--ds-removed", known["ds_removed"]] if known["ds_removed"] else []
    elif args.ds == "no":
        words += ["--ds", "no"]
    for flag, value, default in (("--parent-ns-ttl", args.parent_ns_ttl, None), ("--child-ns-ttl", args.child_ns_ttl, None),
                                 ("--new-ttl", args.new_ttl, None), ("--low-ttl", args.low_ttl, 300),
                                 ("--margin-hours", args.margin_hours, 24)):
        if value != default:
            words += [flag, value]
    return "python dns_move.py " + " ".join(
        str(w) if re.match(r"^[A-Za-z0-9_.:/\\+-]+$", str(w)) else '"%s"' % w for w in words)


def cmd_plan(args):
    zone = load(args.file, origin(args))
    parent_ttl, child_ttl, ds_ttl = args.parent_ns_ttl, args.child_ns_ttl, args.ds_ttl
    ds = {"yes": True, "no": False, None: None}[args.ds]
    notes, conflicts, ds_doubt = [], [], None
    if ds is False and (ds_ttl is not None or args.ds_removed):
        raise InputError("--ds no does not go with --ds-ttl or --ds-removed")
    if ds is None and (ds_ttl is not None or args.ds_removed):
        ds = True
    for value in (parent_ttl, child_ttl, ds_ttl, args.new_ttl, args.low_ttl, args.margin_hours):
        if value is not None and not 0 <= value <= 0x7FFFFFFF:
            raise InputError("times and TTLs must be between 0 and 2147483647")
    try:
        start = planning.parse_start(args.start)
        removed = planning.parse_start(args.ds_removed) if args.ds_removed else None
    except ValueError:
        raise InputError("--start and --ds-removed must look like 2027-01-11T09:00+01:00")
    if args.live:
        live = walk(client_for(args), zone.apex)
        notes += live.notes
        parent_ttl = settle("The parent NS TTL", parent_ttl, live.ns_ttl, conflicts)
        child_ttl = settle("The NS TTL on the old servers", child_ttl, live.child_ttl, conflicts)
        if live.ds_known:
            signed = live.signed or any(r.rtype in ("DNSKEY", "RRSIG") and r.owner == zone.apex for r in zone.records)
            if live.ds:
                if ds is False or removed:
                    conflicts.append("%s was given, but the parent zone has a DS record right now. The plan follows the "
                                     "parent zone." % ("--ds no" if ds is False else "--ds-removed"))
                ds, removed = True, None
                ds_ttl = settle("The DS TTL", ds_ttl, live.ds_ttl, conflicts)
            elif ds:
                if not removed:
                    notes.append("The DS record has already left the parent zone. When is not known, so its whole TTL is "
                                 "counted from now or from --start, whichever is later. Give --ds-removed TIME if you know.")
            elif ds is None and signed:
                ds_doubt = SIGNED_NO_DS
            else:
                ds = False
                notes.append(RECENT_DS)
                if live.signed is None:
                    notes.append("Whether the old zone is still signed could not be read.")
        elif ds is not None:
            notes.append("--ds %s could not be confirmed at the parent zone." % args.ds)
    try:
        data = planning.build(zone, start, parent_ttl, child_ttl, ds, ds_ttl, args.low_ttl, args.margin_hours * 3600,
                              args.new_ttl, removed, ds_doubt)
    except OverflowError:
        raise InputError("the TTLs lead to a date that is out of range")
    data["conflicts"], data["rerun"] = conflicts, rerun_command(args, data)
    data["notes"] += notes + incomplete_lines(zone)
    data["complete"] = data["complete"] and not zone.incomplete
    shown = data["inputs"]
    text = ["Move plan for %s, starting %s" % (data["domain"], data["start"]), "",
            "Longest record TTL  %s (%s)" % (planning.duration(shown["max_record_ttl"]),
                                              shown["slowest_record"] or "not all TTLs are known"),
            "NS TTL at parent    %s" % planning.duration(shown["parent_ns_ttl"]),
            "NS TTL, old server  %s" % planning.duration(shown["child_ns_ttl"]),
            "DNSSEC (DS)         %s" % ("unknown" if ds is None else "no DS at the parent" if not ds else "%s, TTL %s" % (
                "removed " + shown["ds_removed"] if removed else "on, or removed just now",
                planning.duration(shown["ds_ttl"])))]
    text[1:1] = ["CONFLICT: " + c for c in conflicts]
    for number, step in enumerate(data["steps"], 1):
        when = step["earliest"] or ("any time before" if step["id"] == "build" else "time unknown")
        text += ["", "%d. %s  [%s%s]" % (number, step["title"], "from " if step["earliest"] else "", when)]
        text += ["   - " + line for line in step["do"]]
        text += ["   Check: " + step["check"], "   Undo:  " + step["rollback"]]
    text += [""] + ["Note: " + n for n in data["notes"]]
    text += ["Run this again shortly before the switch, since live values change:", "  " + data["rerun"]]
    if ds and not removed:
        text += ["  Once delegation shows that the DS is gone, add --ds-removed TIME to it. Until then it counts the full "
                 "DS wait from the time it runs."]
    if data["unknown"]:
        text += ["INCOMPLETE, still needed:"] + ["  " + u for u in data["unknown"]]
    emit(args, data, text)
    return 1 if conflicts else 0 if data["complete"] else 3


def cmd_tips(args):
    print(TIPS)
    return 0


def build_parser():
    parser = argparse.ArgumentParser(prog="dns_move.py", description=__doc__, epilog=(
        "Exit codes: 0 clean, 1 problems or differences, 2 bad usage or unreadable input, "
        "3 incomplete (something is unknown), 4 only for diff: same records, but the "
        "new zone still lists old name servers."))
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name, run, text, zone_file=False, network=False):
        sub = commands.add_parser(name, help=text, description=text)
        sub.set_defaults(run=run)
        sub.add_argument("--json", action="store_true", help="machine-readable output")
        if zone_file:
            sub.add_argument("file", help="zone file")
            sub.add_argument("--origin", help="the domain, if the file does not say")
        if network:
            sub.add_argument("--timeout", type=float, default=3.0, help="seconds per try (default 3, two tries)")
        return sub

    sub = command("parse", cmd_parse, "List the records of a zone file, with full names", True)
    sub.add_argument("--type", help="only this record type")
    sub.add_argument("--canonical", action="store_true", help="write a clean zone file to standard output")
    sub = command("lint", cmd_lint, "Find mistakes in a zone file", True)
    sub.add_argument("--max", type=int, default=100, help="findings to print, 0 for all (default 100)")
    sub = command("diff", cmd_diff, "Compare the old and the new zone file by meaning")
    sub.add_argument("old")
    sub.add_argument("new")
    sub.add_argument("--origin", help="the domain, if the files do not say")
    sub.add_argument("--strict-ttl", action="store_true", help="count TTL differences as differences")
    sub = command("query", cmd_query, "Ask named servers one question", network=True)
    sub.add_argument("name")
    sub.add_argument("type")
    sub.add_argument("--server", action="append", required=True, help="address or name, optionally :port; repeatable")
    sub.add_argument("--recurse", action="store_true", help="ask for recursion, when the server is a resolver")
    sub = command("verify", cmd_verify, "Compare a zone file with what the servers answer", True, True)
    sub.add_argument("--new", action="append", metavar="SERVER", help="new authoritative server; repeatable")
    sub.add_argument("--old", action="append", metavar="SERVER", help="old authoritative server; repeatable")
    sub.add_argument("--strict-ttl", action="store_true", help="count TTL differences as differences")
    sub.add_argument("--ns-ok", action="store_true", help="the file's own name servers belong in the new zone: it is the "
                     "new provider's export, or the names stay the same")
    sub.add_argument("--thorough", action="store_true", help="also ask for other types at every name in the file")
    sub.add_argument("--workers", type=int, choices=range(1, 17), default=8, metavar="1-16")
    sub = command("probe", cmd_probe, "Look for likely names that an export may have missed", network=True)
    sub.add_argument("domain")
    sub.add_argument("--server", required=True, help="old authoritative server")
    sub.add_argument("--zone", help="zone file to compare the hits with")
    sub.add_argument("--name", action="append", help="one more name to try; repeatable")
    sub.add_argument("--compare", action="append", metavar="SERVER", help="also check the hits on this new server")
    sub.add_argument("--workers", type=int, choices=range(1, 17), default=8, metavar="1-16")
    sub = command("delegation", cmd_delegation, "Read NS, DS and their TTLs at the parent zone", network=True)
    sub.add_argument("domain")
    sub.add_argument("--expect-ns", action="append", help="name servers that should be there, comma-separated")
    sub = command("plan", cmd_plan, "Work out the order and earliest times of the move", True, True)
    sub.add_argument("--live", action="store_true", help="read NS and DS TTLs from the parent zone now")
    sub.add_argument("--start", help="ISO date and time, UTC unless an offset is given (default: now)")
    sub.add_argument("--parent-ns-ttl", type=int)
    sub.add_argument("--child-ns-ttl", type=int)
    sub.add_argument("--ds", choices=["yes", "no"], help="yes: a DS exists or was removed recently; no: there is none, and none "
                     "was removed within its TTL")
    sub.add_argument("--ds-ttl", type=int, help="its TTL in seconds; needed when it has already been removed")
    sub.add_argument("--ds-removed", metavar="TIME", help="when the DS left the parent zone, as an ISO date and time")
    sub.add_argument("--new-ttl", type=int, help="longest TTL in the new zone, including NS and SOA minimum; decides "
                     "when the new DS may be added")
    sub.add_argument("--low-ttl", type=int, default=300)
    sub.add_argument("--margin-hours", type=int, default=24)
    command("tips", cmd_tips, "Show the four tips that matter most")
    return parser


def main(argv=None, address_map=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    args = build_parser().parse_args(argv)
    args.address_map = address_map
    try:
        return args.run(args)
    except InputError as error:
        print("error: %s" % error, file=sys.stderr)
        return 2
    except BrokenPipeError:
        sys.stderr.close()
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
