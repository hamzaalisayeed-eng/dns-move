"""The order and earliest times of a name-server move, worked out from the TTLs in use."""
import datetime

from compare import provider_owned
from zonefile import name_text


def duration(seconds):
    if seconds is None:
        return "unknown"
    parts = []
    for unit, size in (("d", 86400), ("h", 3600), ("min", 60), ("s", 1)):
        if seconds >= size:
            parts.append("%d %s" % (seconds // size, unit))
            seconds %= size
    return " ".join(parts[:2]) or "0 s"


def now():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0, second=0)


def parse_start(text):
    """An ISO date and time; UTC when no offset is given."""
    if text is None:
        return now()
    value = datetime.datetime.fromisoformat(text[:-1] + "+00:00" if text[-1:] in "Zz" else text)
    return value if value.tzinfo else value.replace(tzinfo=datetime.timezone.utc)


def build(zone, start, parent_ttl, child_ttl, ds, ds_ttl, low_ttl=300, margin=86400, new_ttl=None,
          ds_removed=None, ds_doubt=None):
    """ds is True, False or None (unknown). Unknown inputs give unknown times, never guesses.

    True includes a DS that has left the parent but may still be cached. ds_removed is when it left. Without that, the
    wait counts from now or the start, whichever is later, because the DS may have been there until this moment.
    """
    moved = [r for r in zone.records if not provider_owned(r.owner, r.rtype, zone.apex)]
    # TTL 1 in a Cloudflare export means "automatic", which is served as 300 seconds.
    slowest = max((r for r in moved if r.ttl is not None), key=lambda r: 300 if r.ttl == 1 else r.ttl, default=None)
    if any(r.ttl is None for r in moved):
        slowest = None                # one unknown TTL could be the longest
    record_ttl = 0 if not moved else None if slowest is None else 300 if slowest.ttl == 1 else slowest.ttl
    file_child = [r.ttl for r in zone.rrsets().get((zone.apex, "NS"), [])]
    if child_ttl is None and file_child and None not in file_child:
        child_ttl = max(file_child)
    unknown = []
    if parent_ttl is None:
        unknown.append("TTL of the NS records at the parent (use --live, or --parent-ns-ttl)")
    if child_ttl is None:
        unknown.append("TTL of the NS records on the old servers (use --live, or --child-ns-ttl)")
    if record_ttl is None:
        unknown.append("the longest record TTL (some records in the file have no known TTL; add a $TTL line)")
    if ds is None:
        unknown.append(ds_doubt or "whether a DS record exists at the parent (use --live, or --ds yes|no)")
    if ds and ds_ttl is None:
        unknown.append("TTL of the DS record (--ds-ttl; --live reads it while the DS is still at the parent)")
    if ds and new_ttl is None:
        unknown.append("longest TTL in the new zone, with its NS records and SOA minimum (--new-ttl); it decides when "
                       "the new DS may be added")

    def later(base, *waits):
        if base is None or any(w is None for w in waits):
            return None
        return base + datetime.timedelta(seconds=max(waits))

    lowering = record_ttl is None or record_ttl > low_ttl
    lowered = low_ttl if lowering else record_ttl
    switch = later(start, record_ttl if lowering else 0)
    if ds is not False:
        forgotten = later(ds_removed or max(start, now()), ds_ttl if ds else None)
        switch = max(switch, forgotten) if switch and forgotten else None
    settled = later(switch, parent_ttl, child_ttl)
    flushed = later(settled, lowered)
    chained = later(flushed, new_ttl)
    retire = later(flushed, margin)
    if ds or chained:                 # the last step also waits for the one before it
        retire = max(retire, chained) if retire and chained else None
    steps = []

    def add(key, title, when, do, check, rollback):
        steps.append({"id": key, "title": title, "earliest": when.isoformat() if when else None,
                      "do": do, "check": check, "rollback": rollback})

    add("build", "Build the new zone, change nothing live", None,
        ["Create every record at the new provider, without touching the registrar.",
         "Stop other edits to the old zone, or make each one in both places from here on."],
        "lint the new export, diff it with the old one, then verify against the new servers. Go on only when "
        "all three are clean or every difference is explained.",
        "Nothing is live yet.")
    if lowering:
        add("lower", "Lower record TTLs at the old provider", start,
            ["Set records to %d s at the old provider, and the same in the new zone." % low_ttl,
             "If the old provider allows it, lower the TTL of its own NS records too.",
             "This does not speed up the name-server change. It makes later corrections and a rollback of single "
             "records quick."],
            "query the old servers until they show the new TTL. The wait starts then (%s)." % duration(record_ttl),
            "Set the TTLs back.")
    if ds and ds_removed:
        add("ds-off", "The old DS record has left the parent; wait until it is forgotten", ds_removed,
            ["Keep the old zone signed until the wait is over. Resolvers that still hold the old DS reject unsigned "
             "answers, and answers from the new servers."],
            "The wait (%s) counts from the time given as --ds-removed." % duration(ds_ttl),
            "Put the same DS record back while the old zone is still signed with the same key.")
    elif ds is not False:
        add("ds-off", "Remove the DS record at the registrar" if ds else "Find out whether DNSSEC is on", start,
            ["Remove the DS record (or \"turn off DNSSEC\") at the registrar only.",
             "Keep the old zone signed until the wait is over. Turning off signing first makes the domain fail for "
             "every validating resolver."] if ds else
            ["Run delegation, or look at the registrar. If a DS record exists it must be gone, and its TTL passed, "
             "before the name servers change."],
            "delegation shows no DS. The wait (%s) starts when the parent stops publishing it, not when you press "
            "the button." % duration(ds_ttl if ds else None),
            "Put the same DS record back while the old zone is still signed with the same key.")
    add("switch", "Change the name servers at the registrar", switch,
        ["Verify against the new servers once more, right before.",
         "Replace all the old name servers with the new ones in one change; do not mix the two sets.",
         "Do not transfer the domain to another registrar at the same time."],
        "delegation --expect-ns shows the new servers at the parent. Then test the site, and mail in both directions.",
        "Set the old name servers again. Resolvers that already moved come back within the parent NS TTL (%s) or the "
        "NS TTL at the new provider, whichever is longer, so for one wrong record it is quicker to correct it at the "
        "new provider." % duration(parent_ttl))
    add("settled", "Resolvers have stopped asking the old servers", settled,
        ["Until now both sets of servers get questions. Keep the old zone running and the same as the new one.",
         "The wait is the longer of the NS TTL at the parent (%s) and on the old servers (%s)."
         % (duration(parent_ttl), duration(child_ttl))],
        "The query count at the old provider, if it shows one, is close to zero.",
        "Changing back is still possible while the old zone exists.")
    wanted = "" if ds else ", if wanted"
    add("sign", "Turn on signing at the new provider" + wanted, flushed,
        ["Turn on DNSSEC signing at the new provider only. Do not touch the registrar yet."],
        "query DOMAIN DNSKEY shows keys on every new server. The wait of the next step starts then.",
        "Turn signing off again. Without a DS at the parent nobody depends on it.")
    add("ds-on", "Add the new DS record at the registrar" + wanted, chained,
        ["Wait until answers cached before signing are gone: the longest TTL in the new zone, counting its NS records "
         "and the SOA minimum for \"no such record\" (%s)." % (duration(new_ttl) if new_ttl is not None else
                                                              "not given; pass it as --new-ttl"),
         "Then add the DS record that the new provider shows. Earlier, a resolver could have the DS but only unsigned "
         "answers or no key, and the domain would fail for it."],
        "delegation shows the new DS, and a validating resolver still answers.",
        "Remove the new DS and wait its TTL before moving name servers again.")
    add("retire", "Raise TTLs and close the old zone", retire,
        ["Set the TTLs back to their old values at the new provider.",
         "Export the old zone one last time and keep the file, then delete the zone or account.",
         "The time includes a margin of %s for resolvers that keep answers too long." % duration(margin)],
        "verify against the new servers one last time.",
        "None after the old zone is deleted, except rebuilding it from the export.")
    notes = ["Times are the earliest ones, and count from when each change is visible at the servers. Registrars and "
             "registries can take minutes to hours to publish a change, so check instead of assuming."]
    apex_hosts = [r for r in zone.rrsets().get((zone.apex, "NS"), []) if r.wire is not None
                  and r.fields()[0][-len(zone.apex):] == zone.apex]
    if apex_hosts:
        notes.append("The old name servers are inside this domain (%s). The registrar holds their addresses as host "
                     "(glue) records; these need removing or changing too." % apex_hosts[0].value())
    if any(r.rtype in ("DNSKEY", "RRSIG") for r in zone.records) and ds is False:
        notes.append("The zone file has signatures although no DS was found, so the zone is signed but not chained.")
    return {"domain": name_text(zone.apex), "start": start.isoformat(), "complete": not unknown,
            "unknown": unknown, "steps": steps, "notes": notes,
            "inputs": {"max_record_ttl": record_ttl,
                       "slowest_record": "%s %s" % (name_text(slowest.name), slowest.rtype) if slowest else None,
                       "parent_ns_ttl": parent_ttl, "child_ns_ttl": child_ttl, "ds": ds, "ds_ttl": ds_ttl,
                       "low_ttl": low_ttl, "new_ttl": new_ttl,
                       "ds_removed": ds_removed.isoformat() if ds_removed else None, "margin": margin}}
