"""One test or more for each fault found in review. Numbers follow the review's list."""
import base64
import json
import os
import shlex
import tempfile
import time
import unittest

from helper import FakeDNS, T, codes, lint, message, parse, run
import zonefile

HEAD = "$ORIGIN example.com.\n$TTL 300\n@ SOA ns1.old.net. h.old.net. 1 7200 3600 1209600 900\n" \
       "@ NS ns1.old.net.\n@ NS ns2.old.net.\n"
SOA = [(300, ("ns1.new.net", "h.new.net", 1, 7200, 3600, 1209600, 900))]
NEW = {("example.com", "SOA"): SOA, ("example.com", "NS"): [(300, "ns1.new.net"), (300, "ns2.new.net")],
       ("www.example.com", "A"): [(300, "192.0.2.1")]}
AAAA9 = "20010db8" + "0" * 23 + "9"


class Base(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name

    def file(self, name, text):
        path = os.path.join(self.folder, name)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        return path

    def json(self, *argv, **kw):
        code, out, err = run(*argv, "--json", **kw)
        return code, json.loads(out) if out else err

    def verify(self, text, zone, *flags, role="--new", handler=None):
        with FakeDNS(zone, handler=handler) as fake:
            return self.json("verify", self.file("v", HEAD + text), role, fake.spec, "--timeout", "2", *flags)


class StoredText(Base):                                                                       # 1
    def test_long_opaque_values_are_kept_whole(self):
        data = "IPSECKEY 10 0 2 . " + base64.b64encode(bytes(range(256)) * 15).decode()
        a, b = self.file("a", HEAD + "x %sAAAA\n" % data), self.file("b", HEAD + "x %sBBBB\n" % data)
        code, got = self.json("diff", a, b)
        self.assertEqual((code, len(got["changed"])), (1, 1))
        code, out, _ = run("parse", a, "--canonical")
        self.assertEqual(code, 0)
        self.assertIn(data.split()[-1] + "AAAA", out)
        self.assertEqual(parse(out).records[-1].key, zonefile.load(a).records[-1].key)

    def test_cert(self):
        data = base64.b64encode(bytes(range(256)) * 15).decode()
        a = self.file("a", HEAD + "x CERT 1 0 0 %sAAAA\n" % data)
        self.assertEqual(self.json("diff", a, self.file("b", HEAD + "x CERT 1 0 0 %sBBBB\n" % data))[0], 1)
        same = self.file("c", HEAD + "x CERT PKIX 0 0 ( %s\n AAAA )\n" % data)
        self.assertEqual(self.json("diff", a, same)[1]["same"], 1)

    def test_relative_names_in_text_types_are_completed(self):
        for line in ("w.example.com. ALIAS lb", "w.example.com. IPSECKEY 10 3 2 gw AQAB"):
            a = self.file("a", HEAD + "$ORIGIN eu.example.com.\n%s\n" % line)
            b = self.file("b", HEAD + "$ORIGIN us.example.com.\n%s\n" % line)
            self.assertEqual(self.json("diff", a, b)[0], 1, line)
        c = self.file("c", HEAD + "w ALIAS LB.eu.example.com.\n")
        a = self.file("a", HEAD + "$ORIGIN eu.example.com.\nw.example.com. ALIAS lb\n")
        self.assertEqual(self.json("diff", a, c)[1]["same"], 1)

    def test_control_characters_are_escaped_not_lost(self):
        zone = parse(HEAD + "x LOC a\x1b[31mb\n")
        self.assertEqual(zone.records[-1].value(), "a\\027[31mb")


class NameServersOnTheNewServer(Base):                                                        # 2
    def test_old_name_servers_are_found(self):
        zone = dict(NEW)
        zone[("example.com", "NS")] = [(300, "NS1.old.net"), (300, "ns1.new.net")]
        code, got = self.verify("www A 192.0.2.1\n", zone)
        self.assertEqual((code, got["old_ns_on_new"][0]["names"]), (1, ["ns1.old.net."]))

    def test_what_is_not_compared_is_stated(self):
        code, got = self.verify("www A 192.0.2.1\n@ DNSKEY 257 3 13 AQAB\n", NEW)
        self.assertEqual(code, 0)
        self.assertEqual({(i["name"], i["type"]) for i in got["not_compared"]},
                         {("example.com.", "SOA"), ("example.com.", "NS"), ("example.com.", "DNSKEY")})
        self.assertNotIn("every record set in the file", got["verdict"])
        with FakeDNS(NEW) as fake:
            out = run("verify", self.file("v", HEAD + "www A 192.0.2.1\n"), "--new", fake.spec)[1]
        self.assertIn("NOT COMPARED", out)
        self.assertIn("ns1.new.net.", out)

    def test_own_export_of_the_new_provider(self):
        zone = dict(NEW)
        zone[("example.com", "NS")] = [(300, "ns1.old.net"), (300, "ns2.old.net")]
        self.assertEqual(self.verify("www A 192.0.2.1\n", zone)[0], 1)
        self.assertEqual(self.verify("www A 192.0.2.1\n", zone, "--ns-ok")[0], 0)

    def test_unanswered_ns_question_is_not_a_pass(self):
        def handler(qname, qtype, query, question, transport):
            if qtype == T["NS"]:
                return message(query[:2], question, rcode=2, aa=False)
        self.assertEqual(self.verify("www A 192.0.2.1\n", NEW, handler=handler)[0], 3)

    def test_old_server_supplies_the_names_when_the_file_has_none(self):
        path = self.file("v", "$ORIGIN example.com.\nwww 300 A 192.0.2.1\n")
        with FakeDNS(NEW) as old, FakeDNS(NEW) as new:
            code, got = self.json("verify", path, "--old", old.spec, "--new", new.spec)
            self.assertEqual((code, len(got["old_ns_on_new"])), (1, 1))
            code, got = self.json("verify", path, "--new", new.spec)
        self.assertEqual((code, got["complete"]), (3, False))


class PlanInputs(Base):
    def world(self, ds, child=None):
        import test_network
        case = test_network.Delegation()
        self.addCleanup(case.doCleanups)
        return case.world(ds=ds, child=child or test_network.ZONE)

    def plan(self, text, *flags, **kw):
        return self.json("plan", self.file("z", text), "--start", "2027-01-11T09:00Z", *flags, **kw)

    def test_live_ds_beats_the_flag(self):                                                    # 3
        code, got = self.plan(HEAD, "--live", "--ds", "no", "--new-ttl", "300", address_map=self.world(True))
        self.assertEqual((code, got["inputs"]["ds"], got["inputs"]["ds_ttl"]), (1, True, 3600))
        self.assertEqual(len(got["conflicts"]), 1)
        self.assertIn("ds-off", [s["id"] for s in got["steps"]])

    def test_live_ds_ttl_is_kept_with_the_flag(self):
        code, got = self.plan(HEAD, "--live", "--ds", "yes", "--new-ttl", "300", address_map=self.world(True))
        self.assertEqual((code, got["inputs"]["ds_ttl"], got["conflicts"]), (0, 3600, []))

    # Second review: the DS has left the parent, but resolvers may still hold it.
    # helper.NOW is 2026-12-24T12:00Z and --start 2027-01-11T09:00Z; www has TTL 300.
    ZONE_TEXT = HEAD + "www A 192.0.2.1\n"

    def live(self, *flags, child=None, ds=False):
        code, got = self.plan(self.ZONE_TEXT, "--live", *flags, address_map=self.world(ds, child))
        return code, got, {s["id"]: s["earliest"] for s in got["steps"]}

    def test_ds_yes_keeps_the_full_wait_after_the_ds_is_gone(self):
        for flags in (("--ds", "yes", "--ds-ttl", "86400"), ("--ds-ttl", "86400")):
            code, got, when = self.live(*flags, "--new-ttl", "300")
            self.assertEqual((code, got["conflicts"], when["switch"]), (0, [], "2027-01-12T09:00:00+00:00"))
        code, got, when = self.live("--ds", "yes", "--new-ttl", "300")
        self.assertEqual((code, when["switch"]), (3, None))          # its TTL cannot be read any more

    def test_a_past_start_does_not_shorten_the_wait(self):
        for ds in (True, False):
            code, got, when = self.live("--start", "2026-12-01T00:00Z", "--ds", "yes", "--ds-ttl", "86400", ds=ds)
            self.assertEqual(when["switch"], "2026-12-25T12:00:00+00:00")

    def test_stated_removal_time(self):
        flags = ("--start", "2026-12-24T09:00Z", "--ds-ttl", "86400", "--new-ttl", "300")
        code, got, when = self.live("--ds-removed", "2026-12-24T03:00Z", *flags)
        self.assertEqual((code, when["switch"]), (0, "2026-12-25T03:00:00+00:00"))
        code, got, when = self.live("--ds-removed", "2026-12-20T03:00Z", *flags)
        self.assertEqual((code, when["switch"]), (0, "2026-12-24T09:00:00+00:00"))
        code, got, when = self.live("--ds-removed", "2026-12-24T03:00Z")
        self.assertEqual((code, when["switch"]), (3, None))
        code, got, when = self.live("--ds-removed", "2026-12-20T03:00Z", *flags, ds=True)
        self.assertEqual((code, len(got["conflicts"]), when["switch"]), (1, 2, "2026-12-25T12:00:00+00:00"))

    def test_no_live_ds_warns_about_a_recent_removal(self):
        code, got, when = self.live()
        self.assertEqual(code, 0)
        self.assertIn("removed recently", " ".join(got["notes"]))

    def test_signed_zone_without_ds_is_not_taken_as_dnssec_off(self):
        import test_network
        signed = {**test_network.ZONE, ("example.com", "DNSKEY"): [(300, b"\1\1\3\x0dkey")]}
        code, got, when = self.live(child=signed)
        self.assertEqual((code, got["inputs"]["ds"], when["switch"]), (3, None, None))
        self.assertIn("still signed", " ".join(got["unknown"]))
        self.assertEqual(self.live("--ds", "no", child=signed)[0], 0)
        code, got = self.plan(self.ZONE_TEXT + "@ DNSKEY 257 3 13 AQAB\n", "--live", address_map=self.world(False))
        self.assertEqual(code, 3)

    def test_suggested_rerun_is_safe_once_the_ds_is_gone(self):
        flags = ("--new-ttl", "300", "--low-ttl", "120")
        _, before, _ = self.live(*flags, ds=True)
        self.assertIn("--ds yes --ds-ttl 3600", before["rerun"])
        argv = shlex.split(before["rerun"].replace("\\", "/"))[2:]
        self.assertEqual(argv[0], "plan")
        code, got = self.json(*argv, address_map=self.world(False))
        self.assertEqual((code, got["inputs"]["low_ttl"]), (0, 120))
        self.assertEqual([s["earliest"] for s in got["steps"]], [s["earliest"] for s in before["steps"]])

    def test_contradicting_flags_are_refused(self):
        path = self.file("z", HEAD)
        for flags in (("--ds", "no", "--ds-ttl", "60"), ("--ds", "no", "--ds-removed", "2027-01-01T00:00Z"),
                      ("--ds-removed", "yesterday")):
            self.assertEqual(run("plan", path, *flags)[0], 2, flags)

    def test_dates_follow_the_order_of_the_steps(self):
        for ds in (("--ds", "yes", "--ds-ttl", "60"), ("--ds", "no")):
            for new_ttl in ("60", "604800"):
                _, got = self.plan(self.ZONE_TEXT, "--parent-ns-ttl", "60", "--child-ns-ttl", "60",
                                   "--new-ttl", new_ttl, *ds)
                dates = [s["earliest"] for s in got["steps"] if s["earliest"]]
                self.assertEqual(dates, sorted(dates), (ds, new_ttl))
        _, got = self.plan(self.ZONE_TEXT, "--parent-ns-ttl", "60", "--child-ns-ttl", "60", "--ds", "yes", "--ds-ttl", "60")
        self.assertIsNone(got["steps"][-1]["earliest"])     # the DS date is unknown, so this one is too

    def test_a_ttl_below_the_live_one_does_not_shorten_the_wait(self):
        code, got = self.plan(HEAD, "--live", "--parent-ns-ttl", "60", address_map=self.world(False))
        self.assertEqual((code, got["inputs"]["parent_ns_ttl"]), (1, 172800))

    KNOWN = ("--parent-ns-ttl", "172800", "--child-ns-ttl", "3600", "--ds", "no")

    def test_unknown_record_ttl_stays_unknown(self):                                          # 4
        code, got = self.plan("$ORIGIN example.com.\nmail A 192.0.2.1\nwww 300 A 192.0.2.2\n", *self.KNOWN)
        self.assertEqual((code, got["complete"], got["inputs"]["max_record_ttl"]), (3, False, None))
        self.assertIsNone([s for s in got["steps"] if s["id"] == "switch"][0]["earliest"])

    def test_canonical_output_keeps_unknown_ttls_unknown(self):
        path = self.file("z", "$ORIGIN example.com.\naa 300 A 192.0.2.2\n$TTL bad\nzz A 192.0.2.1\n")
        out = run("parse", path, "--canonical")[1]
        again = {zonefile.name_text(r.name): r.ttl for r in parse(out).records}
        self.assertEqual(again, {"aa.example.com.": 300, "zz.example.com.": None})

    def test_ds_is_added_only_after_a_wait_for_the_signed_zone(self):                         # 9
        flags = ("--parent-ns-ttl", "172800", "--child-ns-ttl", "3600", "--ds", "yes", "--ds-ttl", "3600")
        text = HEAD + "www A 192.0.2.1\n"
        code, got = self.plan(text, *flags)
        when = {s["id"]: s["earliest"] for s in got["steps"]}
        self.assertLess(list(when).index("sign"), list(when).index("ds-on"))
        self.assertEqual((code, when["ds-on"]), (3, None))
        code, got = self.plan(text, *flags, "--new-ttl", "7200")
        when = {s["id"]: s["earliest"] for s in got["steps"]}
        # By hand: DS 1 h, NS 48 h, records 5 min, then 2 h for the signed zone.
        self.assertEqual((code, when["sign"], when["ds-on"]),
                         (0, "2027-01-13T10:05:00+00:00", "2027-01-13T12:05:00+00:00"))


class ProbeAndProxy(Base):
    def test_wildcards_are_compared_per_type(self):                                           # 5
        zone = {**NEW, ("*.example.com", "A"): [(300, "192.0.2.9")], ("*.example.com", "AAAA"): [(300, AAAA9)]}
        path = self.file("z", HEAD + "www A 192.0.2.1\n* A 192.0.2.9\n* AAAA 2001:db8::9\n")
        with FakeDNS(zone) as fake:
            code, got = self.json("probe", "example.com", "--server", fake.spec, "--zone", path)
            self.assertEqual((code, [i for i in got["found"] if not i["in_file"]]), (0, []))
            path = self.file("z", HEAD + "www A 192.0.2.1\n* A 192.0.2.9\n")
            code, got = self.json("probe", "example.com", "--server", fake.spec, "--zone", path)
            self.assertEqual((code, [(i["name"], i["type"]) for i in got["found"] if not i["in_file"]]),
                             (1, [("*.example.com.", "AAAA")]))
            code, got = self.json("verify", path, "--new", fake.spec)
            self.assertEqual((code, [(w["type"]) for w in got["wildcards"]]), (1, ["AAAA"]))

    PROXIED = "www A 192.0.2.1\ngone A 192.0.2.7 ; cf_tags=cf-proxied:true\n"

    def test_missing_name_is_missing_even_when_proxied(self):                                 # 7
        code, got = self.verify(self.PROXIED, NEW, role="--old")
        self.assertEqual((code, got["counts"]["missing"], got["counts"]["proxied"]), (1, 1, 0))
        code, got = self.verify(self.PROXIED, {**NEW, ("gone.example.com", "MX"): [(300, (5, "a.net"))]}, role="--old")
        self.assertEqual((code, got["counts"]["missing"]), (1, 1))

    def test_proxied_wildcard_on_the_old_server(self):
        cases = [("* A 192.0.2.9", {("*.example.com", "A"): [(300, "203.0.113.5")]}),
                 ("* CNAME app.host.net.", {("*.example.com", "A"): [(300, "203.0.113.5")]})]
        for line, answers in cases:
            zone = {**NEW, **answers, ("*.example.com", "AAAA"): [(300, AAAA9)]}
            text = "www A 192.0.2.1\n%s ; cf_tags=cf-proxied:true\n" % line
            code, got = self.verify(text, zone, role="--old")
            self.assertEqual((code, got["wildcards"]), (0, []), line)
            self.assertEqual(self.verify(text, zone, role="--new")[0], 1, line)
            with FakeDNS(zone) as fake:
                code, got = self.json("probe", "example.com", "--server", fake.spec, "--zone", self.file("p", HEAD + text))
            self.assertEqual((code, [i for i in got["found"] if not i["in_file"]]), (0, []), line)
            code, got = self.verify(text, {**zone, ("*.example.com", "TXT"): [(300, [b"x"])]}, role="--old")
            self.assertEqual([w["type"] for w in got["wildcards"]], ["TXT"])

    def test_proxied_cname_answered_with_addresses(self):
        text = "gone CNAME app.host.net. ; cf_tags=cf-proxied:true\n"
        code, got = self.verify(text, {**NEW, ("gone.example.com", "A"): [(300, "203.0.113.5")]}, role="--old")
        self.assertEqual((code, got["counts"]["proxied"]), (0, 1))
        self.assertEqual(self.verify(text, {**NEW, ("gone.example.com", "MX"): [(300, (5, "a.net"))]},
                                     role="--old")[0], 1)


class Bounded(unittest.TestCase):                                                             # 6
    def timed(self, text, limit=5):
        start = time.time()
        zone = lint(HEAD + text)
        self.assertLess(time.time() - start, limit)
        return {f.code for f in zone.findings}

    def test_spf_records_that_include_each_other(self):
        names = " ".join("include:s%d.example.com" % i for i in range(9))
        found = self.timed("".join('s%d TXT "v=spf1 %s"\n' % (i, names) for i in range(9)))
        self.assertIn("SPF_LOOKUPS", found)
        self.assertIn("SPF_LOOKUPS", codes(HEAD + '@ TXT "v=spf1 include:example.com -all"\n'))

    def test_long_chains(self):
        self.assertIn("SPF_LOOKUPS", self.timed(
            "".join('s%d TXT "v=spf1 include:s%d.example.com"\n' % (i, i + 1) for i in range(1500))))
        self.timed("".join("s%d CNAME s%d\n" % (i, i + 1) for i in range(6000)))
        self.assertIn("CNAME_LOOP", self.timed(
            "".join("s%d CNAME s%d\n" % (i, (i + 1) % 6000) for i in range(6000))))

    def test_only_members_of_a_loop_are_reported(self):
        zone = lint(HEAD + "a CNAME b\nb CNAME c\nc CNAME b\n")
        self.assertEqual([zonefile.printable(f.name) for f in zone.findings if f.code == "CNAME_LOOP"],
                         ["b.example.com.", "c.example.com."])

    def test_shared_include_counts_each_time_it_is_used(self):
        # RFC 7208 counts lookups made, so a record used twice counts twice: 2 + 2 x 4 = 10, then 11.
        four = '_x TXT "v=spf1 a mx a:b.net mx:b.net ?all"\n@ MX 5 m.b.net.\n_x MX 5 m.b.net.\n'
        text = '@ TXT "v=spf1 include:_x.example.com include:_x.example.com %s-all"\n'
        self.assertNotIn("SPF_LOOKUPS", codes(HEAD + four + text % ""))
        self.assertIn("SPF_LOOKUPS", codes(HEAD + four + text % "exists:c.net "))


class NoGuessing(unittest.TestCase):                                                          # 8
    def names(self, text):
        zone = parse(HEAD + text)
        return [zonefile.name_text(r.name) for r in zone.records[3:]], [f.code for f in zone.findings]

    def test_blank_owner_after_a_line_that_was_not_read(self):
        for bad in ('mail TXT "open', "mail TXT x )", "$INCLUDE more.db", "a..b A 192.0.2.4"):
            names, found = self.names("www A 192.0.2.1\n%s\n   A 192.0.2.2\nok A 192.0.2.3\n A 192.0.2.4\n" % bad)
            self.assertEqual(names, ["www.example.com.", "ok.example.com.", "ok.example.com."], bad)
            self.assertIn("UNCERTAIN", found)

    def test_blank_owner_after_bad_data_still_has_a_certain_owner(self):
        names, _ = self.names("mail A 192.0.2.300\n   A 192.0.2.2\n")
        self.assertEqual(names, ["mail.example.com."])

    def test_relative_names_after_a_rejected_origin(self):
        for bad in ("$ORIGIN sub.example.com. junk", '$ORIGIN sub"', "$ORIGIN a..b."):
            names, found = self.names(bad + "\nwww A 192.0.2.1\nx.example.com. MX 5 mx\nf.example.com. A 192.0.2.2\n"
                                      "$ORIGIN new.example.com.\nw A 192.0.2.3\n")
            self.assertEqual(names, ["f.example.com.", "w.new.example.com."], bad)
            self.assertEqual(found.count("UNCERTAIN"), 2, bad)

    def test_ttl_after_a_rejected_ttl_line(self):
        zone = parse(HEAD + "$TTL oops\na A 192.0.2.1\nb 60 A 192.0.2.1\n$TTL 90\nc A 192.0.2.1\n")
        self.assertEqual([r.ttl for r in zone.records[3:]], [None, 60, 90])


class FalseAlarmsAndMisses(Base):
    def test_axfr_style_soa_at_both_ends(self):                                               # 10
        soa = "example.com. 300 SOA ns1.old.net. h.old.net. 1 7200 3600 1209600 900\n"
        text = soa + "example.com. 300 NS ns1.old.net.\n" + soa
        self.assertEqual(codes(text, info=True), [])
        self.assertEqual(codes(text + "a.example.com. 300 A 192.0.2.1\n"), ["SOA_PLACE"])

    def test_adsp_is_not_a_key(self):
        self.assertEqual(codes(HEAD + '_adsp._domainkey TXT "dkim=unknown"\n'), [])

    def test_code_does_not_depend_on_words_in_the_value(self):
        self.assertEqual(codes(HEAD + "www A origin.example.net.\n"), ["BAD_RECORD"])
        self.assertEqual(codes(HEAD + "www A label.class.example.net.\n"), ["BAD_RECORD"])

    def test_caa_parameters_lost_to_a_comment(self):                                          # 11
        for value in ("letsencrypt.org;validationmethods=dns-01", "letsencrypt.org ; accounturi=https://x/1"):
            self.assertEqual(codes(HEAD + "@ CAA 0 issue %s\n" % value), ["CAA_CUT_AT_SEMICOLON"])
        self.assertEqual(codes(HEAD + "@ CAA 0 issue letsencrypt.org ; our CA\n"), [])
        self.assertIn("TXT_CUT_AT_SEMICOLON", codes(HEAD + "_dmarc TXT v=DMARC1 ; p=none\n"))

    def test_name_that_is_not_ascii(self):
        self.assertEqual(codes(HEAD + "b\u00fccher A 192.0.2.1\n"), ["NAME_NOT_ASCII"])
        self.assertEqual(codes(HEAD + "x CNAME b\u00fccher.example.net.\n"), ["NAME_NOT_ASCII"])
        self.assertEqual(codes(HEAD + "xn--bcher-kva A 192.0.2.1\n"), [])

    def test_utf8_service_names_are_allowed(self):
        # RFC 6763 section 4.1.1: instance names are plain UTF-8 text.
        text = ("_ipp._tcp PTR B\u00fcro\\032Drucker._ipp._tcp\nB\u00fcro\\032Drucker._ipp._tcp SRV 0 0 631 p.a.net.\n"
                'B\u00fcro\\032Drucker._ipp._tcp TXT "x=1"\n')
        self.assertEqual(codes(HEAD + text), [])
        self.assertEqual(codes(HEAD + "_ipp._tcp.b\u00fcro SRV 0 0 631 p.a.net.\n"), ["NAME_NOT_ASCII"])

    def test_transfer_and_any_are_refused(self):                                              # 12
        with FakeDNS(NEW) as fake:
            for kind in ("TYPE251", "TYPE252", "type253", "TYPE254", "TYPE255", "AXFR", "ANY", "IXFR", "TYPE249"):
                self.assertEqual(run("query", "example.com", kind, "--server", fake.spec)[0], 2, kind)
            self.assertEqual(fake.log, [])
        self.assertTrue(parse(HEAD + "x TYPE255 \\# 0\n").incomplete)

    def test_parent_and_child_lists_differ(self):                                             # 13
        import test_network
        case = test_network.Delegation()
        self.addCleanup(case.doCleanups)
        child = {**test_network.ZONE, ("example.com", "NS"): [(86400, "ns1.old.net"), (86400, "ns3.old.net")]}
        code, got = self.json("delegation", "example.com", address_map=case.world(child=child))
        self.assertEqual((code, got["ns_mismatch"]), (1, True))
        code, got = self.json("delegation", "example.com", address_map=case.world())
        self.assertEqual((code, got["ns_mismatch"]), (0, False))

    def test_kept_name_servers_have_their_own_exit_code(self):                                # 14
        path = self.file("z", HEAD + "www A 192.0.2.1\n")
        code, got = self.json("diff", path, path)
        self.assertEqual((code, len(got["nameservers_kept"])), (4, 2))
        self.assertEqual(self.json("diff", path, self.file("y", HEAD))[0], 1)


class NotTriedInReview(Base):
    def test_verify_thorough(self):
        zone = {**NEW, ("www.example.com", "TXT"): [(300, [b"extra"])]}
        self.assertEqual(self.verify("www A 192.0.2.1\n", zone)[0], 0)
        code, got = self.verify("www A 192.0.2.1\n", zone, "--thorough")
        self.assertEqual((code, [(e["name"], e["type"]) for e in got["extra"]]), (1, [("www.example.com.", "TXT")]))

    def test_verify_thorough_with_a_wildcard_in_the_file(self):
        zone = {**NEW, ("*.example.com", "A"): [(300, "192.0.2.9")]}
        code, got = self.verify("www A 192.0.2.1\n* A 192.0.2.9\n", zone, "--thorough")
        self.assertEqual((code, got["extra"]), (0, []))

    def test_probe_compare(self):
        old = {**NEW, ("mail.example.com", "A"): [(300, "192.0.2.5")], ("vpn.example.com", "A"): [(300, "192.0.2.6")]}
        new = {**NEW, ("mail.example.com", "A"): [(300, "192.0.2.55")]}
        with FakeDNS(old) as a, FakeDNS(new) as b, FakeDNS(old) as c, FakeDNS(handler=lambda *x: []) as dead:
            code, got = self.json("probe", "example.com", "--server", a.spec, "--compare", b.spec)
            self.assertEqual((code, got["compared"]["counts"]["mismatch"], got["compared"]["counts"]["missing"]), (1, 1, 1))
            self.assertEqual(self.json("probe", "example.com", "--server", a.spec, "--compare", c.spec)[0], 0)
            code, got = self.json("probe", "example.com", "--server", a.spec, "--compare", dead.spec, "--timeout", "0.3")
        self.assertEqual(code, 3)


if __name__ == "__main__":
    unittest.main()
