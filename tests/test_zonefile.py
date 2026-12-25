import base64
import json
import os
import tempfile
import unittest

import helper
from helper import codes, lint, parse, run
import zonefile

# RFC 1035 section 5.3, with the $INCLUDE line removed and the file it names pasted in (as MX hosts only).
RFC1035 = """@   IN  SOA     VENERA      Action\\.domains (
                                 20     ; SERIAL
                                 7200   ; REFRESH
                                 600    ; RETRY
                                 3600000; EXPIRE
                                 60)    ; MINIMUM

        NS      A.ISI.EDU.
        NS      VENERA
        NS      VAXA
        MX      10      VENERA
        MX      20      VAXA

A       A       26.3.0.103

VENERA  A       10.1.0.52
        A       128.9.0.32

VAXA    A       10.2.0.27
        A       128.9.0.33
"""

GOOD = """$ORIGIN example.com.
$TTL 1h
@ IN SOA ns1.provider.net. hostmaster.example.com. ( 2026122401 2h 1h 2w 1h )
  IN NS ns1.provider.net.
  IN NS ns2.provider.net.
@ 300 IN A 192.0.2.10
@ IN AAAA 2001:db8::10
@ MX 10 mail
@ MX 20 mx.other.example.net.
@ TXT "v=spf1 mx ip4:192.0.2.0/24 -all"
@ TXT "site-verification=abc123"
@ CAA 0 issue "letsencrypt.org; validationmethods=dns-01"
@ CAA 0 issuewild ";"
@ CAA 0 iodef "mailto:security@example.com"
www CNAME @
mail A 192.0.2.20
_dmarc TXT "v=DMARC1; p=reject; rua=mailto:dmarc@example.com"
ed._domainkey TXT "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
_sip._tcp SRV 10 60 5060 sip.example.net.
dept NS ns.dept
ns.dept A 192.0.2.53
"""


def wire(text, rtype):
    zone = parse("@ 60 IN %s %s\n" % (rtype, text), "example.com")
    assert not zone.incomplete, zone.incomplete
    return zone.records[0].wire


class Vectors(unittest.TestCase):
    """Values printed in the RFCs, not produced by this code."""

    def test_rfc1035_example(self):
        zone = parse(RFC1035, "isi.edu")
        self.assertEqual(zone.incomplete, [])
        self.assertEqual(len(zone.records), 11)
        soa = zone.records[0].fields()
        self.assertEqual(soa[1], (b"Action.domains", b"isi", b"edu"))
        self.assertEqual(soa[2:], [20, 7200, 600, 3600000, 60])
        self.assertEqual({r.ttl for r in zone.records}, {60})
        mx = [r.value().lower() for r in zone.records if r.rtype == "MX"]
        self.assertEqual(mx, ["10 venera.isi.edu.", "20 vaxa.isi.edu."])
        self.assertEqual(codes(RFC1035, "isi.edu"), [])

    def test_rfc9460_vectors(self):
        cases = [
            ("1 .", "000100"),
            ("16 foo.example.com. port=53", "001003666f6f076578616d706c6503636f6d00000300020035"),
            ("1 foo.example.com. key667=hello", "000103666f6f076578616d706c6503636f6d00029b000568656c6c6f"),
            ('1 foo.example.com. key667="hello\\210qoo"',
             "000103666f6f076578616d706c6503636f6d00029b000968656c6c6fd2716f6f"),
            ('1 foo.example.com. ipv6hint="2001:db8::1,2001:db8::53:1"',
             "000103666f6f076578616d706c6503636f6d0000060020"
             "20010db800000000000000000000000120010db8000000000000000000530001"),
            ("16 foo.example.org. alpn=h2,h3-19 mandatory=ipv4hint,alpn ipv4hint=192.0.2.1",
             "001003666f6f076578616d706c65036f7267000000000400010004000100090268320568332d3139"
             "00040004c0000201"),
            ('16 foo.example.org. alpn="f\\\\\\\\oo\\\\,bar,h2"',
             "001003666f6f076578616d706c65036f7267000001000c08665c6f6f2c626172026832"),
            ("16 foo.example.org. alpn=f\\\\\\092oo\\092,bar,h2",
             "001003666f6f076578616d706c65036f7267000001000c08665c6f6f2c626172026832"),
        ]
        for text, expected in cases:
            self.assertEqual(wire(text, "SVCB").hex(), expected, text)

    def test_svcb_failures(self):
        for bad in ("1 a. key123=a key123=b", "1 a. mandatory=port", "1 a. ipv4hint=", "1 a. nonsense=1",
                    "1 a. no-default-alpn=x", "1 a. alpn=h2,,h3"):
            self.assertTrue(parse("@ 60 SVCB %s\n" % bad, "example.com").incomplete, bad)

    def test_rfc3597_generic(self):
        self.assertEqual(wire("\\# 4 0A000001", "A"), bytes([10, 0, 0, 1]))
        self.assertEqual(wire("\\# 4 0A 00 00 01", "TYPE1"), bytes([10, 0, 0, 1]))
        self.assertEqual(wire("\\# 3 abcdef", "TYPE731").hex(), "abcdef")
        self.assertTrue(parse("@ 60 A \\# 3 0A0000\n", "example.com").incomplete)
        self.assertTrue(parse("@ 60 A \\# 5 0A000001\n", "example.com").incomplete)

    def test_ds_from_rfc4034(self):
        got = wire("60485 5 1 ( 2BB183AF5F22588179A53B0A 98631FAD1A292118 )", "DS")
        self.assertEqual(got.hex(), "ec4505012bb183af5f22588179a53b0a98631fad1a292118")
        self.assertEqual(wire("60485 RSASHA1 1 2BB183AF5F22588179A53B0A98631FAD1A292118", "DS"), got)


class Parsing(unittest.TestCase):
    def one(self, line, **kw):
        zone = parse(line + "\n", "example.com")
        self.assertEqual(zone.incomplete, [])
        return zone.records[0]

    def test_field_orders_and_units(self):
        for line in ("www 3600 IN A 192.0.2.1", "www IN 3600 A 192.0.2.1", "www 1h A 192.0.2.1",
                     "www.example.com. 60m in a 192.0.2.1", "www 3600 A ( 192.0.2.1 )"):
            record = self.one(line)
            self.assertEqual((record.ttl, record.value(), record.owner[0]), (3600, "192.0.2.1", b"www"))

    def test_owner_that_looks_like_a_type_or_number(self):
        self.assertEqual(self.one("a A 192.0.2.1").owner[0], b"a")
        self.assertEqual(self.one("10 PTR host.example.com.").owner[0], b"10")

    def test_origin_changes_and_blank_owner(self):
        zone = parse("$ORIGIN example.com.\n$TTL 60\n@ A 192.0.2.1\n$ORIGIN sub\nx A 192.0.2.2\n  A 192.0.2.3\n")
        self.assertEqual([zonefile.name_text(r.name) for r in zone.records],
                         ["example.com.", "x.sub.example.com.", "x.sub.example.com."])
        self.assertEqual(zonefile.name_text(zone.apex), "example.com.")

    def test_ttl_defaults(self):
        zone = parse("$ORIGIN example.com.\na 100 A 192.0.2.1\nb A 192.0.2.2\n$TTL 5\nc A 192.0.2.3\n")
        self.assertEqual([r.ttl for r in zone.records], [100, 100, 5])
        zone = lint("$ORIGIN example.com.\na A 192.0.2.1\n")
        self.assertIsNone(zone.records[0].ttl)
        self.assertIn("NO_TTL", [f.code for f in zone.findings])

    def test_txt_forms(self):
        self.assertEqual(self.one('@ TXT "a;b" "c\\"d" e\\059f').fields()[0], [b"a;b", b'c"d', b"e;f"])
        self.assertEqual(self.one('@ TXT "one""two"').fields()[0], [b"one", b"two"])
        self.assertEqual(self.one('@ TXT ""').fields()[0], [b""])
        self.assertEqual(self.one('@ TXT ( "a" ; note\n "b" )').fields()[0], [b"a", b"b"])
        self.assertEqual(self.one('@ TXT "caf\u00e9"').fields()[0], ["caf\u00e9".encode()])

    def test_escaped_names(self):
        self.assertEqual(self.one("a\\.b A 192.0.2.1").owner[0], b"a.b")
        self.assertEqual(self.one("a\\032b A 192.0.2.1").value(), "192.0.2.1")
        self.assertEqual(zonefile.name_text(self.one("a\\032b A 192.0.2.1").name), "a\\032b.example.com.")

    def test_errors_keep_going_and_mark_incomplete(self):
        cases = {
            "@ A 192.0.2.300": "BAD_RECORD", "@ A": "BAD_RECORD", "@ A 192.0.2.1 extra": "BAD_RECORD",
            "@ MX mail": "BAD_RECORD", "@ FOO bar": "UNKNOWN_TYPE", '@ TXT "open': "UNTERMINATED_QUOTE",
            "@ A 192.0.2.1 )": "UNBALANCED_PAREN", "a..b A 192.0.2.1": "BAD_NAME",
            "x" * 64 + " A 192.0.2.1": "BAD_NAME", "$INCLUDE other.db": "INCLUDE_SKIPPED",
            "$GENERATE 1-9 h$ A 192.0.2.$": "GENERATE_SKIPPED", "@ CH A 192.0.2.1": "OTHER_CLASS",
            "@\u00a0A 192.0.2.1": "SYNTAX", "@ AAAA fe80::1%eth0": "BAD_RECORD", "$NOPE": "BAD_RECORD",
        }
        for line, code in cases.items():
            zone = parse("$TTL 60\n%s\nok A 192.0.2.9\n" % line, "example.com")
            self.assertIn(code, [f.code for f in zone.findings], line)
            self.assertTrue(zone.incomplete, line)
            self.assertEqual(zone.records[-1].owner[0], b"ok", line)

    def test_unclosed_paren_is_reported_at_its_start(self):
        zone = parse("$TTL 60\n@ TXT ( \"a\"\nb A 192.0.2.1\n", "example.com")
        self.assertEqual([(f.code, f.line) for f in zone.findings], [("UNBALANCED_PAREN", 2)])

    def test_missing_origin(self):
        self.assertIn("NO_ORIGIN", [f.code for f in parse("www 60 A 192.0.2.1\n").findings])

    def test_cloudflare_export_with_undotted_soa(self):
        text = ("example.com\t3600\tIN\tSOA\ta.ns.cloudflare.com. dns.cloudflare.com. 1 2 3 4 5\n"
                "www.example.com.\t1\tIN\tA\t192.0.2.1 ; note cf_tags=cf-proxied:true\n")
        for origin in (None, "example.com"):
            zone = lint(text, origin)
            self.assertEqual(zonefile.name_text(zone.apex), "example.com.")
            self.assertEqual([f.code for f in zone.findings], ["PROXIED", "SOA_NO_DOT", "TTL_AUTO"])

    def test_provider_quirks(self):
        self.assertEqual(self.one("prn [AGE:3721024] 1200 A 192.0.2.7").ttl, 1200)
        self.assertEqual(codes("$TTL 60\n\\052.dev A 192.0.2.7\n", "example.com"), ["WILDCARD_OCTAL"])

    def test_line_endings_bom_and_utf16(self):
        for data in (GOOD.replace("\n", "\r\n").encode("utf-8-sig"), GOOD.encode("utf-16")):
            self.assertEqual(len(zonefile.parse_zone(data).records), len(parse(GOOD).records))

    def test_rejected_input(self):
        for data in (b"PK\x03\x04\0\0", b"x" * (zonefile.MAX_BYTES + 1)):
            with self.assertRaises(zonefile.InputError):
                zonefile.parse_zone(data)

    def test_canonical_output_round_trips(self):
        extra = ('@ TXT "' + "x" * 600 + '"\nq\\"uo TXT "tab\\009 back\\\\slash"\n@ HTTPS 1 . alpn="h2,h3" ipv4hint=192.0.2.1\n'
                 '@ NAPTR 100 10 "S" "SIP+D2U" "" _sip._udp\n_25._tcp.mail TLSA 3 1 1 ' + "ab" * 32 + "\n"
                 "x SSHFP 1 1 " + "cd" * 20 + "\nx URI 10 1 \"https://example.com/\"\n@ HINFO a \"b c\"\n")
        zone = parse(GOOD + extra)
        self.assertEqual(zone.incomplete, [])
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "z")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(GOOD + extra)
            code, out, _ = run("parse", path, "--canonical")
        self.assertEqual(code, 0)
        again = parse(out)
        self.assertEqual(again.incomplete, [])
        self.assertEqual(sorted((r.owner, r.rtype, r.ttl, r.wire) for r in zone.records),
                         sorted((r.owner, r.rtype, r.ttl, r.wire) for r in again.records))
        self.assertNotIn("STRING_TOO_LONG", [f.code for f in again.findings])


class Lint(unittest.TestCase):
    def test_clean_zone_has_no_findings_at_all(self):
        self.assertEqual([f.as_dict() for f in lint(GOOD).findings], [])

    def zone(self, *lines):
        return "$ORIGIN example.com.\n$TTL 3600\n@ SOA ns1.p.net. h 1 7200 3600 1209600 3600\n@ NS ns1.p.net.\n" \
            + "\n".join(lines) + "\n"

    def check(self, expected, *lines, **kw):
        """Exact list of codes; notes of severity info only when info=True."""
        self.assertEqual(codes(self.zone(*lines), **kw), sorted(expected), lines)

    def test_structure(self):
        self.check(["DOUBLED_ORIGIN"], "www.example.com A 192.0.2.1")
        self.check(["DOUBLED_ORIGIN"], "www CNAME host.example.com")
        self.check(["OUT_OF_ZONE"], "www.example.org. A 192.0.2.1")
        self.check(["CNAME_AT_APEX"], "@ CNAME x.example.net.")
        self.check(["CNAME_CONFLICT"], "a CNAME x.example.net.", 'a TXT "x"')
        self.check(["CNAME_MULTIPLE"], "a CNAME x.example.net.", "a CNAME y.example.net.")
        self.check(["CNAME_LOOP"], "a CNAME b", "b CNAME a")
        self.check(["TTL_MISMATCH"], "a 60 A 192.0.2.1", "a 90 A 192.0.2.2")
        self.check(["PSEUDO_TYPE"], "@ ALIAS lb.example.net.")
        self.check(["SOA_PLACE"], "@ SOA ns2.p.net. h 1 2 3 4 5")
        self.check(["DUPLICATE"], "a A 192.0.2.1", "a A 192.0.2.1", info=True)
        self.check(["TTL_RANGE"], "a 3000000000 A 192.0.2.1")
        self.check(["BELOW_DELEGATION"], "s NS ns.other.net.", "x.s A 192.0.2.1")
        self.check(["GLUE_MISSING"], "s NS ns.s")
        self.check(["PROXIED"], "a 300 A 192.0.2.1 ; cf_tags=cf-proxied:true")

    def test_targets(self):
        self.check(["MX_TO_CNAME"], "@ MX 5 m", "m CNAME x.example.net.")
        self.check(["NS_TO_CNAME"], "s NS m", "m CNAME x.example.net.")
        self.check(["SRV_TO_CNAME"], "_x._tcp SRV 0 0 1 m", "m CNAME x.example.net.")
        self.check(["TARGET_IS_IP"], "@ MX 5 192.0.2.1")
        self.check(["TARGET_IS_IP"], "@ MX 5 192.0.2.1.")
        self.check(["NULL_MX_MIXED"], "@ MX 0 .", "@ MX 5 m.example.net.")
        self.check(["TARGET_MISSING"], "@ MX 5 aspmx.l.google.com")
        self.check(["TARGET_MISSING"], "a CNAME gone")
        self.check([], "@ MX 0 .")
        self.check([], "@ MX 5 m", "* A 192.0.2.1")              # covered by the wildcard
        self.check([], "@ MX 5 m.s", "s NS ns.other.net.")       # delegated, so not visible here
        self.check([], "@ MX 5 m.d", "d DNAME example.net.")     # rewritten by the DNAME
        self.check(["TARGET_MISSING"], "@ MX 5 m.e", "* A 192.0.2.1", "x.e A 192.0.2.1")  # RFC 4592: e exists

    def test_missing_dot_is_named_in_the_message(self):
        found = lint(self.zone("@ MX 5 aspmx.l.google.com")).findings[0]
        self.assertIn("no trailing dot", found.message)

    def test_txt(self):
        self.check(["STRING_TOO_LONG"], '@ TXT "%s"' % ("x" * 256))
        self.check([], '@ TXT "%s" "%s"' % ("x" * 255, "y" * 255))
        self.check(["TXT_UNQUOTED"], "@ TXT hello world")
        self.assertIn("TXT_CUT_AT_SEMICOLON", codes(self.zone("_dmarc TXT v=DMARC1;p=none")))
        self.check([], "@ TXT token=abc ; a normal comment")
        self.check(["TXT_LITERAL_QUOTES"], '@ TXT "\\"abc\\""')

    def test_spf(self):
        self.check(["SPF_MULTIPLE"], '@ TXT "v=spf1 -all"', '@ TXT "v=spf1 ip4:192.0.2.1 -all"')
        for bad in ("v=spf1 ipv4:192.0.2.1 -all", "v=spf1 include:", "v=spf1, -all", "v=spf1 ip4:example.com -all",
                    "v=spf1 -all:x"):
            self.check(["SPF_SYNTAX"], '@ TXT "%s"' % bad)
        self.check(["SPF_PASS_ALL"], '@ TXT "v=spf1 +all"')
        self.check(["SPF_AFTER_ALL"], '@ TXT "v=spf1 -all ip4:192.0.2.1"')
        self.assertIn("SPF_JOIN", codes(self.zone('@ TXT "v=spf1 include:a.net" "include:b.net -all"')))
        self.check([], '@ TXT "v=spf1 include:a.net " "include:b.net -all"')
        self.check([], '@ TXT "v=spf1 a:x.net/24//64 exists:%{i}.x.net ?mx unknown=mod exp=e.x.net redirect=y.net"')
        self.check(["SPF_LOOKUPS"], '@ TXT "v=spf1 %s -all"' % " ".join("include:s%d.net" % i for i in range(11)))
        self.check([], '@ TXT "v=spf1 %s -all"' % " ".join("include:s%d.net" % i for i in range(10)))
        self.check(["SPF_LOOKUPS"], '@ TXT "v=spf1 include:_s.example.com a mx ~all"',
                   '_s TXT "v=spf1 %s -all"' % " ".join("a:h%d.net" % i for i in range(8)))
        self.check(["SPF_LOOKUPS_UNKNOWN"], '@ TXT "v=spf1 include:a.net -all"', info=True)

    def test_dmarc(self):
        self.check([], '_dmarc TXT "v=DMARC1;p=none"')
        self.check([], '_dmarc TXT "v=DMARC1; p=reject; sp=none; np=reject; t=y; future=1;"')
        self.check([], 'example.net._report._dmarc TXT "v=DMARC1;"')
        self.check(["DMARC_SYNTAX"], '_dmarc TXT "p=none; v=DMARC1"')
        self.check(["DMARC_SYNTAX"], '_dmarc TXT "v=DMARC1; p=rejected"')
        self.check(["DMARC_SYNTAX"], '_dmarc TXT "v=DMARC1; p=none; rua=me@example.com"')
        self.check(["DMARC_NO_POLICY"], '_dmarc TXT "v=DMARC1; rua=mailto:me@example.com"')
        self.check(["DMARC_MULTIPLE"], '_dmarc TXT "v=DMARC1; p=none"', '_dmarc TXT "v=DMARC1; p=reject"')
        self.check(["DMARC_PLACE"], '@ TXT "v=DMARC1; p=none"')

    # RFC 6376 appendix C: a published 1024-bit key.
    KEY = ("MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDwIRP/UC3SBsEmGqZ9ZJW3/DkMoGeLnQg1fWn7/zYtIxN2SnFCjxOCKG9v3b4jYfcTNh5ijSsq63"
           "1uBItLa7od+v/RtdC2UzJ1lWT947qR+Rcac2gbto/NMqJ0fzfVjH4OuKhitdY9tf6mcwGjaNBcWToIMmPSPDdQPNUYckcQ2QIDAQAB")

    def test_dkim(self):
        self.check([], 's._domainkey TXT "v=DKIM1; p=%s"' % self.KEY)
        self.check([], 's._domainkey TXT "k=rsa; p=%s"' % self.KEY)
        self.check(["DKIM_KEY_BROKEN"], 's._domainkey TXT "v=DKIM1; p=%s"' % self.KEY[:-20])
        self.check(["DKIM_KEY_BROKEN"], 's._domainkey TXT "v=DKIM1; p=%s"' % self.KEY[:-21])
        self.check(["DKIM_SYNTAX"], 's._domainkey TXT "v=DKIM1; k=rsa"')
        self.check(["DKIM_REVOKED"], 's._domainkey TXT "v=DKIM1; p="', info=True)
        self.check(["DKIM_KEY_BROKEN"], 's._domainkey TXT "v=DKIM1; k=ed25519; p=%s"' % base64.b64encode(b"x").decode())
        self.check([], "s._domainkey CNAME s.dkim.example.net.")

    def test_caa(self):
        for good in ('0 issue "ca.example.net"', '0 issue ";"', '128 issue "ca1.example.net; account=230123"',
                     '0 issue ""', '0 issuemail "ca.example.net"', "0 iodef \"https://iodef.example.com/\""):
            self.check([], "@ CAA " + good)
        self.check(["CAA_SYNTAX"], '@ CAA 0 issue "%%%%%"')
        self.check(["CAA_SYNTAX"], '@ CAA 0 issue "letsencrypt.org."')
        self.check(["CAA_SYNTAX"], '@ CAA 0 iodef "security@example.com"')
        self.check(["CAA_TAG"], '@ CAA 0 isue "letsencrypt.org"')

    def test_cli_json_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "z")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(GOOD)
            code, out, _ = run("lint", path, "--json")
            self.assertEqual((code, json.loads(out)["findings"]), (0, []))
            with open(path, "a", encoding="utf-8") as handle:
                handle.write("@ A \x1b[31mred\n")
            code, out, _ = run("lint", path)
            self.assertEqual(code, 1)
            self.assertNotIn("\x1b", out)
            self.assertIn("INCOMPLETE", out)
            self.assertEqual(run("parse", path)[0], 3)
            self.assertEqual(run("lint", path + "x")[0], 2)


if __name__ == "__main__":
    unittest.main()
