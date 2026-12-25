import json
import os
import socket
import struct
import tempfile
import threading
import unittest

from helper import FakeDNS, message, name, parse, run, T
from dnsclient import Client, QueryError, Server, walk
from zonefile import ZoneError, domain, read_name

SOA = [(3600, ("ns1.old.net", "host.old.net", 1, 7200, 3600, 1209600, 900))]
ZONE = {
    ("example.com", "SOA"): SOA, ("example.com", "NS"): [(86400, "ns1.old.net")],
    ("example.com", "A"): [(300, "192.0.2.10")], ("example.com", "MX"): [(3600, (10, "Mail.Example.com"))],
    ("example.com", "TXT"): [(3600, [b"v=spf1 mx -all"])],
    ("www.example.com", "CNAME"): [(3600, "example.com")], ("mail.example.com", "A"): [(3600, "192.0.2.20")],
    ("k._domainkey.example.com", "TXT"): [(3600, [b"v=DKIM1; p="])],
    ("sub.example.com", "NS"): [(3600, "ns.sub.example.com")], ("ns.sub.example.com", "A"): [(3600, "192.0.2.53")],
}
FILE = """$ORIGIN example.com.
$TTL 3600
@ SOA ns1.old.net. host.old.net. 1 7200 3600 1209600 900
@ NS ns1.old.net.
@ 300 A 192.0.2.10
@ MX 10 mail
@ TXT "v=spf1 " "mx -all"
www CNAME @
mail A 192.0.2.20
k._domainkey TXT "v=DKIM1; p="
sub NS ns.sub
ns.sub A 192.0.2.53
"""
DOMAIN = domain("example.com")


def server(fake):
    return Server("fake", [("127.0.0.1", fake.port)])


def changed(**changes):
    zone = dict(ZONE)
    for key, value in changes.pop("set", {}).items():
        zone[key] = value
    for key in changes.pop("drop", []):
        del zone[key]
    return zone


class WithFile(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = os.path.join(folder.name, "zone.txt")
        self.write(FILE)

    def write(self, text):
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write(text)

    def verify(self, *args):
        """The fake new server lists the same name servers as the file; test_regressions.py covers that check."""
        code, out, _ = run("verify", self.path, "--ns-ok", "--timeout", "2", "--json", *args)
        return code, json.loads(out)


class ClientTests(unittest.TestCase):
    def ask(self, fake, rtype="A", timeout=0.4, tries=1):
        return Client(timeout, tries).ask(server(fake), DOMAIN, rtype)

    def test_plain_answer_and_compression(self):
        with FakeDNS(ZONE) as fake:
            answer = self.ask(fake, "MX", 2)
            self.assertTrue(answer.aa)
            self.assertEqual(answer.records(DOMAIN, "MX")[0].value(), "10 Mail.Example.com.")

    def test_compressed_name_inside_record_data(self):
        def handler(qname, qtype, query, question, transport):
            head = query[:2] + struct.pack("!5H", 0x8400, 1, 1, 0, 0) + question
            return head + b"\xc0\x0c" + struct.pack("!2HIH", T["MX"], 1, 60, 9) + b"\0\x0a\x04mail\xc0\x0c"
        with FakeDNS(handler=handler) as fake:
            self.assertEqual(self.ask(fake, "MX", 2).records(DOMAIN, "MX")[0].value(), "10 mail.example.com.")

    def test_truncated_answer_is_asked_again_over_tcp(self):
        big = {**ZONE, ("example.com", "TXT"): [(60, [bytes([65 + i]) * 250]) for i in range(20)]}
        with FakeDNS(big, udp_limit=1232) as fake:
            answer = self.ask(fake, "TXT", 2)
            self.assertEqual(len(answer.records(DOMAIN, "TXT")), 20)
            self.assertEqual([entry[2] for entry in fake.log], ["udp", "tcp"])

    def test_wrong_id_and_wrong_question_are_ignored(self):
        def handler(qname, qtype, query, question, transport):
            bad = message(bytes([query[0] ^ 255, query[1]]), question, [(qname, "A", 60, "203.0.113.66")])
            other = name("evil.example") + struct.pack("!2H", 1, 1)
            wrong = message(query[:2], other, [("evil.example", "A", 60, "203.0.113.66")])
            good = message(query[:2], question, [(qname, "A", 60, "192.0.2.10")])
            return [bad, wrong, good]
        with FakeDNS(handler=handler) as fake:
            self.assertEqual(self.ask(fake, timeout=2).records(DOMAIN, "A")[0].value(), "192.0.2.10")

    def test_ids_vary(self):
        with FakeDNS(ZONE) as fake:
            for _ in range(12):
                self.ask(fake, timeout=2)
            self.assertGreater(len(set(fake.idents)), 8)

    def test_reply_from_another_address_is_not_accepted(self):
        stranger = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(stranger.close)
        peers = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(peers.close)
        peers.bind(("127.0.0.1", 0))

        def serve():
            data, peer = peers.recvfrom(4096)
            stranger.sendto(message(data[:2], data[12:29], [("example.com", "A", 60, "203.0.113.66")]), peer)
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        with self.assertRaises(QueryError):
            Client(0.5, 1).ask(Server("x", [("127.0.0.1", peers.getsockname()[1])]), DOMAIN, "A")
        thread.join(2)

    def test_silence_is_unknown(self):
        with FakeDNS(handler=lambda *a: []) as fake:
            with self.assertRaises(QueryError):
                self.ask(fake)

    def test_server_without_edns(self):
        def handler(qname, qtype, query, question, transport):
            if query[10:12] != b"\0\0":
                return query[:2] + struct.pack("!5H", 0x8001, 0, 0, 0, 0)
            return None
        with FakeDNS(ZONE, handler=handler) as fake:
            self.assertEqual(self.ask(fake, timeout=2).rcode, 0)

    def test_malformed_replies_end_quickly_as_unknown(self):
        def with_record(data):
            return lambda q, t, query, question, transport: \
                query[:2] + struct.pack("!5H", 0x8400, 1, 1, 0, 0) + question + data
        self_pointer = b"\xc0\x1d"      # offset 29 is where the first record starts
        fixed = struct.pack("!2HI", T["A"], 1, 60)
        cases = [self_pointer + fixed + b"\0\4abcd", b"\xc0\xff" + fixed + b"\0\4abcd", b"\xc0\x0c" + fixed + b"\0\5abcd",
                 b"\xc0\x0c" + fixed + b"\0\3abc", b"\x80", b"\xc0\x0c\0"]
        for data in cases:
            with FakeDNS(handler=with_record(data)) as fake:
                with self.assertRaises(QueryError) as caught:
                    self.ask(fake, timeout=2)
                self.assertIn("malformed", str(caught.exception), data)

    def test_name_reader_limits(self):
        for data, offset in ((b"\xc0\x00", 0), (b"\xc0\x02\xc0\x00", 2), (b"\x3f" + b"a" * 5, 0), (b"\x01a", 0),
                             ((b"\x3f" + b"a" * 63) * 5 + b"\0", 0)):
            with self.assertRaises(ZoneError):
                read_name(data, offset)

    def test_random_bytes_never_escape(self):
        import random
        rng = random.Random(7)
        from dnsclient import Answer
        base = message(b"ab", name("example.com") + struct.pack("!2H", 15, 1),
                       [("example.com", "MX", 60, (1, "a.example.com")), ("example.com", "TXT", 60, [b"abc", b"d"])])
        for _ in range(4000):
            data = bytearray(base)
            for _ in range(rng.randint(1, 4)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            try:
                Answer(bytes(data[:rng.randint(0, len(data))]))
            except ZoneError:
                pass


class Verify(WithFile):
    def test_everything_matches(self):
        with FakeDNS(ZONE) as fake:
            code, data = self.verify("--new", fake.spec)
            self.assertEqual((code, data["counts"]["match"]), (0, 8), data)
            self.assertTrue(data["verdict"].startswith("VERIFIED"))
            asked = {(n, t) for n, t, _ in fake.log}
            self.assertNotIn(("example.com", 255), asked)          # no ANY
            self.assertNotIn(("example.com", 252), asked)          # no AXFR

    def test_differences_are_found(self):
        zone = changed(set={("example.com", "A"): [(300, "203.0.113.1")], ("mail.example.com", "A"): [(60, "192.0.2.20")],
                            ("www.example.com", "CNAME"): [(3600, "example.com.example.com")],
                            ("example.com", "AAAA"): [(60, "20010db8000000000000000000000001")]},
                       drop=[("k._domainkey.example.com", "TXT")])
        with FakeDNS(ZONE) as old, FakeDNS(zone) as new:
            code, data = self.verify("--new", new.spec, "--old", old.spec)
        self.assertEqual(code, 1)
        got = {(c["name"], c["type"]): (c["servers"][new.spec]["status"], c["servers"][old.spec]["status"])
               for c in data["checks"]}
        self.assertEqual(got[("example.com.", "A")], ("mismatch", "match"))
        self.assertEqual(got[("mail.example.com.", "A")], ("ttl", "match"))
        self.assertEqual(got[("www.example.com.", "CNAME")], ("mismatch", "match"))
        self.assertEqual(got[("k._domainkey.example.com.", "TXT")], ("missing", "match"))
        self.assertEqual([(e["type"], e["server"]) for e in data["extra"]], [("AAAA", new.spec)])

    def test_ttl_only(self):
        with FakeDNS(changed(set={("mail.example.com", "A"): [(60, "192.0.2.20")]})) as new:
            self.assertEqual(self.verify("--new", new.spec)[0], 0)
            self.assertEqual(self.verify("--new", new.spec, "--strict-ttl")[0], 1)

    def test_answers_without_authority_are_not_a_pass(self):
        def resolver(qname, qtype, query, question, transport):
            return message(query[:2], question, [("example.com", "A", 5, "192.0.2.10")], aa=False)
        for handler in (resolver, lambda q, t, query, question, tr: message(query[:2], question, rcode=5, aa=False),
                        lambda *a: []):
            with FakeDNS(handler=handler) as fake:
                code, out, _ = run("verify", self.path, "--timeout", "0.3", "--json", "--new", fake.spec)
                data = json.loads(out)
                self.assertEqual((code, data["counts"]["match"], data["complete"]), (3, 0, False))

    def test_one_failing_answer_is_unknown(self):
        def handler(qname, qtype, query, question, transport):
            if qname.startswith("mail."):
                return message(query[:2], question, rcode=2, aa=False)
        with FakeDNS(ZONE, handler=handler) as fake:
            code, data = self.verify("--new", fake.spec)
        self.assertEqual((code, data["counts"]["unknown"]), (3, 1))

    def test_unexpected_wildcard(self):
        with FakeDNS(changed(set={("*.example.com", "A"): [(60, "203.0.113.9")]})) as fake:
            code, data = self.verify("--new", fake.spec)
        self.assertEqual((code, data["wildcards"]), (1, [{"server": fake.spec, "type": "A", "proxied": False}]))

    def test_wildcard_in_file(self):
        self.write(FILE + "* 60 A 203.0.113.9\n")
        with FakeDNS(changed(set={("*.example.com", "A"): [(60, "203.0.113.9")]})) as fake:
            code, data = self.verify("--new", fake.spec)
        self.assertEqual((code, data["wildcards"]), (0, []), data)

    def test_wrong_delegation_and_glue(self):
        zone = changed(set={("ns.sub.example.com", "A"): [(3600, "192.0.2.99")]})
        with FakeDNS(zone) as fake:
            code, data = self.verify("--new", fake.spec)
        self.assertEqual(code, 1)
        self.assertEqual([c["name"] for c in data["checks"] if c["servers"][fake.spec]["status"] == "mismatch"],
                         ["ns.sub.example.com."])

    def test_proxied_old_answers_are_expected(self):
        self.write(FILE.replace("192.0.2.10", "192.0.2.10 ; cf_tags=cf-proxied:true"))
        proxy = changed(set={("example.com", "A"): [(300, "203.0.113.7")],
                             ("example.com", "AAAA"): [(300, "20010db8000000000000000000000001")]})
        with FakeDNS(proxy) as old, FakeDNS(ZONE) as new:
            code, data = self.verify("--old", old.spec, "--new", new.spec)
            self.assertEqual((code, data["counts"]["proxied"]), (0, 1), data)
            self.assertEqual(self.verify("--new", old.spec)[0], 1)

    def test_unreadable_lines_and_opaque_types_block_a_pass(self):
        with FakeDNS(ZONE) as fake:
            for line in ("@ A nonsense\n", "loc LOC 52 22 23.000 N 4 53 32.000 E -2.00m\n"):
                self.write(FILE + line)
                code, data = self.verify("--new", fake.spec)
                self.assertEqual((code, data["complete"]), (3, False))

    def test_bad_usage(self):
        self.assertEqual(run("verify", self.path)[0], 2)
        self.assertEqual(run("verify", self.path, "--new", "127.0.0.1:99999")[0], 2)
        self.assertEqual(run("verify", self.path, "--new", "bad name")[0], 2)


class Probe(WithFile):
    def test_finds_names_missing_from_the_file(self):
        zone = changed(set={("autodiscover.example.com", "CNAME"): [(60, "autodiscover.example.net")],
                            ("odd.example.com", "TXT"): [(60, [b"x"])]})
        with FakeDNS(zone) as fake, FakeDNS(ZONE) as new:
            code, out, _ = run("probe", "example.com", "--server", fake.spec, "--zone", self.path, "--json",
                               "--name", "odd", "--compare", new.spec, "--timeout", "2")
        data = json.loads(out)
        self.assertEqual((code, data["complete"]), (1, False))
        self.assertEqual({i["name"] for i in data["found"] if i["in_file"] is False},
                         {"autodiscover.example.com.", "odd.example.com."})
        self.assertIn("_domainkey.example.com.", data["below"])
        self.assertEqual(data["compared"]["counts"]["missing"], 2)
        self.assertIn("not an inventory", data["scope"])

    def test_wildcard_hits_are_reported_once(self):
        with FakeDNS(changed(set={("*.example.com", "A"): [(60, "203.0.113.9")]})) as fake:
            code, out, _ = run("probe", "example.com", "--server", fake.spec, "--json", "--timeout", "2")
        data = json.loads(out)
        self.assertTrue(data["wildcard"])
        self.assertEqual({i["name"] for i in data["found"]}, {"example.com.", "www.example.com.", "mail.example.com.", "*.example.com."})


    def test_wildcard_below_domainkey_is_one_finding(self):
        with FakeDNS(changed(set={("*._domainkey.example.com", "TXT"): [(60, [b"v=DKIM1; p="])]},
                             drop=[("k._domainkey.example.com", "TXT")])) as fake:
            code, out, _ = run("probe", "example.com", "--server", fake.spec, "--zone", self.path, "--json",
                               "--timeout", "2")
        data = json.loads(out)
        self.assertEqual([i["name"] for i in data["found"] if not i["in_file"]], ["*._domainkey.example.com."])


class Delegation(WithFile):
    """Root, com and example.com on three local ports; no packet leaves this machine."""

    def world(self, ds=True, com=None, child=ZONE):
        def root(qname, qtype, query, question, transport):
            return message(query[:2], question, aa=False, authority=[("com", "NS", 172800, "a.gtld.test")],
                           additional=[("a.gtld.test", "A", 172800, "198.51.100.1")])

        def tld(qname, qtype, query, question, transport):
            if qtype == T["DS"]:
                data = struct.pack("!HBB", 12345, 13, 2) + b"\xab" * 32
                return message(query[:2], question, [(qname, "DS", 3600, data)] if ds else [])
            return message(query[:2], question, aa=False, authority=[("example.com", "NS", 172800, "ns1.old.net")],
                           additional=[("ns1.old.net", "A", 172800, "198.51.100.2")])
        fakes = [FakeDNS(handler=root), FakeDNS(handler=com or tld), FakeDNS(child)]
        for fake in fakes:
            self.addCleanup(fake.__exit__)
        import dnsclient
        table = {ip: ("127.0.0.1", fakes[0].port) for ip in dnsclient.ROOTS}
        table["198.51.100.1"] = ("127.0.0.1", fakes[1].port)
        table["198.51.100.2"] = ("127.0.0.1", fakes[2].port)
        return table

    def test_walk(self):
        client = Client(2, address_map=self.world())
        got = walk(client, DOMAIN).as_dict()
        self.assertEqual((got["status"], got["parent_zone"], got["parent_ns_ttl"], got["ds_ttl"]),
                         ("delegated", "com.", 172800, 3600))
        self.assertEqual(got["ds"], ["12345 13 2 " + "AB" * 32])
        self.assertEqual((got["child_ns"], got["child_ns_ttl"], got["negative_ttl"]), (["ns1.old.net."], 86400, 900))
        self.assertTrue(all(host == "127.0.0.1" for host, _ in client.contacted))

    def test_expected_name_servers(self):
        table = self.world(ds=False)
        self.assertEqual(run("delegation", "example.com", "--expect-ns", "NS1.old.net", address_map=table)[0], 0)
        self.assertEqual(run("delegation", "example.com", "--expect-ns", "ns1.new.net", address_map=table)[0], 1)

    def test_interception_and_nxdomain(self):
        def resolver(qname, qtype, query, question, transport):
            return message(query[:2], question, [("example.com", "NS", 5, "ns1.old.net")], aa=False)
        table = self.world(com=resolver)
        got = walk(Client(2, address_map=table), DOMAIN)
        self.assertEqual((got.status, got.ns_ttl), ("unknown", None))
        self.assertIn("another network", " ".join(got.notes))
        table = self.world(com=lambda q, t, query, question, tr: message(query[:2], question, rcode=3))
        self.assertEqual(walk(Client(2, address_map=table), DOMAIN).status, "not registered")

    def test_parent_on_the_same_servers_gives_unknown_ttl(self):
        def shared(qname, qtype, query, question, transport):
            return message(query[:2], question, [("example.com", "NS", 300, "ns1.old.net")])
        got = walk(Client(2, address_map=self.world(com=shared)), DOMAIN)
        self.assertEqual((got.status, got.ns_ttl), ("shared", None))

    def test_live_plan(self):
        code, out, _ = run("plan", self.path, "--live", "--start", "2027-01-11T09:00Z", "--json", "--new-ttl", "3600",
                           address_map=self.world())
        data = json.loads(out)
        self.assertEqual((code, data["inputs"]["parent_ns_ttl"], data["inputs"]["ds"]), (0, 172800, True))


if __name__ == "__main__":
    unittest.main()
