import json
import os
import re
import tempfile
import unittest

from helper import run
import plan
from test_zonefile import GOOD

SAME = """; the GOOD zone written another way
EXAMPLE.com.  7200 IN SOA ns9.new.net. admin.new.net. 1 1 1 1 1
example.com. 7200 IN NS ns9.new.net.
example.com. 300 IN A 192.0.2.10
example.com. 3600 IN AAAA 2001:0DB8:0:0:0:0:0:10
example.com. 3600 IN MX 20 MX.other.example.net.
example.com. 3600 IN MX 10 mail.example.com.
example.com. 3600 IN TXT site-verification=abc123
example.com. 3600 IN TXT "v=spf1 mx ip4:192.0.2.0/24" " -all"
example.com. 3600 IN CAA 0 ISSUE "letsencrypt.org; validationmethods=dns-01"
example.com. 3600 IN CAA 0 issuewild "\\;"
example.com. 3600 IN CAA 0 iodef "mailto:security@example.com"
www.example.com. 3600 IN CNAME example.com.
mail.example.com. 3600 IN A 192.0.2.20
_dmarc.example.com. 3600 IN TXT "v=DMARC1\\; p=reject\\; rua=mailto:dmarc@example.com"
ed._domainkey.example.com. 3600 IN TXT "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
_sip._TCP.example.com. 3600 IN SRV 10 60 5060 sip.example.net.
dept.example.com. 3600 IN NS ns.dept.example.com.
ns.dept.example.com. 3600 IN A 192.0.2.53
"""


class Files(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name

    def file(self, name, text):
        path = os.path.join(self.folder, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def run_json(self, *args):
        code, out, err = run(*(args + ("--json",)))
        return code, json.loads(out) if out else err


class Diff(Files):
    def diff(self, new, *flags, old=GOOD):
        return self.run_json("diff", self.file("old", old), self.file("new", new), *flags)

    def test_same_meaning(self):
        code, data = self.diff(SAME)
        self.assertEqual((code, data["changed"], data["only_old"], data["only_new"], data["ttl"]), (0, [], [], [], []))
        self.assertEqual({i["type"] for i in data["provider"]}, {"NS", "SOA"})

    def test_real_differences(self):
        new = SAME.replace("192.0.2.20", "192.0.2.21").replace("p=reject", "p=REJECT") \
            .replace("www.example.com. 3600 IN CNAME example.com.\n", "") + "new.example.com. 60 A 192.0.2.1\n"
        code, data = self.diff(new)
        self.assertEqual(code, 1)
        self.assertEqual([(i["name"], i["area"]) for i in data["changed"]],
                         [("_dmarc.example.com.", "mail"), ("mail.example.com.", "mail")])
        self.assertEqual([i["name"] for i in data["only_old"]], ["www.example.com."])
        self.assertEqual([i["name"] for i in data["only_new"]], ["new.example.com."])

    def test_ttl_is_separate(self):
        new = SAME.replace("mail.example.com. 3600", "mail.example.com. 60")
        self.assertEqual(self.diff(new)[0], 0)
        code, data = self.diff(new, "--strict-ttl")
        self.assertEqual((code, len(data["ttl"])), (1, 1))

    def test_lost_priority_and_doubled_name(self):
        new = SAME.replace("MX 10 mail.example.com.", "MX 0 mail.example.com.example.com.")
        code, data = self.diff(new)
        self.assertEqual(data["changed"][0]["added"], ["0 mail.example.com.example.com."])

    def test_old_name_servers_left_in_new_zone(self):
        code, data = self.diff(SAME + "example.com. 7200 IN NS NS1.provider.net.\n")
        self.assertEqual((code, data["nameservers_kept"]), (4, ["ns1.provider.net."]))

    def test_unreadable_line_is_not_equal(self):
        code, data = self.diff(SAME + "bad A nonsense\n")
        self.assertEqual((code, data["complete"]), (3, False))

    def test_different_domains(self):
        self.assertEqual(run("diff", self.file("a", GOOD), self.file("b", "$ORIGIN example.org.\n@ 60 A 192.0.2.1\n"))[0], 2)


class Plan(Files):
    def plan(self, *flags, text=GOOD):
        return self.run_json("plan", self.file("z", text), "--start", "2027-01-11T09:00:00Z", *flags)

    def test_times_with_dnssec(self):
        code, data = self.plan("--parent-ns-ttl", "172800", "--child-ns-ttl", "3600", "--ds", "yes", "--ds-ttl", "86400",
                               "--new-ttl", "3600")
        when = {s["id"]: s["earliest"] for s in data["steps"]}
        self.assertEqual(code, 0)
        # Worked out by hand: longest record TTL 1 h, DS 24 h, then NS 48 h, lowered TTL 5 min, margin 24 h; 1 h after signing.
        self.assertEqual(when, {
            "build": None, "lower": "2027-01-11T09:00:00+00:00", "ds-off": "2027-01-11T09:00:00+00:00",
            "switch": "2027-01-12T09:00:00+00:00", "settled": "2027-01-14T09:00:00+00:00",
            "sign": "2027-01-14T09:05:00+00:00", "ds-on": "2027-01-14T10:05:00+00:00", "retire": "2027-01-15T09:05:00+00:00"})

    def test_order_is_ds_then_name_servers_then_ds(self):
        _, data = self.plan("--parent-ns-ttl", "1", "--child-ns-ttl", "1", "--ds", "yes", "--ds-ttl", "1")
        order = [s["id"] for s in data["steps"]]
        self.assertLess(order.index("ds-off"), order.index("switch"))
        self.assertLess(order.index("switch"), order.index("ds-on"))

    def test_longer_child_ttl_decides(self):
        _, data = self.plan("--parent-ns-ttl", "3600", "--child-ns-ttl", "604800", "--ds", "no")
        when = {s["id"]: s["earliest"] for s in data["steps"]}
        self.assertEqual((when["switch"], when["settled"]), ("2027-01-11T10:00:00+00:00", "2027-01-18T10:00:00+00:00"))
        self.assertNotIn("ds-off", when)

    def test_unknown_stays_unknown(self):
        code, data = self.plan()
        self.assertEqual((code, data["complete"], len(data["unknown"])), (3, False, 2))
        self.assertTrue(all(s["earliest"] is None for s in data["steps"] if s["id"] in ("switch", "settled", "retire")))
        code, data = self.plan("--ds", "no")
        self.assertIsNotNone([s for s in data["steps"] if s["id"] == "switch"][0]["earliest"])
        self.assertIsNone([s for s in data["steps"] if s["id"] == "settled"][0]["earliest"])

    def test_already_low_ttls_need_no_lowering(self):
        text = "$ORIGIN example.com.\n@ 300 A 192.0.2.1\n"
        _, data = self.plan("--parent-ns-ttl", "3600", "--child-ns-ttl", "60", "--ds", "no", text=text)
        self.assertEqual([s["id"] for s in data["steps"]], ["build", "switch", "settled", "sign", "ds-on", "retire"])
        self.assertEqual(data["steps"][1]["earliest"], "2027-01-11T09:00:00+00:00")

    def test_bad_input(self):
        path = self.file("z", GOOD)
        self.assertEqual(run("plan", path, "--start", "tomorrow")[0], 2)
        self.assertEqual(run("plan", path, "--parent-ns-ttl", "-1")[0], 2)
        self.assertEqual(run("plan", path, "--margin-hours", "2000000000", "--parent-ns-ttl", "1", "--ds", "no")[0], 2)

    def test_offset_and_duration(self):
        self.assertEqual(plan.parse_start("2027-01-11T09:00+01:00").isoformat(), "2027-01-11T09:00:00+01:00")
        self.assertEqual([plan.duration(n) for n in (None, 0, 300, 90000, 172800)],
                         ["unknown", "0 s", "5 min", "1 d 1 h", "2 d"])


class Commands(unittest.TestCase):
    def test_help_and_tips(self):
        self.assertEqual(run("--help")[0], 0)
        self.assertEqual(run("tips")[0], 0)
        self.assertEqual(run()[0], 2)

    def test_every_finding_code_is_documented(self):
        folder = os.path.dirname(plan.__file__)
        source = ""
        for name in ("zonefile.py", "zonelint.py"):
            with open(os.path.join(folder, name), encoding="utf-8") as handle:
                source += handle.read()
        with open(os.path.join(folder, "..", "references", "findings.md"), encoding="utf-8") as handle:
            documented = set(re.findall(r"`([A-Z][A-Z0-9_]+)`", handle.read()))
        used = set(re.findall(r'(?:note|lost)\("([A-Z0-9_]+)"', source))
        self.assertGreater(len(used), 40)
        self.assertEqual(used - documented, set())

    def test_no_command_can_change_dns(self):
        # Only standard queries are built: opcode 0, never UPDATE (5) or NOTIFY (4), and no HTTP.
        from dnsclient import build_query
        self.assertEqual(build_query((b"a",), 1, 7)[2] & 0x78, 0)
        folder = os.path.dirname(plan.__file__)
        for name in os.listdir(folder):
            if name.endswith(".py"):
                with open(os.path.join(folder, name), encoding="utf-8") as handle:
                    text = handle.read()
                for word in ("urllib", "http.client", "subprocess", "os.system"):
                    self.assertNotIn(word, text)


if __name__ == "__main__":
    unittest.main()
