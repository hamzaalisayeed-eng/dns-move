"""Optional check against the real example.com. Needs internet; not part of the test suite or CI.

    python tests/live_smoke.py
"""
import json
import sys

from helper import run

code, out, err = run("delegation", "example.com", "--json")
data = json.loads(out)
print(json.dumps(data, indent=2))
if code or data["parent_zone"] != "com." or not data["parent_ns_ttl"]:
    sys.exit("FAILED: no delegation. UDP port 53 to the internet may be blocked here.")
code, out, err = run("query", "example.com", "SOA", "--server", data["child_ns"][0].rstrip("."))
print(out + err)
sys.exit("FAILED" if code or "(not authoritative)" in out else 0)
