# dns-move

A Claude Code skill for moving a domain's DNS from one provider to another without breaking mail or the site.

DNS moves fail in dull ways: a DKIM selector nobody copied, `mail.example.com` imported as
`mail.example.com.example.com`, a long TXT record cut at 255 characters, a DS record left at the registrar. These are
hard to see by eye and easy to compute. dns-move gives Claude a script that parses, compares and asks the servers
directly, plus guidance on what to ask you and in which order to do things.

It reads and advises. It has no code to change DNS anywhere.

| Command | What it does |
|---|---|
| `lint` | Finds mistakes in a zone file: missing dots, CNAME conflicts, SPF, DKIM, DMARC and CAA errors, and more |
| `diff` | Compares two zone files by meaning, with the provider's own SOA and NS records kept apart |
| `verify` | Asks the new (and old) name servers for every record in the file |
| `probe` | Tries about 160 likely names on the old server, to catch an incomplete export |
| `delegation` | Reads the name servers, DS and their TTLs from the parent zone |
| `plan` | Works out the order, earliest dates and undo steps from the TTLs in use |
| `parse` | Lists the records, or writes a clean file for import |
| `query` | Asks one server one question |

Python 3.9+, standard library only. No keys, no accounts, no telemetry.

## Example

A hand-made import file, checked with `lint` (shortened):

```
ERROR   DOUBLED_ORIGIN  line 15 www.acme-widgets.example. CNAME
        The target reads acme-widgets.example.acme-widgets.example., with the domain in it twice.
        Fix: Add the trailing dot after the target.
ERROR   SPF_MULTIPLE  line 20 acme-widgets.example. TXT
        There are 2 SPF records at this name. Receivers return permerror, as if SPF were broken (RFC 7208 section 4.5).
        Fix: Merge them into one record.
ERROR   TXT_CUT_AT_SEMICOLON  line 22 _dmarc.acme-widgets.example. TXT
        The text is not quoted, so everything from the ';' is a comment and was dropped.
        Fix: Put quotes around the whole value.
```

## Install

```bash
npx skills add hamzaalisayeed-eng/dns-move
```

Or as a plugin, inside Claude Code:

```
/plugin marketplace add hamzaalisayeed-eng/dns-move
/plugin install dns-move@dns-move
```

Or copy `skills/dns-move` into `~/.claude/skills/` (all projects) or `.claude/skills/` (one project).

## Quick start

Export the zone from your old provider's panel, then ask Claude something like:

- "I'm moving example.com from GoDaddy to Cloudflare. The export is in `old.txt`. Is anything wrong with it?"
- "Here are the exports from both providers. Is anything missing?"
- "Plan the switch for Monday morning. We use DNSSEC."

Or run it yourself, from the skill folder:

```bash
python scripts/dns_move.py lint old.txt
python scripts/dns_move.py diff old.txt new.txt
python scripts/dns_move.py verify old.txt --new ns1.new-provider.example --old ns1.old-provider.example
python scripts/dns_move.py plan old.txt --live --start 2027-01-11T09:00+01:00
```

On macOS and Linux, use `python3` if `python` is not found. If a file does not say which domain it is for, add `--origin example.com`.

Exit codes: 0 clean, 1 problems or differences, 2 bad usage or unreadable input, 3 incomplete, and for `diff` only,
4: the records are the same, but the new zone still lists old name servers (also what you get when you compare a file with itself). `--json` works on every reporting command.

## Best practices

**Use it when** you change name servers or DNS host, or something broke after you did.
**Skip it when** you only add a record at the provider you already use.

1. **Start from an export, not from lookups.** Nobody can list a zone from outside: zone transfers (AXFR) are normally
   refused, and guessing names finds only the names you guessed. If your provider has no export, copy its record list by hand.
2. **Write down what is not a DNS record**: redirects, mail forwarding, the Cloudflare proxy, geo routing, certificate
   renewal through the provider's API. These do not move with the zone.
3. **Verify against the new servers before the switch.** They answer as soon as the zone exists there.
4. **Mind DNSSEC first.** If it is on, removing the DS record and waiting comes before anything else.
5. **Keep the old zone running** until the last date in the plan, and change records in both places until then.
6. **Move one thing at a time.** Not the registrar, web host or mail provider in the same week.

Common mistakes:

- **Lowering record TTLs and expecting a quick switch.** The wait comes from the NS TTL at the parent, often two days.
- **Checking with a public resolver.** It may show the old zone from its cache. Ask the new servers directly.
- **Reading a clean `verify` as "nothing is missing".** It checks what is in the file. A record missing from the export is
  missing from the check too.

## How it compares

Few skills cover this. These were the closest found on 2026-12-24:

| Skill | Good for | What dns-move adds |
|---|---|---|
| [domain-dns-migration](https://github.com/jesusdavidweb/skills) | A short, sound checklist, including DS and rollback | Scripts that do the checks, and dates computed from the TTLs in use |
| [dns-zonefile-config](https://github.com/guia-matthieu/clawfu-skills) | Record templates for mail setups, OVH and Terraform examples (in French) | Parsing and comparing real files, and a cutover order |
| [cf-cli](https://github.com/yan-labs/yan-skills) | Working in Cloudflare with its own command line | Works with any provider, but cannot make changes. Use both if you move to Cloudflare |

Outside skills, [dnsdiff](https://github.com/joshenders/dnsdiff) and [dns_compare](https://github.com/joemiller/dns_compare) compare
servers with a zone file. They need dnspython, and dns_compare users have reported it stopping on TXT strings that are too long; here
that is a finding and the check goes on. [octoDNS](https://github.com/octodns/octodns) and [DNSControl](https://github.com/DNSControl/dnscontrol)
manage DNS as code and can write to providers. For many domains or continuous management, use one of those.

## Network use

`parse`, `lint`, `diff`, and `plan` without `--live`, use no network. `query`, `verify` and `probe` send ordinary DNS questions to
the servers you name. `delegation` and `plan --live` follow the domain from the root servers to its parent zone. Names of servers
are looked up with your system's resolver. Each try times out after 3 seconds (`--timeout`). It never sends zone transfer,
ANY or update requests, and `query` refuses those types.

## Troubleshooting

| Problem | Fix |
|---|---|
| `does not answer with authority` | The zone is not active on that server yet, or it is a resolver. If every server says this, your network may be intercepting DNS: try another network or no VPN |
| Everything is UNKNOWN with `no reply` | Outgoing port 53 is blocked, common in offices and on some cloud machines |
| `OLD NAME SERVERS on ...` | The old NS records were imported too. Remove them from the new zone. If the file is the new provider's own export, or your name servers keep their names, add `--ns-ok` |
| `delegation` says DIFFERENT, exit code 1 | The parent zone and the domain's own servers list different name servers. Normal in the middle of a switch, a fault otherwise |
| `CONFLICT` in a plan | A flag such as `--ds no` disagrees with live DNS. The plan uses the live DS, and the longer TTL |
| `plan` says the zone is signed but the parent has no DS | A DS may have been removed just now, and resolvers can still hold it. Give `--ds-removed TIME --ds-ttl SECONDS`, or `--ds no` if there was none within its TTL |
| `answers REFUSED` | The server does not serve the domain. Add the zone at the provider first, and use the exact name servers it gave you |
| `does not say which domain it is for` | Add `--origin example.com` |
| Old server differs on proxied records | Expected with Cloudflare; shown as changed by the old proxy when the export marks them |
| `NOT IN FILE` for A or AAAA on the new server | The provider added a default or parking record. Remove it |

## Limitations

- It cannot tell that a record is missing from your export. `probe` helps, but only for names it guesses or you give it.
- A DS that was already removed cannot be seen from outside. `plan` warns about it, but you have to say when it was removed.
- The wait before a new DS record needs `--new-ttl`, because the TTLs of the new zone are not in the old file.
- SPF is counted from the file. Includes outside the domain are reported as unknown, not followed.
- `$INCLUDE` and `$GENERATE` are reported, not processed. Only class IN. Files up to 10 MB and 200,000 records. Very large files
  take a while: about 20 seconds for 150,000 records.
- `parse --canonical` leaves out comments, including Cloudflare's proxy marks. Keep the original export.
- ALIAS, proxying, geo and weighted routing have no standard form, so they are pointed out but not compared.
- `verify` does not compare SOA, NS and DNSSEC records at the domain itself, which each provider writes; it names them and
  checks only that no old name server is left. It does not validate DNSSEC signatures, and does not test mail delivery, certificates or web pages.
- A server name with several addresses is checked on the first one that answers.
- Provider exports vary. Tested with synthetic files in the style of common exports, not with real exports from each provider.
- Dates in the plan assume that resolvers keep to TTLs. Most do; the margin is for those that do not.
- Developed on Windows 11; see the tests workflow for other platforms.

## Development

```bash
python -m unittest discover -s tests
```

The tests use a DNS server on 127.0.0.1 and need no internet. `python tests/live_smoke.py` is an optional check against the
real example.com, not run in CI.

## Uninstall

Delete the `dns-move` skill folder, or run `/plugin uninstall dns-move@dns-move`. It keeps no other files.

## Credits

Checked against RFC 1034, 1035, 2181, 2308, 2782, 3597, 4592, 6376, 6781, 7208, 7505, 7583, 8659, 9460 and 9989. Ideas were informed by the
skills and tools above; the text and code are original. MIT licence.
