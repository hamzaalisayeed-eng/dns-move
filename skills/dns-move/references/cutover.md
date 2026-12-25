# Cutover details

## Which TTL matters when

| TTL | Who sets it | What it decides |
|---|---|---|
| NS at the parent | The registry | How long resolvers keep asking the old servers after the switch. Commonly 2 days for .com |
| NS in the old zone | The old provider | The same; some resolvers prefer this copy. The plan waits for the longer one |
| DS at the parent | The registry | How long an old DS is still enforced after it is removed |
| Each record | The zone owner | How long an old value is kept. Only matters for records whose value changes |
| SOA minimum | The provider | How long "no such record" is kept. A record that was missing at the switch stays missing this long |

Every wait starts when the change is visible at the servers, not when it is submitted.

When the records are the same on both sides, it does not matter which side answers during the overlap. That is why
the old zone has to stay up, unchanged, until the overlap ends. If a record must change in that time, change it on both.

## DNSSEC

The DS at the parent names the key of the old zone. If the new servers do not sign with that key, validating resolvers
return SERVFAIL for the whole domain, mail included. RFC 6781 section 4.3.5 describes two ways:

1. **Go unsigned for the move** (what `plan` lays out). Remove the DS at the registrar, wait the DS TTL, switch, wait, sign
   at the new provider, wait again, add the new DS. The old zone stays signed until the first wait is over.
2. **Stay signed.** Both providers publish each other's keys (RFC 8901). Needs support on both sides and is
   worth it only when the domain may never be unsigned. This tool does not plan it.

The wait between signing and adding the DS is needed because resolvers may still hold unsigned answers, or a "no such
record" for the new key. With the DS in place they would reject these. RFC 7583 section 3.3.5 puts it this way: no DS until
no resolver can see it without also getting the matching key. Wait the longest TTL in the new zone, counting its NS records
and the SOA minimum, from the moment every new server answers with the DNSKEY. Give that number to `plan` as `--new-ttl`.

Note the DS TTL (`delegation` shows it) before removing the DS, and the time when `delegation` first shows it gone. After
that nothing outside tells you how long resolvers will still hold it, so a later `plan --live` needs both:
`plan old.txt --live --ds-removed 2027-01-11T10:30+01:00 --ds-ttl 86400`. Without the time, `--ds yes --ds-ttl 86400` counts the
whole wait again from now. A zone that still has a DNSKEY while the parent has no DS often means the DS was just removed; `plan`
then leaves the switch date open until you say which it is.

Provider buttons that say "disable DNSSEC" may remove the signatures and the DS in one go. Look for a separate step at
the registrar, and check with `delegation` which happened.

Already switched with the old DS in place? Remove the DS at the registrar now. Failures stop as caches expire, within the DS
TTL. Going back to the old name servers also works if the old zone is still signed, but takes the NS TTL.

## Going back

- Before the switch: nothing to undo.
- One wrong or missing record after the switch: correct it at the new provider. That takes the record's TTL, or the SOA
  minimum if the record was missing.
- The new provider as a whole does not work: set the old name servers again. Full effect takes the longer of the parent NS TTL and
  the NS TTL in the new zone. This only works while the old zone still exists.
- If a new DS was already added, remove it and wait its TTL first.

## Name servers inside the domain

If `example.com` uses `ns1.example.com`, the registrar stores that host's address (glue). Create or change host objects at
the registrar before the switch, and also have the A/AAAA records in the zone. `GLUE_MISSING` in `lint` covers delegated
subdomains; addresses of the apex servers at the registry must be checked there.

## What does not come across in an export

| At the old provider | What happens | What to do |
|---|---|---|
| Cloudflare proxied record | The export has the origin address; public answers show Cloudflare's | Check that the origin has its own certificate and can be reached directly |
| CNAME at the domain itself, ALIAS, ANAME | No standard type; import fails or is dropped | Use the new provider's version, or A/AAAA |
| URL redirect, web forwarding | The old provider runs a small web server for it | Set up the redirect elsewhere first |
| Mail forwarding | The MX points at the old provider's own servers | Move the mailboxes or forwards first |
| Weighted, geo or failover answers | An export shows one answer or a private format | Rebuild, or choose one answer |
| TTL "automatic" | Cloudflare writes TTL 1 | Set a number |
| API tokens for certificate renewal or dynamic DNS | Renewals fail weeks later | Change the client's DNS plugin and credentials |

## After a move that went wrong

1. `delegation DOMAIN`: are the name servers right, are any old ones left, is there a DS?
2. `verify FILE --new NS` with the last export from the old provider.
3. Mail only: compare MX, SPF, DKIM selectors and DMARC. Senders usually retry for days, so a quick correction
   loses little.
4. Works for some people only: caches are still expiring, or old and new name servers are mixed.
