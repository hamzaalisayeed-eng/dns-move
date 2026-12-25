# Lint codes

E = error, W = warning, I = information. Errors and warnings give exit code 1. Codes do not change between versions.

## Reading the file

A line that cannot be read is left out of every check, and the result is marked INCOMPLETE.

| Code | | Meaning |
|---|---|---|
| `SYNTAX`, `UNTERMINATED_QUOTE`, `UNBALANCED_PAREN` | E | The line, or everything after an unclosed `(`, could not be read |
| `BAD_RECORD`, `BAD_NAME`, `UNKNOWN_TYPE`, `OTHER_CLASS` | E | Wrong or missing data, a label over 63 or a name over 255 bytes, a type that does not exist, a class other than IN |
| `NO_ORIGIN` | E | A relative name before any `$ORIGIN`. Pass `--origin` |
| `UNCERTAIN` | E | The line depends on an earlier one that could not be read: its owner name or `$ORIGIN` is not known. Correct the earlier line first |
| `INCLUDE_SKIPPED`, `GENERATE_SKIPPED` | E | `$INCLUDE` is not followed and `$GENERATE` is not expanded, so records are missing |
| `ENCODING` | W | Not UTF-8; read as Latin-1 |
| `ORIGIN_DIFFERS` | W | `--origin` does not match the SOA |
| `NO_TTL` | W | Some records have no TTL that the file makes certain, so the importer chooses. `plan` then calls the wait unknown |
| `SOA_NO_DOT` | I | The SOA name lacks its final dot and was read as the full domain |

## Structure

| Code | | Meaning |
|---|---|---|
| `DOUBLED_ORIGIN` | E | `www.example.com.example.com.`: a missing trailing dot |
| `NAME_NOT_ASCII` | E | A name with accents or other scripts, which must be written as `xn--` |
| `OUT_OF_ZONE` | E | The name does not belong to this domain |
| `CNAME_AT_APEX`, `CNAME_CONFLICT`, `CNAME_MULTIPLE`, `CNAME_LOOP` | E | A CNAME must be the only record at its name (RFC 1034 section 3.6.2) |
| `SOA_PLACE` | E | More than one SOA, or one below the apex. The repeated SOA at the end of a zone transfer is fine |
| `WILDCARD_OCTAL` | E | `\052` at the start of a name. Route 53 tools mean `*`; the standard reads it as `4` |
| `TTL_RANGE` | E | Over 2147483647 |
| `TTL_MISMATCH` | W | Different TTLs in one record set (RFC 2181 section 5.2) |
| `BELOW_DELEGATION` | W | The name is delegated away, so the record is never served |
| `PSEUDO_TYPE` | W | ALIAS, ANAME and similar provider features |
| `PROXIED` | W | Behind the Cloudflare proxy, according to the export's own comment |
| `NO_SOA`, `DUPLICATE`, `TTL_AUTO` | I | No SOA; the same record twice; Cloudflare's TTL 1 |

## Targets

| Code | | Meaning |
|---|---|---|
| `TARGET_IS_IP` | E | MX, NS, CNAME or SRV pointing at an address |
| `MX_TO_CNAME`, `NS_TO_CNAME` | E | Forbidden by RFC 2181 section 10.3 |
| `SRV_TO_CNAME` | W | Forbidden by RFC 2782, though it often works |
| `TARGET_MISSING` | W | The target is inside this domain but has no record in the file. Not reported when a wildcard, delegation or DNAME covers it, or when the file is incomplete |
| `GLUE_MISSING` | E | A delegated subdomain's server is inside it and has no address |
| `NULL_MX_MIXED` | E | `MX 0 .` next to a real MX (RFC 7505) |

## TXT and mail

| Code | | Meaning |
|---|---|---|
| `STRING_TOO_LONG` | E | One string over 255 bytes. Several strings in one record are fine; readers join them |
| `TXT_CUT_AT_SEMICOLON` | E | Unquoted text, cut at `;` |
| `TXT_UNQUOTED` | W | Unquoted text with spaces, which are lost |
| `TXT_LITERAL_QUOTES` | W | The value contains its own quote marks |
| `SPF_MULTIPLE`, `SPF_SYNTAX`, `SPF_JOIN` | E | Two SPF records; an unknown term; two strings that join without a space |
| `SPF_LOOKUPS` | E | More than 10 lookups are certain from this file alone. Includes that lead back to themselves count too |
| `SPF_LOOKUPS_UNKNOWN` | I | Includes outside the file were not followed, so the total is unknown |
| `SPF_PASS_ALL`, `SPF_AFTER_ALL`, `SPF_TYPE99` | W | `+all`; terms after `all`; the retired SPF type |
| `DMARC_SYNTAX`, `DMARC_MULTIPLE` | E | Ignored by receivers, in full or in part (RFC 9989) |
| `DMARC_NO_POLICY`, `DMARC_PLACE` | W | No `p=`; not at `_dmarc` |
| `DMARC_PCT` | I | `pct` was removed by RFC 9989 |
| `DKIM_SYNTAX`, `DKIM_KEY_BROKEN` | E | No `p=`; the key does not decode in full, usually because it was cut |
| `DKIM_KEY_WEAK` | W | RSA under 1024 bits |
| `DKIM_REVOKED` | I | Empty `p=` |

## Certificates

| Code | | Meaning |
|---|---|---|
| `CAA_SYNTAX` | E/W | A malformed `issue` value forbids all certificates (RFC 8659 section 4.2); `iodef` without an address type is W |
| `CAA_CUT_AT_SEMICOLON` | E | Unquoted value, so a restriction such as `validationmethods` became a comment |
| `CAA_TAG` | E/W | Unknown tag. E when the critical flag is set |

## Not checked

The meaning of SRV, TLSA, SSHFP and NAPTR values, whether a target outside the domain exists, signatures, and whether any
service behind a record works. LOC and a few rare types are kept as text: `diff` compares their text, and `verify`
lists them as not checked.
