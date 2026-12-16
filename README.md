# mailauthaudit

**Find the gaps that let attackers send email as your domain, before they do.**

Invoice fraud and "CEO asks for a quick transfer" scams usually start with a spoofed sender. SPF, DKIM and DMARC stop that, but only when all three are configured correctly, and they drift as teams add a CRM, a helpdesk or a newsletter tool. Common failures:

- SPF goes over the 10-DNS-lookup limit after the eighth SaaS `include:`. Receivers then return *permerror*, and SPF silently fails for **all** your mail.
- DMARC is left at `p=none` for years, so spoofed mail is still delivered.
- An old 512- or 1024-bit DKIM key is still published.
- Parked domains bought for branding have no SPF or DMARC at all, which makes them the easiest ones to spoof.

`mailauthaudit` reads a DNS export of **your own** domains (a BIND zone file, or a JSON or CSV export from Cloudflare, Route 53 or your registrar). It checks every mail domain and gives each one a grade, findings ranked by severity, and a copy-paste fix for each finding. It makes no DNS queries and has no dependencies, so it runs the same way in CI before a DNS change goes live.

## Quick start

```bash
pip install .
python examples/build_example.py          # writes examples/acme.zone (three made-up domains)
mailauthaudit examples/acme.zone
```

```
| Domain              | Grade | SPF lookups | DKIM selectors | Critical | High | Medium |
| acme-mail.example   | F     | 12/10       | k1, old        | 2        | 0    | 3      |
| acme-parked.example | C     | -           | -              | 0        | 1    | 1      |
| acme-retail.example | A     | 3/10        | s2048          | 0        | 0    | 0      |

## acme-mail.example (grade F)
- CRITICAL [dkim] Selector 'old' uses a 512-bit RSA key, which can be factored; signatures can be forged.
- CRITICAL [spf] SPF needs 12 DNS lookups; the limit is 10. Receivers return permerror and SPF fails for all your mail.
- MEDIUM [dkim] Selector 'k1' is in test mode (t=y) ...
- MEDIUM [dmarc] p=none only monitors: spoofed mail is still delivered.
...
## acme-parked.example (grade C)
- HIGH [spf] Domain sends no mail (no MX) but has no SPF record, so it can be spoofed freely.
  - Fix: acme-parked.example. TXT "v=spf1 -all"  (null SPF for non-sending domains)
```

Options:

```bash
mailauthaudit zone.txt --origin example.in            # zone file without $ORIGIN
mailauthaudit dns.json --domain example.in --selector google   # check a known DKIM selector
mailauthaudit dns.csv --format json --out report.json
mailauthaudit zone.txt --fail-on medium              # CI gate: exit 1 on medium or worse
```

The exit code is `0` when nothing at or above `--fail-on` (default `high`) is found, `1` when findings are found, and `2` for input errors.

## Checks

| Area | Check | Severity |
|---|---|---|
| SPF | missing (with a null-SPF fix for parked domains) | high |
| SPF | more than one SPF record (permerror) | critical |
| SPF | `+all`, or `ip4:0.0.0.0/0` | critical |
| SPF | `?all`, misspelled mechanism | high |
| SPF | over 10 DNS lookups, counted through nested includes in the export | critical |
| SPF | 9–10 lookups, `ptr`, missing `all`, terms after `all` | medium |
| DMARC | missing record | high |
| DMARC | more than one record | critical |
| DMARC | `p=none`, `sp=` weaker than `p=`, no `rua=`, bad tags | medium |
| DMARC | `pct<100`, external `rua=` without its authorisation record | info |
| DKIM | RSA key under 1024 bits | critical |
| DKIM | missing TXT record, unparsable key | high |
| DKIM | 1024-bit key, test mode `t=y`, no selectors on a mail domain | medium |
| DKIM | revoked key (`p=` empty), CNAME-delegated selectors skipped | info |

## Design choices

- **Exports, not live DNS.** Auditing a file is repeatable and testable, and it works on a change *before* you apply it. It also keeps the tool scoped to domains you control. Included provider records that aren't in the export are counted as one lookup each and listed, so the count is a lower bound you can make exact.
- **Lookup counting follows RFC 7208.** `include`, `a`, `mx`, `ptr`, `exists` and `redirect` each cost one lookup, and a provider included twice is counted twice, because receivers evaluate it twice. Only include loops are cut.
- **No crypto dependency for DKIM.** The key size is read by walking just enough ASN.1 DER to reach the RSA modulus, which works for SubjectPublicKeyInfo and bare RSAPublicKey keys.
- **Fixes are concrete.** Each finding carries a record or change you can paste, such as `v=spf1 -all` for a parked domain or `rua=mailto:dmarc@your-domain`.

## Layout

```
mailauthaudit/
  records.py   zone / JSON / CSV loaders, TXT string joining
  audit.py     SPF, DMARC, DKIM checks and grading
  dkimkey.py   RSA key size from a DKIM p= value
  report.py    Markdown and JSON output
  cli.py
examples/build_example.py   generates examples/acme.zone
tests/                      pytest suite (22 tests)
```

This is an open-source demo project. All domains in the examples are made up (`.example`), and DKIM keys in the examples are placeholders, not usable keys. Only audit domains you own or administer.

## License

MIT
