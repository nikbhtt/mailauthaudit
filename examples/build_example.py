"""Regenerate examples/acme.zone: three made-up domains of a small online shop.

  acme-retail.example   well configured (SPF -all, DMARC reject, 2048-bit DKIM)
  acme-mail.example     typical drift: 12 SPF lookups, p=none, 1024-bit key in test mode, +old 512-bit selector
  acme-parked.example   bought for branding, never sends mail, no SPF/DMARC at all
Keys are structurally valid placeholders, not usable keys.
"""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mailauthaudit.dkimkey import fake_rsa_p  # noqa: E402


def split255(s):
    return " ".join(f'"{s[i:i + 255]}"' for i in range(0, len(s), 255))


def main(out: Path):
    k2048, k1024, k512 = fake_rsa_p(2048), fake_rsa_p(1024), fake_rsa_p(512)
    providers = ["_spf.mailhost.example", "spf.crm.example", "spf.helpdesk.example", "mail.invoicing.example",
                 "spf.newsletter.example", "spf.payroll.example", "spf.ticketing.example", "spf.survey.example"]
    lines = [
        "; Example zone export for mailauthaudit (made-up domains)",
        "$ORIGIN acme-retail.example.",
        "$TTL 3600",
        "@          IN MX 10 mx1.mailhost.example.",
        '@          IN TXT "v=spf1 include:_spf.mailhost.example ip4:203.0.113.10 -all"',
        '_dmarc     IN TXT "v=DMARC1; p=reject; rua=mailto:dmarc@acme-retail.example; adkim=s"',
        f"s2048._domainkey IN TXT ( \"v=DKIM1; k=rsa; \" {split255('p=' + k2048)} )",
        "",
        "$ORIGIN acme-mail.example.",
        "@          IN MX 10 mx1.mailhost.example.",
        "@          IN TXT \"v=spf1 a mx " + " ".join(f"include:{p}" for p in providers) + " ~all\"",
        '_dmarc     IN TXT "v=DMARC1; p=none; sp=none; rua=mailto:reports@dmarc-vendor.example"',
        f"k1._domainkey IN TXT ( \"v=DKIM1; t=y; k=rsa; \" {split255('p=' + k1024)} )",
        f"old._domainkey IN TXT ( \"v=DKIM1; k=rsa; \" {split255('p=' + k512)} )",
        "",
        "$ORIGIN acme-parked.example.",
        "@          IN A 203.0.113.50",
        "www        IN CNAME acme-parked.example.",
        "_dmarc     IN TXT \"v=DMARC1; p=quarantine; pct=50\"",
        "",
        "; provider record we know about, so its nested lookups are counted",
        "$ORIGIN mailhost.example.",
        '_spf       IN TXT "v=spf1 include:_netblocks.mailhost.example include:_netblocks2.mailhost.example ~all"',
    ]
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main(Path(__file__).with_name("acme.zone"))
