"""mailauthaudit: check SPF, DKIM and DMARC in a DNS export of domains you own."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .audit import SEVERITY, audit_all, audit_domain
from .records import load_records
from .report import to_json, to_markdown


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="mailauthaudit", description=__doc__)
    p.add_argument("export", help="BIND zone file, JSON or CSV export of your DNS records")
    p.add_argument("--origin", default="", help="zone origin for zone files without $ORIGIN, e.g. example.in")
    p.add_argument("--domain", action="append", help="audit only this domain (repeatable); default: every mail domain found")
    p.add_argument("--selector", action="append", help="DKIM selector to check when it is not visible in the export")
    p.add_argument("--format", choices=["md", "json"], default="md")
    p.add_argument("--out")
    p.add_argument("--fail-on", choices=["critical", "high", "medium"], default="high")
    a = p.parse_args(argv)
    try:
        records = load_records(a.export, origin=a.origin)
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: cannot read {a.export}: {exc}", file=sys.stderr)
        return 2
    if a.domain:
        reports = [audit_domain(records, d, a.selector) for d in a.domain]
    else:
        reports = audit_all(records)
    if not reports:
        print("error: no mail domains found (no MX, SPF or _dmarc records); use --domain", file=sys.stderr)
        return 2
    text = to_json(reports) if a.format == "json" else to_markdown(reports)
    if a.out:
        Path(a.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    worst = max((SEVERITY[f.severity] for r in reports for f in r.findings), default=-1)
    return 1 if worst >= SEVERITY[a.fail_on] else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
