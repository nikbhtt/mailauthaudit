from __future__ import annotations

import json

from .audit import DomainReport


def to_markdown(reports: list[DomainReport]) -> str:
    lines = ["# Email authentication audit", ""]
    lines.append("| Domain | Grade | SPF lookups | DKIM selectors | Critical | High | Medium |")
    lines.append("|---|---|---|---|---|---|---|")
    for r in reports:
        c = {s: sum(f.severity == s for f in r.findings) for s in ("critical", "high", "medium")}
        lk = "-" if r.spf_lookups is None else f"{r.spf_lookups}/10"
        lines.append(f"| {r.domain} | {r.grade} | {lk} | {', '.join(r.dkim_selectors) or '-'} | {c['critical']} | {c['high']} | {c['medium']} |")
    for r in reports:
        lines += ["", f"## {r.domain} (grade {r.grade})", ""]
        if not r.findings:
            lines.append("No issues found.")
        for f in r.findings:
            lines.append(f"- **{f.severity.upper()}** [{f.check}] {f.message}")
            if f.fix:
                lines.append(f"  - Fix: `{f.fix}`")
    return "\n".join(lines) + "\n"


def to_json(reports: list[DomainReport]) -> str:
    return json.dumps([
        {"domain": r.domain, "grade": r.grade, "spf_lookups": r.spf_lookups, "dkim_selectors": r.dkim_selectors,
         "findings": [f.to_dict() for f in r.findings]}
        for r in reports
    ], indent=2)
