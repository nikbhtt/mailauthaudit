"""SPF, DMARC and DKIM checks. Each finding carries a severity, a plain explanation and a fix."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field

from .dkimkey import KeyError_, rsa_bits
from .records import Record, has, txt

SEVERITY = {"critical": 3, "high": 2, "medium": 1, "info": 0}
SPF_LOOKUP_LIMIT = 10  # RFC 7208 4.6.4
SPF_MECHS = {"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"}
LOOKUP_MECHS = {"include", "a", "mx", "ptr", "exists"}


@dataclass
class Finding:
    domain: str
    check: str
    severity: str
    message: str
    fix: str = ""

    def to_dict(self):
        return asdict(self)


@dataclass
class DomainReport:
    domain: str
    findings: list[Finding] = field(default_factory=list)
    spf_lookups: int | None = None
    dkim_selectors: list[str] = field(default_factory=list)

    @property
    def grade(self) -> str:
        pts = 100
        for f in self.findings:
            pts -= {"critical": 45, "high": 25, "medium": 10, "info": 0}[f.severity]
        for g, floor in (("A", 90), ("B", 75), ("C", 55), ("D", 35)):
            if pts >= floor:
                return g
        return "F"

    def add(self, check, severity, message, fix=""):
        self.findings.append(Finding(self.domain, check, severity, message, fix))


# ---------------------------------------------------------------- SPF

def spf_records(records: list[Record], name: str) -> list[str]:
    return [v for v in txt(records, name) if v.lower().startswith("v=spf1")]


def _terms(spf: str) -> list[str]:
    return spf.split()[1:]


def _mech(term: str):
    """'~all' -> ('~', 'all', None); 'include:x.com' -> ('+', 'include', 'x.com'); 'redirect=x' -> (None, 'redirect', 'x')."""
    if "=" in term and ":" not in term.split("=", 1)[0]:
        k, v = term.split("=", 1)
        return None, k.lower(), v
    q = "+"
    if term[:1] in "+-~?":
        q, term = term[0], term[1:]
    name, _, arg = term.partition(":")
    if "/" in name and not arg:
        name = name.split("/", 1)[0]
    return q, name.lower(), arg or None


def count_lookups(records: list[Record], domain: str, seen: set | None = None) -> tuple[int, list[str]]:
    """Count DNS-querying terms (RFC 7208 4.6.4), following include/redirect into records in the export.

    Returns (count, unresolved) where unresolved lists included domains not in the export;
    each of those counts as at least one lookup (the include itself).
    """
    # `seen` holds the include chain currently being evaluated. A domain included twice from
    # different places is counted twice (receivers evaluate it twice); only a loop is cut.
    seen = seen if seen is not None else set()
    if domain in seen:
        return 0, []
    recs = spf_records(records, domain)
    if len(recs) != 1:
        return 0, ([domain] if not recs else [])
    seen = seen | {domain}
    count, unresolved = 0, []
    for term in _terms(recs[0]):
        q, name, arg = _mech(term)
        if name in LOOKUP_MECHS or name == "redirect":
            count += 1
            if name in ("include", "redirect") and arg:
                target = arg.lower().rstrip(".")
                if spf_records(records, target):
                    c, u = count_lookups(records, target, seen)
                    count += c
                    unresolved += u
                else:
                    unresolved.append(target)
    return count, unresolved


def check_spf(records: list[Record], rep: DomainReport) -> None:
    d = rep.domain
    recs = spf_records(records, d)
    has_mx = has(records, d, "MX")
    if not recs:
        if has_mx:
            rep.add("spf", "high", "No SPF record, so any server can claim to send mail for this domain.",
                    f'{d}. TXT "v=spf1 mx -all"  (then add your mail providers\' include: terms)')
        else:
            rep.add("spf", "high", "Domain sends no mail (no MX) but has no SPF record, so it can be spoofed freely.",
                    f'{d}. TXT "v=spf1 -all"  (null SPF for non-sending domains)')
        return
    if len(recs) > 1:
        rep.add("spf", "critical", f"{len(recs)} SPF records found. RFC 7208 makes this a permerror: receivers treat SPF as broken.",
                "Merge them into one TXT record that starts with v=spf1.")
        return
    spf = recs[0]
    terms = _terms(spf)
    all_q = None
    has_redirect = False
    for i, term in enumerate(terms):
        q, name, arg = _mech(term)
        if q is None:
            if name == "redirect":
                has_redirect = True
            elif name not in ("exp",) and not re.fullmatch(r"[a-z][a-z0-9_.-]*", name):
                rep.add("spf", "medium", f"Unknown modifier '{term}'.")
            continue
        if name not in SPF_MECHS:
            rep.add("spf", "high", f"'{term}' is not a valid SPF mechanism; receivers return permerror.",
                    "Check spelling, e.g. 'include:' with a colon, 'ip4:' for IPv4 ranges.")
            continue
        if name == "all":
            all_q = q
            if i != len(terms) - 1:
                rep.add("spf", "medium", "Terms after 'all' are never evaluated.", "Move 'all' to the end.")
        if name == "ptr":
            rep.add("spf", "medium", "'ptr' is deprecated (RFC 7208 5.5): slow, and many receivers ignore it.",
                    "Replace it with ip4:/ip6: ranges or include:.")
        if name in ("ip4", "ip6") and arg and name == "ip4" and arg.endswith("/0"):
            rep.add("spf", "critical", f"'{term}' authorises the whole internet.", "Use the real sending ranges.")
    if all_q == "+":
        rep.add("spf", "critical", "'+all' lets every server on the internet pass SPF for this domain.",
                "End the record with -all (or ~all while you roll out DMARC).")
    elif all_q == "?":
        rep.add("spf", "high", "'?all' is neutral: unauthorised senders are not failed.", "Use ~all or -all.")
    elif all_q is None and not has_redirect:
        rep.add("spf", "medium", "No 'all' term, so unlisted senders get a neutral result.", "End the record with -all or ~all.")
    elif all_q == "~":
        rep.add("spf", "info", "~all (softfail) marks unauthorised mail as suspicious but does not reject it; pair it with DMARC quarantine/reject, or use -all.")
    n, unresolved = count_lookups(records, d)
    rep.spf_lookups = n
    if n > SPF_LOOKUP_LIMIT:
        rep.add("spf", "critical", f"SPF needs {n} DNS lookups; the limit is {SPF_LOOKUP_LIMIT}. Receivers return permerror and SPF fails for all your mail.",
                "Remove unused include: terms, replace a/mx with ip4: ranges, or flatten one provider.")
    elif n >= SPF_LOOKUP_LIMIT - 1:
        rep.add("spf", "medium", f"SPF uses {n} of {SPF_LOOKUP_LIMIT} allowed lookups; one more provider will break it.")
    if unresolved:
        rep.add("spf", "info", "Included domains not in the export, counted as one lookup each: " + ", ".join(sorted(set(unresolved))),
                "Add their TXT records to the export for an exact count.")
    if len(spf) > 255 and not any('"' in r for r in recs):
        rep.add("spf", "info", f"SPF text is {len(spf)} characters; it must be split into strings of at most 255 in the zone.")


# ---------------------------------------------------------------- DMARC

DMARC_TAGS = {"v", "p", "sp", "rua", "ruf", "pct", "adkim", "aspf", "fo", "rf", "ri", "np"}
POLICY_RANK = {"none": 0, "quarantine": 1, "reject": 2}


def parse_tags(value: str) -> dict[str, str]:
    tags = {}
    for part in value.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return tags


def check_dmarc(records: list[Record], rep: DomainReport) -> None:
    d = rep.domain
    name = f"_dmarc.{d}"
    recs = [v for v in txt(records, name) if v.lower().replace(" ", "").startswith("v=dmarc1")]
    if not recs:
        rep.add("dmarc", "high", "No DMARC record: receivers have no policy for mail that fails SPF and DKIM, and you get no reports.",
                f'{name}. TXT "v=DMARC1; p=none; rua=mailto:dmarc@{d}"  (start with p=none, move to quarantine/reject)')
        return
    if len(recs) > 1:
        rep.add("dmarc", "critical", "More than one DMARC record: receivers ignore DMARC entirely.", "Keep exactly one.")
        return
    tags = parse_tags(recs[0])
    for k in tags:
        if k not in DMARC_TAGS:
            rep.add("dmarc", "medium", f"Unknown DMARC tag '{k}'.")
    p = tags.get("p", "").lower()
    if p not in POLICY_RANK:
        rep.add("dmarc", "high", f"Missing or invalid p= ('{p}'); the record is invalid.", "Set p=none, quarantine or reject.")
        return
    if p == "none":
        rep.add("dmarc", "medium", "p=none only monitors: spoofed mail is still delivered.",
                "After reviewing reports, move to p=quarantine, then p=reject.")
    sp = tags.get("sp", "").lower()
    if sp and sp in POLICY_RANK and POLICY_RANK[sp] < POLICY_RANK[p]:
        rep.add("dmarc", "medium", f"sp={sp} is weaker than p={p}: subdomains such as billing.{d} are easier to spoof.",
                f"Set sp={p} or remove sp=.")
    if "rua" not in tags:
        rep.add("dmarc", "medium", "No rua= address, so you receive no aggregate reports and cannot see who sends as you.",
                f"Add rua=mailto:dmarc@{d}.")
    else:
        for addr in tags["rua"].split(","):
            m = re.match(r"\s*mailto:[^@]+@([^!\s]+)", addr)
            if not m:
                rep.add("dmarc", "medium", f"rua entry '{addr.strip()}' is not a mailto: URI.")
                continue
            target = m.group(1).lower().rstrip(".")
            if target != d and not target.endswith("." + d):
                auth = f"{d}._report._dmarc.{target}"
                if txt(records, auth):
                    continue
                rep.add("dmarc", "info", f"Reports go to external domain {target}; it must publish {auth} TXT \"v=DMARC1\" or reports are dropped.")
    pct = tags.get("pct")
    if pct is not None:
        try:
            pv = int(pct)
            if pv < 100 and p != "none":
                rep.add("dmarc", "info", f"pct={pv}: the policy applies to only {pv}% of failing mail.", "Raise to 100 once reports are clean.")
            if not 0 <= pv <= 100:
                rep.add("dmarc", "medium", f"pct={pv} is out of range 0-100.")
        except ValueError:
            rep.add("dmarc", "medium", f"pct='{pct}' is not a number.")


# ---------------------------------------------------------------- DKIM

def dkim_selectors(records: list[Record], domain: str) -> list[str]:
    suffix = f"._domainkey.{domain}"
    return sorted({r.name[: -len(suffix)] for r in records if r.name.endswith(suffix) and r.type in ("TXT", "CNAME")})


def check_dkim(records: list[Record], rep: DomainReport, selectors: list[str] | None = None) -> None:
    d = rep.domain
    sels = selectors or dkim_selectors(records, d)
    rep.dkim_selectors = sels
    if not sels:
        if has(records, d, "MX"):
            rep.add("dkim", "medium", "No DKIM selectors found in the export (selector._domainkey).",
                    "Enable DKIM signing in your mail provider and publish its key; pass --selector if it lives elsewhere.")
        return
    for s in sels:
        name = f"{s}._domainkey.{d}"
        vals = txt(records, name)
        if not vals:
            if has(records, name, "CNAME"):
                continue  # delegated to the provider (e.g. selector1._domainkey CNAME ...), checked there
            rep.add("dkim", "high", f"Selector '{s}' has no TXT record.")
            continue
        tags = parse_tags(vals[0])
        if tags.get("v", "DKIM1") != "DKIM1":
            rep.add("dkim", "high", f"Selector '{s}': v= must be DKIM1.")
        if "y" in tags.get("t", "").split(":"):
            rep.add("dkim", "medium", f"Selector '{s}' is in test mode (t=y): receivers may treat failures as passes.",
                    "Remove t=y once signing works.")
        p = tags.get("p")
        if p is None:
            rep.add("dkim", "high", f"Selector '{s}' has no p= key.")
            continue
        if p == "":
            rep.add("dkim", "info", f"Selector '{s}' is revoked (empty p=).")
            continue
        if tags.get("k", "rsa").lower() == "ed25519":
            continue
        try:
            bits = rsa_bits(p)
        except KeyError_ as exc:
            rep.add("dkim", "high", f"Selector '{s}': key cannot be parsed ({exc}).")
            continue
        if bits < 1024:
            rep.add("dkim", "critical", f"Selector '{s}' uses a {bits}-bit RSA key, which can be factored; signatures can be forged.",
                    "Rotate to a 2048-bit key.")
        elif bits < 2048:
            rep.add("dkim", "medium", f"Selector '{s}' uses a {bits}-bit RSA key; 2048 is the current recommendation.",
                    "Rotate to a 2048-bit key at the next key change.")


# ---------------------------------------------------------------- entry points

def audit_domain(records: list[Record], domain: str, selectors: list[str] | None = None) -> DomainReport:
    rep = DomainReport(domain.lower().rstrip("."))
    check_spf(records, rep)
    check_dmarc(records, rep)
    check_dkim(records, rep, selectors)
    rep.findings.sort(key=lambda f: (-SEVERITY[f.severity], f.check))
    return rep


def mail_domains(records: list[Record]) -> list[str]:
    """Domains worth auditing: anything with MX or SPF, plus apexes that have a _dmarc record."""
    out = set()
    for r in records:
        if r.type == "MX" or (r.type in ("TXT", "SPF") and r.value.lower().startswith("v=spf1")):
            if "._domainkey." not in r.name and not r.name.startswith("_"):
                out.add(r.name)
        if r.name.startswith("_dmarc."):
            out.add(r.name[len("_dmarc."):])
    return sorted(out)


def audit_all(records: list[Record], domains: list[str] | None = None) -> list[DomainReport]:
    return [audit_domain(records, d) for d in (domains or mail_domains(records))]
