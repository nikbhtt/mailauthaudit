import pytest

from mailauthaudit.audit import audit_domain, audit_all, count_lookups
from mailauthaudit.dkimkey import KeyError_, fake_rsa_p, rsa_bits
from mailauthaudit.records import Record


def R(name, rtype, value):
    return Record(name, rtype, value)


def checks(rep):
    return {(f.check, f.severity) for f in rep.findings}


def msgs(rep):
    return " ".join(f.message for f in rep.findings)


GOOD = [
    R("good.example", "MX", "10 mx.good.example."),
    R("good.example", "TXT", "v=spf1 ip4:203.0.113.0/24 -all"),
    R("_dmarc.good.example", "TXT", "v=DMARC1; p=reject; rua=mailto:d@good.example"),
    R("s1._domainkey.good.example", "TXT", "v=DKIM1; k=rsa; p=" + fake_rsa_p(2048)),
]


def test_well_configured_domain_gets_grade_a_and_no_findings():
    rep = audit_domain(GOOD, "good.example")
    assert rep.findings == [] and rep.grade == "A" and rep.spf_lookups == 0


@pytest.mark.parametrize("spf,sev,needle", [
    ("v=spf1 +all", "critical", "+all"),
    ("v=spf1 mx ?all", "high", "?all"),
    ("v=spf1 mx", "medium", "No 'all'"),
    ("v=spf1 ip4:0.0.0.0/0 -all", "critical", "whole internet"),
    ("v=spf1 ptr -all", "medium", "deprecated"),
    ("v=spf1 inlcude:x.example -all", "high", "not a valid SPF mechanism"),
])
def test_spf_policy_mistakes(spf, sev, needle):
    recs = [r for r in GOOD if not (r.name == "good.example" and r.type == "TXT")] + [R("good.example", "TXT", spf)]
    rep = audit_domain(recs, "good.example")
    assert ("spf", sev) in checks(rep) and needle in msgs(rep)


def test_two_spf_records_is_permerror():
    recs = GOOD + [R("good.example", "TXT", "v=spf1 include:other.example -all")]
    rep = audit_domain(recs, "good.example")
    assert ("spf", "critical") in checks(rep) and "2 SPF records" in msgs(rep)


def test_lookup_count_follows_nested_includes_and_flags_over_limit():
    recs = [R("big.example", "MX", "10 mx"),
            R("big.example", "TXT", "v=spf1 a mx include:p1.example include:p2.example ~all"),
            R("p1.example", "TXT", "v=spf1 include:n1.example include:n2.example include:n3.example -all"),
            R("p2.example", "TXT", "v=spf1 include:p1.example exists:%{i}.x.example a mx -all")]
    n, unresolved = count_lookups(recs, "big.example")
    # big: a, mx, include:p1, include:p2 = 4
    # p1 (evaluated twice, from big and from p2): 3 includes each = 6
    # p2: include:p1, exists, a, mx = 4
    assert n == 14 and set(unresolved) == {"n1.example", "n2.example", "n3.example"}
    rep = audit_domain(recs, "big.example")
    assert "14 DNS lookups" in msgs(rep) and rep.grade in ("D", "F")


def test_missing_spf_suggests_null_record_for_parked_domain():
    rep = audit_domain([R("parked.example", "A", "203.0.113.5")], "parked.example")
    fixes = " ".join(f.fix for f in rep.findings)
    assert '"v=spf1 -all"' in fixes
    assert ("dmarc", "high") in checks(rep)


def test_dmarc_weaknesses():
    base = [r for r in GOOD if not r.name.startswith("_dmarc")]
    rep = audit_domain(base + [R("_dmarc.good.example", "TXT", "v=DMARC1; p=none")], "good.example")
    assert "p=none" in msgs(rep) and "No rua=" in msgs(rep)
    rep = audit_domain(base + [R("_dmarc.good.example", "TXT", "v=DMARC1; p=reject; sp=none; pct=25; rua=mailto:a@good.example")], "good.example")
    assert "sp=none is weaker" in msgs(rep) and "pct=25" in msgs(rep)
    two = base + [R("_dmarc.good.example", "TXT", "v=DMARC1; p=reject"), R("_dmarc.good.example", "TXT", "v=DMARC1; p=none")]
    assert ("dmarc", "critical") in checks(audit_domain(two, "good.example"))


def test_external_rua_needs_authorisation_record():
    base = [r for r in GOOD if not r.name.startswith("_dmarc")]
    rec = R("_dmarc.good.example", "TXT", "v=DMARC1; p=reject; rua=mailto:x@vendor.example")
    assert "must publish good.example._report._dmarc.vendor.example" in msgs(audit_domain(base + [rec], "good.example"))
    auth = R("good.example._report._dmarc.vendor.example", "TXT", "v=DMARC1")
    assert "vendor.example" not in msgs(audit_domain(base + [rec, auth], "good.example"))


def test_dkim_key_size_test_mode_and_revocation():
    base = [r for r in GOOD if "_domainkey" not in r.name]
    keys = [R("weak._domainkey.good.example", "TXT", "v=DKIM1; p=" + fake_rsa_p(512)),
            R("mid._domainkey.good.example", "TXT", "v=DKIM1; t=y; p=" + fake_rsa_p(1024)),
            R("gone._domainkey.good.example", "TXT", "v=DKIM1; p="),
            R("bad._domainkey.good.example", "TXT", "v=DKIM1; p=!!notbase64"),
            R("sel1._domainkey.good.example", "CNAME", "sel1.provider.example.")]
    rep = audit_domain(base + keys, "good.example")
    m = msgs(rep)
    assert "512-bit" in m and "1024-bit" in m and "test mode" in m and "revoked" in m and "cannot be parsed" in m
    assert "sel1" not in m  # CNAME-delegated selector is not flagged
    assert rep.dkim_selectors == ["bad", "gone", "mid", "sel1", "weak"]


def test_rsa_bits_reads_spki_and_rejects_garbage():
    for bits in (512, 1024, 2048, 4096):
        assert rsa_bits(fake_rsa_p(bits)) == bits
    with pytest.raises(KeyError_):
        rsa_bits("AAAA")


def test_include_loop_terminates():
    recs = [R("a.example", "TXT", "v=spf1 include:b.example -all"), R("b.example", "TXT", "v=spf1 include:a.example -all")]
    assert count_lookups(recs, "a.example")[0] == 2


def test_audit_all_discovers_mail_domains_only():
    recs = GOOD + [R("www.good.example", "CNAME", "good.example."), R("_spf.vendor.example", "TXT", "v=spf1 -all")]
    assert [r.domain for r in audit_all(recs)] == ["good.example"]
