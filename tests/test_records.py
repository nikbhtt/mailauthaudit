import json

from mailauthaudit.records import join_txt, load_records, parse_json, parse_zone


def test_join_txt_concatenates_without_separator():
    assert join_txt('"v=spf1 include:a.example" " -all"') == "v=spf1 include:a.example -all"
    assert join_txt("v=spf1 -all") == "v=spf1 -all"


def test_zone_parser_handles_origin_relative_names_and_continuations():
    zone = """$ORIGIN shop.example.
$TTL 300
@ 3600 IN MX 10 mx.shop.example. ; primary
   IN TXT "v=spf1 mx -all"
_dmarc IN TXT ( "v=DMARC1; "
                "p=reject" )
mail.other.example. IN TXT "v=spf1 -all"
"""
    recs = parse_zone(zone)
    names = {(r.name, r.type) for r in recs}
    assert ("shop.example", "MX") in names
    assert ("shop.example", "TXT") in names          # blank owner reuses the previous name
    assert ("mail.other.example", "TXT") in names     # absolute name
    dm = [r for r in recs if r.name == "_dmarc.shop.example"][0]
    assert dm.value == "v=DMARC1; p=reject"


def test_semicolon_inside_quotes_is_not_a_comment():
    recs = parse_zone('$ORIGIN a.example.\n_dmarc IN TXT "v=DMARC1; p=none; rua=mailto:x@a.example"\n')
    assert recs[0].value.endswith("rua=mailto:x@a.example")


def test_json_and_csv_exports(tmp_path):
    j = tmp_path / "dns.json"
    j.write_text(json.dumps({"result": [{"name": "a.example.", "type": "txt", "content": '"v=spf1" " -all"'}]}))
    assert load_records(j)[0].value == "v=spf1 -all"
    c = tmp_path / "dns.csv"
    c.write_text('name,type,value\nb.example,MX,10 mx.b.example\nb.example,TXT,"""v=spf1 mx -all"""\n')
    recs = load_records(c)
    assert [r.type for r in recs] == ["MX", "TXT"] and recs[1].value == "v=spf1 mx -all"
    assert parse_json([{"name": "x.example", "type": "TXT", "value": ["v=spf1", " -all"]}])[0].value == "v=spf1 -all"
