import json
import subprocess
import sys
from pathlib import Path

from mailauthaudit.cli import main

ROOT = Path(__file__).resolve().parents[1]


def test_example_zone_end_to_end(tmp_path):
    subprocess.run([sys.executable, str(ROOT / "examples" / "build_example.py")], check=True)
    out = tmp_path / "r.json"
    code = main([str(ROOT / "examples" / "acme.zone"), "--format", "json", "--out", str(out)])
    data = {d["domain"]: d for d in json.loads(out.read_text())}
    assert code == 1
    assert data["acme-retail.example"]["grade"] == "A"
    assert data["acme-mail.example"]["spf_lookups"] == 12 and data["acme-mail.example"]["grade"] == "F"
    assert data["acme-parked.example"]["grade"] == "C"


def test_fail_on_threshold_and_errors(tmp_path, capsys):
    z = tmp_path / "ok.zone"
    z.write_text('$ORIGIN ok.example.\n@ IN MX 10 mx.ok.example.\n@ IN TXT "v=spf1 mx ~all"\n'
                 '_dmarc IN TXT "v=DMARC1; p=none; rua=mailto:d@ok.example"\n')
    assert main([str(z), "--fail-on", "high"]) == 0      # only medium findings (p=none, no DKIM)
    assert main([str(z), "--fail-on", "medium"]) == 1
    assert main([str(tmp_path / "missing.zone")]) == 2
    empty = tmp_path / "empty.zone"
    empty.write_text("$ORIGIN e.example.\n@ IN A 203.0.113.1\n")
    assert main([str(empty)]) == 2
    assert "no mail domains" in capsys.readouterr().err
