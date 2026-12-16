"""Load DNS records from an export you already have: a BIND zone file, JSON or CSV.

The tool never queries DNS itself. Auditing an export keeps runs reproducible,
works in CI before a change is applied, and keeps it to domains you control.
"""

from __future__ import annotations

import csv
import json
import re
from dataclasses import dataclass
from pathlib import Path

RTYPES = {"TXT", "MX", "A", "AAAA", "CNAME", "NS", "SOA", "SPF", "CAA", "SRV", "PTR"}


@dataclass(frozen=True)
class Record:
    name: str   # fully qualified, lower case, no trailing dot
    type: str
    value: str  # TXT strings are already joined


def norm_name(name: str, origin: str = "") -> str:
    name = name.strip()
    if name in ("@", ""):
        return origin.rstrip(".").lower()
    if name.endswith("."):
        return name.rstrip(".").lower()
    if origin:
        return f"{name}.{origin.rstrip('.')}".lower()
    return name.lower()


def join_txt(value: str) -> str:
    """'"v=spf1 include:a" " -all"' -> 'v=spf1 include:a -all' (DNS joins strings with no separator)."""
    value = value.strip()
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', value)
    if parts:
        return "".join(p.replace('\\"', '"') for p in parts)
    return value


def _strip_comment(line: str) -> str:
    out, quoted = [], False
    for ch in line:
        if ch == '"':
            quoted = not quoted
        if ch == ";" and not quoted:
            break
        out.append(ch)
    return "".join(out)


def parse_zone(text: str, origin: str = "") -> list[Record]:
    """Small BIND zone parser: $ORIGIN, @, relative names, TTL/class columns and ( ) continuations."""
    records: list[Record] = []
    last_name = origin
    buf, depth = "", 0
    logical: list[str] = []
    for raw in text.splitlines():
        line = _strip_comment(raw)
        if not line.strip() and depth == 0:
            continue
        depth += line.count("(") - line.count(")")
        buf += " " + line if buf else line
        if depth <= 0:
            logical.append(buf.replace("(", " ").replace(")", " "))
            buf, depth = "", 0
    for line in logical:
        if line.strip().upper().startswith("$ORIGIN"):
            origin = line.split()[1]
            last_name = origin
            continue
        if line.strip().startswith("$"):
            continue
        starts_blank = line[:1] in (" ", "\t")
        tokens = re.findall(r'"(?:[^"\\]|\\.)*"|\S+', line)
        if not tokens:
            continue
        if starts_blank:
            name = last_name
        else:
            name = norm_name(tokens.pop(0), origin)
            last_name = name
        # skip TTL and class
        while tokens and (tokens[0].isdigit() or tokens[0].upper() in ("IN", "CH", "HS")):
            tokens.pop(0)
        if not tokens or tokens[0].upper() not in RTYPES:
            continue
        rtype = tokens.pop(0).upper()
        value = " ".join(tokens)
        if rtype in ("TXT", "SPF"):
            value = join_txt(value)
        records.append(Record(norm_name(name, "") if name else norm_name("@", origin), rtype, value))
    return records


def parse_json(data) -> list[Record]:
    """Accepts [{"name","type","value"|"content"|"data"}] or {"records": [...]} (Cloudflare/Route53-style exports)."""
    rows = data.get("records", data.get("result", [])) if isinstance(data, dict) else data
    out = []
    for r in rows:
        value = r.get("value", r.get("content", r.get("data", "")))
        if isinstance(value, list):
            value = " ".join(f'"{v}"' if not str(v).startswith('"') else str(v) for v in value)
        rtype = str(r["type"]).upper()
        value = join_txt(str(value)) if rtype in ("TXT", "SPF") else str(value)
        out.append(Record(norm_name(r["name"]), rtype, value))
    return out


def parse_csv(text: str) -> list[Record]:
    out = []
    for r in csv.DictReader(text.splitlines()):
        rtype = r["type"].strip().upper()
        value = r["value"]
        out.append(Record(norm_name(r["name"]), rtype, join_txt(value) if rtype in ("TXT", "SPF") else value.strip()))
    return out


def load_records(path: str | Path, origin: str = "") -> list[Record]:
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix.lower() == ".json":
        return parse_json(json.loads(text))
    if p.suffix.lower() == ".csv":
        return parse_csv(text)
    return parse_zone(text, origin=origin)


def txt(records: list[Record], name: str) -> list[str]:
    name = name.lower().rstrip(".")
    return [r.value for r in records if r.name == name and r.type in ("TXT", "SPF")]


def has(records: list[Record], name: str, rtype: str) -> bool:
    name = name.lower().rstrip(".")
    return any(r.name == name and r.type == rtype for r in records)
