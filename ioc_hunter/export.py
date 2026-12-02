"""Turn indicators into formats other tools and people can use.

  stix       STIX 2.1 bundle (OASIS standard for sharing threat intel; imported by MISP,
             OpenCTI, many SIEM/TIPs). Indicators get STIX patterns; CVEs become
             vulnerability objects and ATT&CK IDs become attack-pattern objects.
  csv / json for spreadsheets and scripts
  blocklist  plain values, one per line, for a firewall / proxy / EDR block list
  md         a defanged table that is safe to paste into a ticket or email
"""
from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import datetime, timezone
from typing import Callable

from .extract import defang
from .models import Indicator

STIX_PATTERNS = {
    "ipv4": "[ipv4-addr:value = '{v}']",
    "domain": "[domain-name:value = '{v}']",
    "url": "[url:value = '{v}']",
    "email": "[email-addr:value = '{v}']",
    "md5": "[file:hashes.MD5 = '{v}']",
    "sha1": "[file:hashes.'SHA-1' = '{v}']",
    "sha256": "[file:hashes.'SHA-256' = '{v}']",
}


def _stix_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def to_stix(indicators: list[Indicator], report_name: str = "ioc-hunter export",
            now: datetime | None = None, new_id: Callable[[], str] = lambda: str(uuid.uuid4())) -> dict:
    now_s = _ts(now or datetime.now(timezone.utc))
    objects: list[dict] = []
    for ind in indicators:
        common = {"spec_version": "2.1", "created": now_s, "modified": now_s}
        if ind.type in STIX_PATTERNS:
            if ind.internal:
                continue
            obj = {
                "type": "indicator", "id": f"indicator--{new_id()}", **common,
                "name": f"{ind.type}: {defang(ind.value, ind.type)}",
                "pattern": STIX_PATTERNS[ind.type].format(v=_stix_escape(ind.value)),
                "pattern_type": "stix", "valid_from": now_s,
                "indicator_types": ["malicious-activity"] if ind.verdict in ("malicious", "suspicious")
                else ["unknown"],
            }
            if ind.context:
                obj["description"] = ind.context
        elif ind.type == "cve":
            obj = {"type": "vulnerability", "id": f"vulnerability--{new_id()}", **common, "name": ind.value,
                   "external_references": [{"source_name": "cve", "external_id": ind.value}]}
        elif ind.type == "attack_technique":
            url = "https://attack.mitre.org/techniques/" + ind.value.replace(".", "/") + "/"
            obj = {"type": "attack-pattern", "id": f"attack-pattern--{new_id()}", **common, "name": ind.value,
                   "external_references": [{"source_name": "mitre-attack", "external_id": ind.value, "url": url}]}
        else:
            continue
        objects.append(obj)
    report = {
        "type": "report", "id": f"report--{new_id()}", "spec_version": "2.1", "created": now_s,
        "modified": now_s, "name": report_name, "published": now_s, "report_types": ["threat-report"],
        "object_refs": [o["id"] for o in objects],
    }
    return {"type": "bundle", "id": f"bundle--{new_id()}", "objects": objects + ([report] if objects else [])}


def to_csv(indicators: list[Indicator]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["type", "value", "verdict", "count", "internal", "sources", "context"])
    for i in indicators:
        writer.writerow([i.type, i.value, i.verdict, i.count, i.internal, ";".join(i.sources), i.context])
    return buf.getvalue()


def to_json(indicators: list[Indicator]) -> str:
    return json.dumps([i.to_dict() for i in indicators], indent=2)


def to_blocklist(indicators: list[Indicator], types: list[str] | None = None) -> str:
    chosen = [i.value for i in indicators
              if i.huntable and (not types or i.type in types) and i.verdict != "clean"]
    return "\n".join(chosen) + ("\n" if chosen else "")


def to_markdown(indicators: list[Indicator], title: str = "Indicators of compromise") -> str:
    lines = [f"# {title}", "", "Values are defanged ([.] and hxxp) so they cannot be clicked.", "",
             "| Type | Indicator | Verdict | Seen | Note |", "|---|---|---|---|---|"]
    for i in indicators:
        note = "internal address" if i.internal else "; ".join(
            f"{p}: {r['summary']}" for p, r in i.enrichment.items())
        lines.append(f"| {i.type} | `{defang(i.value, i.type)}` | {i.verdict} | {i.count} | "
                     f"{note.replace('|', '/')} |")
    return "\n".join(lines) + "\n"
