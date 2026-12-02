import itertools
import re
from datetime import datetime, timezone

from ioc_hunter.export import to_blocklist, to_csv, to_markdown, to_stix
from ioc_hunter.models import Indicator

NOW = datetime(2026, 12, 3, 9, 0, tzinfo=timezone.utc)
STIX_ID = re.compile(r"^[a-z-]+--[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


def sample():
    return [
        Indicator("ipv4", "203.0.113.45", verdict="malicious", context="spray from 203[.]0[.]113[.]45"),
        Indicator("ipv4", "10.0.10.57", internal=True),
        Indicator("domain", "update-check.example"),
        Indicator("url", "http://update-check.example/it's.ps1"),
        Indicator("sha256", "ab" * 32, verdict="malicious"),
        Indicator("sha1", "cd" * 20),
        Indicator("cve", "CVE-2023-4966"),
        Indicator("attack_technique", "T1059.001"),
        Indicator("domain", "good.example", verdict="clean"),
    ]


def test_stix_bundle_structure_and_patterns():
    bundle = to_stix(sample(), report_name="Grey Cedar", now=NOW)
    assert bundle["type"] == "bundle" and STIX_ID.match(bundle["id"])
    objs = bundle["objects"]
    by_type = {}
    for o in objs:
        by_type.setdefault(o["type"], []).append(o)
        assert STIX_ID.match(o["id"]) and o["id"].startswith(o["type"] + "--")
        assert o["spec_version"] == "2.1" and o["created"] == "2026-12-03T09:00:00.000Z"
    patterns = {o["pattern"] for o in by_type["indicator"]}
    assert "[ipv4-addr:value = '203.0.113.45']" in patterns
    assert "[file:hashes.'SHA-256' = '" + "ab" * 32 + "']" in patterns
    assert "[url:value = 'http://update-check.example/it\\'s.ps1']" in patterns    # quote escaped
    assert not any("10.0.10.57" in p for p in patterns)                              # internal IP left out
    assert by_type["vulnerability"][0]["external_references"][0] == {"source_name": "cve",
                                                                     "external_id": "CVE-2023-4966"}
    assert by_type["attack-pattern"][0]["external_references"][0]["url"] == \
        "https://attack.mitre.org/techniques/T1059/001/"
    report = by_type["report"][0]
    assert set(report["object_refs"]) == {o["id"] for o in objs if o["type"] != "report"}
    mal = next(o for o in by_type["indicator"] if "203.0.113.45" in o["pattern"])
    assert mal["indicator_types"] == ["malicious-activity"]


def test_stix_ids_are_unique():
    bundle = to_stix(sample(), now=NOW)
    ids = [o["id"] for o in bundle["objects"]] + [bundle["id"]]
    assert len(ids) == len(set(ids))


def test_stix_is_deterministic_with_injected_ids():
    counter = itertools.count()
    make = lambda: f"00000000-0000-4000-8000-{next(counter):012d}"  # noqa: E731
    a = to_stix(sample(), now=NOW, new_id=make)
    counter = itertools.count()
    b = to_stix(sample(), now=NOW, new_id=lambda: f"00000000-0000-4000-8000-{next(counter):012d}")
    assert a == b


def test_blocklist_skips_internal_context_and_clean():
    assert to_blocklist(sample(), ["ipv4", "domain"]).split() == ["203.0.113.45", "update-check.example"]


def test_markdown_is_defanged():
    md = to_markdown(sample())
    assert "203[.]0[.]113[.]45" in md and "hxxp://update-check[.]example" in md
    assert "http://" not in md


def test_csv_has_header_and_one_row_per_indicator():
    rows = to_csv(sample()).strip().splitlines()
    assert rows[0].startswith("type,value,verdict") and len(rows) == len(sample()) + 1
