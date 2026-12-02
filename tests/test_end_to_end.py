"""The full analyst workflow on the bundled fictional report and logs."""
import csv
import json

from ioc_hunter.cli import main

from conftest import ROOT

REPORT = str(ROOT / "samples" / "reports" / "grey_cedar_report.txt")
FEED = str(ROOT / "samples" / "intel_feed.csv")
LOGS = str(ROOT / "samples" / "logs")


def test_extract_enrich_hunt_export(tmp_path, capsys):
    iocs = str(tmp_path / "iocs.json")
    assert main(["extract", REPORT, "-o", iocs]) == 0
    data = {(d["type"], d["value"]): d for d in json.loads(open(iocs, encoding="utf-8").read())}
    expected = {
        ("ipv4", "203.0.113.45"), ("ipv4", "192.0.2.66"), ("ipv4", "198.51.100.77"), ("ipv4", "10.0.10.57"),
        ("domain", "update-check.example"), ("domain", "cdn.telemetry-sync.test"), ("domain", "invoice-portal.test"),
        ("url", "http://update-check.example/a.ps1"), ("url", "http://update-check.example/payload.exe"),
        ("email", "billing@invoice-portal.test"), ("cve", "CVE-2023-4966"),
    }
    assert expected <= set(data)
    assert data[("ipv4", "10.0.10.57")]["internal"] is True
    assert sum(1 for t, _ in data if t == "attack_technique") == 9
    assert sum(1 for t, _ in data if t in ("md5", "sha1", "sha256")) == 3
    # traps in the report that must NOT become indicators
    flat = {v for _, v in data}
    for bait in ("svchost.exe", "comsvcs.dll", "1.8.4.2", "attack.mitre.org", "learn.microsoft.com"):
        assert bait not in flat

    assert main(["enrich", iocs, "--feed", FEED]) == 0
    verdicts = {(d["type"], d["value"]): d["verdict"] for d in json.loads(open(iocs, encoding="utf-8").read())}
    assert verdicts[("ipv4", "203.0.113.45")] == "malicious"
    assert verdicts[("domain", "cdn.telemetry-sync.test")] == "malicious"     # via parent domain in feed

    hits_csv = str(tmp_path / "hits.csv")
    assert main(["hunt", iocs, LOGS, "--year", "2026", "-o", hits_csv]) == 2    # 2 = found something
    with open(hits_csv, encoding="utf-8") as fh:
        hits = list(csv.DictReader(fh))
    found = {(h["type"], h["indicator"], h["match"]) for h in hits}
    assert ("url", "http://update-check.example/payload.exe", "url-prefix") in found
    assert ("domain", "update-check.example", "subdomain") in found          # dl.update-check.example
    assert any(h["type"] == "sha256" and h["file"].endswith("sysmon.jsonl") for h in hits)
    assert any(h["type"] == "email" for h in hits)
    second_host = [h for h in hits if "dl.update-check.example" in h["excerpt"]]
    assert second_host and "10.0.10.62" in second_host[0]["excerpt"]         # scope: another workstation

    stix = str(tmp_path / "bundle.json")
    assert main(["export", iocs, "--format", "stix", "--name", "Grey Cedar", "-o", stix]) == 0
    bundle = json.loads(open(stix, encoding="utf-8").read())
    assert bundle["type"] == "bundle" and bundle["objects"][-1]["name"] == "Grey Cedar"

    block = str(tmp_path / "block.txt")
    assert main(["export", iocs, "--format", "blocklist", "--type", "ipv4", "-o", block]) == 0
    assert open(block, encoding="utf-8").read().split() == ["192.0.2.66", "198.51.100.77", "203.0.113.45"]
    capsys.readouterr()


def test_hunt_with_no_hits_returns_zero(tmp_path):
    iocs = tmp_path / "iocs.json"
    iocs.write_text(json.dumps([{"type": "ipv4", "value": "198.51.100.250"}]), encoding="utf-8")
    assert main(["hunt", str(iocs), LOGS, "--year", "2026"]) == 0


def test_enrich_without_providers_fails_cleanly(tmp_path, capsys):
    iocs = tmp_path / "iocs.json"
    iocs.write_text("[]", encoding="utf-8")
    assert main(["enrich", str(iocs)]) == 1
    assert "no providers" in capsys.readouterr().out
