from ioc_hunter.hunt import Hunter, line_timestamp, summarize
from ioc_hunter.models import Indicator


def hunter(*pairs, internal=()):
    return Hunter([Indicator(t, v, internal=v in internal) for t, v in pairs])


def test_ip_exact_match_not_partial():
    h = hunter(("ipv4", "203.0.113.4"))
    assert h.scan_line("Failed password for root from 203.0.113.4 port 22") == [("ipv4", "203.0.113.4", "exact")]
    assert h.scan_line("Failed password for root from 203.0.113.45 port 22") == []


def test_subdomain_matches_parent_indicator_but_not_lookalike():
    h = hunter(("domain", "evil.example"))
    assert h.scan_line("query: cdn.evil.example IN A") == [("domain", "evil.example", "subdomain")]
    assert h.scan_line("query: evil.example IN A") == [("domain", "evil.example", "exact")]
    assert h.scan_line("query: notevil.example IN A") == []
    assert h.scan_line("query: evil.example.org IN A") == []


def test_url_prefix_match_with_query_string():
    h = hunter(("url", "http://evil.example/payload.exe"))
    hits = h.scan_line("GET http://evil.example/payload.exe?v=2 - HIER_DIRECT/192.0.2.66")
    assert ("url", "http://evil.example/payload.exe", "url-prefix") in hits


def test_hashes_match_case_insensitively_in_sysmon_format():
    sha = "ab" * 32
    h = hunter(("sha256", sha))
    line = '{"Hashes": "SHA256=' + sha.upper() + ',MD5=' + "CD" * 16 + '"}'
    assert h.scan_line(line) == [("sha256", sha, "exact")]


def test_internal_ips_and_context_types_are_not_hunted():
    h = hunter(("ipv4", "10.0.10.57"), ("cve", "CVE-2023-4966"), internal=("10.0.10.57",))
    assert h.count == 0
    assert h.scan_line("10.0.10.57 CVE-2023-4966") == []


def test_email_match():
    h = hunter(("email", "billing@invoice-portal.test"))
    assert ("email", "billing@invoice-portal.test", "exact") in h.scan_line(
        "qmgr: 4F1A2C: from=<Billing@Invoice-Portal.test>, size=48211")


def test_timestamps_from_each_format_normalised_to_utc():
    assert line_timestamp("1795832166.120    245 10.0.10.57 TCP_MISS/200") == "2026-11-28T02:16:06Z"
    assert line_timestamp('1.2.3.4 - - [28/Nov/2026:07:46:06 +0530] "GET /"') == "2026-11-28T02:16:06Z"
    assert line_timestamp("28-Nov-2026 02:16:05.981 queries: info:") == "2026-11-28T02:16:05Z"
    assert line_timestamp("Nov 28 02:04:00 web01 sshd[1]: x", year=2026) == "2026-11-28T02:04:00Z"
    assert line_timestamp('{"UtcTime": "2026-11-28 02:24:00.000"}') == "2026-11-28T02:24:00Z"
    assert line_timestamp("no time here") is None


def test_hunt_files_and_summary(tmp_path):
    (tmp_path / "a.log").write_text("Nov 28 02:00:00 h sshd[1]: from 203.0.113.45\n"
                                    "Nov 28 02:05:00 h sshd[1]: from 203.0.113.45\nclean line\n", encoding="utf-8")
    (tmp_path / "b.log").write_text("28-Nov-2026 01:59:00.000 query: x.evil.example IN A\n", encoding="utf-8")
    h = hunter(("ipv4", "203.0.113.45"), ("domain", "evil.example"))
    hits, lines = h.hunt([tmp_path], year=2026)
    assert lines == 4 and len(hits) == 3
    assert hits[0].file.endswith("b.log")                 # sorted by time across files
    rows = {r["indicator"]: r for r in summarize(hits)}
    assert rows["203.0.113.45"]["hits"] == 2
    assert rows["203.0.113.45"]["first_seen"] == "2026-11-28T02:00:00Z"
    assert rows["203.0.113.45"]["last_seen"] == "2026-11-28T02:05:00Z"
