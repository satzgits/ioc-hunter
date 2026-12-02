import json

import pytest

from ioc_hunter.enrich import AbuseIPDB, Cache, LocalFeed, ProviderError, VirusTotal, enrich
from ioc_hunter.models import Indicator


class FakeHttp:
    """Stands in for the network: records calls and returns canned responses."""

    def __init__(self, responses):
        self.responses, self.calls = responses, []

    def __call__(self, url, headers):
        self.calls.append((url, headers))
        for fragment, (status, body) in self.responses.items():
            if fragment in url:
                return status, json.dumps(body).encode()
        return 404, b"{}"


def vt_body(malicious, suspicious=0, harmless=60, undetected=10):
    return {"data": {"attributes": {"last_analysis_stats": {
        "malicious": malicious, "suspicious": suspicious, "harmless": harmless, "undetected": undetected}}}}


@pytest.fixture
def feed(tmp_path):
    path = tmp_path / "feed.csv"
    path.write_text("type,value,source,confidence,tags,first_seen\n"
                    "ipv4,203.0.113.45,ISAC,90,rdp,2026-11-20\n"
                    "domain,telemetry-sync.test,ISAC,85,c2,2026-11-25\n"
                    "ipv4,192.0.2.66,blocklist,40,hosting,2026-10-01\n", encoding="utf-8")
    return LocalFeed(path)


def test_local_feed_exact_parent_domain_and_confidence(feed):
    inds = [Indicator("ipv4", "203.0.113.45"), Indicator("domain", "cdn.telemetry-sync.test"),
            Indicator("ipv4", "192.0.2.66"), Indicator("ipv4", "198.51.100.1")]
    counts = enrich(inds, [feed])
    assert [i.verdict for i in inds] == ["malicious", "malicious", "suspicious", "unknown"]
    assert counts == {"malicious": 2, "suspicious": 1, "unknown": 1}


def test_virustotal_verdict_thresholds_and_auth_header():
    http = FakeHttp({"/ip_addresses/1.1.1.1": (200, vt_body(0)), "/ip_addresses/2.2.2.2": (200, vt_body(1)),
                     "/ip_addresses/3.3.3.3": (200, vt_body(7))})
    vt = VirusTotal("secret-key", http_get=http, sleep=lambda s: None)
    inds = [Indicator("ipv4", ip) for ip in ("1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4")]
    enrich(inds, [vt])
    assert [i.verdict for i in inds] == ["clean", "suspicious", "malicious", "unknown"]
    assert inds[3].enrichment["virustotal"]["summary"] == "not seen by VirusTotal"
    assert all(h == {"x-apikey": "secret-key"} for _, h in http.calls)


def test_virustotal_url_id_is_unpadded_urlsafe_base64():
    http = FakeHttp({})
    VirusTotal("k", http_get=http, sleep=lambda s: None).lookup(Indicator("url", "http://evil.example/a"))
    assert http.calls[0][0].endswith("/urls/aHR0cDovL2V2aWwuZXhhbXBsZS9h")


def test_internal_and_context_indicators_never_leave_the_machine():
    http = FakeHttp({})
    vt = VirusTotal("k", http_get=http, sleep=lambda s: None)
    abuse = AbuseIPDB("k", http_get=http, sleep=lambda s: None)
    enrich([Indicator("ipv4", "10.0.0.5", internal=True), Indicator("cve", "CVE-2023-4966"),
            Indicator("domain", "evil.example")], [vt, abuse])
    assert [c[0].rsplit("/", 1)[-1] for c in http.calls] == ["evil.example"]   # only the domain, only VT


def test_rate_limit_spaces_out_calls():
    slept, now = [], [0.0]
    http = FakeHttp({})
    vt = VirusTotal("k", http_get=http, sleep=lambda s: (slept.append(s), now.__setitem__(0, now[0] + s)),
                    clock=lambda: now[0])
    for ip in ("1.1.1.1", "2.2.2.2", "3.3.3.3"):
        vt.lookup(Indicator("ipv4", ip))
    assert slept == [15.0, 15.0]


def test_cache_avoids_second_call_and_skips_errors(tmp_path):
    http = FakeHttp({"/ip_addresses/1.1.1.1": (200, vt_body(5)), "/ip_addresses/9.9.9.9": (429, {})})
    cache = Cache(tmp_path / "c.sqlite")
    vt = VirusTotal("k", http_get=http, cache=cache, sleep=lambda s: None)
    for _ in range(2):
        assert vt.lookup(Indicator("ipv4", "1.1.1.1")).verdict == "malicious"
        assert vt.lookup(Indicator("ipv4", "9.9.9.9")).verdict == "error"
    urls = [u for u, _ in http.calls]
    assert sum("1.1.1.1" in u for u in urls) == 1      # served from cache the second time
    assert sum("9.9.9.9" in u for u in urls) == 2      # rate-limit errors are not cached


def test_cache_expires(tmp_path):
    clock = [1000.0]
    cache = Cache(tmp_path / "c.sqlite", ttl_seconds=60, clock=lambda: clock[0])
    cache.put("vt", "k", {"status": 200, "body": {}})
    assert cache.get("vt", "k") is not None
    clock[0] += 61
    assert cache.get("vt", "k") is None


def test_abuseipdb_scores():
    http = FakeHttp({"ipAddress=1.1.1.1": (200, {"data": {"abuseConfidenceScore": 100, "totalReports": 50}}),
                     "ipAddress=2.2.2.2": (200, {"data": {"abuseConfidenceScore": 30, "totalReports": 3}}),
                     "ipAddress=3.3.3.3": (200, {"data": {"abuseConfidenceScore": 0, "totalReports": 0}})})
    abuse = AbuseIPDB("k", http_get=http, sleep=lambda s: None)
    assert [abuse.lookup(Indicator("ipv4", ip)).verdict for ip in ("1.1.1.1", "2.2.2.2", "3.3.3.3")] == \
        ["malicious", "suspicious", "unknown"]


def test_worst_verdict_wins_and_errors_are_ignored(feed):
    class Broken:
        name = "broken"

        def lookup(self, ind):
            raise ProviderError("down")

    ind = Indicator("ipv4", "192.0.2.66")
    enrich([ind], [Broken(), feed])
    assert ind.verdict == "suspicious"
    assert ind.enrichment["broken"]["verdict"] == "error"


def test_missing_api_key_is_rejected():
    with pytest.raises(ProviderError):
        VirusTotal("")
