import pytest

from ioc_hunter.extract import defang, extract, merge, refang


def values(text, ioc_type=None):
    found, _ = extract(text)
    return {i.value for i in found if ioc_type is None or i.type == ioc_type}


@pytest.mark.parametrize("raw,clean", [
    ("hxxp://evil[.]example/a", "http://evil.example/a"),
    ("hXXps[:]//evil[.]example", "https://evil.example"),
    ("evil(.)example", "evil.example"),
    ("evil[dot]example", "evil.example"),
    ("bad[@]evil{.}example", "bad@evil.example"),
    ("1\\.2\\.3\\.4", "1.2.3.4"),
    ("hxxp[://]evil[.]example", "http://evil.example"),
])
def test_refang(raw, clean):
    assert refang(raw) == clean


def test_defang_round_trip_is_not_clickable():
    assert defang("http://evil.example/a.ps1", "url") == "hxxp://evil[.]example/a.ps1"
    assert defang("203.0.113.45", "ipv4") == "203[.]0[.]113[.]45"
    assert defang("bad@evil.example", "email") == "bad[@]evil[.]example"
    assert defang("a" * 64, "sha256") == "a" * 64
    assert refang(defang("http://evil.example/a.ps1", "url")) == "http://evil.example/a.ps1"


def test_ipv4_validation_and_internal_flag():
    found, _ = extract("seen 203.0.113.45, 10.0.10.57 and 999.1.1.1 and 1.2.3")
    ips = {i.value: i.internal for i in found if i.type == "ipv4"}
    assert ips == {"203.0.113.45": False, "10.0.10.57": True}


def test_version_numbers_are_not_ips():
    assert values("sqlmap version 1.8.4.2 and build v2.4.1.7 and 10.0.19045.1", "ipv4") == set()


def test_ip_at_end_of_sentence():
    assert values("Traffic went to 198.51.100.77.", "ipv4") == {"198.51.100.77"}


def test_file_names_are_not_domains():
    text = r"ran C:\Users\Public\svchost.exe, comsvcs.dll, a.ps1, report.pdf and Net.WebClient"
    assert values(text, "domain") == set()


def test_bare_domains_need_a_known_tld_but_url_hosts_do_not():
    assert values("contacted update-check.example and cdn.telemetry-sync.test", "domain") == \
        {"update-check.example", "cdn.telemetry-sync.test"}
    assert values("download from http://files.invoice.zip/x", "domain") == {"files.invoice.zip"}
    assert values("open invoice.zip now", "domain") == set()   # .zip outside a URL = a file name


def test_url_trailing_punctuation_is_stripped_and_host_extracted():
    found, _ = extract("Payload at (hxxp://update-check[.]example/payload[.]exe).")
    by_type = {(i.type, i.value) for i in found}
    assert ("url", "http://update-check.example/payload.exe") in by_type
    assert ("domain", "update-check.example") in by_type


def test_ip_in_url_is_extracted_as_ip():
    assert values("GET http://192.0.2.66/x.bin", "ipv4") == {"192.0.2.66"}


def test_email_and_its_domain():
    found, _ = extract("from billing[@]invoice-portal[.]test")
    assert {(i.type, i.value) for i in found} == {("email", "billing@invoice-portal.test"),
                                                  ("domain", "invoice-portal.test")}


def test_hashes_by_exact_length_and_placeholders_skipped():
    md5, sha1, sha256 = "a" * 31 + "b", "c" * 39 + "d", "e" * 63 + "f"
    found, _ = extract(f"{md5} {sha1} {sha256} {'0' * 64} {'f' * 65}")
    assert {(i.type, i.value) for i in found} == {("md5", md5), ("sha1", sha1), ("sha256", sha256)}


def test_uppercase_hash_is_normalised():
    assert values("SHA256=" + "AB" * 32, "sha256") == {"ab" * 32}


def test_cve_and_attack_ids():
    found, _ = extract("exploited cve-2023-4966 then T1059.001 and T1490; not T9999 or T12345")
    assert {(i.type, i.value) for i in found} == {("cve", "CVE-2023-4966"),
                                                  ("attack_technique", "T1059.001"),
                                                  ("attack_technique", "T1490")}


def test_benign_references_are_skipped():
    found, skipped = extract("see https://attack.mitre.org/techniques/T1490/ and learn.microsoft.com")
    assert found == []
    assert "learn.microsoft.com" in skipped


def test_counts_and_merge_across_reports():
    a, _ = extract("203.0.113.45 then 203[.]0[.]113[.]45 again", source="a.txt")
    b, _ = extract("203.0.113.45", source="b.txt")
    assert a[0].count == 2
    merged = merge([a, b])
    assert len(merged) == 1 and merged[0].count == 3 and merged[0].sources == ["a.txt", "b.txt"]


def test_context_is_defanged():
    found, _ = extract("payload at http://update-check.example/a.ps1 today")
    url = next(i for i in found if i.type == "url")
    assert "hxxp://" in url.context and "http://" not in url.context
