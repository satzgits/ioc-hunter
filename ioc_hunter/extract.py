"""Pull indicators of compromise out of free text (threat reports, blog posts, emails, tickets).

Steps: refang the text (hxxp -> http, [.] -> .), run one regex per indicator type, validate each
candidate (octet ranges, known TLDs, hash lengths), drop known-benign references (e.g. links to
attack.mitre.org in the report itself), flag private IPs, and de-duplicate with a count.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from .models import Indicator
from .tlds import TLDS

# ------------------------------------------------------------------ refang / defang
REFANG_RULES = [
    (re.compile(r"\bh(?:xx|\*\*)p(s?)(?=\[?:|:)", re.I), r"http\1"),
    (re.compile(r"\[\s*://\s*\]"), "://"),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]|\(dot\)|\{dot\}", re.I), "."),
    (re.compile(r"\[\s*@\s*\]|\[at\]|\(at\)|\{at\}", re.I), "@"),
    (re.compile(r"\\\."), "."),
]


def refang(text: str) -> str:
    """Undo the safety-mangling analysts apply so indicators can't be clicked by accident."""
    for pattern, repl in REFANG_RULES:
        text = pattern.sub(repl, text)
    return text


def defang(value: str, ioc_type: str | None = None) -> str:
    """Make an indicator safe to paste into a ticket or email (not clickable, not auto-linked)."""
    if ioc_type in ("md5", "sha1", "sha256", "cve", "attack_technique"):
        return value
    if ioc_type == "url" or "://" in value:
        scheme, sep, rest = value.partition("://")
        host, slash, path = rest.partition("/")
        scheme = re.sub(r"^http", "hxxp", scheme, flags=re.I)
        return f"{scheme}{sep}{host.replace('.', '[.]')}{slash}{path}"
    return value.replace("@", "[@]").replace(".", "[.]")


# ------------------------------------------------------------------ patterns
URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`]+", re.I)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}\b")
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
IPV4_RE = re.compile(rf"(?<![\d.vV]){_OCTET}(?:\.{_OCTET}){{3}}(?!\d|\.\d)")
DOMAIN_RE = re.compile(
    r"(?<![\w.@/\\-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]"
    r"(?![\w-]|\.[a-z0-9])", re.I)
HASH_RES = [("sha256", re.compile(r"\b[a-f0-9]{64}\b", re.I)),
            ("sha1", re.compile(r"\b[a-f0-9]{40}\b", re.I)),
            ("md5", re.compile(r"\b[a-f0-9]{32}\b", re.I))]
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
TECHNIQUE_RE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")
URL_TRAILING = ".,;:!?)]}'\""

# Not "internal" just because Python calls it private: the RFC 5737 documentation ranges are
# private to Python but are used as stand-ins for real public IPs in training material.
INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
    "100.64.0.0/10", "0.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32")]

DEFAULT_BENIGN_DOMAINS = frozenset({
    "mitre.org", "microsoft.com", "windows.com", "google.com", "github.com", "virustotal.com",
    "sophos.com", "twitter.com", "x.com", "linkedin.com", "apple.com", "cloudflare.com",
    "nist.gov", "cisa.gov", "owasp.org", "abuseipdb.com", "oasis-open.org",
})


def is_internal_ip(value: str) -> bool:
    ip = ipaddress.ip_address(value)
    return any(ip in net for net in INTERNAL_NETS)


def domain_is_benign(domain: str, benign: frozenset[str] | set[str]) -> bool:
    labels = domain.lower().split(".")
    return any(".".join(labels[i:]) in benign for i in range(len(labels) - 1))


def _context(text: str, start: int, end: int, width: int = 60) -> str:
    snippet = text[max(0, start - width): end + width].replace("\n", " ")
    snippet = re.sub(r"\s+", " ", snippet).strip()
    # defang everything that looks like a link inside the snippet
    snippet = re.sub(r"\bhttp", "hxxp", snippet, flags=re.I)
    return snippet


def _looks_like_version(text: str, start: int) -> bool:
    return "version" in text[max(0, start - 12):start].lower()


class _Collector:
    def __init__(self, source: str, benign: frozenset[str] | set[str]):
        self.items: dict[tuple[str, str], Indicator] = {}
        self.source = source
        self.benign = benign
        self.skipped_benign: set[str] = set()

    def add(self, ioc_type: str, value: str, text: str, start: int, end: int) -> None:
        key = (ioc_type, value)
        if key in self.items:
            self.items[key].count += 1
            return
        internal = ioc_type == "ipv4" and is_internal_ip(value)
        self.items[key] = Indicator(type=ioc_type, value=value, internal=internal,
                                    context=_context(text, start, end), sources=[self.source])


def extract(text: str, source: str = "", benign_domains: frozenset[str] | set[str] = DEFAULT_BENIGN_DOMAINS
            ) -> tuple[list[Indicator], list[str]]:
    """Return (indicators, skipped_benign_values)."""
    clean = refang(text)
    c = _Collector(source, benign_domains)
    url_spans: list[tuple[int, int]] = []

    for m in URL_RE.finditer(clean):
        url = m.group(0).rstrip(URL_TRAILING)
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
        if host and domain_is_benign(host, benign_domains):
            c.skipped_benign.add(url)
            url_spans.append((m.start(), m.start() + len(url)))
            continue
        c.add("url", url, clean, m.start(), m.end())
        url_spans.append((m.start(), m.start() + len(url)))
        if IPV4_RE.fullmatch(host):
            c.add("ipv4", host, clean, m.start(), m.end())
        elif "." in host and re.fullmatch(r"[a-z0-9.-]+", host):
            c.add("domain", host, clean, m.start(), m.end())   # any TLD is fine inside a URL

    def inside_url(pos: int) -> bool:
        return any(s <= pos < e for s, e in url_spans)

    for m in EMAIL_RE.finditer(clean):
        email = m.group(0).lower()
        domain = email.split("@", 1)[1]
        if domain_is_benign(domain, benign_domains):
            c.skipped_benign.add(email)
            continue
        c.add("email", email, clean, m.start(), m.end())
        c.add("domain", domain, clean, m.start(), m.end())

    for m in IPV4_RE.finditer(clean):
        if inside_url(m.start()) or _looks_like_version(clean, m.start()):
            continue
        c.add("ipv4", m.group(0), clean, m.start(), m.end())

    for m in DOMAIN_RE.finditer(clean):
        if inside_url(m.start()):
            continue
        domain = m.group(0).lower()
        if domain.rsplit(".", 1)[1] not in TLDS:
            continue
        if domain_is_benign(domain, benign_domains):
            c.skipped_benign.add(domain)
            continue
        c.add("domain", domain, clean, m.start(), m.end())

    for ioc_type, pattern in HASH_RES:
        for m in pattern.finditer(clean):
            value = m.group(0).lower()
            if len(set(value)) > 1:               # skip 000...0 placeholders
                c.add(ioc_type, value, clean, m.start(), m.end())

    for m in CVE_RE.finditer(clean):
        c.add("cve", m.group(0).upper(), clean, m.start(), m.end())
    for m in TECHNIQUE_RE.finditer(clean):
        if not inside_url(m.start()):
            c.add("attack_technique", m.group(0), clean, m.start(), m.end())

    order = {t: i for i, t in enumerate(("ipv4", "domain", "url", "email", "sha256", "sha1", "md5",
                                         "cve", "attack_technique"))}
    indicators = sorted(c.items.values(), key=lambda i: (order[i.type], i.value))
    return indicators, sorted(c.skipped_benign)


def merge(lists: list[list[Indicator]]) -> list[Indicator]:
    """Combine indicators from several reports, adding counts and sources."""
    merged: dict[tuple[str, str], Indicator] = {}
    for items in lists:
        for ind in items:
            if ind.key in merged:
                existing = merged[ind.key]
                existing.count += ind.count
                existing.sources += [s for s in ind.sources if s not in existing.sources]
            else:
                merged[ind.key] = Indicator.from_dict(ind.to_dict())
    return list(merged.values())
