"""Retro-hunt: search existing logs for known indicators ("have we already been hit?").

Works on any text log (proxy, DNS, firewall, auth.log, JSON lines from Sysmon/EDR). Each line
is tokenised once with the same regexes used for extraction, and every token is looked up in
a set, so the cost grows with the size of the logs, not with (logs x indicators).

Matching
  exact       the token equals the indicator (IPs, hashes, emails, domains, URLs)
  subdomain   cdn.evil.example matches the indicator evil.example
  url-prefix  http://evil.example/a.ps1?x=1 matches the indicator http://evil.example/a.ps1
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from .extract import IPV4_RE, URL_RE
from .models import Indicator

HEX_RE = re.compile(r"\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b", re.I)
HOST_RE = re.compile(r"(?<![\w-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9](?![\w-])",
                     re.I)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}\b")
ISO_RE = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?")
APACHE_RE = re.compile(r"\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4}")
BIND_RE = re.compile(r"\d{2}-[A-Z][a-z]{2}-\d{4} \d{2}:\d{2}:\d{2}")
SYSLOG_RE = re.compile(r"^[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}")
SQUID_EPOCH_RE = re.compile(r"^(\d{10})\.\d{3}\s")
LOG_SUFFIXES = {".log", ".jsonl", ".json", ".txt", ".csv", ""}


@dataclass
class Hit:
    type: str
    indicator: str
    match: str
    file: str
    line_no: int
    timestamp: str | None
    excerpt: str


def line_timestamp(line: str, year: int | None = None) -> str | None:
    """Find the line's timestamp and return it as UTC ISO 8601, so hits from different log
    formats sort correctly. Times without a zone are assumed UTC; syslog has no year, so the
    caller's year (default: current) is used."""
    ts: datetime | None = None
    try:
        if m := SQUID_EPOCH_RE.match(line):
            ts = datetime.fromtimestamp(int(m.group(1)), tz=timezone.utc)
        elif m := ISO_RE.search(line):
            ts = datetime.fromisoformat(m.group(0).replace(" ", "T", 1))
        elif m := APACHE_RE.search(line):
            ts = datetime.strptime(m.group(0), "%d/%b/%Y:%H:%M:%S %z")
        elif m := BIND_RE.search(line):
            ts = datetime.strptime(m.group(0), "%d-%b-%Y %H:%M:%S")
        elif m := SYSLOG_RE.search(line):
            y = year or datetime.now(timezone.utc).year
            ts = datetime.strptime(f"{y} {' '.join(m.group(0).split())}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    if ts is None:
        return None
    ts = ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Hunter:
    def __init__(self, indicators: list[Indicator]):
        usable = [i for i in indicators if i.huntable]
        self.by_type: dict[str, set[str]] = {}
        for ind in usable:
            self.by_type.setdefault(ind.type, set()).add(ind.value.lower())
        self.urls = sorted(self.by_type.get("url", set()), key=len, reverse=True)
        self.count = len(usable)

    def _domain_match(self, host: str) -> tuple[str, str] | None:
        domains = self.by_type.get("domain")
        if not domains:
            return None
        labels = host.lower().rstrip(".").split(".")
        for i in range(len(labels) - 1):
            candidate = ".".join(labels[i:])
            if candidate in domains:
                return candidate, "exact" if i == 0 else "subdomain"
        return None

    def scan_line(self, line: str) -> list[tuple[str, str, str]]:
        found: dict[tuple[str, str], str] = {}
        lower = line.lower()
        ips = self.by_type.get("ipv4")
        if ips:
            for m in IPV4_RE.finditer(line):
                if m.group(0) in ips:
                    found[("ipv4", m.group(0))] = "exact"
        if any(t in self.by_type for t in ("md5", "sha1", "sha256")):
            for m in HEX_RE.finditer(line):
                value = m.group(0).lower()
                ioc_type = {32: "md5", 40: "sha1", 64: "sha256"}[len(value)]
                if value in self.by_type.get(ioc_type, ()):
                    found[(ioc_type, value)] = "exact"
        if "email" in self.by_type:
            for m in EMAIL_RE.finditer(line):
                if m.group(0).lower() in self.by_type["email"]:
                    found[("email", m.group(0).lower())] = "exact"
        if self.urls:
            for m in URL_RE.finditer(lower):
                token = m.group(0)
                for url in self.urls:
                    if token == url or token.startswith(url):
                        found[("url", url)] = "exact" if token == url else "url-prefix"
                        break
        if "domain" in self.by_type:
            for m in HOST_RE.finditer(lower):
                if hit := self._domain_match(m.group(0)):
                    key = ("domain", hit[0])
                    if found.get(key) != "exact":
                        found[key] = hit[1]
        return [(t, v, how) for (t, v), how in found.items()]

    def hunt(self, paths: list[str | Path], year: int | None = None,
             excerpt_len: int = 200) -> tuple[list[Hit], int]:
        hits: list[Hit] = []
        lines = 0
        for path in iter_files(paths):
            with open(path, encoding="utf-8", errors="replace") as fh:
                for no, line in enumerate(fh, start=1):
                    lines += 1
                    for ioc_type, value, how in self.scan_line(line):
                        text = line.strip()
                        hits.append(Hit(ioc_type, value, how, str(path), no, line_timestamp(text, year),
                                        text[:excerpt_len]))
        hits.sort(key=lambda h: (h.timestamp or "", h.file, h.line_no))
        return hits, lines


def iter_files(paths: list[str | Path]) -> list[Path]:
    files: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir():
            files.extend(sorted(f for f in p.rglob("*") if f.is_file() and f.suffix in LOG_SUFFIXES))
        elif p.is_file():
            files.append(p)
        else:
            raise FileNotFoundError(p)
    return files


def summarize(hits: list[Hit]) -> list[dict]:
    """One row per indicator: how many hits, where, first and last time seen."""
    rows: dict[tuple[str, str], dict] = {}
    for h in hits:
        row = rows.setdefault((h.type, h.indicator), {"type": h.type, "indicator": h.indicator, "hits": 0,
                                                       "files": set(), "first_seen": None, "last_seen": None,
                                                       "match": set()})
        row["hits"] += 1
        row["files"].add(Path(h.file).name)
        row["match"].add(h.match)
        if h.timestamp:
            row["first_seen"] = min(filter(None, [row["first_seen"], h.timestamp]))
            row["last_seen"] = max(filter(None, [row["last_seen"], h.timestamp]))
    out = []
    for row in sorted(rows.values(), key=lambda r: -r["hits"]):
        row["files"] = sorted(row["files"])
        row["match"] = sorted(row["match"])
        out.append(row)
    return out


def hit_dict(h: Hit) -> dict:
    return asdict(h)
