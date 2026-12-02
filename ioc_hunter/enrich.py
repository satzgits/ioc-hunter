"""Add reputation to indicators from a local threat feed and, optionally, online services.

Providers
  LocalFeed   CSV feed (type,value,source,confidence,tags,first_seen); works offline, no keys.
  VirusTotal  v3 API, needs VT_API_KEY. Free tier: 4 lookups/minute, so calls are spaced out.
  AbuseIPDB   v2 /check, needs ABUSEIPDB_API_KEY. IPs only.

Online lookups are cached in SQLite (24 h) so re-running a hunt does not burn the quota.
Only indicator *values* are sent - never files. Even so, an IoC from a customer incident can
be confidential, which is why online lookups are opt-in (--online).
"""
from __future__ import annotations

import base64
import csv
import json
import sqlite3
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Protocol
from urllib.parse import quote

from .models import Indicator, worst_verdict

HttpGet = Callable[[str, dict], tuple[int, bytes]]


class ProviderError(RuntimeError):
    pass


def urllib_get(url: str, headers: dict, timeout: float = 15.0) -> tuple[int, bytes]:
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()
    except (urllib.error.URLError, TimeoutError) as exc:
        raise ProviderError(f"network error: {exc}") from exc


@dataclass
class Result:
    provider: str
    verdict: str                 # malicious | suspicious | clean | unknown | error
    summary: str
    raw: dict | None = None

    def to_dict(self) -> dict:
        return {"verdict": self.verdict, "summary": self.summary}


class Provider(Protocol):
    name: str

    def lookup(self, ind: Indicator) -> Result | None: ...


class Cache:
    def __init__(self, path: str | Path, ttl_seconds: int = 24 * 3600, clock=time.time):
        self.db = sqlite3.connect(str(path))
        self.db.execute("CREATE TABLE IF NOT EXISTS cache (provider TEXT, key TEXT, fetched REAL, "
                        "payload TEXT, PRIMARY KEY (provider, key))")
        self.ttl, self.clock = ttl_seconds, clock

    def get(self, provider: str, key: str) -> dict | None:
        row = self.db.execute("SELECT fetched, payload FROM cache WHERE provider=? AND key=?",
                              (provider, key)).fetchone()
        if row and self.clock() - row[0] < self.ttl:
            return json.loads(row[1])
        return None

    def put(self, provider: str, key: str, payload: dict) -> None:
        self.db.execute("INSERT OR REPLACE INTO cache VALUES (?, ?, ?, ?)",
                        (provider, key, self.clock(), json.dumps(payload)))
        self.db.commit()


class LocalFeed:
    name = "local_feed"

    def __init__(self, path: str | Path):
        self.entries: dict[tuple[str, str], dict] = {}
        with open(path, encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                self.entries[(row["type"].strip(), row["value"].strip().lower())] = row

    def lookup(self, ind: Indicator) -> Result | None:
        row = self.entries.get((ind.type, ind.value.lower()))
        if row is None and ind.type == "domain":       # a known-bad parent domain covers subdomains
            labels = ind.value.lower().split(".")
            for i in range(1, len(labels) - 1):
                row = self.entries.get(("domain", ".".join(labels[i:])))
                if row:
                    break
        if row is None:
            return None
        conf = int(row.get("confidence") or 0)
        verdict = "malicious" if conf >= 70 else "suspicious" if conf >= 30 else "clean"
        return Result(self.name, verdict,
                      f"{row.get('source', 'feed')}: confidence {conf}, tags {row.get('tags', '')}".strip(), row)


class _OnlineProvider:
    name = "online"
    min_interval = 0.0

    def __init__(self, api_key: str, http_get: HttpGet = urllib_get, cache: Cache | None = None,
                 sleep=time.sleep, clock=time.monotonic):
        if not api_key:
            raise ProviderError(f"{self.name}: API key missing")
        self.api_key, self.http_get, self.cache = api_key, http_get, cache
        self.sleep, self.clock = sleep, clock
        self._last_call: float | None = None

    def _throttle(self) -> None:
        if self._last_call is not None:
            wait = self.min_interval - (self.clock() - self._last_call)
            if wait > 0:
                self.sleep(wait)
        self._last_call = self.clock()

    def _fetch(self, url: str, headers: dict, cache_key: str) -> tuple[int, dict]:
        if self.cache and (hit := self.cache.get(self.name, cache_key)) is not None:
            return hit["status"], hit["body"]
        self._throttle()
        status, body = self.http_get(url, headers)
        try:
            parsed = json.loads(body or b"{}")
        except json.JSONDecodeError:
            parsed = {}
        if self.cache and status in (200, 404):          # never cache rate-limit or server errors
            self.cache.put(self.name, cache_key, {"status": status, "body": parsed})
        return status, parsed


class VirusTotal(_OnlineProvider):
    name = "virustotal"
    min_interval = 15.0                                   # free API: 4 requests per minute
    BASE = "https://www.virustotal.com/api/v3"

    def _path(self, ind: Indicator) -> str | None:
        if ind.type == "ipv4":
            return f"/ip_addresses/{ind.value}"
        if ind.type == "domain":
            return f"/domains/{ind.value}"
        if ind.type in ("md5", "sha1", "sha256"):
            return f"/files/{ind.value}"
        if ind.type == "url":   # URL id = unpadded URL-safe Base64 of the URL
            return "/urls/" + base64.urlsafe_b64encode(ind.value.encode()).decode().rstrip("=")
        return None

    def lookup(self, ind: Indicator) -> Result | None:
        path = self._path(ind)
        if path is None or ind.internal:
            return None
        status, body = self._fetch(self.BASE + path, {"x-apikey": self.api_key}, f"{ind.type}:{ind.value}")
        if status == 404:
            return Result(self.name, "unknown", "not seen by VirusTotal")
        if status != 200:
            return Result(self.name, "error", f"HTTP {status}")
        stats = body.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        mal, sus = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
        total = sum(int(v) for v in stats.values()) if stats else 0
        verdict = ("malicious" if mal >= 3 else "suspicious" if mal or sus
                   else "clean" if total else "unknown")
        return Result(self.name, verdict, f"{mal}/{total} engines flag it as malicious", body)


class AbuseIPDB(_OnlineProvider):
    name = "abuseipdb"
    min_interval = 1.0
    URL = "https://api.abuseipdb.com/api/v2/check?maxAgeInDays=90&ipAddress="

    def lookup(self, ind: Indicator) -> Result | None:
        if ind.type != "ipv4" or ind.internal:
            return None
        status, body = self._fetch(self.URL + quote(ind.value),
                                   {"Key": self.api_key, "Accept": "application/json"}, ind.value)
        if status != 200:
            return Result(self.name, "error", f"HTTP {status}")
        data = body.get("data", {})
        score, reports = int(data.get("abuseConfidenceScore", 0)), int(data.get("totalReports", 0))
        verdict = ("malicious" if score >= 75 else "suspicious" if score >= 25
                   else "clean" if reports else "unknown")
        return Result(self.name, verdict,
                      f"abuse score {score}/100 from {reports} reports ({data.get('countryCode', '?')}, "
                      f"{data.get('isp', '?')})", body)


def enrich(indicators: list[Indicator], providers: list[Provider]) -> dict[str, int]:
    """Fill ind.enrichment and ind.verdict in place. Returns verdict counts."""
    for ind in indicators:
        verdicts = []
        for p in providers:
            try:
                res = p.lookup(ind)
            except ProviderError as exc:
                res = Result(p.name, "error", str(exc))
            if res is None:
                continue
            ind.enrichment[res.provider] = res.to_dict()
            if res.verdict != "error":
                verdicts.append(res.verdict)
        ind.verdict = worst_verdict(verdicts) if verdicts else "unknown"
    counts: dict[str, int] = {}
    for ind in indicators:
        counts[ind.verdict] = counts.get(ind.verdict, 0) + 1
    return counts
