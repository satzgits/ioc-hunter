"""Command line: python -m ioc_hunter {extract,enrich,hunt,export} ..."""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from .enrich import AbuseIPDB, Cache, LocalFeed, ProviderError, VirusTotal, enrich
from .export import to_blocklist, to_csv, to_json, to_markdown, to_stix
from .extract import defang, extract, merge
from .hunt import Hunter, hit_dict, summarize
from .models import ALL_TYPES, Indicator


def load_indicators(path: str) -> list[Indicator]:
    return [Indicator.from_dict(d) for d in json.loads(Path(path).read_text(encoding="utf-8"))]


def save(text: str, path: str | None) -> None:
    if path:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(text, encoding="utf-8")
        print(f"written: {path}")
    else:
        sys.stdout.write(text)


def print_table(indicators: list[Indicator]) -> None:
    for i in indicators:
        flag = " (internal)" if i.internal else ""
        verdict = f" [{i.verdict}]" if i.verdict != "unknown" else ""
        print(f"  {i.type:<16} {defang(i.value, i.type)}{flag}{verdict}  x{i.count}")


def cmd_extract(args) -> int:
    lists, skipped = [], []
    for path in args.reports:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
        found, benign = extract(text, source=Path(path).name)
        lists.append(found)
        skipped += benign
    indicators = merge(lists)
    counts = Counter(i.type for i in indicators)
    print(f"{len(indicators)} indicators from {len(args.reports)} report(s): "
          + ", ".join(f"{t} {counts[t]}" for t in ALL_TYPES if counts[t]))
    internal = sum(i.internal for i in indicators)
    if internal:
        print(f"{internal} internal IP(s) kept but flagged: they are not exported or hunted")
    if skipped:
        print(f"{len(set(skipped))} known-benign reference(s) skipped (e.g. {defang(sorted(set(skipped))[0])})")
    print_table(indicators)
    if args.output:
        save(to_json(indicators), args.output)
    return 0


def cmd_enrich(args) -> int:
    indicators = load_indicators(args.iocs)
    providers = []
    if args.feed:
        providers.append(LocalFeed(args.feed))
    if args.online:
        cache = Cache(args.cache)
        for cls, env in ((VirusTotal, "VT_API_KEY"), (AbuseIPDB, "ABUSEIPDB_API_KEY")):
            key = os.environ.get(env, "")
            if key:
                providers.append(cls(key, cache=cache))
            else:
                print(f"skipping {cls.name}: set {env} to enable it")
    if not providers:
        print("no providers: pass --feed FILE and/or --online with API keys in the environment")
        return 1
    try:
        counts = enrich(indicators, providers)
    except ProviderError as exc:
        print(f"error: {exc}")
        return 1
    print("verdicts: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    print_table([i for i in indicators if i.verdict in ("malicious", "suspicious")])
    save(to_json(indicators), args.output or args.iocs)
    return 0


def cmd_hunt(args) -> int:
    indicators = load_indicators(args.iocs)
    hunter = Hunter(indicators)
    hits, lines = hunter.hunt(args.paths, year=args.year)
    print(f"hunted {hunter.count} indicators across {lines} log lines: {len(hits)} hit(s)")
    for row in summarize(hits):
        print(f"  {row['type']:<7} {defang(row['indicator'], row['type'])}  {row['hits']} hit(s) "
              f"in {', '.join(row['files'])}  {row['first_seen'] or '?'} -> {row['last_seen'] or '?'}"
              f"  [{', '.join(row['match'])}]")
    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        with open(args.output, "w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(hit_dict(hits[0]).keys()) if hits else ["type"])
            writer.writeheader()
            for h in hits:
                writer.writerow(hit_dict(h))
        print(f"written: {args.output}")
    return 2 if hits else 0      # 2 = indicators found in the logs: someone should look


def cmd_export(args) -> int:
    indicators = load_indicators(args.iocs)
    types = args.type or None
    if types:
        indicators = [i for i in indicators if i.type in types]
    if args.format == "stix":
        text = json.dumps(to_stix(indicators, report_name=args.name), indent=2) + "\n"
    elif args.format == "csv":
        text = to_csv(indicators)
    elif args.format == "json":
        text = to_json(indicators) + "\n"
    elif args.format == "blocklist":
        text = to_blocklist(indicators, types)
    else:
        text = to_markdown(indicators, title=args.name)
    save(text, args.output)
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="ioc_hunter",
                                description="Extract, enrich, hunt and share indicators of compromise.")
    sub = p.add_subparsers(dest="command", required=True)

    e = sub.add_parser("extract", help="pull IoCs out of threat reports / text files")
    e.add_argument("reports", nargs="+")
    e.add_argument("-o", "--output", help="save indicators as JSON")
    e.set_defaults(func=cmd_extract)

    n = sub.add_parser("enrich", help="add reputation from a local feed and/or VirusTotal + AbuseIPDB")
    n.add_argument("iocs")
    n.add_argument("--feed", help="CSV feed: type,value,source,confidence,tags,first_seen")
    n.add_argument("--online", action="store_true", help="query VirusTotal / AbuseIPDB (needs API keys)")
    n.add_argument("--cache", default=".ioc_cache.sqlite")
    n.add_argument("-o", "--output", help="default: update the input file")
    n.set_defaults(func=cmd_enrich)

    h = sub.add_parser("hunt", help="search log files for the indicators")
    h.add_argument("iocs")
    h.add_argument("paths", nargs="+")
    h.add_argument("--year", type=int, default=datetime.now(timezone.utc).year,
                   help="year for syslog timestamps, which carry none")
    h.add_argument("-o", "--output", help="write every hit to CSV")
    h.set_defaults(func=cmd_hunt)

    x = sub.add_parser("export", help="write indicators as STIX 2.1, CSV, JSON, blocklist or Markdown")
    x.add_argument("iocs")
    x.add_argument("--format", choices=["stix", "csv", "json", "blocklist", "md"], default="stix")
    x.add_argument("--type", action="append", choices=list(ALL_TYPES), help="only these types (repeatable)")
    x.add_argument("--name", default="ioc-hunter export")
    x.add_argument("-o", "--output")
    x.set_defaults(func=cmd_export)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
