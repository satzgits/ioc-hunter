# ioc-hunter

![CI](https://github.com/satzgits/ioc-hunter/actions/workflows/ci.yml/badge.svg)

**Turn a threat report into protection.** `ioc-hunter` pulls indicators of compromise (IoCs)
out of a threat-intel report, checks their reputation, **searches your existing logs for them**
("were we already hit?"), and exports them as **STIX 2.1**, a blocklist, CSV, or a defanged
table for a ticket. Pure Python standard library, no dependencies.

```
threat report ──► extract ──► enrich ──────────────► hunt ─────────────────► export
(text, defanged)  refang       local feed (offline)     proxy, DNS, Sysmon,     STIX 2.1 bundle
                  validate     VirusTotal, AbuseIPDB    auth, mail logs         blocklist / CSV
                  de-dupe      (opt-in, cached,         exact, subdomain,       defanged Markdown
                  flag private  rate-limited)           URL-prefix matches
```

## Why this project

MDR analysts are asked to *"research emerging indicators of compromise ... with the intent of
operationalizing findings"*. In practice that means: read a new report, get its IPs, domains,
URLs and hashes out reliably, check them, look for them in the customer's logs, and push them
to blocking and detection tools. Each step has traps this project handles and tests:

| Trap | What ioc-hunter does |
|---|---|
| Reports **defang** IoCs (`hxxp://evil[.]example`, `1.2.3[.]4`, `bad[@]evil[.]com`) | refangs the common styles (`hxxp`, `[.]`, `(.)`, `{.}`, `[dot]`, `[:]`, `[://]`, `[@]`, `(at)`, `\.`) before matching; defangs again on output |
| `svchost.exe`, `Net.WebClient` and `a.ps1` look like domains to a regex | a bare domain must end in a known TLD; file-extension TLDs (`.zip`, `.py`, `.sh` ...) are only accepted inside a URL |
| `sqlmap version 1.8.4.2` looks like an IP | IPs right after "version" or "v" are ignored; octets are range-checked |
| Reports link to `attack.mitre.org`, `microsoft.com` | known-benign domains are skipped and reported as skipped |
| Victim-side private IPs (`10.0.10.57`) are meaningless elsewhere | flagged `internal`, kept for context, never exported, hunted or sent online |
| Python treats documentation IPs (`203.0.113.0/24`) as private | uses an explicit RFC 1918 / loopback / link-local / CGNAT list instead |
| An IoC from a customer case can be confidential | online lookups are opt-in (`--online`), send values only (never files), and are cached |
| VirusTotal free API allows 4 lookups/minute | calls are spaced 15 s apart; results cached in SQLite for 24 h; rate-limit errors are not cached |
| Logs show `cdn.evil.example` or `.../payload.exe?v=2`, not the exact IoC | subdomain and URL-prefix matching |

## Quick start

```bash
pip install -r requirements.txt          # only pytest; the tool itself is standard library
python -m ioc_hunter extract samples/reports/grey_cedar_report.txt -o out/iocs.json
python -m ioc_hunter enrich  out/iocs.json --feed samples/intel_feed.csv
python -m ioc_hunter hunt    out/iocs.json samples/logs --year 2026 -o out/hits.csv
python -m ioc_hunter export  out/iocs.json --format stix -o out/bundle.json
python -m ioc_hunter export  out/iocs.json --format blocklist --type ipv4 --type domain
python -m pytest -q                      # 49 tests
```

Optional online enrichment (your own free API keys, never committed):

```bash
export VT_API_KEY=...            # https://www.virustotal.com  (free: 4 lookups/min)
export ABUSEIPDB_API_KEY=...     # https://www.abuseipdb.com
python -m ioc_hunter enrich out/iocs.json --feed samples/intel_feed.csv --online
```

## Example: the (fictional) Grey Cedar report

`samples/reports/grey_cedar_report.txt` is a made-up intrusion report (exposed RDP, then a
PowerShell download cradle, then ransomware preparation). Its IPs come from the RFC 5737
documentation ranges and its domains use the reserved `.example` / `.test` TLDs. It is the same story
as the sibling project [soc-alert-triage](https://github.com/satzgits/soc-alert-triage). It also contains traps: file
names, a version number, a private IP and links to MITRE and Microsoft.

```
$ python -m ioc_hunter extract samples/reports/grey_cedar_report.txt -o out/iocs.json
23 indicators from 1 report(s): ipv4 4, domain 3, url 2, email 1, md5 1, sha1 1, sha256 1, cve 1, attack_technique 9
1 internal IP(s) kept but flagged: they are not exported or hunted
2 known-benign reference(s) skipped (e.g. hxxps://attack[.]mitre[.]org/techniques/T1490/)

$ python -m ioc_hunter hunt out/iocs.json samples/logs --year 2026
hunted 12 indicators across 406 log lines: 71 hit(s)
  ipv4    203[.]0[.]113[.]45  25 hit(s) in web01_auth.log  2026-11-28T02:04:00Z -> 2026-11-28T02:07:12Z  [exact]
  domain  cdn[.]telemetry-sync[.]test  21 hit(s) in dns_queries.log, proxy_access.log, sysmon.jsonl  ...
  ipv4    198[.]51[.]100[.]77  11 hit(s) in proxy_access.log, sysmon.jsonl  ...
  domain  update-check[.]example  4 hit(s) in dns_queries.log, proxy_access.log  ...  [exact, subdomain]
  ...
  sha256  0c0e9355...2d1b31  1 hit(s) in sysmon.jsonl  2026-11-28T02:24:00Z  [exact]
```

What an analyst takes from that hunt:
- **C2 beaconing.** `cdn.telemetry-sync.test` shows up every 60 s in the DNS, proxy and Sysmon logs.
- **The payload ran.** Its hash appears in a Sysmon process event on `WS-FIN-07`.
- **The attack is wider than the report says.** A *second* workstation, `10.0.10.62`, resolved
  `dl.update-check.example` at 02:40. That host is not mentioned in the report, so it widens the
  scope of the incident and goes in the escalation.

Generated outputs are in [`docs/examples/`](docs/examples): `iocs.json` (after enrichment),
`hits.csv`, `grey_cedar_stix.json` and `iocs.md`.

## Exports

| Format | Use |
|---|---|
| `stix` | STIX 2.1 bundle for threat-intel platforms (MISP, OpenCTI, SIEMs). Indicators carry STIX patterns, e.g. `[ipv4-addr:value = '203.0.113.45']` and `[file:hashes.'SHA-256' = '...']`. CVEs become `vulnerability` objects, ATT&CK IDs become `attack-pattern` objects, and a `report` object references them all. |
| `blocklist` | One value per line for firewall / proxy / EDR import. Leaves out internal IPs and anything enriched as clean. |
| `csv`, `json` | Spreadsheets and scripts |
| `md` | Defanged table for tickets and emails |

## Testing

49 pytest tests cover:
- refang/defang
- each indicator type and its false-positive traps
- the hunt matchers and timestamp normalisation across five log formats
- enrichment against a fake HTTP layer: verdict thresholds, VirusTotal URL IDs, rate limiting, cache expiry, and errors not being cached
- that internal IPs never go online
- STIX structure and escaping
- the full extract → enrich → hunt → export workflow

I checked the suite by deliberately breaking the code in 12 places (for example removing the TLD check or the rate limiter), and every break made a test fail. CI runs on Python 3.11 to 3.13. No test touches the network.

**Speed:** about 1 million log lines (129 MB, 1% containing indicators) in roughly 30 s on a laptop. That is single-threaded Python, about 33K lines/s; the time is spread evenly across the five token regexes.

## Limitations

- IPv6 addresses are not extracted yet.
- The TLD list is a curated subset (~200) of the ~1,400 in the IANA list, so a bare domain on a
  rare TLD is missed (it is still caught inside a URL).
- Matching is on exact values. It does not resolve DNS, follow redirects or unpack archives.
- The hunt reads files. It does not query a SIEM. The same `Hunter` class could be pointed at a
  SIEM search API.

## Next steps

- Generate Sigma rules from the indicators so [soc-alert-triage](https://github.com/satzgits/soc-alert-triage) can alert on them.
- Read STIX/TAXII feeds as input, not just CSV.
- Extract IPv6, Bitcoin addresses, registry keys and file paths.
- Score indicators with the Pyramid of Pain: hashes and IPs are cheap for an attacker to change,
  while tools and behaviour are expensive.
