"""Write the fictional threat report, intel feed and logs used by the demo and the tests.

Everything is made up: IPs come from the RFC 5737 documentation ranges, domains use the
reserved .example / .test TLDs (RFC 2606) and the "hashes" are SHA-256/MD5/SHA-1 of harmless
placeholder strings. The story matches the scenario in the sibling project soc-alert-triage.

  python samples/make_samples.py               # rewrite samples/
  python samples/make_samples.py --bench 1000000 out/bench.log   # big file for timing hunts
"""
from __future__ import annotations

import hashlib
import json
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DAY = datetime(2026, 11, 28, tzinfo=timezone.utc)
PAYLOAD = b"Grey Cedar fictional payload.exe - training placeholder, not malware"
SCRIPT = b"Grey Cedar fictional a.ps1 - training placeholder"
SHA256 = hashlib.sha256(PAYLOAD).hexdigest()
MD5 = hashlib.md5(PAYLOAD).hexdigest()
SHA1 = hashlib.sha1(SCRIPT).hexdigest()

REPORT = f"""GREY CEDAR: FROM EXPOSED RDP TO RANSOMWARE IN 40 MINUTES
Fictional training report. Every name, address, domain and hash in it is made up.
Published: 30 November 2026

Summary
Grey Cedar is an intrusion set that gets in through internet-exposed Remote Desktop, moves
fast, and prepares for ransomware within the first hour. This report lists the indicators
from one intrusion so defenders can block them and search their own logs.

Initial access
The actor first scanned the victim's website from 203[.]0[.]113[.]45 with sqlmap, then
password-sprayed RDP (T1110.003) from the same address and logged in as a finance user
(T1133). In other intrusions the group exploited CVE-2023-4966 on unpatched appliances.

Execution and tooling
An encoded PowerShell download cradle (T1059.001) fetched hxxp://update-check[.]example/a[.]ps1
and certutil (T1105) then downloaded hxxp://update-check[.]example/payload[.]exe, saving it as
C:\\Users\\Public\\svchost.exe. The domain update-check[.]example resolved to 192.0.2[.]66.

  payload.exe   SHA256 {SHA256}
                MD5    {MD5}
  a.ps1         SHA1   {SHA1}

Persistence and credential access
The actor created a local administrator (T1136.001), added a scheduled task (T1053.005) and
dumped LSASS memory with comsvcs.dll (T1003.001). The fake svchost.exe beaconed every 60
seconds to cdn.telemetry-sync[.]test (198.51.100[.]77) over HTTPS.

Impact
From the finance workstation (10.0.10.57) the actor moved to the file server, deleted the
volume shadow copies (T1490) and cleared the Security event log (T1070.001).

Related phishing
A related case used invoice emails from billing[@]invoice-portal[.]test with a macro-enabled
attachment. Tools seen: sqlmap version 1.8.4.2, certutil from Windows build 10.0.19045.

References
- hxxps://attack[.]mitre[.]org/techniques/T1490/
- https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/vssadmin
"""

FEED = f"""type,value,source,confidence,tags,first_seen
ipv4,203.0.113.45,Example ISAC feed,90,bruteforce;rdp,2026-11-20
domain,telemetry-sync.test,Example ISAC feed,85,c2,2026-11-25
sha256,{SHA256},Internal sandbox,95,loader,2026-11-28
ipv4,192.0.2.66,Community blocklist,40,hosting,2026-10-01
domain,cdn-files.example,Example ISAC feed,80,phishing,2026-11-01
"""


def at(h: int, m: int, s: int = 0, ms: int = 0) -> datetime:
    return DAY + timedelta(hours=h, minutes=m, seconds=s, milliseconds=ms)


def squid(ts, client, code, size, method, url, server, mime) -> str:
    return (f"{int(ts.timestamp())}.{ts.microsecond // 1000:03d} {random.randint(20, 900):6d} {client} "
            f"{code} {size} {method} {url} - HIER_DIRECT/{server} {mime}")


def bind(ts, client, name) -> str:
    return (f"{ts:%d-%b-%Y %H:%M:%S}.{ts.microsecond // 1000:03d} queries: info: client @0x7f3a1c0 "
            f"{client}#{random.randint(40000, 60000)} ({name}): query: {name} IN A + (10.0.0.2)")


def proxy_lines() -> list[str]:
    out = []
    benign = [("http://www.example.org/news/today", "198.51.100.10"),
              ("http://intranet.corp.example/home", "10.0.1.20"),
              ("http://cdn.example.net/lib/jquery.min.js", "192.0.2.200")]
    t = at(1, 0)
    while t < at(3, 0):
        t += timedelta(seconds=random.randint(20, 90))
        url, server = random.choice(benign)
        client = random.choice(["10.0.10.57", "10.0.10.62", "10.0.10.71"])
        out.append((t, squid(t, client, "TCP_MISS/200", random.randint(500, 90000), "GET", url, server, "text/html")))
    out.append((at(2, 16, 6, 120), squid(at(2, 16, 6, 120), "10.0.10.57", "TCP_MISS/200", 2311, "GET",
                                         "http://update-check.example/a.ps1", "192.0.2.66", "text/plain")))
    out.append((at(2, 18, 31, 40), squid(at(2, 18, 31, 40), "10.0.10.57", "TCP_MISS/200", 482304, "GET",
                                         "http://update-check.example/payload.exe?v=2", "192.0.2.66",
                                         "application/octet-stream")))
    for i in range(10):     # C2 beacon every 60 s
        ts = at(2, 25 + i, 0, 300 + i)
        out.append((ts, squid(ts, "10.0.10.57", "TCP_TUNNEL/200", 5120, "CONNECT",
                              "cdn.telemetry-sync.test:443", "198.51.100.77", "-")))
    return [line for _, line in sorted(out)]


def dns_lines() -> list[str]:
    out = []
    t = at(1, 0)
    names = ["www.example.org", "intranet.corp.example", "cdn.example.net", "time.example.com"]
    while t < at(3, 0):
        t += timedelta(seconds=random.randint(10, 60))
        out.append((t, bind(t, random.choice(["10.0.10.57", "10.0.10.62", "10.0.10.71"]), random.choice(names))))
    out.append((at(2, 16, 5, 981), bind(at(2, 16, 5, 981), "10.0.10.57", "update-check.example")))
    for i in range(10):
        ts = at(2, 25 + i, 0, 100)
        out.append((ts, bind(ts, "10.0.10.57", "cdn.telemetry-sync.test")))
    out.append((at(2, 40, 2), bind(at(2, 40, 2), "10.0.10.62", "dl.update-check.example")))  # another host!
    return [line for _, line in sorted(out)]


def sysmon_lines() -> list[str]:
    def ev(ts, eid, **f):
        return json.dumps({"UtcTime": ts.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3], "EventID": eid,
                           "Computer": "WS-FIN-07", **f})
    out = []
    for i, (img, h) in enumerate([(r"C:\Program Files\Google\Chrome\Application\chrome.exe", b"chrome"),
                                  (r"C:\Windows\System32\notepad.exe", b"notepad")]):
        out.append(ev(at(1, 30 + i), 1, Image=img, User="CORP\\a.sharma",
                      Hashes=f"SHA256={hashlib.sha256(h).hexdigest().upper()},MD5={hashlib.md5(h).hexdigest().upper()}"))
    out.append(ev(at(2, 24), 1, Image=r"C:\Users\Public\svchost.exe", User="NT AUTHORITY\\SYSTEM",
                  ParentImage=r"C:\Windows\System32\svchost.exe",
                  Hashes=f"SHA256={SHA256.upper()},MD5={MD5.upper()}"))
    out.append(ev(at(2, 25), 3, Image=r"C:\Users\Public\svchost.exe", Protocol="tcp",
                  SourceIp="10.0.10.57", DestinationIp="198.51.100.77", DestinationPort=443,
                  DestinationHostname="cdn.telemetry-sync.test"))
    return out


def auth_lines() -> list[str]:
    out = []
    for i in range(25):
        ts = at(2, 4, 8 * i)
        user = ["root", "admin", "ubuntu"][i % 3]
        who = user if user == "root" else f"invalid user {user}"
        out.append(f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S} web01 sshd[{3000 + i}]: Failed password for {who} "
                   f"from 203.0.113.45 port {40000 + i} ssh2")
    ts = at(4, 30)
    out.append(f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S} web01 sshd[4100]: Accepted publickey for deploy "
               f"from 10.0.5.20 port 51515 ssh2")
    return out


def mail_lines() -> list[str]:
    return [
        "Nov 27 09:12:44 mx01 postfix/smtpd[2211]: 4F1A2C: client=mail.invoice-portal.test[192.0.2.140]",
        "Nov 27 09:12:45 mx01 postfix/cleanup[2212]: 4F1A2C: message-id=<7c1d9e@invoice-portal.test>",
        "Nov 27 09:12:45 mx01 postfix/qmgr[1100]: 4F1A2C: from=<billing@invoice-portal.test>, size=48211, "
        "nrcpt=1 (queue active)",
        "Nov 27 09:12:46 mx01 postfix/lmtp[2213]: 4F1A2C: to=<a.sharma@corp.example>, status=sent",
        "Nov 27 09:20:01 mx01 postfix/qmgr[1100]: 5B2E11: from=<newsletter@shop.example.org>, size=9123, nrcpt=1",
    ]


def write_samples() -> None:
    random.seed(7)
    (ROOT / "reports").mkdir(exist_ok=True)
    (ROOT / "logs").mkdir(exist_ok=True)
    (ROOT / "reports" / "grey_cedar_report.txt").write_text(REPORT, encoding="utf-8")
    (ROOT / "intel_feed.csv").write_text(FEED, encoding="utf-8")
    files = {"proxy_access.log": proxy_lines(), "dns_queries.log": dns_lines(),
             "sysmon.jsonl": sysmon_lines(), "web01_auth.log": auth_lines(), "mx01_mail.log": mail_lines()}
    for name, lines in files.items():
        (ROOT / "logs" / name).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote report, feed and {sum(len(v) for v in files.values())} log lines in {len(files)} files")


def write_bench(n: int, path: Path, needle_rate: float = 0.01) -> None:
    """Realistic mix: ~99% ordinary proxy/DNS/Sysmon/auth lines, ~1% lines containing indicators."""
    random.seed(1)
    path.parent.mkdir(parents=True, exist_ok=True)
    markers = ("203.0.113.45", "update-check", "telemetry-sync", "198.51.100.77", "192.0.2.66", SHA256.upper())
    lines = proxy_lines() + dns_lines() + sysmon_lines() + auth_lines() + mail_lines()
    needles = [ln for ln in lines if any(m in ln for m in markers)]
    benign = [ln for ln in lines if ln not in needles]
    with open(path, "w", encoding="utf-8") as fh:
        for _ in range(n):
            fh.write(random.choice(needles if random.random() < needle_rate else benign) + "\n")
    print(f"wrote {n} lines to {path} ({needle_rate:.0%} contain indicators)")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--bench":
        write_bench(int(sys.argv[2]), Path(sys.argv[3]))
    else:
        write_samples()
