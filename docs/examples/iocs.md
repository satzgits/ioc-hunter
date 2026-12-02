# Grey Cedar IoCs (fictional)

Values are defanged ([.] and hxxp) so they cannot be clicked.

| Type | Indicator | Verdict | Seen | Note |
|---|---|---|---|---|
| ipv4 | `10[.]0[.]10[.]57` | unknown | 1 | internal address |
| ipv4 | `192[.]0[.]2[.]66` | suspicious | 1 | local_feed: Community blocklist: confidence 40, tags hosting |
| ipv4 | `198[.]51[.]100[.]77` | unknown | 1 |  |
| ipv4 | `203[.]0[.]113[.]45` | malicious | 1 | local_feed: Example ISAC feed: confidence 90, tags bruteforce;rdp |
| domain | `cdn[.]telemetry-sync[.]test` | malicious | 1 | local_feed: Example ISAC feed: confidence 85, tags c2 |
| domain | `invoice-portal[.]test` | unknown | 1 |  |
| domain | `update-check[.]example` | unknown | 3 |  |
| url | `hxxp://update-check[.]example/a.ps1` | unknown | 1 |  |
| url | `hxxp://update-check[.]example/payload.exe` | unknown | 1 |  |
| email | `billing[@]invoice-portal[.]test` | unknown | 1 |  |
| sha256 | `0c0e93557899ba001997d4ea450e38c836716f568c77dac9868c5cb39b2d1b31` | malicious | 1 | local_feed: Internal sandbox: confidence 95, tags loader |
| sha1 | `52742c6b8741b722e8275e9f262dee8c2ee37a35` | unknown | 1 |  |
| md5 | `63eb968d370bea9ba6d63aed176e7532` | unknown | 1 |  |
| cve | `CVE-2023-4966` | unknown | 1 |  |
| attack_technique | `T1003.001` | unknown | 1 |  |
| attack_technique | `T1053.005` | unknown | 1 |  |
| attack_technique | `T1059.001` | unknown | 1 |  |
| attack_technique | `T1070.001` | unknown | 1 |  |
| attack_technique | `T1105` | unknown | 1 |  |
| attack_technique | `T1110.003` | unknown | 1 |  |
| attack_technique | `T1133` | unknown | 1 |  |
| attack_technique | `T1136.001` | unknown | 1 |  |
| attack_technique | `T1490` | unknown | 1 |  |
