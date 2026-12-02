"""Top-level domains accepted for bare domains found in free text.

A bare word like "svchost.exe" or "Net.WebClient" looks like a domain to a regex, so a bare
domain is only accepted when its TLD is in this list. File-extension look-alikes that are also
real TLDs (.zip, .mov, .py, .sh, .md, .rs, .so, .ps, .pl) are left out on purpose: in reports
they are almost always file names. Inside a URL (http://x.zip/...) any TLD is accepted because
the context is clear. This is a curated subset, not the full IANA list (~1,400 TLDs).
"""

TLDS = frozenset("""
com net org info biz name pro mobi asia tel travel jobs edu gov mil int arpa
io co ai app dev cloud online site website xyz top club shop store live life world today space
tech fun icu buzz cyou cfd sbs bond monster rest click link help support services network digital
email download win bid loan work date racing review stream trade party science men cam kim ltd vip
news blog page media agency company group global solutions systems center ink one bar wtf lol lat
pw ws cc tv me us uk ca au de fr nl ru cn jp kr in br it es se no fi dk ch at be ie pt gr cz sk hu
ro bg ua by kz tr il ir iq sa ae qa pk bd lk np id my sg th vn ph hk tw nz za ng ke eg ma mx ar cl
pe ve tk ml ga cf gq su cx la to gg je im eu onion
example test invalid
""".split())
