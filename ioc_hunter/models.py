"""The Indicator record shared by extract, enrich, hunt and export."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

NETWORK_TYPES = ("ipv4", "domain", "url", "email")
HASH_TYPES = ("md5", "sha1", "sha256")
CONTEXT_TYPES = ("cve", "attack_technique")   # useful context, but not something to block or hunt
ALL_TYPES = NETWORK_TYPES + HASH_TYPES + CONTEXT_TYPES

VERDICT_RANK = {"unknown": 0, "clean": 1, "suspicious": 2, "malicious": 3}


@dataclass
class Indicator:
    type: str
    value: str
    internal: bool = False           # private / loopback IP: meaningful only inside one network
    count: int = 1                   # how many times it appeared in the source text
    context: str = ""                # defanged snippet around the first appearance
    sources: list[str] = field(default_factory=list)
    verdict: str = "unknown"         # unknown | clean | suspicious | malicious
    enrichment: dict[str, dict] = field(default_factory=dict)

    @property
    def key(self) -> tuple[str, str]:
        return (self.type, self.value)

    @property
    def huntable(self) -> bool:
        return self.type not in CONTEXT_TYPES and not self.internal

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Indicator":
        return cls(**{k: d[k] for k in cls.__dataclass_fields__ if k in d})


def worst_verdict(verdicts: list[str]) -> str:
    return max(verdicts, key=lambda v: VERDICT_RANK.get(v, 0), default="unknown")
