from __future__ import annotations

from dataclasses import dataclass, asdict

SEVERITIES = ("critical", "high", "medium", "low", "info", "pass")
RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Finding:
    id: str
    title: str
    severity: str          # one of SEVERITIES; "pass" = checked and fine
    category: str
    evidence: str
    remediation: str = ""

    def __post_init__(self):
        if self.severity not in RANK:
            raise ValueError(f"bad severity {self.severity!r}")

    def to_dict(self) -> dict:
        return asdict(self)
