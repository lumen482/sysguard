"""Aggregation and serialization of check results."""

from dataclasses import asdict, dataclass

from .checks import Finding

SCHEMA_VERSION = 1

_RANK = {"ok": 0, "unknown": 1, "warning": 2, "critical": 3}


@dataclass(frozen=True)
class Report:
    findings: tuple[Finding, ...]

    def __init__(self, findings):
        object.__setattr__(self, "findings", tuple(
            sorted(findings, key=lambda f: (-_RANK.get(f.severity, 1), f.check))))

    def worst_severity(self) -> str:
        if not self.findings:
            return "ok"
        return max((f.severity for f in self.findings), key=lambda s: _RANK.get(s, 1))

    def to_dict(self) -> dict:
        counts = {level: 0 for level in _RANK}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return {
            "schema_version": SCHEMA_VERSION,
            "summary": {"worst": self.worst_severity(), "counts": counts},
            "findings": [asdict(f) for f in self.findings],
        }
