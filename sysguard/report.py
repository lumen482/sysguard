"""Aggregation and serialization of check results."""

from dataclasses import asdict, dataclass

from . import VERSION
from .checks import Finding

_RANK = {"ok": 0, "unknown": 1, "warning": 2, "critical": 3}
SCHEMA_VERSION = 1

# SARIF only knows three levels. `unknown` is not a clean pass, so it is a
# warning: something could not be audited and a dashboard should show it.
_SARIF_LEVEL = {"ok": "note", "unknown": "warning", "warning": "warning", "critical": "error"}
_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_REPOSITORY = "https://github.com/lumen482/sysguard"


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

    def to_sarif(self) -> dict:
        """A SARIF 2.1.0 log: one rule per distinct check, one result per finding.

        Built by hand to keep the project dependency-free (#160). Locations are
        only emitted when the finding names a path, since SARIF requires every
        location to be a URI and inventing one would be a lie.
        """
        rules: list[dict] = []
        seen: set[str] = set()
        for finding in self.findings:
            if finding.check in seen:
                continue
            seen.add(finding.check)
            rules.append({
                "id": finding.check,
                "name": finding.check,
                "shortDescription": {"text": finding.message},
                "defaultConfiguration": {"level": _SARIF_LEVEL.get(finding.severity, "warning")},
            })
        results = []
        for finding in self.findings:
            result = {
                "ruleId": finding.check,
                "level": _SARIF_LEVEL.get(finding.severity, "warning"),
                "message": {"text": finding.message},
                "properties": {"severity": finding.severity, "detail": finding.detail},
            }
            path = finding.detail.get("path")
            if path:
                result["locations"] = [{
                    "physicalLocation": {"artifactLocation": {"uri": str(path)}},
                }]
            results.append(result)
        return {
            "$schema": _SARIF_SCHEMA,
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {
                    "name": "sysguard",
                    "informationUri": _REPOSITORY,
                    "version": VERSION,
                    "rules": rules,
                }},
                "results": results,
            }],
        }

