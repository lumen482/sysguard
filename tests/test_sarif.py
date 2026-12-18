"""SARIF 2.1.0 output for code scanning and CI dashboards (#160).

The document must be a valid SARIF log with one rule per distinct check and
one result per finding, mapping severity to level. It is built by hand so the
project keeps its zero runtime dependencies.
"""

from sysguard.checks import Finding
from sysguard.report import Report


def _report() -> Report:
    return Report([
        Finding("disk", "ok", "disk usage: 9.8%", {"used_percent": 9.8, "path": "/"}),
        Finding("disk", "critical", "disk usage: 96.5%", {"used_percent": 96.5, "path": "/data"}),
        Finding("ssh.root_login", "warning", "PermitRootLogin allows direct root login",
                {"scope": "global", "source": "/etc/ssh/sshd_config"}),
        Finding("memory", "unknown", "MemTotal/MemAvailable missing or invalid"),
    ])


def test_sarif_has_the_required_structure():
    log = _report().to_sarif()

    assert log["version"] == "2.1.0"
    assert log["$schema"].endswith("sarif-2.1.0.json")
    (run,) = log["runs"]
    assert run["tool"]["driver"]["name"] == "sysguard"
    assert run["tool"]["driver"]["informationUri"].startswith("https://github.com/lumen482/sysguard")
    assert run["tool"]["driver"]["version"]
    assert run["results"]


def test_one_rule_per_distinct_check_with_a_level():
    rules = _report().to_sarif()["runs"][0]["tool"]["driver"]["rules"]

    # rules follow the report order (worst severity first), one per check
    assert [r["id"] for r in rules] == ["disk", "ssh.root_login", "memory"]
    for rule in rules:
        assert rule["name"]
        assert rule["shortDescription"]["text"]
        assert rule["defaultConfiguration"]["level"] in {"error", "warning", "note"}


def test_severity_maps_to_level_and_ok_findings_are_notes():
    results = _report().to_sarif()["runs"][0]["results"]
    levels = {(r["ruleId"], r["level"]) for r in results}

    assert ("disk", "error") in levels       # critical
    assert ("disk", "note") in levels        # ok
    assert ("ssh.root_login", "warning") in levels
    assert ("memory", "warning") in levels   # unknown is still actionable


def test_result_carries_the_message_and_detail_verbatim():
    results = _report().to_sarif()["runs"][0]["results"]
    critical = next(r for r in results if r["level"] == "error")

    assert critical["message"]["text"] == "disk usage: 96.5%"
    assert critical["properties"]["detail"] == {"used_percent": 96.5, "path": "/data"}
    assert critical["properties"]["severity"] == "critical"


def test_a_detail_path_becomes_an_artifact_location():
    results = _report().to_sarif()["runs"][0]["results"]
    by_check = {}
    for result in results:
        by_check.setdefault(result["ruleId"], []).append(result)

    disk_with_path = [r for r in by_check["disk"] if r["level"] == "error"][0]
    assert disk_with_path["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "/data"
    # a finding without a path has no locations at all (SARIF allows that)
    assert "locations" not in by_check["memory"][0]


def test_sarif_is_json_serializable_and_stable():
    import json

    log = _report().to_sarif()
    assert json.loads(json.dumps(log)) == log
    # deterministic: same findings -> same document
    assert _report().to_sarif() == log


def test_cli_accepts_the_sarif_format(capsys):
    import json

    from sysguard.cli import run

    class Reader:
        def meminfo(self): return "MemTotal: 1000 kB\nMemAvailable: 800 kB\n"
        def loadavg(self): return "1.00 1.00 1.00 1/10 1\n"
        def ssh_config(self): return ""
        def cpu_count(self): return 4
        def disk_usage(self, path): return 10.0

    code = run(["--format", "sarif", "--fail-on", "none"], reader=Reader())
    document = json.loads(capsys.readouterr().out)
    assert document["version"] == "2.1.0"
    assert code == 0
