from sysguard.checks import Finding, evaluate_disk
from sysguard.report import Report


def test_evaluate_disk_reports_critical_over_95_percent():
    finding = evaluate_disk(96.5)
    assert finding.check == "disk"
    assert finding.severity == "critical"


def test_report_orders_findings_by_severity_and_exposes_worst():
    report = Report([
        Finding("memory", "ok", "fine"),
        Finding("disk", "critical", "full"),
        Finding("ssh.root_login", "warning", "unsafe"),
    ])
    assert [f.check for f in report.findings] == ["disk", "ssh.root_login", "memory"]
    assert report.worst_severity() == "critical"


def test_report_to_dict_is_json_serializable():
    report = Report([Finding("disk", "warning", "87% used", {"used_percent": 87})])
    data = report.to_dict()
    assert data["schema_version"] == 1
    assert data["summary"]["worst"] == "warning"
    assert data["findings"][0]["detail"] == {"used_percent": 87}
