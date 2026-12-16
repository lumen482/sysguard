"""Boolean cpu_count is not a number in evaluate_load (#146)."""

from sysguard.checks import evaluate_load


def test_boolean_cpu_count_fails_closed() -> None:
    for bad in (True, False):
        finding = evaluate_load({"one": 1.0}, bad)
        assert finding.severity == "unknown", (bad, finding)
        assert finding.message == "load average or CPU count unavailable"


def test_valid_cpu_counts_unchanged() -> None:
    assert evaluate_load({"one": 1.0}, 4).severity == "ok"
    assert evaluate_load({"one": 1.0}, 0).severity == "unknown"
    assert evaluate_load({"one": 1.0}, -2).severity == "unknown"
