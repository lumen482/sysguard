"""Domain validation for disk/memory evaluators (issue #110).

A percentage above 100 or a negative MemAvailable cannot be published by a
real filesystem, and the codebase's fail-closed convention is `unknown`, not
a fabricated critical/ok (cf. the JSON contract for load averages).
"""

import pytest

from sysguard.checks import evaluate_disk, evaluate_memory


@pytest.mark.parametrize("bad", [100.0001, 101.0, 150.0, 1e6, float("inf"), float("nan")])
def test_disk_out_of_domain_is_unknown(bad):
    finding = evaluate_disk(bad)
    assert finding.severity == "unknown"
    assert "used_percent" not in finding.detail
    assert "invalid" in finding.message


def test_disk_boundary_100_is_valid():
    finding = evaluate_disk(100.0)
    assert finding.severity in ("warning", "critical")
    assert finding.detail["used_percent"] == 100.0


@pytest.mark.parametrize("meminfo", [
    {"MemTotal": 1000, "MemAvailable": -1},
    {"MemTotal": 1000, "MemAvailable": -1000},
])
def test_memory_negative_available_is_unknown(meminfo):
    finding = evaluate_memory(meminfo)
    assert finding.severity == "unknown"
    assert "available_percent" not in finding.detail


def test_memory_available_equals_total_is_ok():
    finding = evaluate_memory({"MemTotal": 1000, "MemAvailable": 1000})
    assert finding.severity == "ok"
