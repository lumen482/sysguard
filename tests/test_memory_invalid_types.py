"""Memory evaluation must fail closed for malformed reader output (#157)."""

import math

import pytest

from sysguard.checks import Finding, evaluate_memory


BAD_VALUES = ["50", [], {}, None, True, False, float("nan"), float("inf"), float("-inf")]


@pytest.mark.parametrize("field", ["MemTotal", "MemAvailable"])
@pytest.mark.parametrize("value", BAD_VALUES)
def test_invalid_memory_values_return_one_unknown_finding(field, value):
    meminfo = {"MemTotal": 100, "MemAvailable": 50}
    meminfo[field] = value

    finding = evaluate_memory(meminfo)

    assert isinstance(finding, Finding)
    assert finding.severity == "unknown"
    assert finding.message == "MemTotal/MemAvailable missing or invalid"
    assert finding.detail == {}


def test_very_large_integer_measurements_do_not_overflow():
    total = 10**1000
    finding = evaluate_memory({"MemTotal": total, "MemAvailable": total // 2})

    assert finding.severity == "ok"
    assert math.isclose(finding.detail["available_percent"], 50.0)
