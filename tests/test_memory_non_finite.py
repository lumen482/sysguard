"""Non-finite memory measurements must not be published as a verdict (#155).

`nan` compares false against every threshold, so a NaN availability fell
through to `ok` with the message "available memory: nan%". `inf` passed the
`available > total` guard only in one direction and produced a fabricated
`critical`. Both are measurements a real /proc/meminfo cannot contain, so
they must fail closed as `unknown` instead of inventing a severity.
"""

import math

import pytest

from sysguard.checks import evaluate_memory


@pytest.mark.parametrize("available", [float("nan"), float("inf"), float("-inf")])
def test_non_finite_available_is_unknown(available):
    finding = evaluate_memory({"MemTotal": 100, "MemAvailable": available})
    assert finding.severity == "unknown"
    assert "invalid" in finding.message
    assert "available_percent" not in finding.detail


@pytest.mark.parametrize("total", [float("nan"), float("inf")])
def test_non_finite_total_is_unknown(total):
    finding = evaluate_memory({"MemTotal": total, "MemAvailable": 1})
    assert finding.severity == "unknown"
    assert "available_percent" not in finding.detail


def test_json_detail_stays_serializable_for_nan_input():
    # json.dumps(nan) silently emits the non-standard `NaN` token; failing
    # closed keeps the documented contract (a number or no key at all).
    import json

    finding = evaluate_memory({"MemTotal": 100, "MemAvailable": float("nan")})
    json.dumps(finding.detail, allow_nan=False)


def test_finite_values_still_work():
    finding = evaluate_memory({"MemTotal": 200, "MemAvailable": 100})
    assert finding.severity == "ok"
    assert math.isclose(finding.detail["available_percent"], 50.0)
