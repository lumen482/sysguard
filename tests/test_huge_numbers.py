"""The checks never raise on absurd integers, and a usable ratio still counts.

`math.isfinite` converts to float and overflows on `10**1000`, so it is never
called on an int. What matters is whether the *ratio* the check needs is
representable: `10**1000 / 10**1000` is 1.0, so that measurement is real,
while a load of `10**1000` per CPU is not. Found while reviewing PR #165.
"""

import math

from sysguard.checks import evaluate_disk, evaluate_load, evaluate_memory

HUGE = 10**1000


def test_a_huge_ratio_is_still_measurable():
    finding = evaluate_memory({"MemTotal": HUGE, "MemAvailable": HUGE // 2})
    assert finding.severity == "ok"
    assert math.isclose(finding.detail["available_percent"], 50.0)


def test_a_huge_ratio_below_the_threshold_warns():
    # 10% is under the 20% warning threshold and above the 10% critical one.
    total = HUGE
    finding = evaluate_memory({"MemTotal": total, "MemAvailable": total // 8})
    assert finding.severity == "warning"
    assert math.isclose(finding.detail["available_percent"], 12.5)


def test_a_huge_available_equal_to_total_is_ok():
    assert evaluate_memory({"MemTotal": HUGE, "MemAvailable": HUGE}).severity == "ok"


def test_a_huge_load_is_unknown_not_an_overflow():
    finding = evaluate_load({"one": HUGE}, cpu_count=4)
    assert finding.severity == "unknown"
    assert finding.detail == {}


def test_a_huge_disk_percentage_is_unknown_not_an_overflow():
    finding = evaluate_disk(HUGE)
    assert finding.severity == "unknown"
    assert finding.detail == {}


def test_ordinary_values_are_unchanged():
    assert evaluate_memory({"MemTotal": 100, "MemAvailable": 50}).severity == "ok"
    assert evaluate_load({"one": 1.0}, cpu_count=4).severity == "ok"
    assert evaluate_disk(50.0).severity == "ok"
