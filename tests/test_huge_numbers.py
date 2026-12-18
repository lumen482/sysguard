"""A huge integer measurement must not crash the memory check (#173).

`math.isfinite` converts its argument to float, so `isfinite(10**1000)`
raises OverflowError. The memory guard added for #157/#155 calls it on
whatever the reader supplies, so an absurd (but syntactically valid)
meminfo value still escapes as an exception instead of degrading to
`unknown`. Found while reviewing the external PR #165.
"""

from sysguard.checks import evaluate_memory


def test_huge_integer_total_is_unknown_not_overflow():
    finding = evaluate_memory({"MemTotal": 10**1000, "MemAvailable": 10**999})
    assert finding.severity == "unknown"
    assert "available_percent" not in finding.detail


def test_huge_integer_available_is_unknown_not_overflow():
    finding = evaluate_memory({"MemTotal": 10**1000, "MemAvailable": 10**1000})
    assert finding.severity == "unknown"


def test_huge_integer_load_average_is_unknown_not_overflow():
    from sysguard.checks import evaluate_load

    finding = evaluate_load({"one": 10**1000}, cpu_count=4)
    assert finding.severity == "unknown"


def test_huge_integer_disk_percentage_is_unknown_not_overflow():
    from sysguard.checks import evaluate_disk

    finding = evaluate_disk(10**1000)
    assert finding.severity == "unknown"
