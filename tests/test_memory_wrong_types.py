"""evaluate_memory must never raise, whatever the mapping holds (#157).

`parse_meminfo` only produces ints today, but `evaluate_memory` is the tested
unit and alternate readers exist, so a str/None/list value must degrade to an
`unknown` finding like every other invalid input, not escape as a TypeError.
"""

import pytest

from sysguard.checks import evaluate_memory

WRONG_TYPES = [
    {"MemTotal": 100, "MemAvailable": "50"},
    {"MemTotal": "100", "MemAvailable": 50},
    {"MemTotal": 100, "MemAvailable": [50]},
    {"MemTotal": None, "MemAvailable": 50},
    {"MemTotal": 100, "MemAvailable": object()},
]


@pytest.mark.parametrize("meminfo", WRONG_TYPES)
def test_wrong_types_return_an_unknown_finding(meminfo):
    finding = evaluate_memory(meminfo)  # must not raise
    assert finding.check == "memory"
    assert finding.severity == "unknown"
    assert "available_percent" not in finding.detail


def test_a_completely_empty_mapping_is_unknown():
    assert evaluate_memory({}).severity == "unknown"


def test_valid_values_keep_their_verdict():
    assert evaluate_memory({"MemTotal": 100, "MemAvailable": 50}).severity == "ok"
