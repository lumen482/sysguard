"""Impossible runnable/total counts from /proc/loadavg must be rejected (#158).

The kernel never reports a negative runnable count, a zero denominator,
`runnable > total`, or a negative pid. The windows are already validated, so
these fields must follow the same rule: reject the line and return {} so the
`load` check degrades to `unknown` instead of publishing a fabricated count.
"""

from sysguard.proc import parse_loadavg

VALID = "2.50 1.20 0.80 3/250 12345\n"

REJECTED = {
    "negative runnable": "1.00 2.00 3.00 -1/5 99\n",
    "negative total": "1.00 2.00 3.00 1/-5 99\n",
    "zero denominator": "1.00 2.00 3.00 0/0 99\n",
    "runnable above total": "1.00 2.00 3.00 9/2 99\n",
    "non-integer pair": "1.00 2.00 3.00 x/y 99\n",
    "negative pid": "1.00 2.00 3.00 1/2 -7\n",
    "non-integer pid": "1.00 2.00 3.00 1/2 abc\n",
}


def test_a_well_formed_line_still_parses():
    assert parse_loadavg(VALID) == {
        "one": 2.5, "five": 1.2, "fifteen": 0.8,
        "runnable": 3, "total": 250, "last_pid": 12345,
    }


def test_impossible_counts_are_rejected():
    for label, text in REJECTED.items():
        assert parse_loadavg(text) == {}, label


def test_zero_runnable_with_a_positive_total_is_still_valid():
    # An idle machine reports 0/250: zero is a real count, only the
    # denominator and the ordering are constrained.
    assert parse_loadavg("0.00 0.00 0.00 0/250 42\n")["runnable"] == 0
