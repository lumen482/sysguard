"""StrictModes no disables sshd's key-ownership checks (#180).

Pinned against the reference `sshd` (OpenSSH 10.2): `StrictModes yes|no` are
both accepted and become the effective value, `StrictModes banana` is refused
with exit 255, and `yes` is the default.
"""

import pytest

from sysguard.checks import check_ssh_config


@pytest.mark.parametrize("line,expected_check,reason", [
    ("StrictModes no\n", "ssh.strict_modes", None),
    ("StrictModes yes\n", None, None),
    ("StrictModes banana\n", "ssh", "malformed-value"),
])
def test_strict_modes_matches_the_reference_sshd(line, expected_check, reason):
    findings = check_ssh_config(line)

    if expected_check is None:
        assert findings == [], (line, findings)
        return

    assert len(findings) == 1, (line, findings)
    finding = findings[0]
    assert finding.check == expected_check
    assert finding.detail["scope"] == "global"
    if reason is not None:
        assert finding.detail["reason"] == reason
        assert finding.detail["keyword"] == "strictmodes"
        assert finding.severity == "unknown"
    else:
        assert finding.severity == "warning"


def test_strict_modes_first_assignment_wins_like_sshd():
    # A later `no` after an earlier `yes` does not change the effective value.
    findings = check_ssh_config("StrictModes yes\nStrictModes no\n")
    assert findings == []


def test_strict_modes_is_reported_inside_a_match_block():
    findings = check_ssh_config("Match User alice\nStrictModes no\n")
    assert [f.check for f in findings] == ["ssh.strict_modes"]
    assert findings[0].detail["scope"] == "Match User alice"
