"""A zero LoginGraceTime disables sshd's unauthenticated-session timeout (#215)."""

import pytest

from sysguard.checks import check_ssh_config


@pytest.mark.parametrize("line", [
    "LoginGraceTime 0\n",
    "LoginGraceTime 0s\n",
    "LoginGraceTime 0m\n",
])
def test_zero_login_grace_time_warns(line):
    findings = check_ssh_config(line)

    assert [(finding.check, finding.severity) for finding in findings] == [
        ("ssh.login_grace_time", "warning")
    ]
    assert findings[0].detail["scope"] == "global"


@pytest.mark.parametrize("line", [
    "LoginGraceTime 1\n",
    "LoginGraceTime 60\n",
    "LoginGraceTime 1m\n",
    "LoginGraceTime 2h\n",
    "LoginGraceTime 1d\n",
    "LoginGraceTime 1w\n",
])
def test_nonzero_login_grace_time_is_clean(line):
    assert check_ssh_config(line) == []


@pytest.mark.parametrize("line", [
    "LoginGraceTime -1\n",
    "LoginGraceTime banana\n",
    "LoginGraceTime 1x\n",
    "LoginGraceTime\n",
])
def test_invalid_login_grace_time_fails_closed(line):
    findings = check_ssh_config(line)

    assert len(findings) == 1
    assert findings[0].check == "ssh"
    assert findings[0].severity == "unknown"
    assert findings[0].detail["reason"] in {"malformed-value", "no-argument"}
    assert findings[0].detail["keyword"] == "logingracetime"


def test_login_grace_time_first_assignment_wins():
    assert check_ssh_config("LoginGraceTime 60\nLoginGraceTime 0\n") == []


def test_zero_login_grace_time_is_reported_inside_match_block():
    findings = check_ssh_config("Match User alice\nLoginGraceTime 0\n")

    assert [finding.check for finding in findings] == ["ssh.login_grace_time"]
    assert findings[0].detail["scope"] == "Match User alice"
