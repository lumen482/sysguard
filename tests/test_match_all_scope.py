"""`Match all` matches every connection and replaces global effective values (#62)."""

import pytest

from sysguard.checks import check_ssh_config


def test_match_all_override_suppresses_the_global_warning():
    findings = check_ssh_config("PermitRootLogin yes\nMatch all\nPermitRootLogin no\n")
    assert findings == []


def test_match_user_override_keeps_the_global_warning():
    findings = check_ssh_config("PermitRootLogin yes\nMatch User alice\nPermitRootLogin no\n")
    assert len(findings) == 1
    assert findings[0].detail["scope"] == "global"


def test_match_all_with_a_risky_value_is_still_reported():
    findings = check_ssh_config(
        "PermitRootLogin prohibit-password\nMatch all\nPermitRootLogin yes\n")
    assert len(findings) == 1
    assert findings[0].check == "ssh.root_login"
    assert findings[0].detail["scope"] == "Match all"


def test_first_assignment_wins_inside_match_all():
    findings = check_ssh_config("Match all\nPermitRootLogin yes\nPermitRootLogin no\n")
    assert len(findings) == 1
    assert findings[0].detail["scope"] == "Match all"


@pytest.mark.parametrize("criteria", ("all", "ALL", "  all  "))
def test_match_all_is_case_and_space_insensitive(criteria):
    findings = check_ssh_config(
        f"PermitRootLogin yes\nMatch {criteria}\nPermitRootLogin no\n")
    assert findings == []


def test_match_all_does_not_suppress_an_unrelated_global_warning():
    findings = check_ssh_config("PasswordAuthentication yes\nMatch all\nPermitRootLogin no\n")
    assert [f.check for f in findings] == ["ssh.password_auth"]
