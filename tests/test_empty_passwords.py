"""PermitEmptyPasswords must never allow empty-password logins (#21)."""

import pytest

from sysguard.checks import check_ssh_config, source_marker

CHECK = "ssh.empty_passwords"


@pytest.mark.parametrize("text", [
    "PermitEmptyPasswords yes\n",
    "PermitEmptyPasswords YES # inline comment\n",
    "PermitEmptyPasswords\tyes # tab separator\n",
    "PermitEmptyPasswords yes\nPermitEmptyPasswords no\n",
])
def test_yes_value_produces_one_warning(text):
    findings = check_ssh_config(text)

    assert len(findings) == 1
    assert findings[0].check == CHECK
    assert findings[0].severity == "warning"
    assert findings[0].detail["scope"] == "global"


@pytest.mark.parametrize("text", [
    "PermitEmptyPasswords no\n",
    "PermitEmptyPasswords no\nPermitEmptyPasswords yes\n",
])
def test_no_value_and_first_assignment_wins_produce_no_finding(text):
    assert check_ssh_config(text) == []


def test_match_scope_is_preserved():
    findings = check_ssh_config("Match User alice\n  PermitEmptyPasswords yes\n")

    assert [f.check for f in findings] == [CHECK]
    assert findings[0].detail["scope"] == "Match User alice"


def test_drop_in_source_is_preserved():
    text = (f"{source_marker('/etc/ssh/sshd_config.d/empty.conf')}\n"
            "PermitEmptyPasswords yes\n")

    findings = check_ssh_config(text)

    assert [f.check for f in findings] == [CHECK]
    assert findings[0].detail["source"] == "/etc/ssh/sshd_config.d/empty.conf"
