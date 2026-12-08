"""KbdInteractiveAuthentication must never be an invisible password path (#19)."""

import pytest

from sysguard.checks import check_ssh_config, source_marker

CHECK = "ssh.kbd_interactive_auth"


@pytest.mark.parametrize("text", [
    "KbdInteractiveAuthentication yes\n",
    "KbdInteractiveAuthentication YES # inline comment\n",
    "ChallengeResponseAuthentication yes\n",
    "KbdInteractiveAuthentication\tyes # tab separator\n",
])
def test_yes_value_produces_one_warning(text):
    findings = check_ssh_config(text)

    assert len(findings) == 1
    assert findings[0].check == CHECK
    assert findings[0].severity == "warning"
    assert findings[0].detail["scope"] == "global"


@pytest.mark.parametrize("text", [
    "KbdInteractiveAuthentication no\n",
    "ChallengeResponseAuthentication no\n",
    "KbdInteractiveAuthentication no\nChallengeResponseAuthentication yes\n",
])
def test_no_value_and_alias_first_assignment_win_produce_no_finding(text):
    assert check_ssh_config(text) == []


def test_match_scope_is_preserved():
    findings = check_ssh_config("Match User alice\n  KbdInteractiveAuthentication yes\n")

    assert [f.check for f in findings] == [CHECK]
    assert findings[0].detail["scope"] == "Match User alice"


def test_drop_in_source_is_preserved():
    text = (f"{source_marker('/etc/ssh/sshd_config.d/kbd.conf')}\n"
            "KbdInteractiveAuthentication yes\n")

    findings = check_ssh_config(text)

    assert [f.check for f in findings] == [CHECK]
    assert findings[0].detail["source"] == "/etc/ssh/sshd_config.d/kbd.conf"
