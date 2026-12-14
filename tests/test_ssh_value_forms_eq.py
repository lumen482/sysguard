"""Spaced-equals and single-quoted directive values match sshd (#136).

sshd accepts `KEY = value`, `KEY= value`, `KEY =value` and one pair of
surrounding single quotes; rejecting them drops the risky-value warning.
Genuinely extra tokens and unbalanced quotes still fail closed.
"""

import pytest

from sysguard.checks import check_ssh_config

ACCEPTED = [
    ("PermitRootLogin = yes\n", "ssh.root_login"),
    ("PermitRootLogin= yes\n", "ssh.root_login"),
    ("PermitRootLogin =yes\n", "ssh.root_login"),
    ("PermitRootLogin 'yes'\n", "ssh.root_login"),
    ("PasswordAuthentication = yes\n", "ssh.password_auth"),
    ("X11Forwarding 'yes'\n", "ssh.x11_forwarding"),
    ("KbdInteractiveAuthentication = yes\n", "ssh.kbd_interactive_auth"),
    ("ChallengeResponseAuthentication =yes\n", "ssh.kbd_interactive_auth"),
    ("PermitEmptyPasswords 'yes'\n", "ssh.empty_passwords"),
    ("PermitRootLogin =no\n", None),
    ("PermitRootLogin 'no'\n", None),
]


@pytest.mark.parametrize("line,expected_check", ACCEPTED)
def test_accepted_value_forms_warn_like_plain(line: str, expected_check) -> None:
    findings = check_ssh_config(line)
    if expected_check is None:
        assert findings == [], (line, findings)
        return
    assert [(f.check, f.severity) for f in findings] == [(expected_check, "warning")], (line, findings)


REJECTED = [
    ("PermitRootLogin = yes extra\n", "extra-argument"),
    ("PermitRootLogin yes extra\n", "extra-argument"),
    ("PermitRootLogin 'yes\n", "malformed-value"),
    ('PermitRootLogin "yes\n', "malformed-value"),
]


@pytest.mark.parametrize("line,reason", REJECTED)
def test_rejected_value_forms_still_fail_closed(line: str, reason: str) -> None:
    findings = check_ssh_config(line)
    assert len(findings) == 1, (line, findings)
    assert findings[0].severity == "unknown"
    assert findings[0].detail["reason"] == reason
