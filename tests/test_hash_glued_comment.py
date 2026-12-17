"""A glued `#` belongs to the value, like sshd (#151).

Only a `#` at line start or after whitespace begins a comment, so
`PermitRootLogin yes#c` is an out-of-domain value (sshd: unsupported
option), not a clean `yes`.
"""

import pytest

from sysguard.checks import check_ssh_config


@pytest.mark.parametrize("line", [
    "PermitRootLogin yes#comment\n",
    "PermitRootLogin=yes#c\n",
    "PasswordAuthentication yes#c\n",
    "X11Forwarding 'yes'#c\n",
])
def test_glued_hash_stays_in_the_value(line: str) -> None:
    findings = check_ssh_config(line)

    assert len(findings) == 1, (line, findings)
    finding = findings[0]
    assert finding.severity == "unknown"
    assert finding.detail["reason"] == "malformed-value"


@pytest.mark.parametrize("line,expected", [
    ("PasswordAuthentication yes # c\n", "ssh.password_auth"),
    ("PasswordAuthentication yes #\n", "ssh.password_auth"),
    ("PermitRootLogin yes\t# tab comment\n", "ssh.root_login"),
])
def test_whitespace_separated_comment_is_still_a_comment(line: str, expected: str) -> None:
    findings = check_ssh_config(line)

    assert [(f.check, f.severity) for f in findings] == [(expected, "warning")], findings


def test_line_starting_with_hash_is_a_comment() -> None:
    assert check_ssh_config("# PermitRootLogin yes\n") == []
