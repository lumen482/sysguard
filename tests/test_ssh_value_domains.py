"""Out-of-domain values for modelled keywords must fail closed (#133).

sshd rejects the whole file for e.g. `PermitRootLogin maybe` (exit 255,
"unsupported option"), so a silent all-clear fabricates a verdict.
Valid non-risky values (`no`, `prohibit-password`, ...)
stay silent; `yes` still warns.
"""

from pathlib import Path

import pytest

from sysguard.checks import check_ssh_config

# (line, expected finding check or None when silent)
CASES = [
    ("PermitRootLogin maybe\n", "ssh"),
    ("PermitRootLogin prohibit-password\n", None),
    ("PermitRootLogin forced-commands-only\n", None),
    ("PermitRootLogin no\n", None),
    ("PermitRootLogin yes\n", "ssh.root_login"),
    ("PasswordAuthentication maybe\n", "ssh"),
    ("PasswordAuthentication no\n", None),
    ("X11Forwarding maybe\n", "ssh"),
    ("X11Forwarding auto\n", "ssh"),
    ("X11Forwarding no\n", None),
    ("KbdInteractiveAuthentication maybe\n", "ssh"),
    ('ChallengeResponseAuthentication "maybe"\n', "ssh"),
    ("PermitEmptyPasswords maybe\n", "ssh"),
    ("PermitEmptyPasswords no\n", None),
]


@pytest.mark.parametrize("line,expected_check", CASES)
def test_value_domains_agree_with_reference(line: str, expected_check) -> None:
    findings = check_ssh_config(line)

    if expected_check is None:
        assert findings == [], (line, findings)
        return
    assert len(findings) == 1, (line, findings)
    finding = findings[0]
    assert finding.check == expected_check
    if expected_check == "ssh":
        assert finding.severity == "unknown"
        assert finding.detail["reason"] == "malformed-value"
        assert finding.detail["scope"] == "global"
