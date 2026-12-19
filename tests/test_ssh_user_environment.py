"""PermitUserEnvironment yes lets a user set their session environment (#181).

Pinned against the reference `sshd` (OpenSSH 10.2): unlike the other modelled
keywords, it accepts *any* value (`banana`, `1`, `true`, `YES`) and keeps it
literally, so there is no closed domain to fail closed on. Only `yes` is
risky (it exports ~/.ssh/environment and authorized_keys `environment=`
entries, so LD_PRELOAD reaches every process of the session).
"""

import pytest

from sysguard.checks import check_ssh_config


@pytest.mark.parametrize("line,expected", [
    ("PermitUserEnvironment yes\n", "ssh.user_environment"),
    ("PermitUserEnvironment no\n", None),
    # sshd accepts these literally (measured: banana, 1, true, YES), so
    # reporting them as malformed would be a false finding. YES is the
    # exception in the check, because sshd's own comparison is
    # case-insensitive for every keyword (measured with PermitRootLogin Yes).
    ("PermitUserEnvironment banana\n", None),
    ("PermitUserEnvironment 1\n", None),
    ("PermitUserEnvironment YES\n", "ssh.user_environment"),
])
def test_permit_user_environment_matches_the_reference_sshd(line, expected):
    findings = check_ssh_config(line)

    if expected is None:
        assert findings == [], (line, findings)
        return

    assert [f.check for f in findings] == [expected]
    assert findings[0].severity == "warning"
    assert findings[0].detail["scope"] == "global"


def test_permit_user_environment_first_assignment_wins():
    assert check_ssh_config("PermitUserEnvironment no\nPermitUserEnvironment yes\n") == []


def test_permit_user_environment_is_scoped_inside_a_match_block():
    findings = check_ssh_config("Match User alice\nPermitUserEnvironment yes\n")
    assert [f.check for f in findings] == ["ssh.user_environment"]
    assert findings[0].detail["scope"] == "Match User alice"
