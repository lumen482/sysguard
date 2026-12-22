"""Match criteria must be the set the reference sshd accepts (#198).

`Group` was missing from `_MATCH_CRITERIA`, so a valid `Match Group wheel` block
was reported as an unsupported attribute. Each accepted criterion is pinned
here, so a future omission fails a test instead of a host.
"""

import pytest

from sysguard.checks import check_ssh_config

# Measured against OpenSSH 10.2 `sshd -t`: every one of these is accepted.
ACCEPTED = [
    ("User alice", "Match User alice"),
    ("Group wheel", "Match Group wheel"),
    ("Host example.com", "Match Host example.com"),
    ("Address 10.0.0.0/8", "Match Address 10.0.0.0/8"),
    ("LocalAddress 10.0.0.1", "Match LocalAddress 10.0.0.1"),
    ("LocalPort 22", "Match LocalPort 22"),
    ("RDomain foo", "Match RDomain foo"),
    ("Invalid-User", "Match Invalid-User"),
    ("All", "Match All"),
]


@pytest.mark.parametrize("criteria,scope", ACCEPTED)
def test_an_accepted_criterion_keeps_the_block(criteria, scope):
    findings = check_ssh_config(f"Match {criteria}\nPasswordAuthentication yes\n")

    assert [f.check for f in findings] == ["ssh.password_auth"], criteria
    assert findings[0].detail["scope"] == scope


def test_group_without_an_argument_is_still_invalid():
    # sshd refuses it: "Missing Match criteria for Group".
    findings = check_ssh_config("Match Group\nPasswordAuthentication yes\n")

    assert not any(f.check == "ssh.password_auth" for f in findings)
    assert any(f.detail.get("reason") == "invalid-match-condition" for f in findings)


def test_a_group_list_with_a_negation_is_accepted():
    findings = check_ssh_config("Match Group wheel,!docker\nPasswordAuthentication yes\n")
    assert [f.check for f in findings] == ["ssh.password_auth"]
