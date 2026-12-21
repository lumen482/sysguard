"""Directives under an invalid Match are not effective findings (#189).

sshd refuses the whole file for `Match all User alice`, so nothing under it is
applied. Reporting `PasswordAuthentication yes` from that block as a normal
warning (with a `Match (invalid)` scope) invents a finding.

`Match (unreachable)` is different and must keep its findings: sshd parses that
block, it just never matches.
"""

from sysguard.checks import check_ssh_config


def test_directives_under_an_invalid_match_are_not_reported():
    findings = check_ssh_config("Match all User alice\nPasswordAuthentication yes\n")

    checks = [f.check for f in findings]
    assert "ssh.password_auth" not in checks
    # the invalid-match explanation stays
    assert any(f.severity == "unknown" and f.detail.get("reason") == "invalid-match-condition"
               for f in findings)


def test_directives_after_a_recovered_match_are_reported_again():
    # A later valid Match ends the invalid block: its directives count.
    findings = check_ssh_config(
        "Match all User alice\nPasswordAuthentication yes\n"
        "Match User bob\nPermitRootLogin yes\n"
    )

    scoped = {(f.check, f.detail.get("scope")) for f in findings if f.severity == "warning"}
    assert scoped == {("ssh.root_login", "Match User bob")}


def test_a_valid_match_block_still_warns():
    findings = check_ssh_config("Match User alice\nPasswordAuthentication yes\n")
    assert [(f.check, f.detail["scope"]) for f in findings] == [
        ("ssh.password_auth", "Match User alice")
    ]


def test_an_unreachable_match_is_unchanged():
    # Existing, deliberate behaviour: sshd parses the block but it can never
    # match, so one unknown finding is reported instead of the risky value.
    # This test pins it so the fix for #189 does not change it by accident.
    findings = check_ssh_config("Match User alice User bob\nPasswordAuthentication yes\n")
    assert [f.check for f in findings] == ["ssh"]
    assert findings[0].detail.get("reason") == "unreachable-match"
