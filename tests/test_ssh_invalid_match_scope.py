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

def test_quoted_empty_match_argument_is_rejected():
    # sshd rejects an empty quoted argument (Bad Match condition); the block
    # must not be audited as effective (#207).
    for line in [
        'Match User ""',
        "Match User ''",
        'Match Host ""',
        'Match Group ""',
        'Match RDomain ""',
        'Match Address ""',
        "Match Address ''",
        'Match LocalAddress ""',
        'Match User "" Host foo',
    ]:
        findings = check_ssh_config(line + "\nPermitRootLogin yes\n")
        assert not any(f.check == "ssh.password_auth" or f.check == "ssh.root_login" and f.severity == "warning" for f in findings), (line, findings)
        assert any(f.severity == "unknown" and f.detail.get("reason") == "invalid-match-condition" for f in findings), (line, findings)


def test_quoted_non_empty_match_argument_still_works():
    for line, scope in [
        ('Match User "alice"', 'Match User "alice"'),
        ('Match User "*"', 'Match User "*"'),
        ('Match Host "*.example.com"', 'Match Host "*.example.com"'),
        ('Match Address "10.0.0.1"', 'Match Address "10.0.0.1"'),
        ('Match Address "10.0.0.0/8"', 'Match Address "10.0.0.0/8"'),
    ]:
        findings = check_ssh_config(line + "\nPasswordAuthentication yes\n")
        assert [(f.check, f.severity, f.detail.get("scope")) for f in findings] == [
            ("ssh.password_auth", "warning", scope)], (line, findings)
