"""`Match all` combined with another criterion is invalid sshd syntax (#66)."""

import pytest

from sysguard.checks import check_ssh_config


@pytest.mark.parametrize("condition", (
    "all Address 127.0.0.0/8",
    "ALL User alice",
    "User alice all",
    "Address 127.0.0.0/8 all",
))
def test_all_combined_with_another_criterion_is_unknown(condition):
    findings = check_ssh_config(
        f"PermitRootLogin yes\nMatch {condition}\nPermitRootLogin no\n")
    invalid = [f for f in findings
               if f.detail.get("reason") == "invalid-match-condition"]
    assert len(invalid) == 1
    finding = invalid[0]
    assert finding.check == "ssh"
    assert finding.severity == "unknown"
    assert finding.detail["scope"] == f"Match {condition}"
    assert condition in finding.message
    # Later directives are still linted in the previous scope, so the
    # global warning from before the bad Match line survives.
    assert [f.check for f in findings if f.check != "ssh"] == ["ssh.root_login"]


def test_invalid_match_condition_carries_its_source():
    text = "PermitRootLogin yes\nMatch all User alice\nPermitRootLogin no\n"
    findings = check_ssh_config(text, sources=[(1, "/etc/ssh/sshd_config")])
    (finding,) = [f for f in findings
                  if f.detail.get("reason") == "invalid-match-condition"]
    assert finding.detail["source"] == "/etc/ssh/sshd_config"


def test_directives_under_invalid_match_are_not_effective():
    findings = check_ssh_config(
        "Match all User alice\nPasswordAuthentication yes\n")
    assert [(f.check, f.severity, f.detail.get("reason")) for f in findings] == [
        ("ssh", "unknown", "invalid-match-condition")]


@pytest.mark.parametrize("header", (
    "Match",
    "Match=",
    "Match User=",
    "MatchUser alice",
))
def test_other_invalid_match_forms_drop_effective_directives(header):
    findings = check_ssh_config(f"{header}\nPasswordAuthentication yes\n")
    assert not any(f.check == "ssh.password_auth" for f in findings)
    assert any(f.check == "ssh" and f.severity == "unknown" for f in findings)


def test_valid_match_after_invalid_match_keeps_its_scope():
    findings = check_ssh_config(
        "Match all User alice\nPasswordAuthentication yes\n"
        "Match User alice\nPermitRootLogin yes\n"
    )
    assert not any(f.check == "ssh.password_auth" for f in findings)
    assert any(
        f.check == "ssh.root_login"
        and f.severity == "warning"
        and f.detail.get("scope") == "Match User alice"
        for f in findings
    )
    assert any(
        f.check == "ssh" and f.detail.get("reason") == "invalid-match-condition"
        for f in findings
    )


def test_valid_multi_attribute_match_is_unchanged():
    findings = check_ssh_config(
        "Match User alice Address 127.0.0.0/8\nPermitRootLogin no\n")
    assert findings == []
