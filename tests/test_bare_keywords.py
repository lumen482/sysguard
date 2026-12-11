"""Any argument-less sshd keyword fails closed, not just modeled ones (#63)."""

import pytest

from sysguard.checks import check_ssh_config


@pytest.mark.parametrize("keyword", ("Port", "HostKey", "User", "bogus"))
def test_bare_keyword_is_reported_as_unknown(keyword):
    (finding,) = check_ssh_config(f"{keyword}\n")
    assert finding.check == "ssh"
    assert finding.severity == "unknown"
    assert finding.detail["reason"] == "no-argument"
    assert finding.detail["keyword"] == keyword.lower()
    assert finding.detail["scope"] == "global"
    assert keyword in finding.message


def test_bare_keyword_does_not_stop_the_rest_of_the_config():
    findings = check_ssh_config("Port\nPermitRootLogin yes\n")
    assert [(f.check, f.detail.get("reason")) for f in findings] == [
        ("ssh.root_login", None), ("ssh", "no-argument")]


def test_well_formed_unmodeled_keyword_is_ignored():
    assert check_ssh_config("Port 22\n") == []


def test_long_bare_token_is_still_reported():
    (finding,) = check_ssh_config("P" * 512 + "\n")
    assert finding.detail["reason"] == "no-argument"
    assert finding.detail["keyword"] == "p" * 512


def test_comment_stays_a_comment():
    assert check_ssh_config("# Port\n") == []


def test_bare_keyword_in_match_keeps_the_scope():
    (finding,) = check_ssh_config("Match User alice\nPort\n")
    assert finding.detail["scope"] == "Match User alice"
