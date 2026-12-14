"""Match keyword forms: `Match=…`, `Match=all`, unknown keywords (#118).

Every expectation was verified against the reference `sshd -t`/`sshd -T`
on this host (OpenSSH 10.2): `Match=User alice` and `Match=all` are
accepted, `MatchUser alice` is rejected as a bad configuration option.
"""

import pytest

from sysguard.checks import check_ssh_config


def _reasons(findings):
    return [(f.check, f.severity, f.detail.get("reason")) for f in findings]


def test_match_equals_is_parsed_like_spaced_match():
    findings = check_ssh_config("Match=User alice\n PermitRootLogin yes\n")
    assert [(f.check, f.severity, f.detail.get("scope")) for f in findings] == [
        ("ssh.root_login", "warning", "Match User alice")]


def test_match_equals_all_overrides_global_as_usual():
    # Global risky value suppressed by a later Match=all safe value (#62).
    findings = check_ssh_config(
        "PermitRootLogin yes\nMatch=all\n PermitRootLogin no\n")
    assert findings == []


def test_match_equals_all_alone_warns_in_match_all_scope():
    findings = check_ssh_config("Match=all\n PermitRootLogin yes\n")
    assert [(f.check, f.detail.get("scope")) for f in findings] == [
        ("ssh.root_login", "Match all")]


@pytest.mark.parametrize("line", ["Match=\n", "Match= \n"])
def test_match_equals_empty_value_fails_closed(line):
    findings = check_ssh_config(line + " PermitRootLogin yes\n")
    assert ("ssh", "unknown", "invalid-match-condition") in _reasons(findings)
    assert not any(f.detail.get("scope") == "global" for f in findings)


def test_unknown_matchuser_keyword_fails_closed():
    findings = check_ssh_config("MatchUser alice\n PermitRootLogin yes\n")
    assert findings
    assert any(f.severity == "unknown" and f.detail.get("reason") == "unknown-keyword"
               for f in findings)
    # The rejected line's block must not be attributed to the global scope.
    assert not any(
        f.check == "ssh.root_login" and f.detail.get("scope") == "global"
        for f in findings)
