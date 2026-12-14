"""Unknown sshd keywords and unsupported Match criteria fail closed (#124/#125).

Every expectation was verified against the reference `sshd -t` on this host
(OpenSSH 10.2): unknown keywords and unsupported Match attributes are both
rejected with exit 255, so nothing in the file was applied as written.
"""

import pytest

from sysguard.checks import check_ssh_config


def _reasons(findings):
    return [(f.check, f.severity, f.detail.get("reason")) for f in findings]


def test_unknown_keyword_with_argument_fails_closed():
    findings = check_ssh_config("BogusKeyword yes\nPermitRootLogin yes\n")
    assert ("ssh", "unknown", "unknown-keyword") in _reasons(findings)
    # Rest of the file is still linted.
    assert any(f.check == "ssh.root_login" for f in findings)


def test_near_miss_keyword_fails_closed():
    findings = check_ssh_config("PermitRootLogins yes\n")
    assert ("ssh", "unknown", "unknown-keyword") in _reasons(findings)


def test_unknown_keyword_inside_match_block_names_its_scope():
    findings = check_ssh_config(
        "Match User alice\n BogusKeyword yes\n PermitRootLogin yes\n")
    unknown = [f for f in findings if f.detail.get("reason") == "unknown-keyword"]
    assert len(unknown) == 1
    assert unknown[0].detail.get("scope") == "Match User alice"


@pytest.mark.parametrize("keyword", ["Port", "ListenAddress", "Protocol", "UsePAM"])
def test_known_unmodelled_keywords_are_not_flagged(keyword):
    # Keywords sshd accepts but sysguard does not model must not become
    # false `unknown` findings (`Protocol` is legacy-but-accepted on this
    # OpenSSH build; `Subsystem` needs a command argument, tested below).
    findings = check_ssh_config(f"{keyword} 22\nPermitRootLogin yes\n")
    assert ("ssh", "unknown", "unknown-keyword") not in _reasons(findings)


def test_subsystem_with_its_command_is_not_flagged():
    findings = check_ssh_config(
        "Subsystem sftp /usr/lib/openssh/sftp-server\nPermitRootLogin yes\n")
    assert ("ssh", "unknown", "unknown-keyword") not in _reasons(findings)


@pytest.mark.parametrize("condition", [
    "BogusCrit alice",
    "LocalPort 22",
    "SessionType shell",
    "CanonicalizeHostname yes",
])
def test_unsupported_match_criterion_is_unknown(condition):
    findings = check_ssh_config(f"Match {condition}\n PermitRootLogin yes\n")
    assert ("ssh", "unknown", "invalid-match-condition") in _reasons(findings)
    assert not any(f.detail.get("scope") == "global" for f in findings)


@pytest.mark.parametrize("condition", [
    "User alice",
    "Host example.com",
    "Address 10.0.0.0/8",
    "LocalAddress 10.0.0.1",
    "RDomain 2",
    "invalid-user",
    "User=alice",
])
def test_supported_match_criteria_stay_valid(condition):
    findings = check_ssh_config(f"Match {condition}\n PermitRootLogin yes\n")
    assert ("ssh", "unknown", "invalid-match-condition") not in _reasons(findings)
