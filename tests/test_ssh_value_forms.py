"""sshd token forms: KEY=value, quoted values, extra arguments (#105-#109).

Each form's expected behaviour was verified against the reference
implementation (`sshd -t` / `sshd -T`, OpenSSH 10.2) before seeding the
issue: sshd accepts ``PermitRootLogin=yes`` and ``PermitRootLogin "yes"``,
rejects ``PermitRootLogin yes no`` and a bare/comment-only ``Match``, and
accepts ``Match User all`` (``all`` is the User criterion's value).
"""

import pytest

from sysguard.checks import check_ssh_config


def _reasons(findings):
    return [(f.check, f.severity, f.detail.get("reason")) for f in findings]


# --- #105: KEY=value with no whitespace ------------------------------------

@pytest.mark.parametrize("line", [
    "PermitRootLogin=yes\n",
    "PermitRootLogin=Yes\n",
    "KbdInteractiveAuthentication=yes\n",
    "ChallengeResponseAuthentication=yes\n",
])
def test_attached_equals_form_is_recognised(line):
    findings = check_ssh_config(line)
    assert len(findings) == 1
    assert findings[0].severity == "warning"
    assert findings[0].detail["scope"] == "global"


def test_attached_equals_with_empty_value_still_fails_closed():
    findings = check_ssh_config("PermitRootLogin=\n")
    assert _reasons(findings) == [("ssh", "unknown", "no-argument")]


# --- #106: quoted values ----------------------------------------------------

def test_double_quoted_risky_value_warns():
    findings = check_ssh_config('PermitRootLogin "yes"\n')
    assert [(f.check, f.severity) for f in findings] == [
        ("ssh.root_login", "warning")]


@pytest.mark.parametrize("line", [
    'PermitRootLogin yes"\n',
    'PermitRootLogin "yes\n',
    'PermitRootLogin ""\n',
])
def test_malformed_quotes_fail_closed(line):
    findings = check_ssh_config(line)
    assert len(findings) == 1
    assert findings[0].severity == "unknown"
    assert findings[0].detail["reason"] == "malformed-value"


# --- #107: extra arguments --------------------------------------------------

@pytest.mark.parametrize("line", [
    "PermitRootLogin yes no\n",
    "PasswordAuthentication yes extra\n",
    "ChallengeResponseAuthentication yes no\n",
])
def test_extra_argument_fails_closed(line):
    findings = check_ssh_config(line)
    assert len(findings) == 1
    assert findings[0].severity == "unknown"
    assert findings[0].detail["reason"] == "extra-argument"
    assert findings[0].detail["scope"] == "global"


# --- #108: `all` as a Match criterion value --------------------------------

@pytest.mark.parametrize("condition", [
    "User all", "Host all", "Address all",
])
def test_all_as_criterion_value_is_not_invalid(condition):
    findings = check_ssh_config(
        f"Match {condition}\n PermitRootLogin yes\n")
    assert ("ssh", "unknown", "invalid-match-condition") not in _reasons(findings)
    assert any(f.check == "ssh.root_login" for f in findings)


def test_standalone_all_combined_still_invalid():
    findings = check_ssh_config("Match all User bob\n PermitRootLogin yes\n")
    assert ("ssh", "unknown", "invalid-match-condition") in _reasons(findings)


# --- #109: bare / comment-only Match ----------------------------------------

@pytest.mark.parametrize("line", ["Match\n", "Match #comment\n"])
def test_empty_match_fails_closed(line):
    findings = check_ssh_config(line + " PermitRootLogin yes\n")
    assert findings
    # Findings are severity-sorted only at report level; here the invalid
    # Match finding is the one that must exist and be unknown (#109).
    invalid = [f for f in findings
               if f.detail.get("reason") == "invalid-match-condition"]
    assert len(invalid) == 1
    assert invalid[0].severity == "unknown"
    # The block must not be silently attributed to the global scope.
    assert not any(
        f.check == "ssh.root_login" and f.detail.get("scope") == "global"
        for f in findings)
