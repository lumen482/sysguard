"""Contradictory repeated Match criteria describe an unreachable block (#138).

sshd accumulates repeated criteria conjunctively (AND): `Match User bob User
alice` can never match. Reporting its directives as live risks is a false
positive; the block is reported as unknown/unreachable instead. The first
step is narrow and documented: identical criterion, two different literal
values, no globs, negations or addresses.
"""

import pytest

from sysguard.checks import check_ssh_config


@pytest.mark.parametrize("condition", [
    "User bob User alice",
    "Host a.com Host b.com",
])
def test_contradictory_literal_repetition_is_unreachable(condition: str) -> None:
    findings = check_ssh_config(f"Match {condition}\nPermitRootLogin yes\n")

    assert not any(f.check == "ssh.root_login" for f in findings), findings
    assert [(f.check, f.severity, f.detail.get("reason")) for f in findings] == [
        ("ssh", "unknown", "unreachable-match")]


@pytest.mark.parametrize("condition", [
    "User bob User bob",          # same value: reachable
    "User bob Host example.com",  # different criteria: compound, reachable
    "User bob",                  # single criterion
    "User bob User a*",          # glob: not decided (documented limit)
    "User bob User !alice",      # negation: not decided
    "Address 10.0.0.0/8 Address 192.168.0.0/16",  # address: not decided
])
def test_decided_only_for_plain_literal_repetitions(condition: str) -> None:
    findings = check_ssh_config(f"Match {condition}\nPermitRootLogin yes\n")

    assert [(f.check, f.severity) for f in findings] == [("ssh.root_login", "warning")], condition
