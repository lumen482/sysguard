"""Conservative extension of #138: exact literal lists are compared as sets.

sshd ANDs repeated criteria; for a criterion with a comma-separated literal
list each occurrence is a set of alternatives, so the block is unreachable
when the sets are disjoint. Globs, negations and non-literal elements are
left undecided (documented limit, as in the first step).
"""

import pytest

from sysguard.checks import check_ssh_config


@pytest.mark.parametrize("condition", [
    "User alice,bob User carol",       # disjoint literal lists
    "User alice,bob User dave,carol",   # disjoint despite both being lists
    "Host a.com,b.com Host c.com",
])
def test_disjoint_literal_lists_are_unreachable(condition: str) -> None:
    findings = check_ssh_config(f"Match {condition}\nPermitRootLogin yes\n")

    assert not any(f.check == "ssh.root_login" for f in findings), findings
    assert any(f.detail.get("reason") == "unreachable-match" for f in findings)


@pytest.mark.parametrize("condition", [
    "User alice,bob User bob",         # overlap: reachable
    "User alice,bob User bob,carol",    # overlap on bob: reachable
    "User alice,bob User alice,bob",    # identical: reachable
    "User a* User *b",                 # globs: undecided (may overlap)
    "User *,!alice User alice",         # negation: undecided
])
def test_overlapping_or_undecided_lists_keep_the_warning(condition: str) -> None:
    findings = check_ssh_config(f"Match {condition}\nPermitRootLogin yes\n")

    assert [(f.check, f.severity) for f in findings] == [("ssh.root_login", "warning")], condition
