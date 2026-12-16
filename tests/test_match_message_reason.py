"""Invalid Match messages name the real cause, not always `all` (#149)."""

import pytest

from sysguard.checks import check_ssh_config


def _invalid(value: str):
    findings = check_ssh_config(f"Match {value}\nPermitRootLogin no\n")
    invalid = [f for f in findings if f.detail.get("reason") == "invalid-match-condition"]
    assert len(invalid) == 1, (value, findings)
    return invalid[0]


@pytest.mark.parametrize("value,needle", [
    ("Tunnel 0", "unsupported match attribute"),
    ("BogusCrit alice", "unsupported match attribute"),
    ("LocalPort 99999", "invalid localport"),
    ("User", "missing argument"),
    ("all User bob", 'all'),
])
def test_message_names_the_real_cause(value: str, needle: str) -> None:
    finding = _invalid(value)

    assert needle in finding.message.lower(), finding.message
    assert finding.detail["scope"] == f"Match {value}"
    assert finding.severity == "unknown"


def test_all_only_message_unchanged_for_all_combination() -> None:
    finding = _invalid("all Address 127.0.0.0/8")

    assert '"all" cannot be combined' in finding.message
