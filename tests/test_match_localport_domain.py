"""Match LocalPort takes one port in 0..65535; anything else fails closed (#143)."""

import pytest

from sysguard.checks import check_ssh_config


@pytest.mark.parametrize("port", ["0", "22", "2222", "65535", "+22", "+0", "+022", "+00022", "+65535", "-0", "-0000", "022", "000000"])
def test_valid_localports_scope_the_warning(port: str) -> None:
    findings = check_ssh_config(f"Match LocalPort {port}\nPermitRootLogin yes\n")
    assert [(f.check, f.severity, f.detail.get("scope")) for f in findings] == [
        ("ssh.root_login", "warning", f"Match LocalPort {port}")]


@pytest.mark.parametrize("value", [
    "22,2222", "2200-2299", "abc", "-1", "65536", "99999", "22.5", "!22",
    "+65536", "++22", "1e2", "+", "-", "0x16",
])
def test_out_of_domain_localports_fail_closed(value: str) -> None:
    findings = check_ssh_config(f"Match LocalPort {value}\nPermitRootLogin yes\n")
    # Fail closed like every invalid Match (#66): an unknown naming the
    # condition, and the directive still linted under the invalid scope
    # (never as a live `Match LocalPort ...` scope).
    assert any(
        f.severity == "unknown" and f.detail.get("reason") == "invalid-match-condition"
        for f in findings
    ), findings
    assert not any(
        f.detail.get("scope") == f"Match LocalPort {value}" and f.severity == "warning"
        for f in findings
    ), findings


@pytest.mark.parametrize("line", ["Match LocalPort=22,2222\n", "Match LocalPort=65536\n"])
def test_equals_form_out_of_domain_fails_closed(line: str) -> None:
    findings = check_ssh_config(line + "PermitRootLogin yes\n")
    assert any(
        f.severity == "unknown" and f.detail.get("reason") == "invalid-match-condition"
        for f in findings
    ), findings
