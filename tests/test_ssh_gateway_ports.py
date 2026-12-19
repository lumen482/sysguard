"""GatewayPorts yes/clientspecified exposes forwarded ports on all interfaces (#184).

Pinned against the reference `sshd` (OpenSSH 10.2): the default is `no`, the
accepted domain is `{yes, no, clientspecified}`, and anything else makes sshd
refuse the file.
"""

import pytest

from sysguard.checks import check_ssh_config


@pytest.mark.parametrize("line,expected_check,reason", [
    ("GatewayPorts yes\n", "ssh.gateway_ports", None),
    ("GatewayPorts clientspecified\n", "ssh.gateway_ports", None),
    ("GatewayPorts no\n", None, None),
    ("GatewayPorts banana\n", "ssh", "malformed-value"),
])
def test_gateway_ports_matches_the_reference_sshd(line, expected_check, reason):
    findings = check_ssh_config(line)

    if expected_check is None:
        assert findings == [], (line, findings)
        return

    assert len(findings) == 1, (line, findings)
    finding = findings[0]
    assert finding.check == expected_check
    assert finding.detail["scope"] == "global"
    if reason:
        assert finding.detail["reason"] == reason
        assert finding.detail["keyword"] == "gatewayports"
        assert finding.severity == "unknown"
    else:
        assert finding.severity == "warning"


def test_gateway_ports_is_case_insensitive_like_sshd():
    # sshd compares case-insensitively: `Yes` is the effective `yes`.
    assert [f.check for f in check_ssh_config("GatewayPorts Yes\n")] == ["ssh.gateway_ports"]


def test_gateway_ports_first_assignment_wins():
    assert check_ssh_config("GatewayPorts no\nGatewayPorts yes\n") == []
