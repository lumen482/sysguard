"""Match Address must reject an out-of-range CIDR prefix, as sshd does (#196).

Pinned against the reference `sshd` (OpenSSH 10.2), which is precise about
this: only a numeric prefix longer than the address is refused
("Invalid Match address argument", exit 255) -- `10.0.0.0/33`,
`2001:db8::/129`, `10.0.0.0/999`. Odd-looking but accepted values
(`/x`, `/-1`, `/8/8`, a trailing `/`) are left alone on purpose, because
sshd accepts them and reporting them would be a false finding.
"""

import pytest

from sysguard.checks import check_ssh_config


@pytest.mark.parametrize("argument", ["10.0.0.0/33", "2001:db8::/129", "10.0.0.0/999"])
def test_an_out_of_range_prefix_makes_the_match_invalid(argument):
    findings = check_ssh_config(f"Match Address {argument}\nPasswordAuthentication yes\n")

    assert not any(f.check == "ssh.password_auth" for f in findings)
    assert [(f.check, f.severity, f.detail.get("reason")) for f in findings] == [
        ("ssh", "unknown", "invalid-match-condition")]


@pytest.mark.parametrize("argument", [
    "10.0.0.0/8", "2001:db8::/32", "10.0.0.1", "10.0.0.0/8,192.168.0.0/16", "!10.0.0.0/8",
    # sshd accepts all of these, so they must stay silent about the address
    "10.0.0.0/x", "10.0.0.0/-1", "10.0.0.0/8/8", "10.0.0.0/", "10.0.0.0/32", "::1/128",
])
def test_an_accepted_address_argument_keeps_the_block(argument):
    findings = check_ssh_config(f"Match Address {argument}\nPasswordAuthentication yes\n")

    assert [f.check for f in findings] == ["ssh.password_auth"]
    assert findings[0].detail["scope"] == f"Match Address {argument}"


def test_a_later_valid_match_is_still_reported_after_an_invalid_one():
    findings = check_ssh_config(
        "Match Address 10.0.0.0/33\nPasswordAuthentication yes\n"
        "Match User bob\nPermitRootLogin yes\n")

    scoped = {(f.check, f.detail.get("scope")) for f in findings if f.severity == "warning"}
    assert scoped == {("ssh.root_login", "Match User bob")}
