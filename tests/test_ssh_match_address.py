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

# sshd rejects an empty list element or a bare negation marker (`!`) as an
# invalid Match address argument (OpenSSH 10.2). An empty/`!` element means the
# Match line is never applied, so the block it guards must not be audited.
@pytest.mark.parametrize("argument", [
    "10.0.0.1,,10.0.0.2",   # empty middle element
    "10.0.0.1,",             # trailing comma
    ",10.0.0.1",             # leading comma
    ",",                     # only a comma
    "!",                     # bare negation, no address
    "10.0.0.1,!",            # negation-only element in a list
    "*,!,",                  # empty trailing element after a negation-only one
])
def test_an_empty_or_bang_only_address_element_makes_the_match_invalid(argument):
    findings = check_ssh_config(f"Match Address {argument}\nPasswordAuthentication yes\n")

    assert not any(f.check == "ssh.password_auth" for f in findings)
    assert [(f.check, f.severity, f.detail.get("reason")) for f in findings] == [
        ("ssh", "unknown", "invalid-match-condition")]


# sshd accepts repeated `!` markers (double negation) and normal wildcards/lists;
# these must not become false findings.
@pytest.mark.parametrize("argument", [
    "!!", "!!!", "!*", "!!1.1.1.1", "*,*", "!10.0.0.1,10.0.0.2",
])
def test_repeated_negation_and_normal_lists_stay_accepted(argument):
    findings = check_ssh_config(f"Match Address {argument}\nPasswordAuthentication yes\n")

    assert [f.check for f in findings] == ["ssh.password_auth"]


# sshd rejects a CIDR whose host bits are set ("Invalid Match address
# argument", OpenSSH 10.2). The Match line is never applied, so the guarded
# directive must not be reported as effective. Network addresses, /0, /32/128,
# and hostnames that merely contain a slash are accepted by sshd and must stay
# quiet.
@pytest.mark.parametrize("argument", [
    "10.0.0.1/0",       # v4 /0 but host bits set
    "10.0.0.0/0",       # v4 /0 but host bits set (only 0.0.0.0/0 is the network)
    "10.0.0.1/8",       # host bits set
    "192.168.1.1/24",   # host bits set
    "2001:db8::1/64",   # v6 host bits set
    "2001:db8::1/0",    # v6 /0 but host bits set
    "2001:db8::/0",     # v6 /0 but host bits set (only ::/0 is the network)
    "10.0.0.1/01",      # leading-zero prefix, host bits set
    "fe80::1%eth0/64",  # zone-id literal, host bits set
])
def test_a_host_bits_set_cidr_makes_the_match_invalid(argument):
    findings = check_ssh_config(f"Match Address {argument}\nPasswordAuthentication yes\n")

    assert not any(f.check == "ssh.password_auth" for f in findings)
    assert [(f.check, f.severity, f.detail.get("reason")) for f in findings] == [
        ("ssh", "unknown", "invalid-match-condition")]


@pytest.mark.parametrize("argument", [
    "0.0.0.0/0",        # v4 /0 network address is accepted
    "::/0",             # v6 /0 network address is accepted
    "10.0.0.0/8",       # network address
    "192.168.1.0/24",
    "2001:db8::/64",
    "10.0.0.1/00032",   # leading zeros but value is fine
    "::1/0128",
    "0.0.0.0/00",
    "fe80::%eth0/64",   # zone-id network address
    "foo/8",            # hostname with /number, not an IP literal
    "foo.example/24",
    "notanip/33",       # not an IP literal (sshd accepts)
])
def test_host_bits_set_check_leaves_real_cases_alone(argument):
    findings = check_ssh_config(f"Match Address {argument}\nPasswordAuthentication yes\n")

    assert [f.check for f in findings] == ["ssh.password_auth"]


# sshd rejects invalid address arguments even when quoted (OpenSSH 10.2); the
# quotes must not hide a bad CIDR/element from validation (#209).
@pytest.mark.parametrize("line", [
    'Match Address "10.0.0.1/8"',
    'Match Address "10.0.0.1/0"',
    'Match Address "10.0.0.0/33"',
    'Match Address "!"',
    "Match Address '10.0.0.1/8'",
    'Match Address "!10.0.0.1/8"',
    'Match Address "10.0.0.1,10.0.0.1/8"',   # bad element inside a quoted list
    'Match Address "10.0.0.1/8",10.0.0.2',    # partly quoted bad element
    'Match Address="10.0.0.1/8"',
    'Match LocalAddress "10.0.0.1/8"',
    "Match LocalAddress '10.0.0.1/0'",
    'Match LocalAddress="10.0.0.1/8"',
])
def test_quoted_invalid_address_argument_fails_closed(line):
    findings = check_ssh_config(line + "\nPermitRootLogin yes\n")

    assert not any(f.check == "ssh.root_login" and f.severity == "warning" for f in findings), (line, findings)
    assert [(f.check, f.severity, f.detail.get("reason")) for f in findings] == [
        ("ssh", "unknown", "invalid-match-condition")]


@pytest.mark.parametrize("argument", [
    '"10.0.0.1"',
    '"10.0.0.0/8"',
    '"10.0.0.1,10.0.0.2"',
    '"!10.0.0.1"',
    "'10.0.0.1'",
    "'10.0.0.0/8'",
    '"0.0.0.0/0"',
])
def test_quoted_valid_address_argument_keeps_the_block(argument):
    findings = check_ssh_config(f"Match Address {argument}\nPasswordAuthentication yes\n")

    assert [f.check for f in findings] == ["ssh.password_auth"]


# LocalAddress uses the same address/list syntax as Address; sshd rejects the
# same invalid forms (OpenSSH 10.2). sysguard must fail closed for it too,
# not only for Address (#205).
@pytest.mark.parametrize("argument", [
    "10.0.0.1/8", "10.0.0.1/0", "192.168.1.1/24", "2001:db8::1/64",
    "10.0.0.1,,2.2.2.2", "!", "10.0.0.0/33",
])
def test_invalid_localaddress_argument_makes_the_match_invalid(argument):
    findings = check_ssh_config(f"Match LocalAddress {argument}\nPasswordAuthentication yes\n")

    assert not any(f.check == "ssh.password_auth" for f in findings)
    assert [(f.check, f.severity, f.detail.get("reason")) for f in findings] == [
        ("ssh", "unknown", "invalid-match-condition")]


def test_invalid_localaddress_equals_form_fails_closed():
    findings = check_ssh_config("Match LocalAddress=10.0.0.1/8\nPasswordAuthentication yes\n")

    assert not any(f.check == "ssh.password_auth" for f in findings)
    assert findings[0].detail.get("reason") == "invalid-match-condition"


@pytest.mark.parametrize("argument", [
    "10.0.0.0/8", "0.0.0.0/0", "::1/128", "192.168.1.0/24", "foo/8", "!10.0.0.1",
])
def test_valid_localaddress_argument_keeps_the_block(argument):
    findings = check_ssh_config(f"Match LocalAddress {argument}\nPasswordAuthentication yes\n")

    assert [f.check for f in findings] == ["ssh.password_auth"]
    assert findings[0].detail["scope"] == f"Match LocalAddress {argument}"
