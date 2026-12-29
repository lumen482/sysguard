from sysguard.checks import check_reader_ssh, check_ssh_config


def test_check_ssh_config_flags_insecure_values_case_insensitively():
    findings = check_ssh_config("# PermitRootLogin yes\nPermitRootLogin yes\nPasswordAuthentication YES\n")
    assert [f.check for f in findings] == ["ssh.root_login", "ssh.password_auth"]
    assert all(f.severity == "warning" for f in findings)


def test_check_ssh_config_accepts_hardened_values_and_comments():
    assert check_ssh_config("# PermitRootLogin yes\nPermitRootLogin prohibit-password\n") == []


# --- #37: an argument-less directive is untrustworthy input, not an all-clear ---

import pytest

from sysguard.host import HostReader


def test_argument_less_directive_is_reported_unknown():
    (finding,) = check_ssh_config("PermitRootLogin\n")

    assert finding.check == "ssh"
    assert finding.severity == "unknown"
    assert finding.detail["reason"] == "no-argument"
    assert "PermitRootLogin" in finding.message


@pytest.mark.parametrize("line", [
    "PermitRootLogin",
    "permitrootlogin",
    "PasswordAuthentication",
    "Include#/etc/ssh/other.conf",
])
def test_every_argument_less_keyword_is_reported(line):
    (finding,) = check_ssh_config(f"{line}\n")

    assert finding.severity == "unknown"
    assert finding.detail["reason"] == "no-argument"
    assert line in finding.message


def test_argument_less_directive_inside_match_keeps_the_scope():
    (finding,) = check_ssh_config("Match User bob\nPermitRootLogin\n")

    assert finding.detail["reason"] == "no-argument"
    assert finding.detail["scope"] == "Match User bob"


def test_argument_less_directive_does_not_stop_the_rest_of_the_config():
    findings = check_ssh_config("PermitRootLogin\nPasswordAuthentication yes\n")

    assert [f.check for f in findings] == ["ssh.password_auth", "ssh"]
    assert findings[1].detail["reason"] == "no-argument"


def test_directive_with_an_argument_is_not_reported():
    assert check_ssh_config("PermitRootLogin prohibit-password\n") == []


def test_reader_names_the_file_with_the_argument_less_line(tmp_path):
    main = tmp_path / "sshd_config"
    main.write_text("PermitRootLogin\n")

    (finding,) = check_reader_ssh(HostReader(ssh_path=main))[0]

    assert finding.severity == "unknown"
    assert finding.detail["reason"] == "no-argument"
    assert finding.detail["path"] == str(main)
    assert finding.detail["source"] == str(main)
    assert str(main) in finding.message


def test_reader_reports_include_without_a_separating_space(tmp_path):
    main = tmp_path / "sshd_config"
    main.write_text("Include#/etc/ssh/other.conf\n")

    (finding,) = check_reader_ssh(HostReader(ssh_path=main))[0]

    assert finding.severity == "unknown"
    assert finding.detail["reason"] == "no-argument"
    assert finding.detail["source"] == str(main)


def test_valid_include_still_expands_beside_an_argument_less_line(tmp_path):
    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    (dropins / "10-ok.conf").write_text("PermitRootLogin yes\n")
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf\nX11Forwarding\n")

    findings = check_reader_ssh(HostReader(ssh_path=main))[0]

    assert [f.check for f in findings] == ["ssh.root_login", "ssh"]
    assert findings[1].detail["reason"] == "no-argument"
    assert findings[1].detail["source"] == str(main)


def test_hostbased_authentication_yes_is_reported() -> None:
    findings = check_ssh_config("HostbasedAuthentication yes\n")

    assert len(findings) == 1
    assert findings[0].check == "ssh.hostbased_authentication"
    assert findings[0].severity == "warning"
    assert "hostbased" in findings[0].message.lower()


def test_hostbased_authentication_no_is_clean() -> None:
    assert check_ssh_config("HostbasedAuthentication no\n") == []


def test_hostbased_authentication_invalid_is_unknown() -> None:
    findings = check_ssh_config("HostbasedAuthentication maybe\n")

    assert len(findings) == 1
    assert findings[0].severity == "unknown"
    assert findings[0].detail["reason"] == "malformed-value"


@pytest.mark.parametrize("value", ["yes", "point-to-point", "ethernet"])
def test_permit_tunnel_enabled_is_reported(value: str) -> None:
    findings = check_ssh_config(f"PermitTunnel {value}\n")

    assert len(findings) == 1
    assert findings[0].check == "ssh.permit_tunnel"
    assert findings[0].severity == "warning"
    assert "tunnel" in findings[0].message.lower()


def test_permit_tunnel_no_is_clean() -> None:
    assert check_ssh_config("PermitTunnel no\n") == []


def test_permit_tunnel_invalid_is_unknown() -> None:
    findings = check_ssh_config("PermitTunnel maybe\n")

    assert len(findings) == 1
    assert findings[0].severity == "unknown"
    assert findings[0].detail["reason"] == "malformed-value"


def test_hostbased_authentication_first_directive_wins() -> None:
    findings = check_ssh_config(
        "HostbasedAuthentication yes\nHostbasedAuthentication no\n"
    )

    assert len(findings) == 1
    assert findings[0].check == "ssh.hostbased_authentication"


def test_ignore_rhosts_no_is_reported() -> None:
    findings = check_ssh_config("IgnoreRhosts no\n")

    assert len(findings) == 1
    assert findings[0].check == "ssh.ignore_rhosts"
    assert findings[0].severity == "warning"
    assert "rhosts" in findings[0].message.lower()


def test_ignore_rhosts_yes_is_clean() -> None:
    assert check_ssh_config("IgnoreRhosts yes\n") == []


def test_ignore_rhosts_invalid_is_unknown() -> None:
    findings = check_ssh_config("IgnoreRhosts maybe\n")

    assert len(findings) == 1
    assert findings[0].severity == "unknown"
    assert findings[0].detail["reason"] == "malformed-value"


def test_ignore_rhosts_first_directive_wins() -> None:
    findings = check_ssh_config("IgnoreRhosts no\nIgnoreRhosts yes\n")

    assert len(findings) == 1
    assert findings[0].check == "ssh.ignore_rhosts"


def test_x11_use_localhost_no_is_reported() -> None:
    findings = check_ssh_config("X11UseLocalhost no\n")

    assert len(findings) == 1
    assert findings[0].check == "ssh.x11_use_localhost"
    assert findings[0].severity == "warning"
    assert "localhost" in findings[0].message.lower() or "x11" in findings[0].message.lower()


def test_x11_use_localhost_yes_is_clean() -> None:
    assert check_ssh_config("X11UseLocalhost yes\n") == []


def test_x11_use_localhost_invalid_is_unknown() -> None:
    findings = check_ssh_config("X11UseLocalhost maybe\n")

    assert len(findings) == 1
    assert findings[0].severity == "unknown"
    assert findings[0].detail["reason"] == "malformed-value"


def test_x11_use_localhost_first_directive_wins() -> None:
    findings = check_ssh_config("X11UseLocalhost no\nX11UseLocalhost yes\n")

    assert len(findings) == 1
    assert findings[0].check == "ssh.x11_use_localhost"


def test_login_grace_time_zero_is_reported() -> None:
    findings = check_ssh_config("LoginGraceTime 0\n")

    assert len(findings) == 1
    assert findings[0].check == "ssh.login_grace_time"
    assert findings[0].severity == "warning"
    assert "timeout" in findings[0].message.lower() or "grace" in findings[0].message.lower()


def test_login_grace_time_zero_seconds_is_reported() -> None:
    findings = check_ssh_config("LoginGraceTime 0s\n")
    assert len(findings) == 1
    assert findings[0].check == "ssh.login_grace_time"


def test_login_grace_time_nonzero_is_clean() -> None:
    assert check_ssh_config("LoginGraceTime 60\n") == []
    assert check_ssh_config("LoginGraceTime 1m\n") == []
    assert check_ssh_config("LoginGraceTime 2m30s\n") == []


def test_login_grace_time_invalid_is_unknown() -> None:
    findings = check_ssh_config("LoginGraceTime none\n")
    assert len(findings) == 1
    assert findings[0].severity == "unknown"
    assert findings[0].detail["reason"] == "malformed-value"


def test_login_grace_time_negative_is_unknown() -> None:
    findings = check_ssh_config("LoginGraceTime -1\n")
    assert len(findings) == 1
    assert findings[0].severity == "unknown"
    assert findings[0].detail["reason"] == "malformed-value"


def test_log_level_quiet_warns() -> None:
    findings = check_ssh_config("LogLevel QUIET\n")
    assert len(findings) == 1
    assert findings[0].check == "ssh.log_level"
    assert findings[0].severity == "warning"


def test_log_level_fatal_error_warn() -> None:
    for value in ("FATAL", "ERROR", "SILENT"):
        findings = check_ssh_config(f"LogLevel {value}\n")
        assert len(findings) == 1
        assert findings[0].check == "ssh.log_level"


def test_log_level_info_verbose_debug_clean() -> None:
    for value in ("INFO", "VERBOSE", "DEBUG", "DEBUG1", "DEBUG2", "DEBUG3"):
        assert check_ssh_config(f"LogLevel {value}\n") == []


def test_log_level_invalid_is_unknown() -> None:
    findings = check_ssh_config("LogLevel TRACE\n")
    assert len(findings) == 1
    assert findings[0].severity == "unknown"
    assert findings[0].detail["reason"] == "malformed-value"


def test_log_level_first_assignment_wins() -> None:
    findings = check_ssh_config("LogLevel INFO\nLogLevel QUIET\n")
    assert findings == []


def test_permit_tunnel_first_directive_wins() -> None:
    findings = check_ssh_config("PermitTunnel yes\nPermitTunnel no\n")

    assert len(findings) == 1
    assert findings[0].check == "ssh.permit_tunnel"
