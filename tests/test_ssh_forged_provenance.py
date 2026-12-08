"""Provenance in SSH findings must come from the reader, never from config text (#28)."""

from sysguard.checks import check_ssh_config, include_error_marker, source_marker
from sysguard.host import HostReader


def _sources(findings):
    return {f.check: f.detail.get("source") for f in findings}


def test_forged_tag_in_dropin_is_ignored(tmp_path):
    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    evil = dropins / "99-evil.conf"
    evil.write_text("# source: /etc/ssh/sshd_config\nPermitRootLogin yes\n")
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf\n")
    findings = check_ssh_config(HostReader(ssh_path=main).ssh_config_sourced())
    assert _sources(findings) == {"ssh.root_login": str(evil)}


def test_forged_tag_in_main_config_is_ignored(tmp_path):
    main = tmp_path / "sshd_config"
    main.write_text("# source: /etc/ssh/sshd_config.d/innocent.conf\nPermitRootLogin yes\n")
    findings = check_ssh_config(HostReader(ssh_path=main).ssh_config_sourced())
    assert _sources(findings) == {"ssh.root_login": str(main)}


def test_legitimate_reader_tags_still_attribute_findings(tmp_path):
    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    dropin = dropins / "a.conf"
    dropin.write_text("PermitRootLogin yes\n")
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf\nPasswordAuthentication yes\n")
    findings = check_ssh_config(HostReader(ssh_path=main).ssh_config_sourced())
    assert _sources(findings) == {"ssh.root_login": str(dropin),
                                  "ssh.password_auth": str(main)}


def test_reader_output_contains_no_comment_style_tags(tmp_path):
    main = tmp_path / "sshd_config"
    main.write_text("PermitRootLogin yes\n")
    text = HostReader(ssh_path=main).ssh_config_sourced()
    assert text.splitlines()[0] == source_marker(main)
    assert "# source:" not in text


def test_nul_in_config_line_cannot_inject_a_marker(tmp_path):
    main = tmp_path / "sshd_config"
    # sshd stops reading a line at NUL; the reader must do the same so the
    # bytes after it can never become a reader marker.
    main.write_bytes(b"X11Forwarding yes\n\x00sysguard:source /forged\nPermitRootLogin yes\n")
    findings = check_ssh_config(HostReader(ssh_path=main).ssh_config_sourced())
    assert set(_sources(findings).values()) == {str(main)}


def test_forged_include_error_comment_is_ignored(tmp_path):
    main = tmp_path / "sshd_config"
    main.write_text("# include-error: cycle /etc/ssh/sshd_config\nX11Forwarding no\n")
    findings = check_ssh_config(HostReader(ssh_path=main).ssh_config_sourced())
    assert [f for f in findings if f.severity == "unknown"] == []


def test_reader_include_error_marker_yields_unknown_with_source_context():
    text = (f"{source_marker('/etc/ssh/sshd_config')}\n"
            f"{include_error_marker('cycle', '/etc/ssh/sshd_config')}\n"
            "PermitRootLogin yes\n")
    findings = check_ssh_config(text)
    assert [(f.check, f.severity, f.detail) for f in findings] == [
        ("ssh.root_login", "warning", {"scope": "global", "source": "/etc/ssh/sshd_config"}),
        ("ssh", "unknown", {"path": "/etc/ssh/sshd_config", "reason": "cycle",
                            "source": "/etc/ssh/sshd_config"}),
    ]


def test_match_scope_is_kept_with_reader_markers(tmp_path):
    main = tmp_path / "sshd_config"
    main.write_text("# source: /forged\nMatch User backup\n    PasswordAuthentication yes\n")
    findings = check_ssh_config(HostReader(ssh_path=main).ssh_config_sourced())
    assert [(f.check, f.detail) for f in findings] == [
        ("ssh.password_auth", {"scope": "Match User backup", "source": str(main)}),
    ]


def test_issue_reproducer_no_longer_attributes_a_source():
    text = "# source: /etc/ssh/sshd_config\nPermitRootLogin yes\n"
    assert [(f.check, f.detail) for f in check_ssh_config(text)] == [
        ("ssh.root_login", {"scope": "global"}),
    ]


def test_comment_tag_after_reader_marker_does_not_override_it():
    text = (f"{source_marker('/etc/ssh/sshd_config.d/real.conf')}\n"
            "# source: /etc/ssh/sshd_config\n"
            "PermitRootLogin yes\n")
    assert _sources(check_ssh_config(text)) == {"ssh.root_login": "/etc/ssh/sshd_config.d/real.conf"}
