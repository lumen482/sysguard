"""An oversized sshd_config must fail closed, never be truncated into a clean verdict (issue #20)."""

import json

from sysguard.cli import run
from sysguard.host import HostReader, MAX_FILE_BYTES


def _ssh_findings(capsys, reader):
    code = run(["--format", "json", "--fail-on", "none", "--only", "ssh"], reader=reader)
    assert code == 0
    return json.loads(capsys.readouterr().out)["findings"]


def test_reader_reports_oversized_file_unreadable(tmp_path):
    config = tmp_path / "sshd_config"
    config.write_bytes(b"x" * (MAX_FILE_BYTES + 1))

    text, readable = HostReader(ssh_path=config).ssh_config_read()

    assert readable is False
    assert text == ""


def test_oversized_file_yields_unknown_with_path(tmp_path, capsys):
    config = tmp_path / "sshd_config"
    config.write_bytes(b"x" * (MAX_FILE_BYTES + 1))

    findings = _ssh_findings(capsys, HostReader(ssh_path=config))

    assert [f["severity"] for f in findings] == ["unknown"]
    assert findings[0]["check"] == "ssh"
    assert findings[0]["detail"]["path"] == str(config)


def test_file_of_exactly_the_cap_stays_readable(tmp_path, capsys):
    config = tmp_path / "sshd_config"
    # Exactly at the cap the whole line is read; keep it a valid comment so
    # this test still measures readability, not the bare-keyword rule (#63).
    config.write_bytes(b"# " + b"P" * (MAX_FILE_BYTES - 2))

    findings = _ssh_findings(capsys, HostReader(ssh_path=config))

    assert "unknown" not in [f["severity"] for f in findings]


def test_directive_after_the_cap_is_never_silently_ignored(tmp_path):
    """Padding pushes a risky directive past the cap; it must not vanish in a clean report."""
    config = tmp_path / "sshd_config"
    padding = b"# padding line of fixed width\n"
    body = padding * (MAX_FILE_BYTES // len(padding) + 1)
    config.write_bytes(body + b"PermitRootLogin yes\n")

    text, readable = HostReader(ssh_path=config).ssh_config_read()

    assert readable is False
    assert "PermitRootLogin yes" not in text