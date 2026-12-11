"""Cap Include glob breadth so one pattern cannot expand without limit (#50)."""

from pathlib import Path

from sysguard.checks import check_reader_ssh
from sysguard.host import HostReader


def _write_dropins(directory: Path, count: int, prefix: str = "",
                   content: str = "X11Forwarding no\n") -> None:
    directory.mkdir(exist_ok=True)
    for index in range(count):
        (directory / f"{prefix}{index:03d}.conf").write_text(content, encoding="utf-8")


def test_glob_over_cap_is_unknown_and_names_the_pattern(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(HostReader, "_MAX_INCLUDE_CANDIDATES", 3, raising=False)
    dropins = tmp_path / "dropins"
    _write_dropins(dropins, 5)
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf\n", encoding="utf-8")

    findings = check_reader_ssh(HostReader(ssh_path=main))[0]

    assert len(findings) == 1
    finding = findings[0]
    assert finding.check == "ssh"
    assert finding.severity == "unknown"
    assert finding.detail["reason"] == "too-many-includes"
    assert finding.detail["source"] == str(main)
    assert str(dropins) in finding.detail["path"]


def test_glob_at_cap_is_audited(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(HostReader, "_MAX_INCLUDE_CANDIDATES", 3, raising=False)
    dropins = tmp_path / "dropins"
    _write_dropins(dropins, 3)
    (dropins / "002.conf").write_text("PermitRootLogin yes\n", encoding="utf-8")
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf\n", encoding="utf-8")

    findings = check_reader_ssh(HostReader(ssh_path=main))[0]

    assert [(f.check, f.severity) for f in findings] == [("ssh.root_login", "warning")]
    assert findings[0].detail["source"] == str(dropins / "002.conf")


def test_over_cap_pattern_does_not_suppress_a_second_pattern(tmp_path: Path,
                                                             monkeypatch) -> None:
    monkeypatch.setattr(HostReader, "_MAX_INCLUDE_CANDIDATES", 2, raising=False)
    big = tmp_path / "big"
    _write_dropins(big, 4)
    small = tmp_path / "small"
    _write_dropins(small, 1)
    (small / "000.conf").write_text("PermitRootLogin yes\n", encoding="utf-8")
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {big}/*.conf {small}/*.conf\n", encoding="utf-8")

    findings = check_reader_ssh(HostReader(ssh_path=main))[0]

    assert len(findings) == 2
    unknown = [f for f in findings if f.detail.get("reason") == "too-many-includes"]
    warnings = [f for f in findings if f.check == "ssh.root_login"]
    assert len(unknown) == 1 and len(warnings) == 1
    assert warnings[0].detail["source"] == str(small / "000.conf")
