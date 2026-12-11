"""One byte budget per audit for included config text (#72)."""

from pathlib import Path

from sysguard.checks import check_reader_ssh
from sysguard.host import HostReader


def _write(directory: Path, names: list[str], content: str) -> None:
    directory.mkdir(exist_ok=True)
    for name in names:
        (directory / name).write_text(content, encoding="utf-8")


def test_byte_budget_exhaustion_is_one_unknown(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(HostReader, "_MAX_INCLUDE_BYTES", 10, raising=False)
    dropins = tmp_path / "dropins"
    _write(dropins, ["00.conf", "01.conf", "02.conf"], "X11Forwarding no\n")
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf\n", encoding="utf-8")

    findings = check_reader_ssh(HostReader(ssh_path=main))[0]

    assert len(findings) == 1
    finding = findings[0]
    assert finding.check == "ssh" and finding.severity == "unknown"
    assert finding.detail["reason"] == "too-many-include-bytes"
    assert finding.detail["source"] == str(main)
    assert str(dropins / "00.conf") in finding.detail["path"]


def test_byte_budget_at_boundary_has_no_unknown(tmp_path: Path, monkeypatch) -> None:
    content = "X11Forwarding no\n"
    monkeypatch.setattr(HostReader, "_MAX_INCLUDE_BYTES",
                        2 * len(content.encode("utf-8")), raising=False)
    dropins = tmp_path / "dropins"
    _write(dropins, ["00.conf", "01.conf"], content)
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf\n", encoding="utf-8")

    assert check_reader_ssh(HostReader(ssh_path=main))[0] == []


def test_byte_budget_keeps_a_risky_finding_before_exhaustion(tmp_path: Path,
                                                             monkeypatch) -> None:
    risky = "PermitRootLogin yes\n"
    monkeypatch.setattr(HostReader, "_MAX_INCLUDE_BYTES",
                        len(risky.encode("utf-8")), raising=False)
    dropins = tmp_path / "dropins"
    _write(dropins, ["00.conf"], risky)
    _write(dropins, ["01.conf"], "X11Forwarding no\n")
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf\n", encoding="utf-8")

    findings = check_reader_ssh(HostReader(ssh_path=main))[0]

    assert [f.check for f in findings] == ["ssh.root_login", "ssh"]
    assert findings[0].detail["source"] == str(dropins / "00.conf")
    assert findings[1].detail["reason"] == "too-many-include-bytes"


def test_byte_budget_is_shared_through_nested_includes(tmp_path: Path,
                                                        monkeypatch) -> None:
    inner = tmp_path / "inner"
    _write(inner, ["00.conf", "01.conf"], "X11Forwarding no\n")
    outer = tmp_path / "outer.conf"
    outer_text = f"Include {inner}/*.conf\n"
    outer.write_text(outer_text, encoding="utf-8")
    # Enough for the outer file itself, not enough for an inner file (17 B).
    monkeypatch.setattr(HostReader, "_MAX_INCLUDE_BYTES",
                        len(outer_text.encode("utf-8")) + 5, raising=False)
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {outer}\n", encoding="utf-8")

    findings = check_reader_ssh(HostReader(ssh_path=main))[0]

    assert len(findings) == 1
    assert findings[0].detail["reason"] == "too-many-include-bytes"
    assert findings[0].detail["source"] == str(outer)
