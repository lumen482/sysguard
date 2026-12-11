"""One Include budget per audit, shared across patterns and recursion (#68)."""

from pathlib import Path

from sysguard.checks import check_reader_ssh
from sysguard.host import HostReader


def _files(directory: Path, names: list[str], risky: str | None = None) -> None:
    directory.mkdir(exist_ok=True)
    for index, name in enumerate(names):
        content = "PermitRootLogin yes\n" if risky == name else "X11Forwarding no\n"
        (directory / name).write_text(content, encoding="utf-8")


def test_budget_exhausted_across_patterns_is_one_unknown(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(HostReader, "_MAX_INCLUDE_FILES", 2, raising=False)
    first, second = tmp_path / "a", tmp_path / "b"
    _files(first, ["00.conf", "01.conf"])
    _files(second, ["00.conf", "01.conf"])
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {first}/*.conf {second}/*.conf\n", encoding="utf-8")

    findings = check_reader_ssh(HostReader(ssh_path=main))[0]

    assert len(findings) == 1
    finding = findings[0]
    assert finding.check == "ssh" and finding.severity == "unknown"
    assert finding.detail["reason"] == "too-many-includes"
    assert finding.detail["source"] == str(main)
    assert str(second / "00.conf") in finding.detail["path"]


def test_audit_exactly_at_budget_has_no_unknown(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(HostReader, "_MAX_INCLUDE_FILES", 2, raising=False)
    dropins = tmp_path / "dropins"
    _files(dropins, ["00.conf", "01.conf"])
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf\n", encoding="utf-8")

    assert check_reader_ssh(HostReader(ssh_path=main))[0] == []


def test_budget_keeps_a_risky_finding_collected_before_exhaustion(
        tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(HostReader, "_MAX_INCLUDE_FILES", 2, raising=False)
    dropins = tmp_path / "dropins"
    _files(dropins, ["00.conf", "01.conf", "02.conf"], risky="00.conf")
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf\n", encoding="utf-8")

    findings = check_reader_ssh(HostReader(ssh_path=main))[0]

    assert [f.check for f in findings] == ["ssh.root_login", "ssh"]
    assert findings[0].detail["source"] == str(dropins / "00.conf")
    assert findings[1].detail["reason"] == "too-many-includes"


def test_budget_is_shared_through_nested_includes(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(HostReader, "_MAX_INCLUDE_FILES", 2, raising=False)
    outer = tmp_path / "outer.conf"
    inner = tmp_path / "inner"
    _files(inner, ["00.conf", "01.conf", "02.conf"])
    outer.write_text(f"Include {inner}/*.conf\n", encoding="utf-8")
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {outer}\n", encoding="utf-8")

    findings = check_reader_ssh(HostReader(ssh_path=main))[0]

    assert len(findings) == 1
    assert findings[0].detail["reason"] == "too-many-includes"
    assert findings[0].detail["source"] == str(outer)
