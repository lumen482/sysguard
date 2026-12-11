"""Validated CLI flags for the three Include budgets (#74)."""

import json
from pathlib import Path

import pytest

import sysguard.cli as cli
from sysguard.cli import run
from sysguard.host import HostReader

FLAGS = ("--max-include-candidates", "--max-include-files", "--max-include-bytes")


@pytest.mark.parametrize("flag", FLAGS)
@pytest.mark.parametrize("value", ("0", "-1"))
def test_budget_flags_reject_non_positive_values(flag, value, capsys):
    with pytest.raises(SystemExit) as exc:
        run([f"{flag}={value}"])
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert flag in err
    assert value in err
    assert "must be a positive integer" in err


@pytest.mark.parametrize("flag", FLAGS)
def test_budget_flags_reject_non_integers(flag, capsys):
    with pytest.raises(SystemExit) as exc:
        run([f"{flag}=nan"])
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert flag in err
    assert "invalid int value" in err


def test_help_advertises_budget_flags_and_defaults():
    out = cli.build_parser().format_help()
    for flag, default in zip(FLAGS, ("256", "1024", "8388608")):
        assert flag in out
        assert default in out


def test_flags_reach_an_injected_reader():
    class Reader:
        def meminfo(self): return ""
        def loadavg(self): return ""
        def cpu_count(self): return 1
        def ssh_config(self): return ""

    reader = Reader()
    run(["--only", "ssh", "--max-include-candidates=7", "--max-include-files=5",
         "--max-include-bytes=4096", "--fail-on", "none"], reader=reader)
    assert reader._max_include_candidates == 7
    assert reader._max_include_files == 5
    assert reader._max_include_bytes == 4096


def test_small_file_budget_from_cli_yields_unknown(tmp_path: Path, monkeypatch, capsys):
    dropins = tmp_path / "dropins"
    dropins.mkdir()
    for index in range(3):
        (dropins / f"{index}.conf").write_text("X11Forwarding no\n", encoding="utf-8")
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf\n", encoding="utf-8")
    monkeypatch.setattr(cli, "HostReader", lambda **kwargs: HostReader(ssh_path=main, **kwargs))

    code = run(["--only", "ssh", "--max-include-files=2", "--format", "json",
                "--fail-on", "unknown"])

    assert code == 1
    findings = json.loads(capsys.readouterr().out)["findings"]
    assert [f["detail"].get("reason") for f in findings] == ["too-many-includes"]
