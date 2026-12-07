import json

import pytest

from sysguard.cli import run


class FakeReader:
    def meminfo(self):
        return "MemTotal: 1000 kB\nMemAvailable: 500 kB\n"

    def loadavg(self):
        return "1.00 1.00 1.00 1/10 1\n"

    def ssh_config(self):
        return "PermitRootLogin yes\n"

    def cpu_count(self):
        return 4

    def disk_usage(self, path):
        assert path == "/"
        return 50.0


def test_run_json_exit_code_and_shape(capsys):
    code = run(["--format", "json", "--fail-on", "warning"], reader=FakeReader())
    data = json.loads(capsys.readouterr().out)
    assert code == 1
    assert data["summary"]["worst"] == "warning"
    assert any(f["check"] == "ssh.root_login" for f in data["findings"])


def test_run_text_output_lists_all_checks(capsys):
    code = run(["--format", "text", "--fail-on", "none"], reader=FakeReader())
    out = capsys.readouterr().out
    assert code == 0
    for name in ("memory", "load", "disk", "ssh.root_login"):
        assert name in out


@pytest.mark.parametrize("format_name", ["text", "json"])
@pytest.mark.parametrize(("threshold", "expected"), [("none", 0), ("warning", 1), ("critical", 0)])
def test_run_quiet_suppresses_output_without_changing_exit_code(capsys, format_name, threshold, expected):
    code = run(["--format", format_name, "--fail-on", threshold, "--quiet"], reader=FakeReader())
    captured = capsys.readouterr()

    assert code == expected
    assert captured.out == ""
    assert captured.err == ""


def test_run_quiet_keeps_usage_errors_on_stderr(capsys):
    with pytest.raises(SystemExit) as exc:
        run(["--quiet", "--fail-on", "invalid"], reader=FakeReader())

    captured = capsys.readouterr()
    assert exc.value.code == 2
    assert captured.out == ""
    assert "invalid choice" in captured.err
