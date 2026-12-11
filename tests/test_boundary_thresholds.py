"""Boundary thresholds must be crossable, or rejected at the CLI (#58)."""

import pytest

from sysguard.cli import run


class Reader:
    def meminfo(self):
        return "MemTotal: 1000 kB\nMemAvailable: 0 kB\n"

    def loadavg(self):
        return "0.10 0.10 0.10 1/4 123\n"

    def cpu_count(self):
        return 4

    def disk_usage_bytes(self, path):
        return (1000, 990, 10)  # 99% used

    def ssh_config(self):
        return ""

    def failed_units(self):
        return []


@pytest.mark.parametrize("flag", ("--warn-memory", "--critical-memory"))
def test_memory_threshold_zero_is_a_usage_error(flag, capsys):
    with pytest.raises(SystemExit) as exc:
        run(["--only", "memory", f"{flag}=0"], reader=Reader())
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert flag in err
    assert "got 0.0" in err


def test_disk_critical_hundred_is_a_usage_error(capsys):
    with pytest.raises(SystemExit) as exc:
        run(["--only", "disk", "--critical-disk=100"], reader=Reader())
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "--critical-disk" in err
    assert "got 100.0" in err


def test_disk_warn_zero_remains_valid(capsys):
    code = run(["--only", "disk", "--warn-disk=0", "--fail-on", "warning"], reader=Reader())
    assert code == 1
    assert "disk usage: 99.0%" in capsys.readouterr().out


def test_memory_critical_one_still_fires_at_zero_available(capsys):
    code = run(["--only", "memory", "--critical-memory=1", "--fail-on", "critical"],
               reader=Reader())
    assert code == 1
    assert "available memory: 0.0%" in capsys.readouterr().out


def test_disk_critical_ninety_nine_still_fires_at_ninety_nine_used(capsys):
    code = run(["--only", "disk", "--critical-disk=99", "--fail-on", "critical"],
               reader=Reader())
    assert code == 1
    assert "disk usage: 99.0%" in capsys.readouterr().out
