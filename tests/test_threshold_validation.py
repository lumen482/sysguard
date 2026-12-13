"""CLI threshold validation: bad values must fail before any host access (#48)."""

import pytest

from sysguard.cli import run


class Reader:
    """Minimal injected reader; validation must happen before it is used."""

    def meminfo(self):
        return "MemTotal: 1000 kB\nMemAvailable: 0 kB\n"

    def loadavg(self):
        return "8.00 8.00 8.00 1/4 123\n"

    def cpu_count(self):
        return 4

    def disk_usage_bytes(self, path):
        return (1000, 990, 10)

    def ssh_config(self):
        return ""

    def failed_units(self):
        return []


@pytest.mark.parametrize("flag", ("--warn-memory", "--critical-memory"))
@pytest.mark.parametrize("value", ("nan", "inf", "-inf", "-1", "101"))
def test_memory_threshold_rejects_non_finite_or_out_of_range_values(flag, value, capsys):
    with pytest.raises(SystemExit) as exc:
        run(["--only", "memory", f"{flag}={value}"], reader=Reader())
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert flag in err
    assert value in err


@pytest.mark.parametrize("flag", ("--warn-disk", "--critical-disk"))
@pytest.mark.parametrize("value", ("nan", "inf", "-inf", "-1", "101"))
def test_disk_threshold_rejects_non_finite_or_out_of_range_values(flag, value, capsys):
    with pytest.raises(SystemExit) as exc:
        run(["--only", "disk", f"{flag}={value}"], reader=Reader())
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert flag in err
    assert value in err


@pytest.mark.parametrize("flag", ("--warn-load-factor", "--critical-load-factor"))
@pytest.mark.parametrize("value", ("nan", "inf", "-inf", "0", "-2"))
def test_load_threshold_rejects_non_finite_or_non_positive_values(flag, value, capsys):
    with pytest.raises(SystemExit) as exc:
        run(["--only", "load", f"{flag}={value}"], reader=Reader())
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert flag in err
    assert value in err


def test_finite_in_range_thresholds_are_still_accepted():
    code = run(["--only", "memory", "--warn-memory", "20", "--critical-memory", "10"],
               reader=Reader())
    assert code == 1


def test_nan_thresholds_cannot_downgrade_a_critical_finding_to_ok():
    with pytest.raises(SystemExit) as exc:
        run(["--only", "memory", "--warn-memory", "nan", "--critical-memory", "nan"],
            reader=Reader())
    assert exc.value.code == 2


@pytest.mark.parametrize("check,flag,value,relation", [
    ("memory", "--critical-memory", "50", "lower than"),
    ("memory", "--warn-memory", "5", "lower than"),
    ("memory", "--critical-memory", "20", "lower than"),
    ("memory", "--warn-memory", "10", "lower than"),
    ("disk", "--critical-disk", "10", "greater than"),
    ("disk", "--warn-disk", "99", "greater than"),
    ("disk", "--critical-disk", "85", "greater than"),
    ("disk", "--warn-disk", "95", "greater than"),
    ("load", "--critical-load-factor", "1", "greater than"),
    ("load", "--warn-load-factor", "5", "greater than"),
    ("load", "--critical-load-factor", "2", "greater than"),
    ("load", "--warn-load-factor", "4", "greater than"),
])
def test_single_threshold_rejects_invalid_pair_with_default(
    check, flag, value, relation, capsys, monkeypatch,
):
    def no_host_access(**kwargs):
        pytest.fail("invalid thresholds must fail before creating a host reader")

    monkeypatch.setattr("sysguard.cli.HostReader", no_host_access)
    with pytest.raises(SystemExit) as exc:
        run(["--only", check, flag, value])

    assert exc.value.code == 2
    assert f"--critical-{check} must be {relation} --warn-{check}" in capsys.readouterr().err


@pytest.mark.parametrize("check,flag,value", [
    ("memory", "--critical-memory", "5"),
    ("memory", "--warn-memory", "30"),
    ("disk", "--critical-disk", "99"),
    ("disk", "--warn-disk", "70"),
    ("load", "--critical-load-factor", "8"),
    ("load", "--warn-load-factor", "1"),
])
def test_single_threshold_accepts_valid_pair_with_default(check, flag, value):
    assert run(["--only", check, flag, value, "--fail-on", "none"], reader=Reader()) == 0
