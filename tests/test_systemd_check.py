import json

import pytest

from sysguard.cli import run
from sysguard.host import SystemdUnavailable, parse_failed_units


class Reader:
    def meminfo(self):
        return "MemTotal: 1000 kB\nMemAvailable: 800 kB\n"

    def loadavg(self):
        return "1.00 1.00 1.00 1/10 1\n"

    def ssh_config(self):
        return ""

    def cpu_count(self):
        return 4

    def disk_usage(self, path):
        return 10.0


class SystemdReader(Reader):
    def failed_units(self):
        return [
            {"unit": "cloud-init-main.service", "description": "Cloud-init: Single Process"},
            {"unit": "getty@tty1.service", "description": "getty on tty1"},
        ]


class BrokenSystemdReader(Reader):
    def failed_units(self):
        raise SystemdUnavailable("systemctl not found")


def test_parse_failed_units_from_systemctl_output():
    text = ("● cloud-init-main.service loaded failed failed Cloud-init: Single Process\n"
            "getty@tty1.service loaded failed failed getty on tty1\n")
    assert parse_failed_units(text) == [
        {
            "unit": "cloud-init-main.service",
            "load": "loaded",
            "active": "failed",
            "sub": "failed",
            "description": "Cloud-init: Single Process",
        },
        {
            "unit": "getty@tty1.service",
            "load": "loaded",
            "active": "failed",
            "sub": "failed",
            "description": "getty on tty1",
        },
    ]


def test_systemd_check_is_opt_in(capsys):
    run(["--format", "json", "--fail-on", "none"], reader=SystemdReader())
    findings = json.loads(capsys.readouterr().out)["findings"]
    assert all(not f["check"].startswith("systemd") for f in findings)


def test_with_systemd_reports_each_failed_unit(capsys):
    code = run(["--format", "json", "--fail-on", "none", "--with-systemd"], reader=SystemdReader())
    findings = json.loads(capsys.readouterr().out)["findings"]
    failed = [f for f in findings if f["check"] == "systemd.failed"]
    assert [f["detail"]["unit"] for f in failed] == ["cloud-init-main.service", "getty@tty1.service"]
    assert all(f["severity"] == "warning" for f in failed)
    assert code == 0


def test_unavailable_systemd_degrades_to_unknown(capsys):
    run(["--format", "json", "--fail-on", "none", "--with-systemd"], reader=BrokenSystemdReader())
    findings = json.loads(capsys.readouterr().out)["findings"]
    systemd = next(f for f in findings if f["check"] == "systemd")
    assert systemd["severity"] == "unknown"
    assert "systemctl" in systemd["message"]


def test_a_systemctl_timeout_degrades_to_unknown_with_a_full_document(capsys):
    # subprocess.TimeoutExpired is a SubprocessError, so host.run_systemctl_failed
    # already converts it into SystemdUnavailable (#161). Pin that: a timeout
    # must yield systemd/unknown and still print a complete JSON document.
    import subprocess

    from sysguard.host import run_systemctl_failed

    def hanging(cmd):
        raise subprocess.TimeoutExpired(cmd, 5)

    with pytest.raises(SystemdUnavailable):
        run_systemctl_failed(hanging)

    class TimeoutReader(Reader):
        def failed_units(self):
            try:
                run_systemctl_failed(hanging)
            except SystemdUnavailable as exc:
                raise SystemdUnavailable(str(exc)) from exc

    run(["--format", "json", "--fail-on", "none", "--with-systemd"], reader=TimeoutReader())
    document = json.loads(capsys.readouterr().out)
    assert set(document) == {"schema_version", "summary", "findings"}
    systemd = next(f for f in document["findings"] if f["check"] == "systemd")
    assert systemd["severity"] == "unknown"
    assert "timed out" in systemd["message"]
