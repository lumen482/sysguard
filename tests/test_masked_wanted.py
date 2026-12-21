"""A masked unit that something still wants can never start (#159).

`systemctl --failed` stays empty for it: the unit is masked (so no unit file is
loaded) but a `*.wants/` symlink still asks systemd to start it on every boot.
The check is a bounded, one-level read of the wants directories, so it needs no
subprocess and no recursion.
"""

from pathlib import Path

from sysguard.checks import check_masked_wanted


def _mask(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.symlink_to("/dev/null")


def _want(wants_dir: Path, unit: str) -> None:
    wants_dir.mkdir(parents=True, exist_ok=True)
    (wants_dir / unit).symlink_to(f"/lib/systemd/system/{unit}")


def test_a_masked_and_wanted_unit_is_reported(tmp_path):
    unit_dir = tmp_path / "system"
    _mask(unit_dir / "fwupd.service")
    _want(unit_dir / "multi-user.target.wants", "fwupd.service")

    findings = check_masked_wanted([unit_dir])

    assert len(findings) == 1
    assert findings[0].check == "systemd.masked_wanted"
    assert findings[0].severity == "warning"
    assert findings[0].detail["unit"] == "fwupd.service"
    assert findings[0].detail["path"].endswith("multi-user.target.wants/fwupd.service")


def test_a_masked_unit_nobody_wants_is_silent(tmp_path):
    unit_dir = tmp_path / "system"
    _mask(unit_dir / "sudo.service")
    # A wanted unit that really exists: the point is that it is not masked.
    # (Leaving its unit file out would now be an orphan, correctly reported.)
    (unit_dir / "sshd.service").write_text("[Unit]\n")
    _want(unit_dir / "multi-user.target.wants", "sshd.service")

    assert check_masked_wanted([unit_dir]) == []


def test_a_wanted_unit_that_is_not_masked_is_silent(tmp_path):
    unit_dir = tmp_path / "system"
    (unit_dir / "sshd.service").parent.mkdir(parents=True)
    (unit_dir / "sshd.service").write_text("[Unit]\n")
    _want(unit_dir / "multi-user.target.wants", "sshd.service")

    assert check_masked_wanted([unit_dir]) == []


def test_missing_directories_are_not_an_error(tmp_path):
    assert check_masked_wanted([tmp_path / "absent"]) == []


def test_several_wants_directories_and_units_are_sorted(tmp_path):
    unit_dir = tmp_path / "system"
    for unit in ("b.service", "a.service"):
        _mask(unit_dir / unit)
    for target in ("multi-user.target.wants", "timers.target.wants"):
        _want(unit_dir / target, "b.service")
    _want(unit_dir / "multi-user.target.wants", "a.service")

    findings = check_masked_wanted([unit_dir])

    assert [f.detail["unit"] for f in findings] == ["a.service", "b.service", "b.service"]
    assert [f.detail["path"] for f in findings] == sorted(f.detail["path"] for f in findings)


def test_cli_reports_it_under_with_systemd_only(tmp_path, capsys):
    import json

    from sysguard.cli import run

    unit_dir = tmp_path / "system"
    _mask(unit_dir / "fwupd.service")
    _want(unit_dir / "multi-user.target.wants", "fwupd.service")

    class Reader:
        def meminfo(self): return "MemTotal: 1000 kB\nMemAvailable: 800 kB\n"
        def loadavg(self): return "1.00 1.00 1.00 1/10 1\n"
        def ssh_config(self): return ""
        def cpu_count(self): return 4
        def disk_usage(self, path): return 10.0
        def failed_units(self): return []
        def unit_dirs(self): return [unit_dir]

    run(["--format", "json", "--fail-on", "none"], reader=Reader())
    assert not [f for f in json.loads(capsys.readouterr().out)["findings"]
                if f["check"].startswith("systemd")]

    run(["--format", "json", "--fail-on", "none", "--with-systemd"], reader=Reader())
    findings = json.loads(capsys.readouterr().out)["findings"]
    masked = [f for f in findings if f["check"] == "systemd.masked_wanted"]
    assert [f["detail"]["unit"] for f in masked] == ["fwupd.service"]


def test_a_wants_entry_for_a_missing_unit_is_reported_as_orphan(tmp_path):
    unit_dir = tmp_path / "system"
    _want(unit_dir / "multi-user.target.wants", "ghost.service")

    findings = check_masked_wanted([unit_dir])

    assert [f.check for f in findings] == ["systemd.orphan_wanted"]
    assert findings[0].severity == "warning"
    assert findings[0].detail["unit"] == "ghost.service"
    assert findings[0].detail["path"].endswith("multi-user.target.wants/ghost.service")


def test_a_unit_found_in_a_lower_priority_dir_is_not_orphan(tmp_path):
    # systemd searches every unit directory, so /usr/lib having it is enough.
    etc_dir = tmp_path / "etc-system"
    usr_dir = tmp_path / "usr-lib-system"
    _want(etc_dir / "multi-user.target.wants", "sshd.service")
    usr_dir.mkdir(parents=True)
    (usr_dir / "sshd.service").write_text("[Unit]\n")

    assert check_masked_wanted([etc_dir, usr_dir]) == []


def test_masked_and_wanted_is_not_also_reported_as_orphan(tmp_path):
    unit_dir = tmp_path / "system"
    _mask(unit_dir / "fwupd.service")
    _want(unit_dir / "multi-user.target.wants", "fwupd.service")

    assert [f.check for f in check_masked_wanted([unit_dir])] == ["systemd.masked_wanted"]


def test_a_wanted_templated_unit_is_not_orphan(tmp_path):
    # getty@tty1.service is provided by the getty@.service template.
    unit_dir = tmp_path / "system"
    _want(unit_dir / "getty.target.wants", "getty@tty1.service")
    (unit_dir / "getty@.service").write_text("[Unit]\n")

    assert check_masked_wanted([unit_dir]) == []


def test_the_real_reader_lists_existing_bounded_unit_dirs():
    from sysguard.host import HostReader

    dirs = HostReader().unit_dirs()

    # systemd's search path, most specific first, and at least one that exists here
    assert dirs[0] == Path("/etc/systemd/system")
    assert all(isinstance(d, Path) for d in dirs)
    assert any(d.is_dir() for d in dirs)
    # no duplicates: each directory is scanned once
    assert len(set(dirs)) == len(dirs)
