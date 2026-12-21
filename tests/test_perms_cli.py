"""CLI wiring for the opt-in perms check — RED tests for #15."""

import json
import os
import stat
from types import SimpleNamespace

import pytest

from sysguard.cli import DEFAULT_PERM_PATHS, _ALL_CHECKS, _DEFAULT_CHECKS, run
from sysguard.host import HostReader
import sys


class Reader:
    def meminfo(self):
        return "MemTotal: 1000 kB\nMemAvailable: 150 kB\n"

    def loadavg(self):
        return "1.00 1.00 1.00 1/10 1\n"

    def ssh_config(self):
        return "PermitRootLogin yes\n"

    def cpu_count(self):
        return 4

    def disk_usage(self, path):
        return 10.0

    def lstat(self, path):
        if str(path) == "/tmp":
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o1777, st_uid=0)
        raise FileNotFoundError(2, "No such file or directory", str(path))


def _run(args, reader=None):
    run(["--format", "json", "--fail-on", "none", *args], reader=reader or Reader())


def _findings(capsys):
    return json.loads(capsys.readouterr().out)["findings"]


def test_only_perms_runs_only_the_perms_check(capsys):
    _run(["--only", "perms"])

    findings = _findings(capsys)
    assert {f["check"] for f in findings} == {"perms"}
    assert {f["detail"]["path"] for f in findings} == set(DEFAULT_PERM_PATHS)


def test_perms_is_opt_in_and_is_not_in_the_default_set():
    assert "perms" in _ALL_CHECKS
    assert "perms" not in _DEFAULT_CHECKS
    assert _DEFAULT_CHECKS == ("memory", "load", "disk", "ssh")


def test_with_perms_adds_the_check_to_defaults(capsys):
    _run(["--with-perms"])

    checks = {f["check"] for f in _findings(capsys)}
    assert "perms" in checks
    assert {"memory", "load", "disk"} <= checks
    assert "systemd" not in checks


def test_perms_paths_can_be_overridden(capsys):
    _run(["--only", "perms", "--perms-paths", "/var/tmp,/tmp"])

    findings = _findings(capsys)
    assert [f["detail"]["path"] for f in findings] == ["/var/tmp", "/tmp"]
    assert findings[0]["severity"] == "unknown"  # the fake reader lacks /var/tmp


@pytest.mark.parametrize("values, expected", [
    (["/srv/a", "/srv/b"], ["/srv/a", "/srv/b"]),
    ([" /srv/a, /srv/b,", "/srv/b,/srv/c,/srv/a"], ["/srv/a", "/srv/b", "/srv/c"]),
    ([",,,", " /srv/a "], ["/srv/a"]),
    (["/srv/a", ",,,"], ["/srv/a"]),
])
def test_repeated_perms_paths_preserve_unique_paths(capsys, values, expected):
    class RecordingReader(Reader):
        def __init__(self):
            self.paths = []

        def lstat(self, path):
            self.paths.append(str(path))
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o0755, st_uid=1000)

    reader = RecordingReader()
    args = ["--only", "perms"]
    for value in values:
        args.extend(["--perms-paths", value])
    _run(args, reader=reader)

    assert reader.paths == expected
    assert [f["detail"]["path"] for f in _findings(capsys)] == expected


def test_repeated_empty_perms_paths_fail_before_lstat(capsys):
    class NoAccessReader(Reader):
        def lstat(self, path):
            raise AssertionError("invalid paths must fail before lstat")

    with pytest.raises(SystemExit) as exc:
        _run(["--only", "perms", "--perms-paths", ",,,", "--perms-paths", "  "],
             reader=NoAccessReader())

    assert exc.value.code == 2
    assert "no paths selected" in capsys.readouterr().err


def test_perms_paths_help_documents_repetition_and_default(capsys):
    with pytest.raises(SystemExit) as exc:
        run(["--help"])

    assert exc.value.code == 0
    help_text = " ".join(capsys.readouterr().out.split())
    assert "may be repeated" in help_text
    assert "/tmp,/var/tmp" in help_text


def test_empty_perms_paths_is_a_usage_error(capsys):
    with pytest.raises(SystemExit) as exc:
        _run(["--only", "perms", "--perms-paths", ",,,"])
    assert exc.value.code == 2
    assert "no paths selected" in capsys.readouterr().err


def test_reader_without_lstat_reports_unknown(capsys):
    class NoLstat(Reader):
        lstat = None

    _run(["--only", "perms"], reader=NoLstat())

    (finding,) = _findings(capsys)
    assert finding["severity"] == "unknown"
    assert finding["detail"]["reason"] == "unavailable"


@pytest.mark.skipif(sys.platform == "win32", reason="needs symlink privilege or POSIX modes")
def test_host_reader_lstat_never_follows_symlinks(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    link.symlink_to(target, target_is_directory=True)

    reader = HostReader()
    info = reader.lstat(link)

    assert stat.S_ISLNK(info.st_mode)


def test_default_perm_paths_are_documented_and_stable():
    # /dev/shm and /run/lock are the other shared scratch directories: every
    # local user can write there, so they belong in the default audit.
    assert DEFAULT_PERM_PATHS == ("/tmp", "/var/tmp", "/dev/shm", "/run/lock")


def test_strict_fail_on_exits_one_for_a_configured_symlink(capsys):
    class SymlinkReader(Reader):
        def lstat(self, path):
            return SimpleNamespace(st_mode=stat.S_IFLNK | 0o0777, st_uid=1000)

    code = run(["--format", "json", "--fail-on", "unknown",
                "--only", "perms", "--perms-paths", "/tmp"], reader=SymlinkReader())

    assert code == 1
    finding = _findings(capsys)[0]
    assert finding["severity"] == "unknown"
    assert finding["detail"]["reason"] == "symlink"


def test_group_writable_flag_is_opt_in_from_the_cli(capsys):
    class GroupReader(Reader):
        def lstat(self, path):
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o2775, st_uid=1, st_gid=2)

    _run(["--only", "perms", "--perms-paths", "/srv/shared"], reader=GroupReader())
    assert "perms.group_writable" not in {f["check"] for f in _findings(capsys)}

    _run(["--only", "perms", "--perms-paths", "/srv/shared", "--perms-group-writable"],
         reader=GroupReader())
    warning = next(f for f in _findings(capsys) if f["check"] == "perms.group_writable")
    assert warning["detail"]["group"] == 2
