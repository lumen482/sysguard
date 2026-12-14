"""--only is authoritative; help must say so plainly (#139)."""

import stat
from types import SimpleNamespace

from sysguard.cli import build_parser, run


class _Reader:
    def meminfo(self):
        return "MemTotal: 1000 kB\nMemAvailable: 900 kB\n"

    def loadavg(self):
        return "0.10 0.10 0.10 1/1 1\n"

    def ssh_config(self):
        return ""

    def cpu_count(self):
        return 4

    def disk_usage(self, path):
        return 1.0

    def failed_units(self):
        return []

    def lstat(self, path):
        return SimpleNamespace(st_mode=stat.S_IFDIR | 0o1777, st_uid=0, st_gid=0)


def test_only_systemd_runs_without_with_flag(capsys):
    code = run(["--only", "systemd", "--fail-on", "none"], reader=_Reader())
    out = capsys.readouterr().out
    assert code == 0
    assert "systemd" in out


def test_only_perms_runs_without_with_perms(capsys):
    code = run(
        ["--only", "perms", "--perms-paths", "/tmp", "--fail-on", "none"],
        reader=_Reader(),
    )
    out = capsys.readouterr().out
    assert code == 0
    assert "perms" in out


def test_help_states_only_is_authoritative():
    help_text = " ".join(build_parser().format_help().split())
    assert "--only replaces the default set" in help_text, help_text[:800]
    assert "with-systemd also adds systemd" in help_text, help_text[:800]
    assert "with-perms also adds perms" in help_text, help_text[:800]
