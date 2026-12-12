import json
import stat
from types import SimpleNamespace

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

def test_run_preserves_world_writable_warning_when_st_gid_is_missing(capsys):
    class Reader(FakeReader):
        def lstat(self, path):
            assert path == "/synthetic/shared"
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o0777, st_uid=1000)

    code = run([
        "--only", "perms",
        "--format", "json",
        "--fail-on", "warning",
        "--perms-paths", "/synthetic/shared",
        "--perms-group-writable",
    ], reader=Reader())

    data = json.loads(capsys.readouterr().out)
    assert code == 1
    assert [(finding["check"], finding["severity"])
            for finding in data["findings"]] == [
        ("perms.world_writable", "warning"),
        ("perms", "unknown"),
    ]
    assert data["findings"][1]["detail"]["reason"] == "missing-owner-info"
