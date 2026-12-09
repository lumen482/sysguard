import json
import os

import pytest

from sysguard.checks import evaluate_world_writable
from sysguard.cli import run
from sysguard.host import HostReader

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")


def _entries(*paths):
    reader = HostReader()
    out = []
    for path in paths:
        try:
            out.append((str(path), reader.lstat(str(path))))
        except OSError as exc:
            out.append((str(path), exc))
    return out


def _dir(tmp_path, name, mode):
    path = tmp_path / name
    path.mkdir()
    os.chmod(path, mode)
    return path


def test_world_writable_with_sticky_bit_is_ok(tmp_path):
    findings = evaluate_world_writable(_entries(_dir(tmp_path, "tmp", 0o1777)))
    assert [f.severity for f in findings] == ["ok"]
    assert findings[0].check == "perms"


def test_world_writable_without_sticky_bit_warns(tmp_path):
    path = _dir(tmp_path, "open", 0o777)
    findings = evaluate_world_writable(_entries(path))
    assert len(findings) == 1
    finding = findings[0]
    assert finding.check == "perms.world_writable"
    assert finding.severity == "warning"
    assert finding.detail == {"path": str(path), "mode": "0777", "owner": os.getuid()}


def test_not_world_writable_is_ok(tmp_path):
    findings = evaluate_world_writable(_entries(_dir(tmp_path, "private", 0o755)))
    assert [f.severity for f in findings] == ["ok"]


def test_missing_path_is_unknown(tmp_path):
    missing = tmp_path / "nope"
    findings = evaluate_world_writable(_entries(missing))
    assert len(findings) == 1
    assert findings[0].check == "perms.world_writable"
    assert findings[0].severity == "unknown"
    assert findings[0].detail["path"] == str(missing)
    assert findings[0].detail["reason"] == "missing"


def test_symlink_is_skipped_not_followed(tmp_path):
    target = _dir(tmp_path, "open", 0o777)
    link = tmp_path / "link"
    link.symlink_to(target, target_is_directory=True)
    findings = evaluate_world_writable(_entries(link))
    assert [f.severity for f in findings] == ["ok"]
    assert findings[0].detail["skipped"] == [str(link)]


def test_regular_file_is_skipped(tmp_path):
    path = tmp_path / "file"
    path.write_text("x")
    os.chmod(path, 0o666)
    findings = evaluate_world_writable(_entries(path))
    assert [f.severity for f in findings] == ["ok"]


def test_one_warning_per_offending_directory(tmp_path):
    a = _dir(tmp_path, "a", 0o777)
    b = _dir(tmp_path, "b", 0o1777)
    c = _dir(tmp_path, "c", 0o773)
    findings = evaluate_world_writable(_entries(a, b, c))
    assert [(f.severity, f.detail["path"]) for f in findings] == [("warning", str(a)), ("warning", str(c))]


def test_cli_is_opt_in(tmp_path, capsys):
    path = _dir(tmp_path, "open", 0o777)
    run(["--format", "json", "--only", "disk", "--perms-path", str(path)])
    checks = {f["check"] for f in json.loads(capsys.readouterr().out)["findings"]}
    assert not any(c.startswith("perms") for c in checks)


@pytest.mark.parametrize("flags", [["--only", "perms"], ["--only", "disk", "--with-perms"]])
def test_cli_reports_configured_paths(tmp_path, capsys, flags):
    path = _dir(tmp_path, "open", 0o777)
    code = run(["--format", "json", *flags, "--perms-path", str(path)])
    findings = json.loads(capsys.readouterr().out)["findings"]
    perms = [f for f in findings if f["check"].startswith("perms")]
    assert perms == [{
        "check": "perms.world_writable",
        "severity": "warning",
        "message": f"{path} is world-writable without the sticky bit",
        "detail": {"path": str(path), "mode": "0777", "owner": os.getuid()},
    }]
    assert code == 1


def test_cli_default_paths(monkeypatch):
    seen = []

    class Reader:
        def lstat(self, path):
            seen.append(path)
            raise FileNotFoundError(path)

    run(["--quiet", "--only", "perms"], reader=Reader())
    assert seen == ["/tmp", "/var/tmp"]


def test_reader_without_lstat_is_unknown(capsys):
    run(["--format", "json", "--only", "perms"], reader=object())
    findings = json.loads(capsys.readouterr().out)["findings"]
    assert [(f["check"], f["severity"]) for f in findings] == [("perms", "unknown")]


def test_ok_paths_still_reported_next_to_a_missing_one(tmp_path):
    good = _dir(tmp_path, "tmp", 0o1777)
    missing = tmp_path / "nope"
    findings = evaluate_world_writable(_entries(good, missing))
    assert [(f.check, f.severity) for f in findings] == [("perms.world_writable", "unknown"), ("perms", "ok")]
    assert findings[1].detail == {"paths": [str(good)]}
