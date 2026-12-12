""""Targeted world-writable directory check — RED tests for #15."""

import os
import stat
from types import SimpleNamespace

import pytest

from sysguard.checks import check_world_writable


def fake_stat(mode, uid=1000, gid=2000):
    return SimpleNamespace(st_mode=mode, st_uid=uid, st_gid=gid)


def test_sticky_world_writable_directory_is_ok(tmp_path):
    (finding,) = check_world_writable(
        [tmp_path], lambda path: fake_stat(stat.S_IFDIR | 0o1777))

    assert finding.check == "perms"
    assert finding.severity == "ok"
    assert finding.detail["path"] == str(tmp_path)
    assert finding.detail["mode"] == "1777"


def test_world_writable_without_sticky_is_a_warning(tmp_path):
    (finding,) = check_world_writable(
        [tmp_path], lambda path: fake_stat(stat.S_IFDIR | 0o0777, uid=1234))

    assert finding.check == "perms.world_writable"
    assert finding.severity == "warning"
    assert finding.detail == {"path": str(tmp_path), "mode": "0777", "owner": 1234}


def test_group_writable_without_sticky_is_a_warning_when_opted_in(tmp_path):
    findings = check_world_writable(
        [tmp_path], lambda path: fake_stat(stat.S_IFDIR | 0o2775, uid=1234, gid=99),
        group_writable=True)

    assert [(f.check, f.severity) for f in findings] == [
        ("perms", "ok"), ("perms.group_writable", "warning")]
    warning = findings[1]
    assert warning.detail == {
        "path": str(tmp_path), "mode": "2775", "owner": 1234, "group": 99}


def test_group_writable_without_st_gid_degrades_to_unknown(tmp_path):
    reader = lambda path: SimpleNamespace(st_mode=stat.S_IFDIR | 0o2775, st_uid=1234)

    (finding,) = check_world_writable([tmp_path], reader, group_writable=True)

    assert finding.check == "perms"
    assert finding.severity == "unknown"
    assert finding.detail == {
        "path": str(tmp_path), "mode": "2775", "reason": "missing-owner-info"}


def test_world_writable_warning_is_preserved_without_st_gid(tmp_path):
    reader = lambda path: SimpleNamespace(st_mode=stat.S_IFDIR | 0o0777, st_uid=1234)

    findings = check_world_writable([tmp_path], reader, group_writable=True)

    assert [(finding.check, finding.severity) for finding in findings] == [
        ("perms.world_writable", "warning"),
        ("perms", "unknown"),
    ]
    assert findings[0].detail == {
        "path": str(tmp_path), "mode": "0777", "owner": 1234}
    assert findings[1].detail == {
        "path": str(tmp_path), "mode": "0777", "reason": "missing-owner-info"}


class _GidTripwire:
    """A reader result whose ``st_gid`` fails the test if anything reads it (#96)."""

    def __init__(self, mode, uid=1000):
        self.st_mode = mode
        self.st_uid = uid

    @property
    def st_gid(self):
        raise AssertionError("st_gid was read")


@pytest.mark.parametrize("mode", [0o2775, 0o0777, 0o0755], ids=oct)
def test_st_gid_is_not_read_when_the_group_flag_is_off(tmp_path, mode):
    findings = check_world_writable(
        [tmp_path], lambda path: _GidTripwire(stat.S_IFDIR | mode))

    assert all("group" not in f.detail and "reason" not in f.detail for f in findings)
    if mode == 0o0777:
        assert [(f.check, f.severity) for f in findings] == [
            ("perms.world_writable", "warning")]
    else:
        (finding,) = findings
        assert (finding.check, finding.severity) == ("perms", "ok")
        assert finding.detail == {"path": str(tmp_path), "mode": format(mode, "04o")}


@pytest.mark.parametrize("mode", [0o0755, 0o3775], ids=oct)
def test_st_gid_is_not_read_without_a_group_write_risk(tmp_path, mode):
    (finding,) = check_world_writable(
        [tmp_path], lambda path: _GidTripwire(stat.S_IFDIR | mode),
        group_writable=True)

    assert (finding.check, finding.severity) == ("perms", "ok")
    assert finding.detail == {"path": str(tmp_path), "mode": format(mode, "04o")}


def test_group_writable_is_silent_by_default(tmp_path):
    findings = check_world_writable(
        [tmp_path], lambda path: fake_stat(stat.S_IFDIR | 0o2775))

    assert [f.check for f in findings] == ["perms"]
    assert findings[0].severity == "ok"


def test_group_writable_with_sticky_bit_stays_ok_when_opted_in(tmp_path):
    findings = check_world_writable(
        [tmp_path], lambda path: fake_stat(stat.S_IFDIR | 0o3775),
        group_writable=True)

    assert [f.check for f in findings] == ["perms"]
    assert findings[0].severity == "ok"


def test_private_directory_is_ok(tmp_path):
    (finding,) = check_world_writable(
        [tmp_path], lambda path: fake_stat(stat.S_IFDIR | 0o0755))

    assert finding.check == "perms"
    assert finding.severity == "ok"
    assert finding.detail["mode"] == "0755"


def test_missing_path_is_unknown_and_does_not_raise(tmp_path):
    def missing(path):
        raise FileNotFoundError(2, "No such file or directory", str(path))

    (finding,) = check_world_writable([tmp_path / "absent"], missing)

    assert finding.check == "perms"
    assert finding.severity == "unknown"
    assert finding.detail["path"] == str(tmp_path / "absent")
    assert finding.detail["reason"] == "missing"


def test_other_os_error_is_unknown_with_the_reason(tmp_path):
    def denied(path):
        raise PermissionError(13, "Permission denied", str(path))

    (finding,) = check_world_writable([tmp_path], denied)

    assert finding.severity == "unknown"
    assert finding.detail["reason"] == "Permission denied"


def test_configured_symlink_is_unknown_without_being_followed(tmp_path):
    # #86: a configured symlink must never produce a clean or empty verdict.
    path = tmp_path / "link"
    (finding,) = check_world_writable([path], lambda _: fake_stat(stat.S_IFLNK | 0o0777))

    assert finding.check == "perms"
    assert finding.severity == "unknown"
    assert finding.detail == {"path": str(path), "mode": "0777", "reason": "symlink"}
    assert "target" not in finding.detail


def test_regular_file_is_skipped(tmp_path):
    findings = check_world_writable(
        [tmp_path], lambda path: fake_stat(stat.S_IFREG | 0o0777))

    assert findings == []


def test_only_configured_paths_are_stat_ed_no_walk(tmp_path):
    nested = tmp_path / "nested"
    nested.mkdir()
    nested.chmod(0o0777)

    def lstat(path):
        assert str(path) == str(tmp_path)  # never called for nested children
        return os.lstat(path)

    (finding,) = check_world_writable([tmp_path], lstat)

    assert finding.severity == "ok"  # tmp_path itself is private
    assert finding.detail["path"] == str(tmp_path)
    nested.chmod(0o0700)
