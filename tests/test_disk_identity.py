"""The disk finding must say which filesystem it measured (#186).

`--disk-path` can point at a tmpfs or an overlay while the reader expects the
root filesystem, and the only identity in the report was the path string.
The mount is resolved the way the kernel does it: the longest mount point that
prefixes the path.
"""

from sysguard.host import HostReader, mount_for

MOUNTINFO = """\
23 1 2049:1 / / rw,relatime - ext4 /dev/sda1 rw
99 1 0:34 / /tmp rw,nosuid - tmpfs tmpfs rw
120 99 0:40 / /tmp/build rw - overlay overlay rw
"""


def test_root_and_nested_mounts_resolve_to_the_longest_prefix():
    assert mount_for("/", MOUNTINFO) == ("/", "ext4")
    assert mount_for("/tmp", MOUNTINFO) == ("/tmp", "tmpfs")
    # the longest matching mount point wins, like the kernel
    assert mount_for("/tmp/build/out.o", MOUNTINFO) == ("/tmp/build", "overlay")
    assert mount_for("/etc/ssh", MOUNTINFO) == ("/", "ext4")


def test_a_prefix_that_is_not_a_path_component_does_not_match():
    # /tmpfoo is not inside /tmp
    assert mount_for("/tmpfoo", MOUNTINFO) == ("/", "ext4")


def test_a_path_on_no_listed_mount_returns_none():
    assert mount_for("/srv", "") is None


def test_escaped_spaces_are_decoded():
    info = "23 1 2049:1 / / rw - ext4 /dev/sda1 rw\n30 1 0:5 / /mnt/my\\040disk rw - xfs /dev/sdb1 rw\n"
    assert mount_for("/mnt/my disk/file", info) == ("/mnt/my disk", "xfs")


def test_the_reader_reports_device_and_mount(tmp_path):
    reader = HostReader()
    detail = reader.disk_identity(str(tmp_path))

    assert isinstance(detail["device"], int)
    assert detail["mount_point"].startswith("/")
    assert detail["filesystem"]


def test_the_reader_omits_mount_keys_when_mountinfo_is_unreadable(tmp_path):
    reader = HostReader(mountinfo_path=tmp_path / "absent")
    detail = reader.disk_identity(str(tmp_path))

    assert isinstance(detail["device"], int)
    assert "mount_point" not in detail and "filesystem" not in detail


def test_cli_reports_the_identity_of_the_measured_path(tmp_path, capsys):
    import json

    from sysguard.cli import run

    class Reader:
        def meminfo(self): return "MemTotal: 1000 kB\nMemAvailable: 800 kB\n"
        def loadavg(self): return "1.00 1.00 1.00 1/10 1\n"
        def ssh_config(self): return ""
        def cpu_count(self): return 4
        def disk_usage_bytes(self, path): return (100, 10, 90)
        def disk_identity(self, path): return {"device": 34, "mount_point": "/tmp", "filesystem": "tmpfs"}

    run(["--only", "disk", "--disk-path", str(tmp_path), "--format", "json", "--fail-on", "none"],
        reader=Reader())
    detail = json.loads(capsys.readouterr().out)["findings"][0]["detail"]

    assert detail["filesystem"] == "tmpfs" and detail["mount_point"] == "/tmp"
    assert detail["used_percent"] == 10.0     # the existing fields are untouched
