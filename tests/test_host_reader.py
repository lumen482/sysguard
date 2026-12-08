from sysguard.host import MAX_FILE_BYTES, HostReader


def test_normal_file_is_read_unchanged(tmp_path):
    target = tmp_path / "config"
    target.write_text("PermitRootLogin yes\n", encoding="utf-8")
    assert HostReader()._read(target) == "PermitRootLogin yes\n"


def test_symlink_is_rejected(tmp_path):
    target = tmp_path / "secret"
    target.write_text("secret", encoding="utf-8")
    link = tmp_path / "link"
    link.symlink_to(target)
    assert HostReader()._read(link) == ""


def test_directory_is_not_read(tmp_path):
    assert HostReader()._read(tmp_path) == ""


def test_oversized_file_fails_closed(tmp_path):
    target = tmp_path / "huge"
    target.write_bytes(b"x" * (MAX_FILE_BYTES + 10))
    assert HostReader()._read_status(target) == ("", False)
    assert HostReader()._read(target) == ""


def test_file_of_exactly_the_cap_is_readable_in_full(tmp_path):
    target = tmp_path / "exact"
    target.write_bytes(b"x" * MAX_FILE_BYTES)
    assert len(HostReader()._read(target)) == MAX_FILE_BYTES


def test_missing_file_returns_empty_string(tmp_path):
    assert HostReader()._read(tmp_path / "missing") == ""
