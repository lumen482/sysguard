from sysguard.checks import check_ssh_config, source_marker
from sysguard.host import HostReader


def test_include_dropins_are_read_in_glob_order_and_first_value_wins(tmp_path):
    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    (dropins / "10-first.conf").write_text("PermitRootLogin yes\n")
    (dropins / "20-second.conf").write_text("PasswordAuthentication yes\n")
    main = tmp_path / "sshd_config"
    main.write_text(
        f"Include {dropins}/*.conf\nPermitRootLogin prohibit-password\n", encoding="utf-8"
    )
    text = HostReader(ssh_path=main).ssh_config()
    assert text.index("PermitRootLogin yes") < text.index("PasswordAuthentication yes")
    assert text.index("PasswordAuthentication yes") < text.index("PermitRootLogin prohibit-password")
    findings = check_ssh_config(text)
    assert [f.check for f in findings] == ["ssh.root_login", "ssh.password_auth"]


def test_relative_include_resolves_next_to_main_config(tmp_path):
    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    (dropins / "a.conf").write_text("X11Forwarding yes\n")
    main = tmp_path / "sshd_config"
    main.write_text("Include sshd_config.d/*.conf\n", encoding="utf-8")
    assert [f.check for f in check_ssh_config(HostReader(ssh_path=main).ssh_config())] == [
        "ssh.x11_forwarding"
    ]


def test_symlinked_dropin_is_ignored(tmp_path):
    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    target = tmp_path / "outside.conf"
    target.write_text("PermitRootLogin yes\n")
    (dropins / "a.conf").symlink_to(target)
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf\n", encoding="utf-8")
    assert check_ssh_config(HostReader(ssh_path=main).ssh_config()) == []


def test_missing_include_glob_is_not_fatal(tmp_path):
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {tmp_path}/absent/*.conf\nPermitRootLogin no\n", encoding="utf-8")
    assert check_ssh_config(HostReader(ssh_path=main).ssh_config()) == []


def test_two_include_patterns_on_one_line_both_expand(tmp_path):
    first = tmp_path / "a.d"
    second = tmp_path / "b.d"
    first.mkdir()
    second.mkdir()
    (first / "1.conf").write_text("PermitRootLogin yes\n")
    (second / "2.conf").write_text("PasswordAuthentication yes\n")
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {first}/*.conf {second}/*.conf\n", encoding="utf-8")
    text = HostReader(ssh_path=main).ssh_config()
    assert source_marker(f"{first}/1.conf") in text
    assert source_marker(f"{second}/2.conf") in text
    assert [f.check for f in check_ssh_config(text)] == [
        "ssh.root_login", "ssh.password_auth"
    ]


def test_missing_second_include_pattern_is_not_fatal(tmp_path):
    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    (dropins / "a.conf").write_text("X11Forwarding yes\n")
    main = tmp_path / "sshd_config"
    main.write_text(
        f"Include {dropins}/*.conf {tmp_path}/absent/*.conf\n", encoding="utf-8"
    )
    assert [f.check for f in check_ssh_config(HostReader(ssh_path=main).ssh_config())] == [
        "ssh.x11_forwarding"
    ]


def test_relative_include_in_dropin_resolves_against_dropin_dir(tmp_path):
    dropins = tmp_path / "sshd_config.d"
    nested = dropins / "nested"
    nested.mkdir(parents=True)
    (nested / "deep.conf").write_text("PermitRootLogin yes\n")
    (dropins / "a.conf").write_text("Include nested/*.conf\n")
    main = tmp_path / "sshd_config"
    main.write_text("Include sshd_config.d/*.conf\n", encoding="utf-8")
    findings = check_ssh_config(HostReader(ssh_path=main).ssh_config())
    assert [f.check for f in findings] == ["ssh.root_login"]
    assert findings[0].detail["source"] == str(nested / "deep.conf")


def test_include_cycle_is_unknown_not_recursion(tmp_path):
    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    (dropins / "a.conf").write_text(f"Include {tmp_path}/sshd_config\n")
    main = tmp_path / "sshd_config"
    main.write_text("Include sshd_config.d/*.conf\nPermitRootLogin no\n", encoding="utf-8")
    findings = check_ssh_config(HostReader(ssh_path=main).ssh_config())
    assert [(f.check, f.severity) for f in findings] == [("ssh", "unknown")]
    assert findings[0].detail["reason"] == "cycle"


def test_include_depth_cap_is_unknown(tmp_path):
    # Chain of 10 nested includes exceeds the depth cap of 8.
    for index in range(10):
        (tmp_path / f"level{index}.conf").write_text(
            f"Include level{index + 1}.conf\n"
        )
    (tmp_path / "level10.conf").write_text("PermitRootLogin yes\n")
    main = tmp_path / "sshd_config"
    main.write_text("Include level0.conf\n", encoding="utf-8")
    findings = check_ssh_config(HostReader(ssh_path=main).ssh_config())
    assert [(f.check, f.severity) for f in findings] == [("ssh", "unknown")]
    assert findings[0].detail["reason"] == "depth"
