from sysguard.checks import check_ssh_config, source_marker
from sysguard.host import HostReader


def test_ssh_config_sourced_tags_main_and_dropins(tmp_path):
    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    (dropins / "a.conf").write_text("PermitRootLogin yes\n")
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf\nPasswordAuthentication yes\n")
    text = HostReader(ssh_path=main).ssh_config_sourced()
    assert source_marker(dropins / 'a.conf') in text
    assert source_marker(main) in text


def test_finding_reports_the_winning_line_source():
    text = (f"{source_marker('/etc/ssh/sshd_config')}\n"
            "PermitRootLogin no\n"
            f"{source_marker('/etc/ssh/sshd_config.d/50-cloud-init.conf')}\n"
            "PermitRootLogin yes\n")
    findings = check_ssh_config(text)
    assert findings == []  # sshd keeps the first value, from the main file


def test_finding_reports_dropin_source_when_it_wins():
    text = (f"{source_marker('/etc/ssh/sshd_config')}\n"
            "Include /etc/ssh/sshd_config.d/*.conf\n"
            f"{source_marker('/etc/ssh/sshd_config.d/50-cloud-init.conf')}\n"
            "PermitRootLogin yes\n"
            "PermitRootLogin no\n")
    findings = check_ssh_config(text)
    assert len(findings) == 1
    assert findings[0].detail == {
        "scope": "global",
        "source": "/etc/ssh/sshd_config.d/50-cloud-init.conf",
    }


def test_plain_text_findings_have_no_source_key():
    finding = check_ssh_config("PermitRootLogin yes\n")[0]
    assert finding.detail == {"scope": "global"}
