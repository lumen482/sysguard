"""sshd accepts Include= and quoted Include forms; skipping them is fail-open (#127)."""

from pathlib import Path

import pytest

from sysguard.checks import check_reader_ssh
from sysguard.host import HostReader


def _audit(tmp_path: Path, main_text: str):
    dropins = tmp_path / "dropins"
    dropins.mkdir(exist_ok=True)
    dropin = dropins / "01.conf"
    dropin.write_text("PermitRootLogin yes\n", encoding="utf-8")
    main = tmp_path / "sshd_config"
    main.write_text(main_text.format(dropins=dropins), encoding="utf-8")
    findings, readable = check_reader_ssh(HostReader(ssh_path=main))
    return findings, readable, dropin, main


@pytest.mark.parametrize("line", [
    "Include {dropins}/*.conf\n",
    "Include={dropins}/*.conf\n",
    'Include "{dropins}/*.conf"\n',
    "Include '{dropins}/*.conf'\n",
    "Include = {dropins}/*.conf\n",
    "include {dropins}/*.conf\n",
])
def test_accepted_include_forms_expand_the_dropin(tmp_path: Path, line: str) -> None:
    findings, readable, dropin, _main = _audit(tmp_path, line)

    assert readable is True
    assert [(f.check, f.severity) for f in findings] == [("ssh.root_login", "warning")]
    assert findings[0].detail["source"] == str(dropin)


def test_concatenated_include_is_not_expanded(tmp_path: Path) -> None:
    # sshd rejects `Include<path>` (no argument after keyword): the drop-in must
    # not be audited as if included, and the line must not pass as a clean global.
    findings, readable, _dropin, main = _audit(tmp_path, "Include{dropins}/*.conf\n")

    assert readable is True
    assert all(f.check != "ssh.root_login" for f in findings), findings
    assert any(
        f.severity == "unknown" and f.detail.get("reason") == "no-argument"
        for f in findings
    ), findings


def test_quoted_include_with_trailing_comment(tmp_path: Path) -> None:
    findings, readable, dropin, _main = _audit(
        tmp_path, 'Include "{dropins}/*.conf" # drop-ins\n'
    )

    assert readable is True
    assert [(f.check, f.severity) for f in findings] == [("ssh.root_login", "warning")]
    assert findings[0].detail["source"] == str(dropin)
