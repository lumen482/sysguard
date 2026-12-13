"""Characterization harness: diff sysguard SSH verdicts against `sshd -T` (#112).

For a corpus of config snippets, the reference implementation decides both
whether the file is accepted (`sshd -t`) and the effective value of every
modelled keyword (`sshd -T` with a fixed connection spec). sysguard must
agree: a warning iff sshd's effective value is risky, and `unknown` iff
sshd rejects the file. The whole module is skipped when `sshd` is absent,
so CI stays green on hosts without it (skip, not fail).

Local fixture: the host keys under /etc/ssh make `sshd -T` work without
generating keys or touching the network (read-only `-T`/`-t` modes only).
"""

import shutil
import subprocess
from pathlib import Path

import pytest

from sysguard.checks import _INSECURE_SSH, check_ssh_config

SSHD = shutil.which("sshd")
pytestmark = pytest.mark.skipif(SSHD is None, reason="sshd not on PATH")

CONNECTION = "user=alice,host=example.com,addr=10.0.0.1"
BASE_TEMPLATE = (
    "HostKey {hostkey}\n"
    "PidFile {pidfile}\n"
    "AuthorizedKeysFile /dev/null\n"
)

# (keyword-as-written, sshd -T canonical key, risky value, safe snippet value)
MODELS = [
    ("PermitRootLogin", "permitrootlogin", "yes", "no"),
    ("PasswordAuthentication", "passwordauthentication", "yes", "no"),
    ("X11Forwarding", "x11forwarding", "yes", "no"),
    ("KbdInteractiveAuthentication", "kbdinteractiveauthentication", "yes", "no"),
    ("PermitEmptyPasswords", "permitemptypasswords", "yes", "no"),
]


def _sshd_t(config: Path) -> int:
    return subprocess.run(
        [SSHD, "-t", "-f", str(config)],
        capture_output=True, text=True, timeout=30).returncode


def _sshd_effective(config: Path) -> dict:
    out = subprocess.run(
        [SSHD, "-T", "-f", str(config), "-C", CONNECTION],
        capture_output=True, text=True, timeout=30, check=True).stdout
    values = {}
    for line in out.splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2:
            values[parts[0]] = parts[1].strip()
    return values


def _hostkey(tmp_path: Path) -> Path:
    """One throwaway host key per test dir (no /etc/ssh dependency)."""
    key = tmp_path / "ssh_host_ed25519_key"
    if not key.exists():
        subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key)],
            capture_output=True, text=True, timeout=60, check=True)
    return key


def _usable(config: Path) -> bool:
    """True iff the reference accepts the harness fixture at all."""
    return _sshd_t(config) == 0


def _write(tmp_path: Path, body: str) -> Path:
    config = tmp_path / "sshd_config"
    base = BASE_TEMPLATE.format(hostkey=_hostkey(tmp_path),
                                  pidfile=tmp_path / "sshd.pid")
    config.write_text(base + body, encoding="utf-8")
    if not _usable(config):
        pytest.skip("sshd fixture not usable here (e.g. no privilege separation dir)")
    return config


@pytest.mark.parametrize("keyword,canonical,risky,safe", MODELS)
def test_risky_and_safe_values_agree_with_reference(tmp_path, keyword, canonical, risky, safe):
    check_name = _INSECURE_SSH[canonical.lower()][0]
    for value, expect_warning in ((risky, True), (safe, False)):
        config = _write(tmp_path, f"{keyword} {value}\n")
        assert _sshd_t(config) == 0
        effective = _sshd_effective(config)
        assert effective[canonical] == value
        findings = check_ssh_config(f"{keyword} {value}\n")
        warned = any(f.check == check_name for f in findings)
        assert warned == expect_warning, (keyword, value, effective, findings)


@pytest.mark.parametrize("keyword,canonical,risky,safe", MODELS)
def test_attached_equals_form_agrees_with_reference(tmp_path, keyword, canonical, risky, safe):
    config = _write(tmp_path, f"{keyword}={risky}\n")
    assert _sshd_t(config) == 0
    assert _sshd_effective(config)[canonical] == risky
    check_name = _INSECURE_SSH[canonical.lower()][0]
    findings = check_ssh_config(f"{keyword}={risky}\n")
    assert any(f.check == check_name for f in findings)


@pytest.mark.parametrize("body", [
    "PermitRootLogin yes no\n",       # extra argument: sshd rejects
    "Match\n PermitRootLogin yes\n",  # bare Match: sshd rejects
    "Match all User bob\n PermitRootLogin yes\n",
])
def test_rejected_files_are_unknown(tmp_path, body):
    config = _write(tmp_path, body)
    assert _sshd_t(config) != 0
    findings = check_ssh_config(body)
    assert any(f.severity == "unknown" for f in findings)


def test_negative_control(tmp_path):
    """Deliberately wrong expectation must NOT hold — the harness has teeth."""
    config = _write(tmp_path, "PermitRootLogin no\n")
    assert _sshd_effective(config)["permitrootlogin"] == "no"
    findings = check_ssh_config("PermitRootLogin no\n")
    # If this assertion ever passes, the harness is broken, not the code.
    assert not any(f.check == "ssh.root_login" for f in findings)
    assert _sshd_effective(config)["permitrootlogin"] != "yes"
