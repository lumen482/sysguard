"""Characterization harness: diff sysguard SSH verdicts against `sshd -T` (#112).

For a corpus of config snippets, the reference implementation decides both
whether the file is accepted (`sshd -t`) and the effective value of every
modelled keyword (`sshd -T` with a fixed connection spec). sysguard must
agree: a warning iff sshd's effective value is risky, and `unknown` iff
sshd rejects the file. The whole module is skipped when `sshd` is absent,
so CI stays green on hosts without it (skip, not fail).

The harness also checks Match-scoped warnings against a fixed connection,
including negated and list patterns and an invalid-user condition. Throwaway
host keys are generated locally; sshd runs only in read-only `-T`/`-t` modes.
"""

import shutil
import subprocess
from pathlib import Path

import pytest

from sysguard.checks import _INSECURE_SSH, check_reader_ssh, check_ssh_config
from sysguard.host import HostReader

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


def _sshd_effective(config: Path, connection: str = CONNECTION) -> dict:
    out = subprocess.run(
        [SSHD, "-T", "-f", str(config), "-C", connection],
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
    config.write_text(base, encoding="utf-8")
    if not _usable(config):
        pytest.skip("sshd fixture not usable here (e.g. no privilege separation dir)")
    config.write_text(base + body, encoding="utf-8")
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


@pytest.mark.parametrize("body,scope,effective", [
    ("Match User alice\n PermitRootLogin yes\n", "Match User alice", "yes"),
    ("PermitRootLogin yes\nMatch all\n PermitRootLogin no\n", None, "no"),
    ("Match User *,!bob\n PermitRootLogin yes\n", "Match User *,!bob", "yes"),
    ("PermitRootLogin no\nMatch User !alice\n PermitRootLogin yes\n", "Match User !alice", "no"),
    ("Match User alice,bob\n PermitRootLogin yes\n", "Match User alice,bob", "yes"),
])
def test_match_scopes_agree_with_reference(tmp_path, body, scope, effective):
    config = _write(tmp_path, body)
    assert _sshd_t(config) == 0
    assert _sshd_effective(config)["permitrootlogin"] == effective
    findings = check_ssh_config(body, sources=[(1, str(config))])
    warnings = [(f.check, f.detail.get("scope"), f.detail.get("source"))
                for f in findings if f.severity == "warning"]
    expected = [] if scope is None else [("ssh.root_login", scope, str(config))]
    assert warnings == expected


def test_match_invalid_user_agrees_with_reference(tmp_path):
    body = "Match invalid-user\n PermitRootLogin yes\n"
    config = _write(tmp_path, body)
    if _sshd_t(config) != 0:
        # Some builds require a `-C` spec to even parse `invalid-user`
        # (runner sshd rejected it with 255 while this host accepts it),
        # so treat rejection-by-the-reference as a skip, not a failure.
        pytest.skip("reference sshd rejects the invalid-user fixture here")
    assert _sshd_effective(config, CONNECTION + ",invalid-user")["permitrootlogin"] == "yes"
    findings = check_ssh_config(body, sources=[(1, str(config))])
    assert [(f.check, f.detail.get("scope"), f.detail.get("source"))
            for f in findings if f.severity == "warning"] == [
        ("ssh.root_login", "Match invalid-user", str(config))]


# --- Include-form matrix (#129) ---------------------------------------------
# Each form names a drop-in setting `PermitRootLogin yes`; the reference
# `sshd -T` must apply it and sysguard (via the real reader, since Include
# expansion is a host concern) must warn with that drop-in as source. The
# concatenated form is rejected by sshd and must not be expanded as valid.

INCLUDE_FORMS = [
    "Include {dropins}/*.conf",
    "Include={dropins}/*.conf",
    'Include "{dropins}/*.conf"',
    "Include '{dropins}/*.conf'",
    "Include = {dropins}/*.conf",
    "include {dropins}/*.conf",
]


def _include_fixture(tmp_path: Path, line: str) -> tuple[Path, Path]:
    dropins = tmp_path / "dropins"
    dropins.mkdir(exist_ok=True)
    dropin = dropins / "01.conf"
    dropin.write_text("PermitRootLogin yes\n", encoding="utf-8")
    base = BASE_TEMPLATE.format(hostkey=_hostkey(tmp_path),
                                  pidfile=tmp_path / "sshd.pid")
    config = tmp_path / "sshd_config"
    config.write_text(base + line.format(dropins=dropins) + "\n", encoding="utf-8")
    return config, dropin


@pytest.mark.parametrize("line", INCLUDE_FORMS)
def test_include_forms_agree_with_reference(tmp_path, line):
    config, dropin = _include_fixture(tmp_path, line)
    if _sshd_t(config) != 0:
        # Per-case probe: a build that rejects one form skips only that leg.
        pytest.skip(f"reference sshd rejects the {line!r} fixture here")
    assert _sshd_effective(config)["permitrootlogin"] == "yes"
    findings, readable = check_reader_ssh(HostReader(ssh_path=config))
    assert readable is True
    warnings = [(f.check, f.detail.get("source"))
                for f in findings if f.severity == "warning"]
    assert warnings == [("ssh.root_login", str(dropin))]


def test_concatenated_include_agrees_with_reference(tmp_path):
    config, _dropin = _include_fixture(tmp_path, "Include{dropins}/*.conf")
    assert _sshd_t(config) != 0  # sshd: no argument after keyword
    findings, readable = check_reader_ssh(HostReader(ssh_path=config))
    assert readable is True
    assert all(f.check != "ssh.root_login" for f in findings)
    assert any(f.severity == "unknown" and f.detail.get("reason") == "no-argument"
               for f in findings)


def test_include_negative_control(tmp_path):
    """Deliberately wrong expectation must NOT hold — the matrix has teeth."""
    config, _dropin = _include_fixture(tmp_path, "Include={dropins}/*.conf")
    assert _sshd_effective(config)["permitrootlogin"] == "yes"
    # If these ever pass, the harness is broken, not the code.
    assert _sshd_effective(config)["permitrootlogin"] != "no"


# --- Value-domain matrix (#133) ----------------------------------------------
# Out-of-domain values make sshd reject the file ("unsupported option");
# sysguard must fail closed as unknown/malformed-value. Valid non-risky
# values (incl. prohibit-password / forced-commands-only) stay silent.

@pytest.mark.parametrize("body", [
    "PermitRootLogin maybe\n",
    "PasswordAuthentication maybe\n",
    "X11Forwarding maybe\n",
    "X11Forwarding auto\n",
    "KbdInteractiveAuthentication maybe\n",
    "PermitEmptyPasswords maybe\n",
])
def test_out_of_domain_values_agree_with_reference(tmp_path, body):
    config = _write(tmp_path, body)
    if _sshd_t(config) == 0:
        # Per-case probe: a build accepting the value skips only this leg.
        pytest.skip(f"reference sshd accepts the {body!r} fixture here")
    findings = check_ssh_config(body)
    assert any(f.severity == "unknown" and f.detail.get("reason") == "malformed-value"
               for f in findings)


@pytest.mark.parametrize("body", [
    "PermitRootLogin prohibit-password\n",
    "PermitRootLogin forced-commands-only\n",
])
def test_extended_root_login_values_stay_silent(tmp_path, body):
    config = _write(tmp_path, body)
    if _sshd_t(config) != 0:
        pytest.skip(f"reference sshd rejects the {body!r} fixture here")
    assert check_ssh_config(body) == []


# --- Spaced-equals / single-quote forms (#136) -------------------------------
# sshd accepts KEY = value, KEY= value, KEY =value and one pair of single
# quotes; sysguard must warn/fire exactly like the plain form.

@pytest.mark.parametrize("body,keyword", [
    ("PermitRootLogin = yes\n", "permitrootlogin"),
    ("PermitRootLogin= yes\n", "permitrootlogin"),
    ("PermitRootLogin =yes\n", "permitrootlogin"),
    ("PermitRootLogin 'yes'\n", "permitrootlogin"),
    ("PasswordAuthentication = yes\n", "passwordauthentication"),
    ("X11Forwarding 'yes'\n", "x11forwarding"),
])
def test_spaced_eq_and_single_quote_forms_agree(tmp_path, body, keyword):
    config = _write(tmp_path, body)
    if _sshd_t(config) != 0:
        pytest.skip(f"reference sshd rejects the {body!r} fixture here")
    assert _sshd_effective(config)[keyword] == "yes"
    findings = check_ssh_config(body)
    assert any(f.severity == "warning" for f in findings), (body, findings)


def test_match_negation_still_agrees_with_reference(tmp_path):
    """Controls: negated criteria and spaced `=` in Match stay rejected."""
    for body in ("Match !User bob\nPermitRootLogin yes\n",
                 "Match User = alice\nPermitRootLogin yes\n"):
        config = _write(tmp_path, body)
        if _sshd_t(config) == 0:
            pytest.skip(f"reference sshd accepts the {body!r} fixture here")
        findings = check_ssh_config(body)
        assert any(f.severity == "unknown"
                   and f.detail.get("reason") == "invalid-match-condition"
                   for f in findings), (body, findings)


# --- LocalPort characterization (#134, merged via #141) ----------------------
# sshd decides by the connection's local port: the same file is risky for
# lport=2222 and safe otherwise. The connection spec must carry lport=.

def test_localport_agrees_with_reference(tmp_path):
    body = "Match LocalPort 2222\nPermitRootLogin yes\n"
    config = _write(tmp_path, body)
    if _sshd_t(config) != 0:
        pytest.skip("reference sshd rejects the LocalPort fixture here")
    assert _sshd_effective(config, f"{CONNECTION},lport=2222")[
        "permitrootlogin"] == "yes"
    # Non-matching port: the block must not apply. The spelling of the
    # default varies by build (prohibit-password vs its without-password
    # alias), so assert the contract — not `yes` — not the spelling.
    assert _sshd_effective(config, f"{CONNECTION},lport=22")[
        "permitrootlogin"] != "yes"
    findings = check_ssh_config(body)
    assert [(f.check, f.detail.get("scope")) for f in findings] == [
        ("ssh.root_login", "Match LocalPort 2222")]


def test_localport_negative_control(tmp_path):
    """Wrong port expectation must NOT hold — the leg has teeth."""
    body = "Match LocalPort 2222\nPermitRootLogin yes\n"
    config = _write(tmp_path, body)
    if _sshd_t(config) != 0:
        pytest.skip("reference sshd rejects the LocalPort fixture here")
    assert _sshd_effective(config, f"{CONNECTION},lport=2222")[
        "permitrootlogin"] != "prohibit-password"


# --- LocalPort value domain (#143) -------------------------------------------
# sshd takes one port integer 0..65535; lists/ranges/out-of-range values are
# "Invalid LocalPort" (exit 255). sysguard must fail closed the same way.

@pytest.mark.parametrize("value", ["22,2222", "2200-2299", "abc", "-1", "65536", "22.5", "!22", "+65536", "++22", "1e2", "+"])
def test_invalid_localport_values_agree_with_reference(tmp_path, value):
    body = f"Match LocalPort {value}\nPermitRootLogin yes\n"
    config = _write(tmp_path, body)
    if _sshd_t(config) == 0:
        # Per-case probe: a build accepting the value skips only this leg.
        pytest.skip(f"reference sshd accepts LocalPort {value!r} here")
    findings = check_ssh_config(body)
    assert any(f.severity == "unknown"
               and f.detail.get("reason") == "invalid-match-condition"
               for f in findings)


# --- Unreachable Match repetitions (#138) ------------------------------------
# Repeated criteria are ANDed by sshd: `Match User bob User alice` never
# matches, so its directives are never applied.

def test_contradictory_repetition_agrees_with_reference(tmp_path):
    body = "Match User bob User alice\nPermitRootLogin yes\n"
    config = _write(tmp_path, body)
    if _sshd_t(config) != 0:
        pytest.skip("reference sshd rejects the fixture here")
    for user in ("bob", "alice"):
        assert _sshd_effective(config, f"user={user},host=example.com,addr=10.0.0.1")[
            "permitrootlogin"] != "yes"
    findings = check_ssh_config(body)
    assert any(f.severity == "unknown"
               and f.detail.get("reason") == "unreachable-match"
               for f in findings)
    assert not any(f.check == "ssh.root_login" for f in findings)


def test_reachable_repetition_agrees_with_reference(tmp_path):
    body = "Match User bob User bob\nPermitRootLogin yes\n"
    config = _write(tmp_path, body)
    if _sshd_t(config) != 0:
        pytest.skip("reference sshd rejects the fixture here")
    assert _sshd_effective(config, "user=bob,host=example.com,addr=10.0.0.1")[
        "permitrootlogin"] == "yes"
