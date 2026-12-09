"""Pure, side-effect-free health and security checks."""

import errno
import math
import stat
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Finding:
    check: str
    severity: str
    message: str
    detail: dict = field(default_factory=dict)


def evaluate_memory(meminfo: dict[str, int], warn_below: float = 20.0,
                    critical_below: float = 10.0) -> Finding:
    total = meminfo.get("MemTotal")
    available = meminfo.get("MemAvailable")
    if not total or total < 0 or available is None or available > total:
        return Finding("memory", "unknown", "MemTotal/MemAvailable missing or invalid")
    percent = 100.0 * available / total
    if percent < critical_below:
        severity = "critical"
    elif percent < warn_below:
        severity = "warning"
    else:
        severity = "ok"
    return Finding("memory", severity, f"available memory: {percent:.1f}%",
                   {"available_percent": round(percent, 2)})


def evaluate_load(loadavg: dict, cpu_count: int, warn_factor: float = 2.0,
                  critical_factor: float = 4.0, cpu_source: str = "host") -> Finding:
    one = loadavg.get("one")
    if one is None or not cpu_count or cpu_count <= 0:
        return Finding("load", "unknown", "load average or CPU count unavailable")
    for key in ("one", "five", "fifteen"):
        value = loadavg.get(key)
        if value is not None and (not isinstance(value, (int, float))
                                  or not math.isfinite(value) or value < 0):
            return Finding("load", "unknown", f"invalid load average: {key}={value}")
    ratio = one / cpu_count
    if ratio >= critical_factor:
        severity = "critical"
    elif ratio >= warn_factor:
        severity = "warning"
    else:
        severity = "ok"
    detail = {"load1_per_cpu": round(ratio, 2), "cpu_source": cpu_source}
    for window, key in ((5, "five"), (15, "fifteen")):
        average = loadavg.get(key)
        if average is not None:
            detail[f"load{window}_per_cpu"] = round(average / cpu_count, 2)
    return Finding("load", severity, f"1m load per CPU: {ratio:.2f}", detail)


_KBD_KEY = "kbdinteractiveauthentication"
_KBD_ALIASES = {_KBD_KEY, "challengeresponseauthentication"}

_INSECURE_SSH = {
    "permitrootlogin": ("ssh.root_login", "yes", "PermitRootLogin allows direct root login"),
    "passwordauthentication": ("ssh.password_auth", "yes", "PasswordAuthentication allows brute-force logins"),
    "x11forwarding": ("ssh.x11_forwarding", "yes", "X11Forwarding is enabled"),
    _KBD_KEY: ("ssh.kbd_interactive_auth", "yes",
               "KbdInteractiveAuthentication can allow PAM/password logins"),
    "permitemptypasswords": ("ssh.empty_passwords", "yes",
                             "PermitEmptyPasswords allows empty-password logins"),
}


# Reader markers start with NUL, which config text cannot carry: HostReader
# cuts every config line at its first NUL, exactly as sshd does.
_MARKER = "\x00sysguard:"
_SOURCE_MARKER = _MARKER + "source "
_INCLUDE_ERROR_MARKER = _MARKER + "include-error "


def source_marker(path: object) -> str:
    """Return the reader line saying the following config lines come from `path`."""
    return f"{_SOURCE_MARKER}{path}"


def include_error_marker(reason: str, path: object) -> str:
    """Return the reader line saying an Include of `path` was not expanded."""
    return f"{_INCLUDE_ERROR_MARKER}{reason} {path}"


def check_ssh_config(text: str) -> list[Finding]:
    """Flag effective risky sshd_config values using sshd's first-assignment-wins rule.

    Provenance comes only from reader markers (see `source_marker`). Comments
    such as `# source: PATH` are ordinary comments, so config text cannot
    forge where a finding came from.
    """
    scope = "global"
    source: str | None = None
    effective: dict[tuple[str, str], tuple[str, tuple[str, str, str], str | None]] = {}
    include_errors: list[Finding] = []
    for line in text.splitlines():
        if line.startswith(_SOURCE_MARKER):
            source = line[len(_SOURCE_MARKER):]
            continue
        if line.startswith(_INCLUDE_ERROR_MARKER):
            include_errors.append(_include_error(line[len(_INCLUDE_ERROR_MARKER):], source))
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 1)
        if len(parts) != 2:
            continue
        key, value = parts[0], parts[1].split("#", 1)[0].strip()
        if "=" in key:
            key, _, value = key.partition("=")
            value = value.split("#", 1)[0].strip()
        key = key.lower()
        if key in _KBD_ALIASES:
            # sshd treats the deprecated name as the same keyword: the first
            # assignment of either spelling wins within a scope.
            key = _KBD_KEY
        if key == "match":
            scope = f"Match {value}"
            continue
        rule = _INSECURE_SSH.get(key)
        if rule:
            # sshd uses the first obtained value for each keyword in a scope.
            effective.setdefault((key, scope), (value.lower(), rule, source))
    findings = []
    for (_key, scope), (value, rule, finding_source) in effective.items():
        if value != rule[1]:
            continue
        detail = {"scope": scope}
        if finding_source:
            detail["source"] = finding_source
        findings.append(Finding(rule[0], "warning", rule[2], detail))
    return findings + include_errors


def _include_error(body: str, source: str | None) -> Finding:
    # An Include cycle or depth cap means part of the config was not audited;
    # fail closed with unknown instead of an all-clear.
    reason, _, path = body.strip().partition(" ")
    detail = {"path": path.strip(), "reason": reason}
    if source:
        detail["source"] = source
    return Finding("ssh", "unknown",
                   f"sshd Include {detail['path']} could not be fully expanded ({reason})",
                   detail)


def evaluate_disk(used_percent: float, warn_at: float = 85.0, critical_at: float = 95.0,
                  *, path: str | None = None, total_bytes: int | None = None,
                  used_bytes: int | None = None, available_bytes: int | None = None) -> Finding:
    if used_percent >= critical_at:
        severity = "critical"
    elif used_percent >= warn_at:
        severity = "warning"
    else:
        severity = "ok"
    detail: dict = {"used_percent": round(used_percent, 2)}
    if path is not None:
        detail["path"] = path
    if total_bytes is not None:
        detail["total_bytes"] = total_bytes
    if used_bytes is not None:
        detail["used_bytes"] = used_bytes
    if available_bytes is not None:
        detail["available_bytes"] = available_bytes
    return Finding("disk", severity, f"disk usage: {used_percent:.1f}%", detail)


def _stat_failure_reason(exc: OSError) -> str:
    if exc.errno in (errno.ENOENT, errno.ENOTDIR):
        return "missing"
    if exc.errno in (errno.EACCES, errno.EPERM):
        return "unreadable"
    return "error"


def evaluate_world_writable(entries) -> list[Finding]:
    """Flag world-writable directories that lack the sticky bit.

    ``entries`` is a sequence of ``(path, lstat_result_or_OSError)`` pairs from
    the reader. This is a targeted check of the listed paths only: nothing is
    walked, symlinks are reported as skipped rather than followed, and
    non-directories are ignored.
    """
    findings: list[Finding] = []
    checked: list[str] = []
    skipped: list[str] = []
    for path, result in entries:
        if isinstance(result, OSError):
            findings.append(Finding(
                "perms.world_writable", "unknown", f"{path} could not be checked",
                {"path": path, "reason": _stat_failure_reason(result)},
            ))
            continue
        if stat.S_ISLNK(result.st_mode) or not stat.S_ISDIR(result.st_mode):
            skipped.append(path)
            continue
        checked.append(path)
        mode = stat.S_IMODE(result.st_mode)
        if mode & stat.S_IWOTH and not mode & stat.S_ISVTX:
            findings.append(Finding(
                "perms.world_writable", "warning", f"{path} is world-writable without the sticky bit",
                {"path": path, "mode": format(mode, "04o"), "owner": result.st_uid},
            ))
    if (checked or skipped) and not any(f.severity == "warning" for f in findings):
        detail: dict = {"paths": checked}
        if skipped:
            detail["skipped"] = skipped
        findings.append(Finding("perms", "ok", "no world-writable directories without the sticky bit", detail))
    return findings
