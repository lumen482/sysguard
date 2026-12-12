"""Pure, side-effect-free health and security checks."""

import math
import stat
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from os import stat_result
from pathlib import Path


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


def check_world_writable(paths: Iterable[str | Path],
                         lstat: Callable[[str | Path], stat_result],
                         group_writable: bool = False) -> list[Finding]:
    """Report world-writable directories without the sticky bit (#15).

    One ``lstat`` per configured path: no descent, no symlink following and no
    writes. Readers own the syscall so this function stays pure and testable.
    When ``group_writable`` is enabled, group-writable directories without the
    sticky bit also produce a separate finding (#87).
    """
    findings: list[Finding] = []
    for path in paths:
        detail = {"path": str(path)}
        try:
            info = lstat(path)
        except FileNotFoundError:
            findings.append(Finding("perms", "unknown", f"cannot stat {path}",
                                    {**detail, "reason": "missing"}))
            continue
        except OSError as exc:
            reason = exc.strerror or type(exc).__name__
            findings.append(Finding("perms", "unknown", f"cannot stat {path}: {reason}",
                                    {**detail, "reason": reason}))
            continue
        mode = stat.S_IMODE(info.st_mode)
        detail["mode"] = format(mode, "04o")
        if stat.S_ISLNK(info.st_mode):
            # The operator asked us to audit this path; an un-followable
            # symlink is not an all-clear (#86). lstat never reads the target.
            findings.append(Finding("perms", "unknown",
                                    f"{path}: symlink cannot be audited",
                                    {**detail, "reason": "symlink"}))
            continue
        if not stat.S_ISDIR(info.st_mode):  # non-directories are skipped
            continue
        sticky = bool(mode & stat.S_ISVTX)
        needs_group_finding = group_writable and mode & stat.S_IWGRP and not sticky
        group_id = None
        missing_group_info = False
        if needs_group_finding:
            try:
                group_id = info.st_gid
            except AttributeError:
                # Keep evaluating permissions that are independently known
                # (notably world-writable); only the group verdict is unknown.
                missing_group_info = True
            else:
                # A reader may supply None or another sentinel instead of
                # omitting st_gid; that is missing owner info, not a gid (#97).
                if not isinstance(group_id, int):
                    missing_group_info = True
                    group_id = None
        world_writable = bool(mode & stat.S_IWOTH and not sticky)
        if world_writable:
            findings.append(Finding(
                "perms.world_writable", "warning",
                f"{path}: world-writable directory without sticky bit",
                {**detail, "owner": info.st_uid},
            ))
        if missing_group_info:
            findings.append(Finding(
                "perms", "unknown",
                f"{path}: group ownership information is unavailable",
                {**detail, "reason": "missing-owner-info"},
            ))
        elif not world_writable:
            findings.append(Finding("perms", "ok", f"{path}: directory mode {detail['mode']}",
                                    detail))
        if needs_group_finding and not missing_group_info:
            findings.append(Finding(
                "perms.group_writable", "warning",
                f"{path}: group-writable directory without sticky bit",
                {**detail, "owner": info.st_uid, "group": group_id},
            ))
    return findings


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

# Keywords this tool models. A line that names one of them and gives no
# argument is a config sshd refuses, so it is reported instead of skipped.
_KNOWN_SSH_KEYWORDS = set(_INSECURE_SSH) | _KBD_ALIASES | {"include", "match"}


# Older readers used NUL-prefixed marker lines to carry provenance inside the
# config text. The parser no longer trusts the text for that (#34): any NUL
# cuts its line, as sshd cuts a config line, so a marker attributes nothing.
# These two helpers stay importable for out-of-tree readers.
_MARKER = "\x00sysguard:"
_SOURCE_MARKER = _MARKER + "source "
_INCLUDE_ERROR_MARKER = _MARKER + "include-error "


def source_marker(path: object) -> str:
    """Deprecated: name `path` in a reader marker line.

    Text is untrusted (#34), so pass provenance out of band with
    `check_ssh_config(..., sources=...)` instead.
    """
    return f"{_SOURCE_MARKER}{path}"


def include_error_marker(reason: str, path: object) -> str:
    """Deprecated: report an unexpanded Include of `path` as a reader line.

    Pass it out of band with `check_ssh_config(..., include_errors=...)`
    instead, which keeps the reason and the including file typed.
    """
    return f"{_INCLUDE_ERROR_MARKER}{reason} {path}"


def config_inputs(segments) -> tuple[str, list[tuple[int, str]],
                                    list[tuple[str, str, str | None]]]:
    """Turn reader segments into `(text, sources, include_errors)`.

    A segment is `{"path": ..., "text": ...}` for config lines, or
    `{"reason": ..., "path": ..., "source": ...}` for an Include the reader
    could not expand. `sources` holds `(start_line, path)` pairs whose offset
    counts the lines of the text this function returns.
    """
    lines: list[str] = []
    sources: list[tuple[int, str]] = []
    errors: list[tuple[str, str, str | None]] = []
    for segment in segments:
        path = str(segment.get("path") or "")
        if "reason" in segment:
            including = segment.get("source")
            errors.append((str(segment["reason"]), path,
                           None if including is None else str(including)))
            continue
        text = segment.get("text") or ""
        if text:
            sources.append((len(lines), path))
            lines.extend(text.splitlines())
    return "\n".join(lines), sources, errors


def check_ssh_config(text: str, *, sources=None, include_errors=None) -> list[Finding]:
    """Flag effective risky sshd_config values using sshd's first-assignment-wins rule.

    `text` is always untrusted config: each line is cut at its first NUL, as
    sshd does, so the text can never carry provenance (#34). Provenance comes
    only from `sources`, a sequence of `(start_line, path)` pairs where the
    offset is 0-based into `text`, and Includes the reader could not expand
    come only from `include_errors`, a sequence of `(reason, path,
    including_path)` triples.
    """
    lines = [line.split("\x00", 1)[0] for line in text.splitlines()]
    spans = sorted((int(start), str(path)) for start, path in (sources or ()))
    scope = "global"
    source: str | None = None
    # `Match all` applies to every connection, so a value set there replaces
    # the global effective value for that keyword (#62).
    in_match_all = False
    match_all_overrides: set[str] = set()
    span_index = 0
    effective: dict[tuple[str, str], tuple[str, tuple[str, str, str], str | None]] = {}
    no_argument: list[Finding] = []
    invalid_match: list[Finding] = []
    for index, line in enumerate(lines):
        while span_index < len(spans) and spans[span_index][0] <= index:
            source = spans[span_index][1]
            span_index += 1
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 1)
        if len(parts) != 2:
            # sshd refuses a keyword with no argument, whatever the keyword:
            # skipping the line would report a broken config as an all-clear.
            # Fail closed and keep linting the rest of the file (#37, #63).
            no_argument.append(_no_argument(parts[0], scope, source))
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
            if _is_invalid_match_all(value):
                invalid_match.append(_invalid_match_condition(value, source))
                continue
            in_match_all = value.strip().lower() == "all"
            scope = f"Match {value}"
            continue
        rule = _INSECURE_SSH.get(key)
        if in_match_all:
            match_all_overrides.add(key)
        if rule:
            # sshd uses the first obtained value for each keyword in a scope.
            effective.setdefault((key, scope), (value.lower(), rule, source))
    findings = []
    for (_key, scope), (value, rule, finding_source) in effective.items():
        if scope == "global" and _key in match_all_overrides:
            continue
        if value != rule[1]:
            continue
        detail = {"scope": scope}
        if finding_source:
            detail["source"] = finding_source
        findings.append(Finding(rule[0], "warning", rule[2], detail))
    errors = [_include_error(str(reason), str(path),
                             None if including is None else str(including))
              for reason, path, including in (include_errors or ())]
    return findings + errors + no_argument + invalid_match


def check_reader_ssh(reader) -> tuple[list[Finding], bool]:
    """Audit a reader's sshd config; returns `(findings, readable)`.

    Readers that expose `ssh_config_segments()` supply provenance and Include
    failures out of band. Older readers fall back to text only, which yields
    findings without `detail.source` but never crashes.
    """
    segments = getattr(reader, "ssh_config_segments", None)
    if callable(segments):
        parts, readable = segments()
        text, sources, errors = config_inputs(parts)
        return check_ssh_config(text, sources=sources, include_errors=errors), readable
    if hasattr(reader, "ssh_config_read"):
        text, readable = reader.ssh_config_read()
        return check_ssh_config(text), readable
    if hasattr(reader, "ssh_config_sourced"):
        return check_ssh_config(reader.ssh_config_sourced()), True
    return check_ssh_config(reader.ssh_config()), True


def _is_invalid_match_all(value: str) -> bool:
    tokens = value.split()
    return len(tokens) > 1 and any(token.lower() == "all" for token in tokens)


def _invalid_match_condition(value: str, source: str | None) -> Finding:
    # sshd refuses `all` with any other Match attribute, so the block under
    # it was never audited as written: report it unknown, like a bare keyword.
    detail = {
        "scope": f"Match {value}",
        "reason": "invalid-match-condition",
    }
    message = (
        f'sshd Match condition "{value}" is invalid: '
        '"all" cannot be combined with other Match attributes'
    )
    if source:
        detail["path"] = source
        detail["source"] = source
        message += f" in {source}"
    return Finding("ssh", "unknown", message, detail)


def _no_argument(keyword: str, scope: str, source: str | None) -> Finding:
    # A line sshd rejects was never audited, so it is unknown, not a pass.
    detail = {
        "scope": scope,
        "reason": "no-argument",
        "keyword": keyword.split("#", 1)[0].partition("=")[0].lower(),
    }
    message = f'sshd directive "{keyword}" has no argument'
    if source:
        detail["path"] = source
        detail["source"] = source
        message += f" in {source}"
    return Finding("ssh", "unknown", message, detail)


def _include_error(reason: str, path: str, source: str | None) -> Finding:
    # An Include cycle or depth cap means part of the config was not audited;
    # fail closed with unknown instead of an all-clear.
    detail = {"path": path, "reason": reason}
    if source:
        detail["source"] = source
    return Finding("ssh", "unknown",
                   f"sshd Include {path} could not be fully expanded ({reason})",
                   detail)


def evaluate_disk(used_percent: float | None, warn_at: float = 85.0, critical_at: float = 95.0,
                  *, path: str | None = None, total_bytes: int | None = None,
                  used_bytes: int | None = None, available_bytes: int | None = None) -> Finding:
    if total_bytes is not None and total_bytes <= 0:
        # A filesystem that reports no usable size cannot have a percentage. Reporting
        # 0.0 would publish an unusable mount as healthy (issue #39).
        detail: dict = {}
        if path is not None:
            detail["path"] = path
        detail["total_bytes"] = total_bytes
        if used_bytes is not None:
            detail["used_bytes"] = used_bytes
        if available_bytes is not None:
            detail["available_bytes"] = available_bytes
        return Finding("disk", "unknown", f"disk total is unusable: {total_bytes} bytes", detail)
    if used_percent is None:
        detail = {}
        if path is not None:
            detail["path"] = path
        return Finding("disk", "unknown", "disk usage could not be computed", detail)
    if (not isinstance(used_percent, (int, float)) or not math.isfinite(used_percent)
            or used_percent < 0):
        return Finding("disk", "unknown",
                       f"invalid disk usage percentage: {used_percent}")
    if used_percent >= critical_at:
        severity = "critical"
    elif used_percent >= warn_at:
        severity = "warning"
    else:
        severity = "ok"
    detail = {"used_percent": round(used_percent, 2)}
    if path is not None:
        detail["path"] = path
    if total_bytes is not None:
        detail["total_bytes"] = total_bytes
    if used_bytes is not None:
        detail["used_bytes"] = used_bytes
    if available_bytes is not None:
        detail["available_bytes"] = available_bytes
    return Finding("disk", severity, f"disk usage: {used_percent:.1f}%", detail)
