"""Pure, side-effect-free health and security checks."""

import ipaddress
import math
import os
import re
import stat
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from os import stat_result
from pathlib import Path
from typing import TypeGuard


@dataclass(frozen=True)
class Finding:
    check: str
    severity: str
    message: str
    detail: dict = field(default_factory=dict)


def _safe_ratio(part: int | float, whole: int | float) -> float | None:
    """`part / whole` as a float, or None when the result cannot be represented.

    An int/int division produces a float in range even when the operands are
    far beyond float range (`10**1000 / 10**1000` is 1.0), so the operands are
    never converted individually (#173). None means the ratio overflowed.
    """
    try:
        return part / whole
    except (OverflowError, ZeroDivisionError):
        return None


def _is_number(value: object) -> TypeGuard[int | float]:
    """A finite, non-bool number: the only thing a measurement may be.

    A float must be finite. An int is accepted here and range-checked where it
    is used, because a huge int can still have a representable ratio.
    """
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    return isinstance(value, float) and math.isfinite(value)


def evaluate_memory(meminfo: dict[str, int], warn_below: float = 20.0,
                    critical_below: float = 10.0) -> Finding:
    total = meminfo.get("MemTotal")
    available = meminfo.get("MemAvailable")
    # One guard for every unusable value: missing, bool, wrong type, negative,
    # non-finite (#155) or available > total. nan would compare false against
    # every threshold and fall through to `ok`, and a str would raise a
    # TypeError out of the check (#157), so both fail closed here.
    if (not _is_number(total) or not _is_number(available)
            or total <= 0 or available < 0 or available > total):
        return Finding("memory", "unknown", "MemTotal/MemAvailable missing or invalid")
    ratio = _safe_ratio(available, total)
    if ratio is None:
        return Finding("memory", "unknown", "MemTotal/MemAvailable ratio is not representable")
    # Divide first: an int/int division is in range even when the operands are
    # beyond float range, while `100.0 * available` overflows (#173).
    percent = ratio * 100.0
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
    if (one is None or isinstance(cpu_count, bool) or not isinstance(cpu_count, int)
            or cpu_count <= 0):
        # bool is an int subclass but never a CPU count (#146).
        return Finding("load", "unknown", "load average or CPU count unavailable")
    for key in ("one", "five", "fifteen"):
        value = loadavg.get(key)
        if value is not None and (not _is_number(value) or value < 0):
            return Finding("load", "unknown", f"invalid load average: {key}={value}")
    ratio = _safe_ratio(one, cpu_count)
    if ratio is None:
        return Finding("load", "unknown", "load average is not representable per CPU")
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


def _valid_id(info: object, attr: str) -> int | None:
    value = getattr(info, attr, None)
    # bool is an int subclass but never a valid uid/gid (#97, #101).
    if not isinstance(value, int) or isinstance(value, bool):
        return None
    return value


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
        raw_mode = info.st_mode
        if (not isinstance(raw_mode, int) or isinstance(raw_mode, bool)
                or raw_mode < 0 or raw_mode > 0o170777):
            # An injected reader can hand back anything; the stat helpers do
            # bit operations that raise OverflowError on an absurd mode, so
            # fail closed with a reason instead (#175).
            findings.append(Finding("perms", "unknown", f"{path}: invalid st_mode {raw_mode!r}",
                                    {**detail, "reason": "invalid-mode"}))
            continue
        mode = stat.S_IMODE(raw_mode)
        detail["mode"] = format(mode, "04o")
        if stat.S_ISLNK(raw_mode):
            # The operator asked us to audit this path; an un-followable
            # symlink is not an all-clear (#86). lstat never reads the target.
            findings.append(Finding("perms", "unknown",
                                    f"{path}: symlink cannot be audited",
                                    {**detail, "reason": "symlink"}))
            continue
        if not stat.S_ISDIR(raw_mode):  # non-directories are skipped
            continue
        sticky = bool(mode & stat.S_ISVTX)
        world_writable = bool(mode & stat.S_IWOTH and not sticky)
        needs_group_finding = bool(group_writable and mode & stat.S_IWGRP and not sticky)
        owner_id = _valid_id(info, "st_uid") if (world_writable or needs_group_finding) else None
        missing_owner_info = (world_writable or needs_group_finding) and owner_id is None
        group_id = _valid_id(info, "st_gid") if needs_group_finding else None
        missing_group_info = needs_group_finding and group_id is None

        if world_writable and not missing_owner_info:
            findings.append(Finding(
                "perms.world_writable", "warning",
                f"{path}: world-writable directory without sticky bit",
                {**detail, "owner": owner_id},
            ))
        if missing_owner_info:
            findings.append(Finding(
                "perms", "unknown",
                f"{path}: owner information is unavailable",
                {**detail, "reason": "missing-owner-info"},
            ))
        elif missing_group_info:
            findings.append(Finding(
                "perms", "unknown",
                f"{path}: group ownership information is unavailable",
                {**detail, "reason": "missing-owner-info"},
            ))
        elif not world_writable:
            findings.append(Finding("perms", "ok", f"{path}: directory mode {detail['mode']}",
                                    detail))
        if needs_group_finding and not missing_group_info and not missing_owner_info:
            findings.append(Finding(
                "perms.group_writable", "warning",
                f"{path}: group-writable directory without sticky bit",
                {**detail, "owner": owner_id, "group": group_id},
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
    # StrictModes yes is the default; `no` stops sshd from checking the
    # ownership/permissions of ~/.ssh, authorized_keys and the home dir,
    # so another account that can write there can add a key (#180).
    "strictmodes": ("ssh.strict_modes", "no",
                    "StrictModes no disables ownership checks on key files"),
    # Unlike the others, sshd accepts any value here (measured: banana, 1,
    # true, YES) and keeps it literally, so it is not in _VALUE_DOMAINS.
    # Only `yes` is risky: it exports ~/.ssh/environment and the
    # authorized_keys environment= entries into the session (#181).
    "permituserenvironment": ("ssh.user_environment", "yes",
                              "PermitUserEnvironment yes lets a user set the session environment"),
    # Default is `no`. `yes` binds forwarded ports on every interface and
    # `clientspecified` lets the client choose, so an internal service can be
    # exposed through this host (#184).
    "gatewayports": ("ssh.gateway_ports", frozenset({"yes", "clientspecified"}),
                     "GatewayPorts exposes forwarded ports beyond loopback"),
    # Default is `no`. Hostbased (.rhosts/.shosts + host key) auth trusts the
    # client host in addition to the user's key, weakening authentication (#211).
    "hostbasedauthentication": ("ssh.hostbased_authentication", "yes",
                                "HostbasedAuthentication enables host-based trust"),
    # Default is `no`. A tun device forwarded over SSH turns the endpoint into a
    # layer-2/3 tunnel and expands routing exposure (#211).
    "permittunnel": ("ssh.permit_tunnel", frozenset({"yes", "point-to-point", "ethernet"}),
                     "PermitTunnel enables tun device forwarding over SSH"),
    # Default is `yes` (ignore per-user .rhosts/.shosts). `no` makes those
    # files meaningful again, weakening host-based trust boundaries (#213).
    "ignorerhosts": ("ssh.ignore_rhosts", "no",
                     "IgnoreRhosts no disables ignoring .rhosts/.shosts files"),
    # Default is `yes`. `no` binds X11 forwarding listeners beyond loopback,
    # exposing the forwarded display to the network (#214).
    "x11uselocalhost": ("ssh.x11_use_localhost", "no",
                         "X11UseLocalhost no exposes forwarded X11 beyond loopback"),
    # Zero disables sshd's authentication grace timeout entirely (#215).
    "logingracetime": ("ssh.login_grace_time", "0",
                       "LoginGraceTime 0 disables the unauthenticated session timeout"),
}

# Accepted values per modelled keyword, from the reference `sshd -t` on
# OpenSSH 10.2 (#133). A value outside the domain makes sshd reject the
# whole file ("unsupported option", exit 255), so it fails closed as
# malformed-value instead of reading as a clean pass. Keywords not
# modelled here keep their accepted-but-unmodelled silence.
_VALUE_DOMAINS = {
    "permitrootlogin": {"yes", "no", "prohibit-password", "forced-commands-only"},
    "passwordauthentication": {"yes", "no"},
    "x11forwarding": {"yes", "no"},
    _KBD_KEY: {"yes", "no"},
    "permitemptypasswords": {"yes", "no"},
    "strictmodes": {"yes", "no"},
    "gatewayports": {"yes", "no", "clientspecified"},
    "hostbasedauthentication": {"yes", "no"},
    "permittunnel": {"yes", "no", "point-to-point", "ethernet"},
    "ignorerhosts": {"yes", "no"},
    "x11uselocalhost": {"yes", "no"},
}

# Keywords this tool models. A line that names one of them and gives no
# argument is a config sshd refuses, so it is reported instead of skipped.
_KNOWN_SSH_KEYWORDS = set(_INSECURE_SSH) | _KBD_ALIASES | {"include", "match"}

# Keywords sshd accepts but sysguard does not model (the `sshd -T` key set on
# OpenSSH 10.2, plus man-page-only directives sshd still parses: AllowUsers/
# DenyUsers/AllowGroups/DenyGroups, HostCertificate, LogVerbose, SetEnv).
# An unmodelled-but-real keyword is never an `unknown` finding (#124); only
# names outside this set fail closed.
_ACCEPTED_SSH_KEYWORDS = _KNOWN_SSH_KEYWORDS | {
    "acceptenv", "addressfamily", "allowagentforwarding", "allowgroups",
    "allowstreamlocalforwarding", "allowtcpforwarding", "allowusers",
    "authenticationmethods", "authorizedkeyscommand",
    "authorizedkeyscommanduser", "authorizedkeysfile",
    "authorizedprincipalscommand", "authorizedprincipalscommanduser",
    "authorizedprincipalsfile", "banner", "casignaturealgorithms",
    "channeltimeout", "chrootdirectory", "ciphers", "clientalivecountmax",
    "clientaliveinterval", "compression", "debianbanner", "denygroups",
    "denyusers", "disableforwarding", "exposeauthinfo", "fingerprinthash",
    "forcecommand", "gatewayports", "gssapiauthentication",
    "gssapicleanupcredentials", "gssapikexalgorithms", "gssapikeyexchange",
    "gssapistorecredentialsonrekey", "gssapistrictacceptorcheck",
    "hostbasedacceptedalgorithms", "hostbasedauthentication",
    "hostbasedusesnamefrompacketonly", "hostcertificate", "hostkey",
    "hostkeyagent", "hostkeyalgorithms", "ignorerhosts",
    "ignoreuserknownhosts", "ipqos", "kerberosauthentication",
    "kerberosorlocalpasswd", "kerberosticketcleanup", "kexalgorithms",
    "listenaddress", "login-gracetime", "logingracetime", "loglevel",
    "logverbose", "macs", "maxauthtries", "maxsessions", "maxstartups",
    "modulifile", "pamservicename", "permitlisten", "permitopen",
    "permittty", "permittunnel", "permituserenvironment", "permituserrc",
    "persourcemaxstartups", "persourcenetblocksize", "persourcepenalties",
    "persourcepenaltyexemptlist", "pidfile", "port", "printlastlog",
    "printmotd", "protocol", "pubkeyacceptedalgorithms", "pubkeyauthentication",
    "pubkeyauthoptions", "refuseconnection", "rekeylimit", "requiredrsasize",
    "revokedkeys", "securitykeyprovider", "setenv", "sshdauthpath",
    "sshdsessionpath", "streamlocalbindmask", "streamlocalbindunlink",
    "strictmodes", "subsystem", "syslogfacility", "tcpkeepalive",
    "trustedusercakeys", "unusedconnectiontimeout", "usepam", "usedns",
    "versionaddendum", "x11displayoffset", "x11uselocalhost", "xauthlocation",
}

# Match criteria sshd's `match_cfg_line` accepts (argument-taking ones plus
# the argument-less `invalid-user` and the standalone `all`). Anything else
# is rejected with "Unsupported Match attribute" (#125).
_MATCH_CRITERIA = {
    "user", "group", "host", "address", "localaddress", "localport", "rdomain",
    "invalid-user", "all",
}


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


# Keywords whose accepted values sshd does not validate (measured: `banana`,
# `1`, `true` and `YES` are all kept literally for PermitUserEnvironment). They
# are not in `_VALUE_DOMAINS`, because the file is not rejected; only the
# spellings that actually mean something are understood, and anything else is
# reported as a likely typo rather than read as "off" (#181).
_OPEN_DOMAINS = {
    "permituserenvironment": {"yes", "no"},
}


def _sshd_time_seconds(value: str) -> int | None:
    """Parse the integer-plus-unit time form accepted by sshd."""
    match = re.fullmatch(r"(\d+)([smhdw]?)", value.lower())
    if match is None:
        return None
    try:
        amount = int(match.group(1))
    except ValueError:
        return None
    multiplier = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
    return amount * multiplier[match.group(2)]


def _strip_comment(text: str) -> str:
    """Cut a comment the way sshd does: only a `#` at the start of the text
    or after whitespace begins one, so `yes#c` stays part of the value (#151)."""
    match = re.search(r"(?:^|\s)#", text)
    return text[:match.start()] if match else text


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
    malformed: list[Finding] = []
    for index, line in enumerate(lines):
        while span_index < len(spans) and spans[span_index][0] <= index:
            source = spans[span_index][1]
            span_index += 1
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 1)
        if len(parts) == 1 and "=" in parts[0]:
            # sshd accepts KEY=value with no whitespace (#105); split it here
            # so the attached form is not mistaken for a bare keyword.
            head, _, tail = parts[0].partition("=")
            if _strip_comment(tail).strip():
                parts = [head, tail]
        if len(parts) != 2:
            # sshd refuses a keyword with no argument, whatever the keyword:
            # skipping the line would report a broken config as an all-clear.
            # Fail closed and keep linting the rest of the file (#37, #63).
            # A bare `Match` is the same class of error (#109): report it as
            # an invalid condition and do not leave the old scope in place.
            if parts[0].partition("=")[0].lower() == "match":
                invalid_match.append(_invalid_match_condition("", source))
                scope = "Match (invalid)"
                in_match_all = False
            else:
                no_argument.append(_no_argument(parts[0].partition("=")[0], scope, source))
            continue
        key, value = parts[0], _strip_comment(parts[1]).strip()
        if "=" in key:
            head, _, tail = key.partition("=")
            # `Match=User alice`: the criterion value continues in `parts[1]`
            # and must be kept whole (#118); `PermitRootLogin=` takes the
            # value from after the `=` only.
            if head.lower() == "match" and tail:
                value = " ".join(x for x in (tail, value) if x).strip()
            elif head.lower() == "match":
                value = value
            elif tail:
                value = _strip_comment(tail).strip()
            # else: `KEY= value` — the value lives in parts[1] (#136).
            key = head
        key = key.lower()
        if key in _KBD_ALIASES:
            # sshd treats the deprecated name as the same keyword: the first
            # assignment of either spelling wins within a scope.
            key = _KBD_KEY
        if key == "match":
            if _is_invalid_match(value):
                # sshd rejects a bare/comment-only Match and `all` combined
                # with other criteria (#66, #109): nothing under it was
                # audited as written, so fail closed and attribute the
                # following lines to no scope rather than to global.
                invalid_match.append(_invalid_match_condition(value, source))
                scope = "Match (invalid)"
                in_match_all = False
                continue
            if _is_unreachable_match(value):
                # sshd ANDs repeated criteria: the block can never match,
                # so its directives were never applied (#138).
                invalid_match.append(Finding(
                    "ssh", "unknown",
                    f'sshd Match condition "{value}" can never match',
                    {"scope": f"Match {value}", "reason": "unreachable-match"}
                    | ({"source": source, "path": source} if source else {})))
                scope = "Match (unreachable)"
                in_match_all = False
                continue
            in_match_all = value.strip().lower() == "all"
            scope = f"Match {value}"
            continue
        rule = _INSECURE_SSH.get(key)
        if rule is None and key.startswith("match") and key != "match":
            # sshd rejects `MatchUser` & friends as bad configuration options
            # (exit 255): the line — and the block under it — was never
            # applied as written. Fail closed, and do not leave the previous
            # scope in place, exactly like an invalid Match (#118).
            malformed.append(_malformed_value(
                key, "unknown-keyword", scope, source))
            scope = "Match (invalid)"
            in_match_all = False
            continue
        if rule is None and key not in _ACCEPTED_SSH_KEYWORDS:
            # sshd refuses the whole file for an unknown keyword
            # ("Bad configuration option", exit 255): nothing in it was
            # applied as written, so fail closed wherever it appears (#124).
            # Known-but-unmodelled keywords stay silent (no false findings).
            malformed.append(_malformed_value(
                key, "unknown-keyword", scope, source))
            continue
        if rule:
            # sshd strips one pair of surrounding single or double quotes
            # (#106, #136) and rejects extra tokens after the value (#107);
            # both must be modelled or a rejected line would read as a
            # clean pass. A spaced `=` before the value is also accepted
            # and normalised in `value` above (#136); a leading `=` token
            # here means the separator was spaced on both sides.
            if value.startswith("="):
                value = value[1:].lstrip()
            tokens = value.split()
            if len(tokens) != 1:
                malformed.append(_malformed_value(
                    key, "extra-argument" if tokens else "malformed-value",
                    scope, source))
                continue
            token = tokens[0]
            if token.count('"') == 1 or token == '""':
                malformed.append(_malformed_value(
                    key, "malformed-value", scope, source))
                continue
            if len(token) >= 2 and token[0] in "\"'" and token[-1] == token[0]:
                token = token[1:-1]
                if not token:
                    malformed.append(_malformed_value(
                        key, "malformed-value", scope, source))
                    continue
            if "'" in token:
                # A stray single quote (unbalanced, or inside the value)
                # has no pair to strip: fail closed like a lone `"`.
                malformed.append(_malformed_value(
                    key, "malformed-value", scope, source))
                continue
            value = token
            if key == "logingracetime":
                seconds = _sshd_time_seconds(value)
                if seconds is None:
                    malformed.append(_malformed_value(
                        key, "malformed-value", scope, source))
                    continue
                value = "0" if seconds == 0 else "nonzero"
            domain = _VALUE_DOMAINS.get(key)
            if domain is not None and value.lower() not in domain:
                # sshd rejects the file for an out-of-domain value
                # ("unsupported option", exit 255): fail closed and do
                # not record an effective value for this scope (#133).
                malformed.append(_malformed_value(
                    key, "malformed-value", scope, source))
                continue
            if key in _OPEN_DOMAINS and value.lower() not in _OPEN_DOMAINS[key]:
                # sshd accepts any value here and keeps it literally, so this
                # is not a rejected file -- but a value that is neither `yes`
                # nor `no` enables nothing and is almost always a typo (#181).
                malformed.append(_malformed_value(
                    key, "malformed-value", scope, source))
                continue
            if key == "logingracetime":
                seconds = _parse_ssh_time_seconds(value)
                if seconds is None:
                    malformed.append(_malformed_value(
                        key, "malformed-value", scope, source))
                    continue
                value = "0" if seconds == 0 else "nonzero"
        if in_match_all:
            match_all_overrides.add(key)
        if rule and scope not in ("Match (unreachable)", "Match (invalid)"):
            # sshd uses the first obtained value for each keyword in a scope.
            # Directives under an unreachable Match were never applied
            # (reported as unknown already, #138), and under an invalid Match
            # sshd refuses the whole file, so reporting them as effective
            # findings would invent a scope that does not exist (#189).
            effective.setdefault((key, scope), (value.lower(), rule, source))
    findings = []
    for (_key, scope), (value, rule, finding_source) in effective.items():
        if scope == "global" and _key in match_all_overrides:
            continue
        risky = rule[1]
        if value not in ({risky} if isinstance(risky, str) else risky):
            continue
        detail = {"scope": scope}
        if finding_source:
            detail["source"] = finding_source
        findings.append(Finding(rule[0], "warning", rule[2], detail))
    errors = [_include_error(str(reason), str(path),
                             None if including is None else str(including))
              for reason, path, including in (include_errors or ())]
    return findings + errors + no_argument + invalid_match + malformed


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


def _invalid_match_reason(value: str) -> str | None:
    """Why sshd refuses this Match line, or None when it is well-formed.

    Walks criterion/argument pairs the way sshd's match_cfg_line does.
    `all` is only valid as the sole criterion (#66); as an argument
    (`Match User all`, `Match User alice Host all`) it is a plain pattern
    (#108). Every other criterion needs an argument, else sshd refuses
    the line with "Missing Match criteria" (`Match User`, #109). The
    reason is returned so the finding message names the real cause
    instead of always blaming `all` (#149).
    """
    tokens = value.split()
    if not tokens:
        return "empty match condition"
    i = 0
    while i < len(tokens):
        attrib = tokens[i].lower()
        if attrib == "all":
            if len(tokens) > 1:
                return '"all" cannot be combined with other Match attributes'
            return None
        if "=" in attrib:  # `User=alice` form
            crit = attrib.partition("=")[0]
            if crit not in _MATCH_CRITERIA:
                return f"unsupported Match attribute {crit!r}"
            if attrib.endswith("="):
                return f"missing argument for Match attribute {crit!r}"
            arg = attrib.partition("=")[2]
            if arg in ('""', "''"):
                return f"missing argument for Match attribute {crit!r}"
            if crit == "localport" and not _valid_localport(arg):
                return f"invalid LocalPort {arg!r} on Match line"
            if crit in ("address", "localaddress") and not _valid_match_address(arg):
                name = "Match address" if crit == "address" else "Match localaddress"
                return f"invalid {name} argument {arg!r}"
            i += 1
            continue
        if attrib not in _MATCH_CRITERIA:  # unsupported attribute (#125)
            return f"unsupported Match attribute {tokens[i]!r}"
        if attrib == "invalid-user":  # takes no argument
            i += 1
        elif i + 1 >= len(tokens):
            return f"missing argument for Match attribute {tokens[i]!r}"
        elif tokens[i + 1] in ('""', "''"):
            # sshd rejects an empty quoted argument (Bad Match condition);
            # the whole Match line is never applied (#207).
            return f"missing argument for Match attribute {tokens[i]!r}"
        elif attrib in ("address", "localaddress") and not _valid_match_address(tokens[i + 1]):
            # sshd rejects an invalid address/localaddress argument (bad
            # prefix, host bits set, empty element), so the whole Match line
            # is never applied (#196, #205).
            name = "Match address" if attrib == "address" else "Match localaddress"
            return f"invalid {name} argument {tokens[i + 1]!r}"
        elif attrib == "localport" and not _valid_localport(tokens[i + 1]):
            # sshd takes one port integer for LocalPort (#143); a list,
            # range or out-of-range value is "Invalid LocalPort" (exit 255).
            return f"invalid LocalPort {tokens[i + 1]!r} on Match line"
        else:
            i += 2
    return None


def _is_invalid_match(value: str) -> bool:
    return _invalid_match_reason(value) is not None


def _strip_match_quotes(value: str) -> str:
    # sshd allows a Match argument to be quoted as a whole ("10.0.0.1/8") or
    # per list element; the quotes are not part of the value. Strip one layer of
    # matching single/double quotes so validation sees the real token (#209).
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        return value[1:-1]
    return value


def _valid_match_address(value: str) -> bool:
    """Whether sshd accepts one Match Address argument.

    Measured against OpenSSH 10.2: sshd refuses an empty list element or a
    bare negation marker (`!`), a numeric prefix longer than the address
    family allows (`10.0.0.0/33`, `2001:db8::/129`), and a CIDR whose host
    bits are set (`10.0.0.1/0`, `192.168.1.1/24`). Comma-separated lists and
    leading `!` markers are handled element by element. Hostname/pattern
    tokens (not IP literals) and non-numeric prefixes are left to sshd (#196).
    """
    value = _strip_match_quotes(value)
    for item in value.split(","):
        # sshd treats an empty element (`,,`, trailing/leading comma) and a
        # bare `!` (negation with no address) as "Invalid Match address
        # argument"; the whole Match line is rejected. A repeated `!` (`!!`)
        # is accepted by sshd as a pattern, so only the single-bang case is
        # rejected here.
        item = _strip_match_quotes(item)
        negated = item.startswith("!")
        if negated:
            item = item[1:]
        item = _strip_match_quotes(item)
        if item == "":
            return False
        if "@" in item:  # user@host form, not an address
            continue
        address, sep, prefix = item.rpartition("/")
        if not sep or not prefix.isdigit():
            continue
        host = address.split("%", 1)[0]  # strip IPv6 zone id for the literal check
        try:
            ipaddress.ip_address(host)
        except ValueError:
            # Not an IP literal (hostname/pattern like foo/8 or notanip/33):
            # sshd accepts these, so do not second-guess the prefix.
            continue
        try:
            ipaddress.ip_network(item, strict=True)
        except ValueError:
            return False
    return True


def _valid_localport(value: str) -> bool:
    # Reference domain (OpenSSH 10.2 `sshd -t`): a single decimal port in
    # 0..65535. sshd accepts an optional leading + or - sign (e.g. +22, -0)
    # and leading zeros; it rejects a bare sign, out-of-range values, lists,
    # ranges and fractions (#143, #203).
    if not value or not value.isascii():
        return False
    sign = value[0] in "+-"
    digits = value[1:] if sign else value
    return digits.isdigit() and len(digits) > 0 and 0 <= int(value) <= 65535


_SSH_TIME_RE = re.compile(r'^(?:\d+[smhdwSMHDW])+$|^\d+$')

def _parse_ssh_time_seconds(value):
    # Parse an sshd_config time value to seconds, or None if invalid.
    v = value.strip()
    if not v or not _SSH_TIME_RE.match(v):
        return None
    if v.isdigit():
        return int(v)
    total = 0
    for n, unit in re.findall(r'(\d+)([smhdwSMHDW])', v):
        mult = {'s': 1, 'm': 60, 'h': 3600, 'd': 86400, 'w': 604800}[unit.lower()]
        total += int(n) * mult
    return total


_LITERAL_PATTERN = re.compile(r"^[A-Za-z0-9_.@:-]+$")


def _is_unreachable_match(value: str) -> bool:
    """True when repeated criteria make the block unreachable (#138).

    sshd ANDs repeated criteria, so the same criterion listed twice with
    two different values can never match. Plain literal values and
    comma-separated lists of them are decided by set disjointness; globs,
    negations and other pattern lists are left alone (documented limit).
    """
    seen: dict[str, set[str]] = {}
    tokens = value.split()
    i = 0
    while i + 1 < len(tokens):
        criterion = tokens[i].lower()
        argument = tokens[i + 1]
        i += 2
        if criterion in ("all", "invalid-user") or criterion not in _MATCH_CRITERIA:
            continue
        alternatives = argument.split(",")
        if not all(_LITERAL_PATTERN.match(alt) for alt in alternatives if alt):
            continue
        previous = seen.setdefault(criterion, set(alternatives))
        if previous.isdisjoint(alternatives):
            return True
    return False


def _malformed_value(keyword: str, reason: str, scope: str,
                     source: str | None) -> Finding:
    # A value sshd rejects or cannot tokenise was never applied: fail
    # closed with the keyword and scope named (#106, #107).
    detail = {"scope": scope, "reason": reason, "keyword": keyword}
    message = f'sshd directive "{keyword}" has a malformed value'
    if reason == "extra-argument":
        message = f'sshd directive "{keyword}" has extra arguments'
    if reason == "unknown-keyword":
        message = f'sshd directive "{keyword}" is not a known keyword'
    if source:
        detail["path"] = source
        detail["source"] = source
        message += f" in {source}"
    return Finding("ssh", "unknown", message, detail)


def _invalid_match_condition(value: str, source: str | None,
                             reason: str | None = None) -> Finding:
    # sshd refuses the line (e.g. `all` with any other Match attribute, an
    # unsupported criterion, an out-of-domain LocalPort): the block under
    # it was never audited as written, so report it unknown, like a bare
    # keyword. The message names the real cause (#149).
    detail = {
        "scope": f"Match {value}",
        "reason": "invalid-match-condition",
    }
    if reason is None:
        reason = _invalid_match_reason(value) or "invalid condition"
    message = f'sshd Match condition "{value}" is invalid: {reason}'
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
        "keyword": _strip_comment(keyword).partition("=")[0].lower(),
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
    if (not _is_number(used_percent)
            or not 0.0 <= used_percent <= 100.0):
        # A real filesystem cannot exceed 100% or go negative; publishing either
        # as critical/ok would be a fabricated measurement (#110).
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


def _unit_exists(name: str, dirs: list[Path]) -> bool:
    """Whether systemd can load `name` from any unit directory.

    A wants symlink for a templated unit (`getty@tty1.service`) points at the
    template (`getty@.service`), and systemd also searches subdirectories, so
    the plain path check alone would call a live unit orphaned (#178).
    """
    candidates = [name]
    if "@" in name:
        base, _, rest = name.partition("@")
        candidates.append(f"{base}@.{rest.split('.', 1)[-1]}")
    for directory in dirs:
        for candidate in candidates:
            if (directory / candidate).exists():
                return True
        try:
            if any(child.is_dir() and (child / name).exists() for child in directory.iterdir()):
                return True
        except OSError:
            continue
    return False


def check_masked_wanted(unit_dirs: Iterable[str | Path]) -> list[Finding]:
    """Report masked units that a ``*.wants/`` symlink still asks to start (#159).

    A masked unit loads no unit file, so ``systemctl --failed`` never lists it,
    yet the wants symlink makes systemd try it on every boot and it can never
    start. One level per directory, no recursion and no subprocess: a directory
    entry is wanted when ``<target>.wants/<unit>`` exists and ``<unit>`` in the
    same unit directory is a symlink to ``/dev/null`` (the mask form).

    A wants entry whose unit cannot be found in any configured directory is
    reported separately as ``systemd.orphan_wanted`` (#178), since systemd then
    logs a load failure on every boot.
    """
    findings: list[Finding] = []
    dirs = [Path(raw) for raw in unit_dirs]
    for unit_dir in dirs:
        try:
            entries = sorted(unit_dir.iterdir())
        except OSError:
            continue
        for wants in entries:
            if not wants.name.endswith(".wants") or not wants.is_dir():
                continue
            try:
                wanted = sorted(wants.iterdir())
            except OSError:
                continue
            for link in wanted:
                unit_file = unit_dir / link.name
                try:
                    if not unit_file.is_symlink() or os.readlink(unit_file) != "/dev/null":
                        # Not masked here. systemd searches every unit directory,
                        # so the unit is only orphaned when none of them has it (#178).
                        if not _unit_exists(link.name, dirs):
                            findings.append(Finding(
                                "systemd.orphan_wanted", "warning",
                                f"unit {link.name} is wanted by {wants.name} but does not exist",
                                {"unit": link.name, "path": str(link)}))
                        continue
                except OSError:
                    continue
                findings.append(Finding(
                    "systemd.masked_wanted", "warning",
                    f"unit {link.name} is masked but still wanted by {wants.name}",
                    {"unit": link.name, "path": str(link)}))
    return sorted(findings, key=lambda f: (f.detail.get("unit", ""), f.detail.get("path", "")))
