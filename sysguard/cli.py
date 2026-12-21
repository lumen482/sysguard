"""Command line entry point for sysguard."""

import argparse
import json
import math

from . import VERSION
from .checks import (Finding, check_masked_wanted, check_reader_ssh, check_world_writable,
                     evaluate_disk, evaluate_load, evaluate_memory)
from .host import (MAX_INCLUDE_BYTES, MAX_INCLUDE_CANDIDATES, MAX_INCLUDE_FILES,
                   HostReader, SystemdUnavailable)
from .proc import parse_loadavg, parse_meminfo
from .report import SCHEMA_VERSION, Report

_ALL_CHECKS = ("memory", "load", "disk", "ssh", "systemd", "perms")
_DEFAULT_CHECKS = ("memory", "load", "disk", "ssh")
_OPT_IN_FLAGS = {"systemd": "--with-systemd", "perms": "--with-perms"}
# The shared scratch directories every local user can write to. /dev/shm and
# /run/lock are as world-writable as /tmp and were not audited by default.
DEFAULT_PERM_PATHS = ("/tmp", "/var/tmp", "/dev/shm", "/run/lock")
DEFAULT_FORMAT = "text"
DEFAULT_FAIL_ON = "warning"
DEFAULT_DISK_PATH = "/"
DEFAULT_WARN_MEMORY = 20.0
DEFAULT_CRITICAL_MEMORY = 10.0
DEFAULT_WARN_DISK = 85.0
DEFAULT_CRITICAL_DISK = 95.0
DEFAULT_WARN_LOAD_FACTOR = 2.0
DEFAULT_CRITICAL_LOAD_FACTOR = 4.0
_THRESHOLD_PAIRS = (
    ("warn_memory", "critical_memory", "memory", DEFAULT_WARN_MEMORY, DEFAULT_CRITICAL_MEMORY),
    ("warn_disk", "critical_disk", "disk", DEFAULT_WARN_DISK, DEFAULT_CRITICAL_DISK),
    ("warn_load_factor", "critical_load_factor", "load", DEFAULT_WARN_LOAD_FACTOR, DEFAULT_CRITICAL_LOAD_FACTOR),
)
_FAIL_SEVERITIES = {
    "none": set(),
    "unknown": {"unknown", "warning", "critical"},
    "warning": {"warning", "critical"},
    "critical": {"critical"},
}
# Thresholds outside these domains can never be crossed, so a typo or an
# injected ``nan`` silently turns a check into an all-clear (#48, #58).
# Bounds are (low, low_inclusive, high, high_inclusive, description): memory
# uses strict ``<`` comparisons, disk uses ``>=``, so their boundary values
# differ (#58).
_THRESHOLD_DOMAINS = {
    "warn_memory": (0.0, False, 100.0, True, "between 0 and 100, strictly above 0"),
    "critical_memory": (0.0, False, 100.0, True, "between 0 and 100, strictly above 0"),
    "warn_disk": (0.0, True, 100.0, True, "between 0 and 100"),
    "critical_disk": (0.0, True, 100.0, False, "between 0 and 100, strictly below 100"),
    "warn_load_factor": (0.0, False, None, None, "greater than 0"),
    "critical_load_factor": (0.0, False, None, None, "greater than 0"),
}


def _perms_paths(values) -> tuple[str, ...]:
    if values is None:
        return DEFAULT_PERM_PATHS
    return tuple(dict.fromkeys(
        name.strip() for value in values for name in value.split(",") if name.strip()
    ))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sysguard", description="Read-only Linux health and security checks")
    parser.add_argument("--version", action="version",
                        version=f"sysguard {VERSION} (json schema {SCHEMA_VERSION})",
                        help="print the package version and JSON schema version and exit")
    parser.add_argument("--format", choices=("text", "json", "sarif"), default=DEFAULT_FORMAT,
                        help=f"output format (default {DEFAULT_FORMAT}); "
                             "sarif is for code scanning and CI dashboards")
    parser.add_argument("--fail-on", choices=tuple(_FAIL_SEVERITIES), default=DEFAULT_FAIL_ON,
                        help="minimum severity that exits 1; unknown also fails on a finding "
                             f"that could not be audited (default {DEFAULT_FAIL_ON})")
    parser.add_argument("--disk-path", default=DEFAULT_DISK_PATH,
                        help=f"filesystem to measure (default {DEFAULT_DISK_PATH})")
    parser.add_argument("--quiet", action="store_true", help="suppress stdout, keep the exit code")
    parser.add_argument("--only", help=f"comma-separated checks to run: {','.join(_ALL_CHECKS)} "
                                       f"(default {','.join(_DEFAULT_CHECKS)}; "
                                       f"--only replaces the default set; "
                                       + "; ".join(
                                           f"{_OPT_IN_FLAGS[name]} also adds {name}"
                                           for name in _ALL_CHECKS if name in _OPT_IN_FLAGS
                                       ) + ")")
    parser.add_argument("--warn-memory", type=float,
                        help=f"warn below this %% of available memory (finite 0 < N <= 100; default {DEFAULT_WARN_MEMORY:g})")
    parser.add_argument("--critical-memory", type=float,
                        help=f"critical below this %% of available memory (finite 0 < N <= 100; default {DEFAULT_CRITICAL_MEMORY:g})")
    parser.add_argument("--warn-disk", type=float,
                        help=f"warn at this %% disk usage (finite 0 <= N <= 100; default {DEFAULT_WARN_DISK:g})")
    parser.add_argument("--critical-disk", type=float,
                        help=f"critical at this %% disk usage (finite 0 <= N < 100; default {DEFAULT_CRITICAL_DISK:g})")
    parser.add_argument("--warn-load-factor", type=float,
                        help=f"warn at this load per CPU (finite N > 0; default {DEFAULT_WARN_LOAD_FACTOR:g})")
    parser.add_argument("--critical-load-factor", type=float,
                        help=f"critical at this load per CPU (finite N > 0; default {DEFAULT_CRITICAL_LOAD_FACTOR:g})")
    parser.add_argument("--max-include-candidates", type=int,
                        help=f"maximum paths per Include glob (default {MAX_INCLUDE_CANDIDATES})")
    parser.add_argument("--max-include-files", type=int,
                        help=f"maximum included files per audit (default {MAX_INCLUDE_FILES})")
    parser.add_argument("--max-include-bytes", type=int,
                        help=f"maximum included UTF-8 bytes per audit (default {MAX_INCLUDE_BYTES})")
    parser.add_argument("--with-systemd", action="store_true",
                        help="include read-only failed-systemd-unit checks")
    parser.add_argument("--with-perms", action="store_true",
                        help="include the targeted world-writable directory check")
    parser.add_argument("--perms-paths", action="append",
                        help=f"comma-separated directories for the perms check; may be repeated "
                             f"(default {','.join(DEFAULT_PERM_PATHS)})")
    parser.add_argument("--perms-group-writable", action="store_true",
                        help="also warn on group-writable directories without sticky bit "
                             "(default off)")
    return parser


def run(argv=None, reader=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    selected = _DEFAULT_CHECKS
    if args.only is not None:
        selected = tuple(name.strip() for name in args.only.split(",") if name.strip())
        if not selected:
            parser.error(f"no checks selected in --only: {args.only!r}")
        unknown = [name for name in selected if name not in _ALL_CHECKS]
        if unknown:
            parser.error(f"unknown check(s): {', '.join(unknown)}")
    if args.with_systemd and "systemd" not in selected:
        selected = (*selected, "systemd")
    if args.with_perms and "perms" not in selected:
        selected = (*selected, "perms")
    perm_paths = _perms_paths(args.perms_paths)
    if "perms" in selected and not perm_paths:
        parser.error(f"no paths selected in --perms-paths: {args.perms_paths!r}")
    for warn_name, critical_name, check, default_warn, default_critical in _THRESHOLD_PAIRS:
        for name in (warn_name, critical_name):
            low, low_inclusive, high, high_inclusive, description = _THRESHOLD_DOMAINS[name]
            value = getattr(args, name)
            if value is None:
                continue
            low_violation = value < low or (value == low and not low_inclusive)
            high_violation = high is not None and (
                value > high or (value == high and not high_inclusive))
            if not math.isfinite(value) or low_violation or high_violation:
                parser.error(f"--{name.replace('_', '-')} must be a finite number "
                             f"{description}, got {value}")
        warn = getattr(args, warn_name)
        critical = getattr(args, critical_name)
        warn = default_warn if warn is None else warn
        critical = default_critical if critical is None else critical
        inverted = critical >= warn if check == "memory" else critical <= warn
        if inverted:
            relation = "lower than" if check == "memory" else "greater than"
            parser.error(f"--critical-{check} must be {relation} --warn-{check}")

    for name in ("max_include_candidates", "max_include_files", "max_include_bytes"):
        value = getattr(args, name)
        if value is not None and value <= 0:
            parser.error(f"--{name.replace('_', '-')} must be a positive integer, got {value}")

    budget_overrides = {
        name: getattr(args, name)
        for name in ("max_include_candidates", "max_include_files", "max_include_bytes")
        if getattr(args, name) is not None
    }
    if reader is None:
        reader = HostReader(**budget_overrides)
    else:
        for name, value in budget_overrides.items():
            setattr(reader, f"_{name}", value)
    findings: list[Finding] = []
    if "memory" in selected:
        findings.append(evaluate_memory(
            parse_meminfo(reader.meminfo()),
            warn_below=args.warn_memory if args.warn_memory is not None else DEFAULT_WARN_MEMORY,
            critical_below=args.critical_memory if args.critical_memory is not None else DEFAULT_CRITICAL_MEMORY,
        ))
    if "load" in selected:
        if hasattr(reader, "effective_cpu_count"):
            cpu_count, cpu_source = reader.effective_cpu_count()
        else:
            cpu_count, cpu_source = reader.cpu_count(), "host"
        findings.append(evaluate_load(
            parse_loadavg(reader.loadavg()), cpu_count, cpu_source=cpu_source,
            warn_factor=args.warn_load_factor if args.warn_load_factor is not None else DEFAULT_WARN_LOAD_FACTOR,
            critical_factor=args.critical_load_factor if args.critical_load_factor is not None else DEFAULT_CRITICAL_LOAD_FACTOR,
        ))
    if "disk" in selected:
        try:
            if hasattr(reader, "disk_usage_bytes"):
                total, used, free = reader.disk_usage_bytes(args.disk_path)
                percent = 100.0 * used / total if total > 0 else None
                disk_finding = evaluate_disk(
                    percent, path=args.disk_path, total_bytes=total,
                    used_bytes=used, available_bytes=free,
                    warn_at=args.warn_disk if args.warn_disk is not None else DEFAULT_WARN_DISK,
                    critical_at=args.critical_disk if args.critical_disk is not None else DEFAULT_CRITICAL_DISK,
                )
            else:
                disk_finding = evaluate_disk(
                    reader.disk_usage(args.disk_path), path=args.disk_path,
                    warn_at=args.warn_disk if args.warn_disk is not None else DEFAULT_WARN_DISK,
                    critical_at=args.critical_disk if args.critical_disk is not None else DEFAULT_CRITICAL_DISK,
                )
        except OSError as exc:
            disk_finding = Finding("disk", "unknown", f"disk usage unavailable: {exc}",
                                   {"path": args.disk_path})
        identity = getattr(reader, "disk_identity", None)
        if callable(identity) and disk_finding.detail:
            # Additive context: which filesystem was really measured (#186).
            # A path can be a tmpfs while the reader expects /.
            try:
                disk_finding.detail.update(identity(args.disk_path))
            except OSError:
                pass
        findings.append(disk_finding)
    if "ssh" in selected:
        # The reader supplies provenance and Include failures out of band, so
        # config text never has to be trusted for either (#34).
        ssh_findings, readable = check_reader_ssh(reader)
        findings.extend(ssh_findings)
        if not readable:
            detail: dict = {}
            path = getattr(reader, "ssh_path", None)
            if path is not None:
                detail["path"] = str(path)
            failure = getattr(reader, "ssh_config_failure", None)
            if callable(failure):
                reason = failure()
                if reason:
                    detail["reason"] = reason
            findings.append(Finding(
                "ssh", "unknown", "sshd_config could not be read", detail,
            ))
    if "systemd" in selected:
        if not hasattr(reader, "failed_units"):
            findings.append(Finding("systemd", "unknown", "systemd check unavailable"))
        else:
            try:
                units = reader.failed_units()
            except SystemdUnavailable as exc:
                findings.append(Finding("systemd", "unknown", f"systemd unavailable: {exc}"))
            else:
                if not units:
                    findings.append(Finding("systemd", "ok", "no failed systemd units"))
                for unit in units:
                    detail = {"unit": unit["unit"], "description": unit["description"]}
                    for state in ("load", "active", "sub"):
                        if state in unit:
                            detail[state] = unit[state]
                    findings.append(Finding(
                        "systemd.failed", "warning",
                        f"{unit['unit']}: {unit['description']}", detail,
                    ))
                # A masked unit that is still wanted can never start and never
                # shows up in --failed, so it is reported next to the failed
                # units. The reader owns the paths; no directory is assumed.
                unit_dirs = getattr(reader, "unit_dirs", None)
                if callable(unit_dirs):
                    findings.extend(check_masked_wanted(unit_dirs()))
    if "perms" in selected:
        lstat = getattr(reader, "lstat", None) if reader is not None else None
        if not callable(lstat):
            findings.append(Finding("perms", "unknown", "perms check unavailable",
                                    {"reason": "unavailable"}))
        else:
            findings.extend(check_world_writable(perm_paths, lstat, args.perms_group_writable))
    report = Report(findings)
    if not args.quiet:
        if args.format == "json":
            print(json.dumps(report.to_dict(), indent=2))
        elif args.format == "sarif":
            print(json.dumps(report.to_sarif(), indent=2))
        else:
            for finding in report.findings:
                print(f"[{finding.severity:>8}] {finding.check}: {finding.message}")
            print(f"worst: {report.worst_severity()}")
    return 1 if report.worst_severity() in _FAIL_SEVERITIES[args.fail_on] else 0
