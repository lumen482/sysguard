"""Command line entry point for sysguard."""

import argparse
import json

from .checks import check_ssh_config, evaluate_disk, evaluate_load, evaluate_memory
from .host import HostReader
from .proc import parse_loadavg, parse_meminfo
from .report import Report

_FAIL_SEVERITIES = {
    "none": set(),
    "warning": {"warning", "critical"},
    "critical": {"critical"},
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sysguard", description="Read-only Linux health and security checks")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--fail-on", choices=tuple(_FAIL_SEVERITIES), default="warning")
    parser.add_argument("--disk-path", default="/")
    parser.add_argument("--quiet", action="store_true", help="suppress stdout without changing the exit code")
    return parser


def run(argv=None, reader=None) -> int:
    args = build_parser().parse_args(argv)
    reader = reader or HostReader()
    findings = [
        evaluate_memory(parse_meminfo(reader.meminfo())),
        evaluate_load(parse_loadavg(reader.loadavg()), reader.cpu_count()),
        evaluate_disk(reader.disk_usage(args.disk_path)),
        *check_ssh_config(reader.ssh_config()),
    ]
    report = Report(findings)
    exit_code = 1 if report.worst_severity() in _FAIL_SEVERITIES[args.fail_on] else 0
    if args.quiet:
        return exit_code
    if args.format == "json":
        print(json.dumps(report.to_dict(), indent=2))
    else:
        for finding in report.findings:
            print(f"[{finding.severity:>8}] {finding.check}: {finding.message}")
        print(f"worst: {report.worst_severity()}")
    return exit_code
