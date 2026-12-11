from pathlib import Path
import re

import pytest

from sysguard.cli import _ALL_CHECKS, build_parser


def advertised_checks():
    # argparse wraps at terminal width, so join whitespace before reading the list.
    help_text = " ".join(build_parser().format_help().split())
    return help_text.split("comma-separated checks to run: ", 1)[1].split()[0].split(",")


def test_help_advertises_all_checks_in_registry_order():
    assert advertised_checks() == list(_ALL_CHECKS)


def test_help_does_not_advertise_unknown_checks():
    assert "bogus" not in _ALL_CHECKS
    assert "bogus" not in advertised_checks()


@pytest.mark.parametrize(("flag", "domain"), [
    ("--warn-memory", "0 < N <= 100"),
    ("--critical-memory", "0 < N <= 100"),
    ("--warn-disk", "0 <= N <= 100"),
    ("--critical-disk", "0 <= N < 100"),
    ("--warn-load-factor", "N > 0"),
    ("--critical-load-factor", "N > 0"),
])
def test_help_lists_finite_threshold_domains(flag, domain):
    blocks = re.split(r"\n  (?=--)", build_parser().format_help())[1:]
    descriptions = {block.split()[0]: " ".join(block.split()) for block in blocks}
    assert f"finite {domain}" in descriptions[flag]


def test_readme_agrees_with_memory_and_critical_disk_help():
    readme = Path(__file__).resolve().parents[1] / "README.md"
    text = readme.read_text(encoding="utf-8")
    assert re.search(r"Memory percentages[^;]*`0 < N <= 100`", text)
    assert re.search(r"`--critical-disk`[^;]*`< 100`", text)
