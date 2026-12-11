"""Threshold --help text must show the accepted domain and the default (#80)."""

import re

import pytest

from sysguard import cli


@pytest.mark.parametrize(("flag", "domain", "default"), (
    ("--warn-memory", "finite 0 < N <= 100", cli.DEFAULT_WARN_MEMORY),
    ("--critical-memory", "finite 0 < N <= 100", cli.DEFAULT_CRITICAL_MEMORY),
    ("--warn-disk", "finite 0 <= N <= 100", cli.DEFAULT_WARN_DISK),
    ("--critical-disk", "finite 0 <= N < 100", cli.DEFAULT_CRITICAL_DISK),
    ("--warn-load-factor", "finite N > 0", cli.DEFAULT_WARN_LOAD_FACTOR),
    ("--critical-load-factor", "finite N > 0", cli.DEFAULT_CRITICAL_LOAD_FACTOR),
))
def test_help_shows_domain_and_default(flag, domain, default):
    help_text = cli.build_parser().format_help()
    blocks = re.split(r"\n  (?=--)", help_text)[1:]
    descriptions = {block.split()[0]: " ".join(block.split()) for block in blocks}
    description = descriptions[flag]
    assert domain in description
    assert f"default {default:g}" in description


def test_help_defaults_match_the_documented_readme_defaults():
    from pathlib import Path

    from sysguard import host

    readme = Path(__file__).resolve().parents[1] / "README.md"
    text = readme.read_text(encoding="utf-8")
    help_text = " ".join(cli.build_parser().format_help().split())
    for value in (host.MAX_INCLUDE_CANDIDATES, host.MAX_INCLUDE_FILES,
                  host.MAX_INCLUDE_BYTES):
        assert f"default {value}" in help_text
    assert "(defaults 20 / 10)" in text  # kept in sync by test_doc_budget_defaults
