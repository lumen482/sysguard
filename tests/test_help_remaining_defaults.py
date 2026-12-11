"""The three remaining CLI flags must show their defaults in --help (#82)."""

import re

import pytest

from sysguard import cli


@pytest.mark.parametrize(("flag", "default"), (
    ("--format", cli.DEFAULT_FORMAT),
    ("--fail-on", cli.DEFAULT_FAIL_ON),
    ("--disk-path", cli.DEFAULT_DISK_PATH),
))
def test_help_shows_the_default(flag, default):
    blocks = re.split(r"\n  (?=--)", cli.build_parser().format_help())[1:]
    descriptions = {block.split()[0]: " ".join(block.split()) for block in blocks}
    assert f"default {default}" in descriptions[flag]


def test_parser_defaults_match_the_documented_constants():
    args = cli.build_parser().parse_args([])
    assert args.format == cli.DEFAULT_FORMAT
    assert args.fail_on == cli.DEFAULT_FAIL_ON
    assert args.disk_path == cli.DEFAULT_DISK_PATH
