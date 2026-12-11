"""The --only help must state the default check set (#84)."""

import re

from sysguard import cli


def only_help():
    blocks = re.split(r"\n  (?=--)", cli.build_parser().format_help())[1:]
    descriptions = {block.split()[0]: " ".join(block.split()) for block in blocks}
    # argparse may break a line after a hyphen, as in "--with- systemd".
    return re.sub(r"-\s+", "-", descriptions["--only"])


def test_only_help_states_the_default_set():
    match = re.search(r"\(default ([a-z,]+);", only_help())
    assert match, only_help()
    assert match.group(1).split(",") == list(cli._DEFAULT_CHECKS)


def test_only_help_names_how_to_add_the_opt_in_checks():
    opt_in = [name for name in cli._ALL_CHECKS if name not in cli._DEFAULT_CHECKS]
    assert opt_in == ["systemd"]
    assert "--with-systemd" in only_help()
