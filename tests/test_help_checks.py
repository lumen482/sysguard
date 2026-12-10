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
