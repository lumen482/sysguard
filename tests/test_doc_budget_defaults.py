"""README defaults for Include budgets must match the code (#76)."""

import re
from pathlib import Path

from sysguard import host

README = Path(__file__).resolve().parents[1] / "README.md"
EXPECTED = {
    "--max-include-candidates": host.MAX_INCLUDE_CANDIDATES,
    "--max-include-files": host.MAX_INCLUDE_FILES,
    "--max-include-bytes": host.MAX_INCLUDE_BYTES,
}


def readme_defaults(text: str) -> dict[str, int]:
    """Extract documented defaults from the README flag table."""
    defaults: dict[str, int] = {}
    for line in text.splitlines():
        for flag in EXPECTED:
            if f"`{flag} N`" not in line:
                continue
            match = re.search(r"\(default (\d+)\)", line)
            if match:
                defaults[flag] = int(match.group(1))
    return defaults


def test_readme_defaults_match_the_code():
    defaults = readme_defaults(README.read_text(encoding="utf-8"))
    assert defaults == EXPECTED


def test_checker_rejects_a_drifted_readme():
    text = README.read_text(encoding="utf-8").replace("(default 256)", "(default 255)")
    assert readme_defaults(text) != EXPECTED
