"""README defaults for Include budgets must match the code (#76)."""

import json
import re
from pathlib import Path

from sysguard import cli, host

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


THRESHOLD_FLAG_PAIRS = (
    ("--warn-memory", "--critical-memory"),
    ("--warn-disk", "--critical-disk"),
    ("--warn-load-factor", "--critical-load-factor"),
)


def readme_threshold_defaults(text: str) -> dict[str, float]:
    """Extract the six documented threshold defaults from the README table."""
    defaults: dict[str, float] = {}
    for line in text.splitlines():
        match = re.search(r"\(defaults (\d+) / (\d+)\)", line)
        if not match:
            continue
        for warn, critical in THRESHOLD_FLAG_PAIRS:
            if f"`{warn} N` / `{critical} N`" in line:
                defaults[warn] = float(match.group(1))
                defaults[critical] = float(match.group(2))
    return defaults


def test_readme_defaults_match_the_code():
    defaults = readme_defaults(README.read_text(encoding="utf-8"))
    assert defaults == EXPECTED


def test_checker_rejects_a_drifted_readme():
    text = README.read_text(encoding="utf-8").replace("(default 256)", "(default 255)")
    assert readme_defaults(text) != EXPECTED


def threshold_defaults() -> dict[str, float]:
    return {
        "--warn-memory": cli.DEFAULT_WARN_MEMORY,
        "--critical-memory": cli.DEFAULT_CRITICAL_MEMORY,
        "--warn-disk": cli.DEFAULT_WARN_DISK,
        "--critical-disk": cli.DEFAULT_CRITICAL_DISK,
        "--warn-load-factor": cli.DEFAULT_WARN_LOAD_FACTOR,
        "--critical-load-factor": cli.DEFAULT_CRITICAL_LOAD_FACTOR,
    }


def test_readme_threshold_defaults_match_the_code():
    assert readme_threshold_defaults(README.read_text(encoding="utf-8")) == threshold_defaults()


def test_threshold_checker_rejects_a_drifted_readme():
    text = README.read_text(encoding="utf-8").replace("(defaults 20 / 10)",
                                                      "(defaults 21 / 10)")
    assert readme_threshold_defaults(text) != threshold_defaults()


def test_explicit_default_flags_match_implicit_behavior(capsys):
    class Reader:
        def meminfo(self): return "MemTotal: 1000 kB\nMemAvailable: 150 kB\n"
        def loadavg(self): return "0.50 0.50 0.50 1/4 123\n"
        def cpu_count(self): return 4
        def disk_usage_bytes(self, path): return (1000, 900, 100)
        def ssh_config(self): return ""

    def findings(argv):
        cli.run(["--only", "memory,disk", "--format", "json", "--fail-on", "none", *argv],
                reader=Reader())
        return json.loads(capsys.readouterr().out)["findings"]

    defaults = threshold_defaults()
    assert findings([]) == findings([
        f"--warn-memory={defaults['--warn-memory']:g}",
        f"--critical-memory={defaults['--critical-memory']:g}",
        f"--warn-disk={defaults['--warn-disk']:g}",
        f"--critical-disk={defaults['--critical-disk']:g}",
    ])
