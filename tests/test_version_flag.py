"""`--version` names the build and the JSON contract it emits (#156).

A bug report currently cannot say which build produced it, and the JSON
contract is versioned but not askable. The version comes from the installed
package metadata (one source of truth: ``pyproject.toml``), and the schema
number is the same constant ``Report.to_dict()`` publishes.
"""

import re
import subprocess
import sys
from pathlib import Path

import pytest

from sysguard.cli import build_parser
from sysguard.cli import VERSION
from sysguard.report import SCHEMA_VERSION

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_version_constant_matches_pyproject():
    # tomllib is 3.11+ and the suite runs on the 3.10 floor, so read the
    # one line we need instead of parsing TOML.
    text = (REPO_ROOT / "pyproject.toml").read_text()
    match = re.search(r'^version = "([^"]+)"', text, re.MULTILINE)
    assert match, "pyproject.toml has no project version"
    assert VERSION == match.group(1)


def test_version_flag_prints_version_and_schema(capsys):
    with pytest.raises(SystemExit) as excinfo:
        build_parser().parse_args(["--version"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert VERSION in out
    assert str(SCHEMA_VERSION) in out


def test_version_flag_runs_no_check(monkeypatch):
    # --version must exit before any reader or check is touched.
    import sysguard.cli as cli

    def explode(*args, **kwargs):
        raise AssertionError("a check ran for --version")

    monkeypatch.setattr(cli, "HostReader", explode)
    with pytest.raises(SystemExit) as excinfo:
        cli.run(["--version"])
    assert excinfo.value.code == 0


def test_version_flag_via_module():
    result = subprocess.run(
        [sys.executable, "-m", "sysguard", "--version"],
        capture_output=True, text=True, cwd=REPO_ROOT,
    )
    assert result.returncode == 0
    assert VERSION in result.stdout
