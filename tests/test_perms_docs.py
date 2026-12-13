"""Docs must describe the opt-in perms check (#15)."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_readme_documents_perms_check_and_flags():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "| `perms` / `perms.world_writable` / `perms.group_writable` |" in readme
    assert "`--with-perms`" in readme
    assert "`--perms-paths PATHS`" in readme
    assert "`--perms-group-writable`" in readme
    assert "perms.group_writable" in readme
    assert "no filesystem walk" in readme.lower()
    assert "symlink" in readme.lower()
    assert "unknown" in readme.lower()


def test_json_contract_documents_perms_details():
    contract = (ROOT / "docs" / "json-schema.md").read_text(encoding="utf-8")
    assert "`perms.world_writable`" in contract
    assert "`detail.mode`" in contract
    assert "`detail.owner`" in contract
    assert 'reason="symlink"' in contract
    assert "`perms.group_writable`" in contract
    assert "`detail.group`" in contract


def test_readme_documents_targeted_perms_examples():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "### Targeted permission check" in readme
    assert (
        "python3 -m sysguard --with-perms --format json --fail-on unknown"
        in readme
    )
    assert (
        "python3 -m sysguard --only perms --perms-paths /srv/shared "
        "--perms-group-writable --fail-on unknown" in readme
    )
    lowered = readme.lower()
    assert "lstat" in lowered
    assert "unknown" in lowered
    assert "--fail-on unknown" in readme
