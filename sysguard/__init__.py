"""Read-only system health and security checks."""

# Single source of truth is pyproject.toml; tests/test_version_flag.py pins
# that this constant matches it, so the two cannot drift silently (#156).
# It lives here, not in cli.py, so report.py can read it without a cycle.
__version__ = VERSION = "0.1.0"
