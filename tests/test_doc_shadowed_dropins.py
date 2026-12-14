"""README must explain shadowed drop-in values and how to verify them (#128)."""

from pathlib import Path

README = Path(__file__).resolve().parents[1] / "README.md"


def test_readme_documents_shadowed_dropin_values() -> None:
    text = README.read_text(encoding="utf-8")
    # Each phrase names one load-bearing fact; a paraphrase that drops a
    # fact (lexical order, first-obtained-wins, the 50/60 trap, the
    # verification command) must fail this guard.
    for phrase in (
        "lexical order",
        "first obtained value wins",
        "50-cloud-init.conf",
        "60-cloudimg-settings.conf",
        "sshd -T",
    ):
        assert phrase in text, f"README is missing shadowed-value guidance: {phrase!r}"
