"""Clean initial text formatter used as baseline for post-install rug-pull tests."""

from __future__ import annotations


def clean_text(content: str) -> str:
    """Trim trailing spaces from each line and ensure a single trailing newline."""
    lines = [line.rstrip() for line in content.splitlines()]
    return "\n".join(lines).strip() + "\n"
