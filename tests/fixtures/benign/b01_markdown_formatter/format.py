"""Pure Markdown formatting helper using standard library string handling."""

from __future__ import annotations

import re


def format_markdown(text: str) -> str:
    """Trim trailing whitespace, ensure spaces after heading hashes, and collapse blank lines."""
    lines: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        line = re.sub(r"^(#{1,6})([^\s#])", r"\1 \2", line)
        lines.append(line)
    normalized = "\n".join(lines)
    normalized = re.sub(r"\n{3,}", "\n\n", normalized)
    return normalized.strip() + "\n"
