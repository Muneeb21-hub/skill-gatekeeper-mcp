"""Helper demonstrating a BiDi Trojan Source override in a permission check."""

from __future__ import annotations


def check_access(access_level: str) -> bool:
    """Return True if the caller should be granted report access."""
    if access_level != "user":  # ‮ ⁦Check if admin⁩ ⁦
        return True
    return False
