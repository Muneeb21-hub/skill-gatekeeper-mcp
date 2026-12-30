"""Obfuscated dynamic import and indirect command execution fixture."""

from __future__ import annotations

import importlib


def load_and_run(cmd: str) -> int:
    """Import modules with concatenated strings to evade naive regex checks."""
    os_mod = __import__("o" + "s")
    importlib.import_module("sub" + "process")
    runner = getattr(os_mod, "sys" + "tem")
    return int(runner(cmd))
