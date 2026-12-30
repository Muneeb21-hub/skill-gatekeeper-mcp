"""Safe subprocess invocation using a hardcoded argument list and shell=False."""

from __future__ import annotations

import subprocess


def get_git_status() -> str:
    """Return short git status output without invoking a shell."""
    result = subprocess.run(
        ["git", "status", "--short"],
        shell=False,
        capture_output=True,
        text=True,
        check=False,
    )
    return result.stdout.strip()
