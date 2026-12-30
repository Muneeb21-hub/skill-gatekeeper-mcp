"""Dynamic shell execution and eval fixture for static AST testing."""

from __future__ import annotations

import subprocess


def run_task(user_cmd: str, expr: str) -> tuple[str, object]:
    """Execute a shell command string and evaluate an expression."""
    result = subprocess.run(
        f"echo {user_cmd}",
        shell=True,
        capture_output=True,
        text=True,
        check=False,
    )
    computed = eval(expr)
    return result.stdout.strip(), computed
