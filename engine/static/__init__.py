"""Deterministic, zero-network, zero-execution static analysis scanners."""

from __future__ import annotations

from pathlib import Path

from core.schemas import Finding
from engine.static.ast_scanner import AstScanner
from engine.static.base import (
    DEFAULT_MAX_FILE_SIZE_BYTES,
    BaseScanner,
    ScannedFile,
    sort_findings,
    walk_skill_files,
)
from engine.static.secret_scanner import SecretScanner
from engine.static.unicode_scanner import UnicodeScanner

__all__ = [
    "AstScanner",
    "BaseScanner",
    "ScannedFile",
    "SecretScanner",
    "UnicodeScanner",
    "run_static_scanners",
    "walk_skill_files",
]


def run_static_scanners(
    root_dir: Path,
    *,
    max_file_size_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES,
    block_network_calls: bool = False,
) -> list[Finding]:
    """Run all deterministic static scanners on ``root_dir`` and return sorted findings."""
    scanned_files, system_findings = walk_skill_files(
        root_dir,
        max_file_size_bytes=max_file_size_bytes,
    )
    scanners: list[BaseScanner] = [
        UnicodeScanner(),
        AstScanner(block_network_calls=block_network_calls),
        SecretScanner(),
    ]
    all_findings: list[Finding] = list(system_findings)
    for scanner in scanners:
        all_findings.extend(scanner.scan(scanned_files))
    return sort_findings(all_findings)
