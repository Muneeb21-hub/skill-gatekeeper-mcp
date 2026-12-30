"""Base scanner interface and deterministic safe file walker."""

from __future__ import annotations

import os
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path

from core.schemas import Finding, Severity

DEFAULT_MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024

_BINARY_MAGIC_PREFIXES: tuple[bytes, ...] = (
    b"\x7fELF",
    b"MZ",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xce\xfa\xed\xfe",
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    b"GIF87a",
    b"GIF89a",
    b"%PDF-",
    b"PK\x03\x04",
    b"\x1f\x8b",
    b"SQLite format 3\x00",
    b"\x00asm",
)


@dataclass(frozen=True)
class ScannedFile:
    """In-memory representation of a text file eligible for static scanning."""

    path: Path
    rel_path: str
    size_bytes: int
    text: str


def is_binary_bytes(data: bytes) -> bool:
    """Return True if byte content looks binary via magic headers or NUL bytes."""
    if not data:
        return False
    if data.startswith(_BINARY_MAGIC_PREFIXES):
        return True
    return b"\x00" in data[:8192]


def make_snippet(line: str, max_len: int = 300) -> str:
    """Return a trimmed single-line snippet bounded to ``max_len`` characters."""
    cleaned = line.rstrip("\r\n").strip()
    if len(cleaned) <= max_len:
        return cleaned
    if max_len <= 3:
        return cleaned[:max_len]
    return f"{cleaned[: max_len - 3]}..."


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Return findings deterministically sorted by (file_path, line_number, rule_id, title)."""
    return sorted(
        findings,
        key=lambda f: (f.file_path, f.line_number or 0, f.rule_id, f.title),
    )


def parse_error_finding(
    rel_path: str,
    detail: str,
    scanner: str = "system",
    line_number: int | None = None,
) -> Finding:
    """Create a non-fatal SG-SYS-001 finding for parse, read, or symlink errors."""
    return Finding(
        rule_id="SG-SYS-001",
        scanner=scanner,
        severity=Severity.MEDIUM,
        title="Parse or file read error",
        description=f"Could not cleanly scan '{rel_path}': {detail}",
        file_path=rel_path,
        line_number=line_number,
        snippet=make_snippet(detail),
        remediation="Verify the file is valid UTF-8 and syntactically well-formed.",
    )


def _load_single_file(
    file_path: Path,
    root: Path,
    rel_posix: str,
    max_file_size_bytes: int,
) -> tuple[ScannedFile | None, Finding | None]:
    resolved = file_path.resolve()
    if not resolved.is_relative_to(root):
        return None, parse_error_finding(
            rel_posix,
            "Symlink target escapes the skill root directory.",
        )
    if not resolved.is_file():
        return None, None

    try:
        size_bytes = resolved.stat().st_size
    except OSError as exc:
        return None, parse_error_finding(rel_posix, str(exc))

    if size_bytes > max_file_size_bytes:
        return None, None

    try:
        data = resolved.read_bytes()
    except OSError as exc:
        return None, parse_error_finding(rel_posix, str(exc))

    if is_binary_bytes(data):
        return None, None

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        return None, parse_error_finding(rel_posix, f"Invalid UTF-8 encoding: {exc}")

    return ScannedFile(path=resolved, rel_path=rel_posix, size_bytes=size_bytes, text=text), None


def walk_skill_files(
    root_dir: Path,
    max_file_size_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES,
) -> tuple[list[ScannedFile], list[Finding]]:
    """Safely collect text files under ``root_dir`` for deterministic static scanning."""
    root = root_dir.resolve()
    if not root.exists():
        raise FileNotFoundError(f"Path does not exist: {root_dir}")

    if root.is_file():
        scanned, err = _load_single_file(root, root, root.name, max_file_size_bytes)
        files = [scanned] if scanned is not None else []
        errors = [err] if err is not None else []
        return files, sort_findings(errors)

    candidates: list[tuple[str, Path]] = []
    system_findings: list[Finding] = []

    for current_root, dirnames, filenames in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        dirnames[:] = sorted(d for d in dirnames if d != ".git")

        for dirname in dirnames:
            dir_path = current_path / dirname
            if dir_path.is_symlink() and not dir_path.resolve().is_relative_to(root):
                rel_dir = dir_path.relative_to(root).as_posix()
                system_findings.append(
                    parse_error_finding(
                        rel_dir,
                        "Symlink directory escapes the skill root directory.",
                    )
                )

        for filename in sorted(filenames):
            file_path = current_path / filename
            rel_posix = file_path.relative_to(root).as_posix()
            candidates.append((rel_posix, file_path))

    candidates.sort(key=lambda item: item[0])

    scanned_files: list[ScannedFile] = []
    for rel_posix, file_path in candidates:
        scanned, err = _load_single_file(file_path, root, rel_posix, max_file_size_bytes)
        if err is not None:
            system_findings.append(err)
        elif scanned is not None:
            scanned_files.append(scanned)

    return scanned_files, sort_findings(system_findings)


class BaseScanner(ABC):
    """Abstract base class for deterministic static analysis scanners."""

    name: str

    @abstractmethod
    def scan_file(self, scanned_file: ScannedFile) -> list[Finding]:
        """Analyze a single text file and return any findings."""

    def scan(self, files: list[ScannedFile]) -> list[Finding]:
        """Run ``scan_file`` across all files, isolating unexpected parse errors."""
        findings: list[Finding] = []
        for scanned_file in files:
            try:
                findings.extend(self.scan_file(scanned_file))
            except Exception as exc:  # pragma: no cover - defensive fallback
                findings.append(
                    parse_error_finding(
                        scanned_file.rel_path,
                        f"Scanner '{self.name}' failed: {exc}",
                        scanner=self.name,
                    )
                )
        return sort_findings(findings)
