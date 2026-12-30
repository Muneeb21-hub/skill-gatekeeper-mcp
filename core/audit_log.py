"""Append-only JSONL compliance audit log writer and reader."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.schemas import AuditLogEntry, Verdict


def append_audit_entry(log_path: Path | str, entry: AuditLogEntry) -> None:
    """Validate and append a single ``AuditLogEntry`` record as a JSONL line."""
    validated = AuditLogEntry.model_validate(entry)
    path = Path(log_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(f"{validated.model_dump_json()}\n")


def record_audit_event(
    log_path: Path | str,
    *,
    action: str,
    source: str,
    root_hash: str | None = None,
    risk_score: int | None = None,
    verdict: Verdict | None = None,
    force_override: bool = False,
    details: dict[str, Any] | None = None,
) -> AuditLogEntry:
    """Build, validate, append, and return a UTC-timestamped ``AuditLogEntry``."""
    entry = AuditLogEntry(
        timestamp=datetime.now(UTC),
        action=action,
        source=source,
        root_hash=root_hash,
        risk_score=risk_score,
        verdict=verdict,
        force_override=force_override,
        details=details if details is not None else {},
    )
    append_audit_entry(log_path, entry)
    return entry


def read_audit_log(log_path: Path | str) -> list[AuditLogEntry]:
    """Read and validate all records from a JSONL audit log file."""
    path = Path(log_path)
    if not path.is_file():
        return []
    entries: list[AuditLogEntry] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        entries.append(AuditLogEntry.model_validate_json(stripped))
    return entries
