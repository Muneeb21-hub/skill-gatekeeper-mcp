"""SHA-256 skill integrity lockfile (skill-lock.json) pinning and tamper detection."""

from __future__ import annotations

import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from core.acquisition import validate_safe_subpath
from core.hashing import hash_directory
from core.schemas import SkillLockEntry, SkillLockfile, TamperDrift


def load_lockfile(lockfile_path: Path | str) -> SkillLockfile:
    """Load and validate ``skill-lock.json``, returning an empty lockfile if absent."""
    path = Path(lockfile_path)
    if not path.is_file():
        return SkillLockfile()
    return SkillLockfile.model_validate_json(path.read_text(encoding="utf-8"))


def save_lockfile(lockfile_path: Path | str, lockfile: SkillLockfile) -> None:
    """Atomically write a validated ``SkillLockfile`` as formatted JSON."""
    validated = SkillLockfile.model_validate(lockfile)
    path = Path(lockfile_path).resolve()
    path.parent.mkdir(parents=True, exist_ok=True)

    fd, tmp_name = tempfile.mkstemp(prefix=".sg-lock-", suffix=".tmp", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(f"{validated.model_dump_json(indent=2)}\n")
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise


def pin_skill_to_lockfile(
    lockfile_path: Path | str,
    *,
    skill_name: str,
    source: str,
    installed_dir: Path,
    risk_score: int,
) -> SkillLockEntry:
    """Compute SHA-256 hashes for an installed skill and pin it into ``skill-lock.json``."""
    root_hash, file_hashes = hash_directory(installed_dir)
    entry = SkillLockEntry(
        skill_name=skill_name,
        source=source,
        installed_at=datetime.now(UTC),
        risk_score=risk_score,
        root_hash=root_hash,
        hashes=file_hashes,
    )
    lockfile = load_lockfile(lockfile_path)
    updated_skills = dict(lockfile.skills)
    updated_skills[skill_name] = entry
    save_lockfile(lockfile_path, SkillLockfile(version=lockfile.version, skills=updated_skills))
    return entry


def verify_installed_directory(
    skills_dir: Path | str,
    lockfile_path: Path | str,
) -> tuple[int, dict[str, list[TamperDrift]]]:
    """Re-hash installed skills against ``skill-lock.json`` and detect tamper drift.

    Returns ``(skills_checked, drifts_by_skill)`` where ``drifts_by_skill`` contains
    entries for any skill with ``MODIFIED``, ``ADDED_UNTRACKED_FILE``, or ``MISSING`` files.
    """
    skills_root = Path(skills_dir).resolve()
    lockfile = load_lockfile(lockfile_path)
    drifts_by_skill: dict[str, list[TamperDrift]] = {}

    for skill_name in sorted(lockfile.skills):
        entry = lockfile.skills[skill_name]
        skill_dir = validate_safe_subpath(skills_root, skill_name)
        drifts: list[TamperDrift] = []

        if not skill_dir.is_dir():
            for rel_path in sorted(entry.hashes):
                drifts.append(
                    TamperDrift(
                        file_path=rel_path,
                        status="MISSING",
                        expected_hash=entry.hashes[rel_path],
                        actual_hash=None,
                    )
                )
        else:
            _, actual_hashes = hash_directory(skill_dir)
            for rel_path in sorted(entry.hashes):
                expected = entry.hashes[rel_path]
                actual = actual_hashes.get(rel_path)
                if actual is None:
                    drifts.append(
                        TamperDrift(
                            file_path=rel_path,
                            status="MISSING",
                            expected_hash=expected,
                            actual_hash=None,
                        )
                    )
                elif actual != expected:
                    drifts.append(
                        TamperDrift(
                            file_path=rel_path,
                            status="MODIFIED",
                            expected_hash=expected,
                            actual_hash=actual,
                        )
                    )

            for rel_path in sorted(actual_hashes):
                if rel_path not in entry.hashes:
                    drifts.append(
                        TamperDrift(
                            file_path=rel_path,
                            status="ADDED_UNTRACKED_FILE",
                            expected_hash=None,
                            actual_hash=actual_hashes[rel_path],
                        )
                    )

        if drifts:
            drifts_by_skill[skill_name] = drifts

    return len(lockfile.skills), drifts_by_skill
