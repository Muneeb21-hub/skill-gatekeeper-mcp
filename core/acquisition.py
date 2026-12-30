"""Safe skill acquisition, git hook disabling, Zip Slip defense, and atomic installation."""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from core.schemas import PolicyConfig
from engine.policy import is_source_allowed

_FRONTMATTER_NAME_RE = re.compile(r"^\s*name\s*:\s*['\"]?([A-Za-z0-9._-]+)['\"]?\s*$")
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
_ZIP_SYMLINK_MODE = 0o120000
_GIT_CLONE_TIMEOUT_SECONDS = 60
_ARCHIVE_SUFFIXES = (".zip", ".tar", ".tar.gz", ".tgz")


class PathTraversalError(ValueError):
    """Raised when a path or archive member escapes its allowed root directory."""


class AcquisitionError(RuntimeError):
    """Raised when a skill source cannot be safely fetched or validated."""


@dataclass(frozen=True)
class AcquiredSkill:
    """Validated local directory ready for scanning or installation."""

    path: Path
    skill_name: str
    source: str
    is_temporary: bool


def validate_safe_subpath(base_dir: Path, member: str | Path) -> Path:
    """Resolve ``member`` under ``base_dir`` and raise ``PathTraversalError`` on escape."""
    raw = str(member)
    if not raw or "\x00" in raw:
        raise PathTraversalError(f"Invalid empty or NUL-containing path: {raw!r}")

    normalized = raw.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        raise PathTraversalError(f"Absolute or drive-qualified path is forbidden: {raw!r}")

    base = base_dir.resolve()
    target = (base / normalized).resolve()
    if not target.is_relative_to(base):
        raise PathTraversalError(f"Path escapes root directory '{base}': {raw!r}")
    return target


def validate_directory_safety(root_dir: Path) -> None:
    """Ensure no symlink under ``root_dir`` resolves outside ``root_dir``."""
    root = root_dir.resolve()
    if not root.is_dir():
        raise AcquisitionError(f"Directory does not exist: {root_dir}")

    for current_root, dirnames, filenames in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        dirnames[:] = sorted(d for d in dirnames if d != ".git")

        for entry_name in (*dirnames, *filenames):
            entry = current_path / entry_name
            resolved = entry.resolve()
            if not resolved.is_relative_to(root):
                raise PathTraversalError(f"Symlink escapes skill root directory: {entry}")


def is_remote_git_url(source: str) -> bool:
    """Return True if ``source`` is a supported remote Git URL (https, http, or git@)."""
    cleaned = source.strip()
    if not cleaned or "\x00" in cleaned:
        raise AcquisitionError("Skill source cannot be empty or contain NUL bytes.")
    if cleaned.startswith("-"):
        raise AcquisitionError(f"Refusing option-like skill source: {cleaned!r}")

    if cleaned.startswith("git@"):
        return True

    parsed = urlparse(cleaned)
    if parsed.scheme:
        if parsed.scheme in {"https", "http"}:
            return True
        if len(parsed.scheme) == 1 and cleaned[1:2] == ":":
            # Windows drive letter (e.g. E:\path\to\skill)
            return False
        raise AcquisitionError(f"Unsupported URL scheme '{parsed.scheme}' in source: {cleaned!r}")
    return False


def _sanitize_skill_name(raw_name: str) -> str:
    candidate = raw_name.strip().removesuffix(".git").lower()
    if not candidate or candidate in {".", ".."} or "/" in candidate or "\\" in candidate:
        raise PathTraversalError(f"Invalid skill name: {raw_name!r}")
    cleaned = re.sub(r"[^a-z0-9_-]+", "-", candidate).strip("-_")
    if not cleaned or not _SAFE_NAME_RE.match(cleaned):
        raise PathTraversalError(f"Skill name cannot be safely normalized: {raw_name!r}")
    return cleaned


def derive_skill_name(source: str, source_dir: Path) -> str:
    """Derive a safe single-segment skill name from SKILL.md frontmatter or source path."""
    skill_md = source_dir / "SKILL.md"
    if skill_md.is_file():
        lines = skill_md.read_text(encoding="utf-8", errors="ignore").splitlines()
        if lines and lines[0].strip() == "---":
            for line in lines[1:40]:
                if line.strip() == "---":
                    break
                match = _FRONTMATTER_NAME_RE.match(line)
                if match:
                    return _sanitize_skill_name(match.group(1))

    trimmed = source.strip().rstrip("/\\")
    if ":" in trimmed and trimmed.startswith("git@"):
        tail = trimmed.rsplit("/", 1)[-1].rsplit(":", 1)[-1]
    else:
        parsed = urlparse(trimmed)
        if parsed.scheme in {"https", "http"}:
            tail = parsed.path.rstrip("/").rsplit("/", 1)[-1]
        else:
            path = Path(trimmed)
            tail = path.name
            for suffix in (".tar.gz", ".tgz", ".tar", ".zip"):
                if tail.lower().endswith(suffix):
                    tail = tail[: -len(suffix)]
                    break
    return _sanitize_skill_name(tail)


def _is_archive_file(path: Path) -> bool:
    lower_name = path.name.lower()
    return any(lower_name.endswith(suffix) for suffix in _ARCHIVE_SUFFIXES)


def _safe_extract_zip(archive_path: Path, dest_dir: Path) -> None:
    with zipfile.ZipFile(archive_path, "r") as zf:
        infos = zf.infolist()
        for info in infos:
            mode = (info.external_attr >> 16) & 0o170000
            if mode == _ZIP_SYMLINK_MODE:
                raise PathTraversalError(f"Refusing symlink inside zip archive: {info.filename!r}")
            validate_safe_subpath(dest_dir, info.filename)

        for info in infos:
            target = validate_safe_subpath(dest_dir, info.filename)
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, target.open("wb") as dst:
                shutil.copyfileobj(src, dst)


def _safe_extract_tar(archive_path: Path, dest_dir: Path) -> None:
    with tarfile.open(archive_path, "r:*") as tf:
        members = tf.getmembers()
        for member in members:
            if member.issym() or member.islnk():
                raise PathTraversalError(f"Refusing link inside tar archive: {member.name!r}")
            if not (member.isdir() or member.isfile()):
                raise PathTraversalError(
                    f"Refusing special file inside tar archive: {member.name!r}"
                )
            validate_safe_subpath(dest_dir, member.name)

        for member in members:
            target = validate_safe_subpath(dest_dir, member.name)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            extracted = tf.extractfile(member)
            if extracted is None:
                continue
            with extracted, target.open("wb") as dst:
                shutil.copyfileobj(extracted, dst)


@contextmanager
def acquire_skill(
    source: str,
    policy: PolicyConfig | None = None,
) -> Iterator[AcquiredSkill]:
    """Safely acquire a local directory, archive, or remote Git skill source.

    Temporary clone/extraction directories are always deleted on exit.
    """
    if is_remote_git_url(source):
        if policy is not None and not is_source_allowed(source, policy):
            raise AcquisitionError(f"Source domain is not allowed by policy: {source}")

        with tempfile.TemporaryDirectory(prefix="sg-clone-") as tmp_root:
            clone_dir = Path(tmp_root) / "repo"
            result = subprocess.run(
                [
                    "git",
                    "-c",
                    "core.hooksPath=/dev/null",
                    "-c",
                    "core.symlinks=false",
                    "clone",
                    "--depth",
                    "1",
                    "--single-branch",
                    "--",
                    source,
                    str(clone_dir),
                ],
                shell=False,
                capture_output=True,
                text=True,
                check=False,
                timeout=_GIT_CLONE_TIMEOUT_SECONDS,
            )
            if result.returncode != 0:
                stderr = (result.stderr or result.stdout or "").strip()
                raise AcquisitionError(f"Failed to clone '{source}': {stderr}")
            validate_directory_safety(clone_dir)
            yield AcquiredSkill(
                path=clone_dir,
                skill_name=derive_skill_name(source, clone_dir),
                source=source,
                is_temporary=True,
            )
        return

    local_path = Path(source).expanduser().resolve()
    if not local_path.exists():
        raise AcquisitionError(f"Local skill source does not exist: {source}")

    if local_path.is_file():
        if not _is_archive_file(local_path):
            raise AcquisitionError(f"Unsupported local skill file type: {source}")
        with tempfile.TemporaryDirectory(prefix="sg-extract-") as tmp_root:
            extract_dir = Path(tmp_root) / "skill"
            extract_dir.mkdir(parents=True, exist_ok=True)
            if local_path.name.lower().endswith(".zip"):
                _safe_extract_zip(local_path, extract_dir)
            else:
                _safe_extract_tar(local_path, extract_dir)
            validate_directory_safety(extract_dir)
            yield AcquiredSkill(
                path=extract_dir,
                skill_name=derive_skill_name(source, extract_dir),
                source=str(local_path),
                is_temporary=True,
            )
        return

    validate_directory_safety(local_path)
    yield AcquiredSkill(
        path=local_path,
        skill_name=derive_skill_name(source, local_path),
        source=str(local_path),
        is_temporary=False,
    )


def _remove_readonly(func, path: str, _exc_info) -> None:
    os.chmod(path, stat.S_IWRITE)
    func(path)


def atomic_copy_skill(source_dir: Path, dest_dir: Path) -> None:
    """Copy a verified skill directory atomically into ``dest_dir``, skipping ``.git``."""
    validate_directory_safety(source_dir)
    src_root = source_dir.resolve()
    dst_root = dest_dir.resolve()
    dst_root.parent.mkdir(parents=True, exist_ok=True)

    staging_dir = Path(tempfile.mkdtemp(prefix=".sg-stage-", dir=dst_root.parent))
    backup_dir: Path | None = None

    try:
        for current_root, dirnames, filenames in os.walk(src_root, followlinks=False):
            current_path = Path(current_root)
            dirnames[:] = sorted(d for d in dirnames if d != ".git")

            for filename in sorted(filenames):
                src_file = current_path / filename
                rel_posix = src_file.relative_to(src_root).as_posix()
                dst_file = validate_safe_subpath(staging_dir, rel_posix)
                dst_file.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_file, dst_file)

        if dst_root.exists():
            backup_dir = Path(tempfile.mkdtemp(prefix=".sg-backup-", dir=dst_root.parent))
            shutil.rmtree(backup_dir)
            os.replace(dst_root, backup_dir)

        os.replace(staging_dir, dst_root)
    except Exception:
        if backup_dir is not None and backup_dir.exists() and not dst_root.exists():
            os.replace(backup_dir, dst_root)
        if staging_dir.exists():
            shutil.rmtree(staging_dir, onerror=_remove_readonly)
        raise
    else:
        if backup_dir is not None and backup_dir.exists():
            shutil.rmtree(backup_dir, onerror=_remove_readonly)
