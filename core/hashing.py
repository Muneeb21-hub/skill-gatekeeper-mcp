"""Deterministic SHA-256 file and directory hashing utilities."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

_CHUNK_SIZE = 65536


def hash_file(path: Path) -> str:
    """Return the lowercase SHA-256 hex digest of a single file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def hash_directory(root_dir: Path) -> tuple[str, dict[str, str]]:
    """Compute a deterministic root SHA-256 hash and per-file hash map.

    Relative paths are normalized to POSIX separators and sorted lexicographically.
    ``.git`` directories are skipped and symlinks escaping ``root_dir`` raise ``ValueError``.
    """
    root = root_dir.resolve()
    if not root.exists():
        raise FileNotFoundError(f"Path does not exist: {root_dir}")

    if root.is_file():
        file_hash = hash_file(root)
        root_digest = hashlib.sha256(f"{root.name}\0{file_hash}\n".encode()).hexdigest()
        return root_digest, {root.name: file_hash}

    entries: list[tuple[str, Path]] = []
    for current_root, dirnames, filenames in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        dirnames[:] = sorted(d for d in dirnames if d != ".git")

        for dirname in dirnames:
            dir_path = current_path / dirname
            if dir_path.is_symlink():
                resolved_dir = dir_path.resolve()
                if not resolved_dir.is_relative_to(root):
                    raise ValueError(f"Symlink escapes root directory: {dir_path}")

        for filename in sorted(filenames):
            file_path = current_path / filename
            resolved_file = file_path.resolve()
            if not resolved_file.is_relative_to(root):
                raise ValueError(f"Symlink escapes root directory: {file_path}")
            if not resolved_file.is_file():
                continue
            rel_posix = file_path.relative_to(root).as_posix()
            entries.append((rel_posix, resolved_file))

    entries.sort(key=lambda item: item[0])

    file_hashes: dict[str, str] = {}
    root_digest = hashlib.sha256()
    for rel_posix, resolved_file in entries:
        digest = hash_file(resolved_file)
        file_hashes[rel_posix] = digest
        root_digest.update(f"{rel_posix}\0{digest}\n".encode())

    return root_digest.hexdigest(), file_hashes
