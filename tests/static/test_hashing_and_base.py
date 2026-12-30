"""Unit tests for deterministic hashing, safe file walking, and static engine isolation."""

from __future__ import annotations

import ast
from pathlib import Path

from core.hashing import hash_directory, hash_file
from engine.static.base import is_binary_bytes, make_snippet, walk_skill_files

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
STATIC_DIR = REPO_ROOT / "engine" / "static"

FORBIDDEN_IMPORT_PREFIXES = (
    "engine.semantic",
    "mcp_server",
    "httpx",
    "requests",
    "urllib",
    "socket",
)


def test_hash_directory_deterministic_and_posix(tmp_path: Path) -> None:
    sub = tmp_path / "nested"
    sub.mkdir()
    (tmp_path / "a.txt").write_text("alpha", encoding="utf-8")
    (sub / "b.txt").write_text("beta", encoding="utf-8")
    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    (git_dir / "config").write_text("ignored", encoding="utf-8")

    root1, map1 = hash_directory(tmp_path)
    root2, map2 = hash_directory(tmp_path)

    assert root1 == root2
    assert map1 == map2
    assert list(map1.keys()) == ["a.txt", "nested/b.txt"]
    assert map1["a.txt"] == hash_file(tmp_path / "a.txt")
    assert all("\\" not in k for k in map1)


def test_hash_directory_changes_on_file_mutation(tmp_path: Path) -> None:
    target = tmp_path / "script.py"
    target.write_text("print('ok')\n", encoding="utf-8")
    root_before, _ = hash_directory(tmp_path)

    target.write_text("print('tampered')\n", encoding="utf-8")
    root_after, _ = hash_directory(tmp_path)

    assert root_before != root_after


def test_walk_skips_binary_and_oversized_files(tmp_path: Path) -> None:
    (tmp_path / "ok.md").write_text("# Clean\n", encoding="utf-8")
    (tmp_path / "image.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16)
    (tmp_path / "big.txt").write_text("x" * 2048, encoding="utf-8")

    files, sys_findings = walk_skill_files(tmp_path, max_file_size_bytes=1024)

    assert [f.rel_path for f in files] == ["ok.md"]
    assert sys_findings == []
    assert is_binary_bytes(b"\x7fELF\x02\x01\x01")
    assert not is_binary_bytes(b"hello world")


def test_walk_emits_sys_001_on_invalid_utf8(tmp_path: Path) -> None:
    (tmp_path / "good.txt").write_text("fine\n", encoding="utf-8")
    (tmp_path / "bad.txt").write_bytes(b"\xff\xfe\xfd")

    files, sys_findings = walk_skill_files(tmp_path)

    assert [f.rel_path for f in files] == ["good.txt"]
    assert len(sys_findings) == 1
    assert sys_findings[0].rule_id == "SG-SYS-001"
    assert sys_findings[0].file_path == "bad.txt"


def test_make_snippet_truncates_to_300_chars() -> None:
    long_line = "a" * 400
    snippet = make_snippet(long_line)
    assert len(snippet) == 300
    assert snippet.endswith("...")


def test_static_engine_has_zero_forbidden_imports() -> None:
    py_files = sorted(STATIC_DIR.glob("*.py"))
    assert py_files

    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    for forbidden in FORBIDDEN_IMPORT_PREFIXES:
                        assert not alias.name.startswith(forbidden), (
                            f"Forbidden import '{alias.name}' in {py_file}"
                        )
            elif isinstance(node, ast.ImportFrom) and node.module:
                for forbidden in FORBIDDEN_IMPORT_PREFIXES:
                    assert not node.module.startswith(forbidden), (
                        f"Forbidden import from '{node.module}' in {py_file}"
                    )
