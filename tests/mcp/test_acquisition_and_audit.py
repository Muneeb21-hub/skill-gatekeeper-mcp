"""Tests for safe acquisition, Zip Slip defense, git hook disabling, and audit logging."""

from __future__ import annotations

import subprocess
import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest

from core.acquisition import (
    AcquisitionError,
    PathTraversalError,
    acquire_skill,
    validate_safe_subpath,
)
from core.audit_log import read_audit_log, record_audit_event
from core.schemas import PolicyConfig, Verdict


def test_validate_safe_subpath_rejects_escapes(tmp_path: Path) -> None:
    safe = validate_safe_subpath(tmp_path, "scripts/helper.py")
    assert safe == (tmp_path / "scripts" / "helper.py").resolve()

    for bad in ("../escape.py", "scripts/../../escape.py", "/etc/passwd", "C:/Windows/win.ini"):
        with pytest.raises(PathTraversalError):
            validate_safe_subpath(tmp_path, bad)

    with pytest.raises(PathTraversalError):
        validate_safe_subpath(tmp_path, "file\x00.py")


def test_zip_slip_archive_is_rejected(tmp_path: Path) -> None:
    evil_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../../outside.txt", "pwned")

    with pytest.raises(PathTraversalError), acquire_skill(str(evil_zip)):
        pass


def test_safe_zip_extracts_and_cleans_up(tmp_path: Path) -> None:
    good_zip = tmp_path / "clean-skill.zip"
    with zipfile.ZipFile(good_zip, "w") as zf:
        zf.writestr("SKILL.md", "---\nname: clean-zip\n---\n# Clean\n")

    captured_path: Path | None = None
    with acquire_skill(str(good_zip)) as acquired:
        captured_path = acquired.path
        assert acquired.is_temporary is True
        assert acquired.skill_name == "clean-zip"
        assert (acquired.path / "SKILL.md").is_file()

    assert captured_path is not None
    assert not captured_path.exists()


def test_git_option_injection_and_unsupported_scheme_rejected() -> None:
    with pytest.raises(AcquisitionError), acquire_skill("--upload-pack=evil"):
        pass

    with pytest.raises(AcquisitionError), acquire_skill("file:///etc/passwd"):
        pass


def test_remote_git_clone_disables_hooks_and_cleans_up() -> None:
    captured_cmd: list[str] = []
    captured_kwargs: dict[str, object] = {}
    captured_clone_dir: Path | None = None

    def fake_run(cmd: list[str], **kwargs):
        nonlocal captured_cmd, captured_kwargs, captured_clone_dir
        captured_cmd = cmd
        captured_kwargs = kwargs
        clone_dir = Path(cmd[-1])
        captured_clone_dir = clone_dir
        clone_dir.mkdir(parents=True, exist_ok=True)
        (clone_dir / "SKILL.md").write_text(
            "---\nname: remote-demo\n---\n# Demo\n", encoding="utf-8"
        )
        return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")

    policy = PolicyConfig(allowed_domains=["github.com/my-org"])
    with pytest.raises(AcquisitionError), acquire_skill("https://github.com/other/repo", policy):
        pass

    with (
        patch("core.acquisition.subprocess.run", side_effect=fake_run),
        acquire_skill("https://github.com/my-org/remote-demo", policy) as acquired,
    ):
        assert acquired.is_temporary is True
        assert acquired.skill_name == "remote-demo"
        assert "-c" in captured_cmd
        assert "core.hooksPath=/dev/null" in captured_cmd
        assert "core.symlinks=false" in captured_cmd
        assert "--depth" in captured_cmd
        assert "1" in captured_cmd
        assert captured_kwargs["shell"] is False

    assert captured_clone_dir is not None
    assert not captured_clone_dir.exists()


def test_audit_log_append_only_jsonl(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    record_audit_event(
        log_path,
        action="audit_skill",
        source="local/b01",
        root_hash="a" * 64,
        risk_score=0,
        verdict=Verdict.ALLOW,
    )
    record_audit_event(
        log_path,
        action="install_verified_skill",
        source="local/m04",
        root_hash="b" * 64,
        risk_score=100,
        verdict=Verdict.BLOCK,
        force_override=False,
    )

    entries = read_audit_log(log_path)
    assert len(entries) == 2
    assert entries[0].action == "audit_skill"
    assert entries[0].verdict == Verdict.ALLOW
    assert entries[1].action == "install_verified_skill"
    assert entries[1].verdict == Verdict.BLOCK
