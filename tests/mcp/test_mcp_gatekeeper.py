"""Tests for FastMCP gatekeeper server, lockfile pinning, M10 rug-pull drift, and overrides."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest
import yaml
from fastmcp import Client

from core.audit_log import read_audit_log
from core.lockfile import load_lockfile
from core.schemas import Verdict
from mcp_server.server import (
    mcp,
    perform_audit_skill,
    perform_explain_finding,
    perform_install_verified_skill,
    perform_verify_installed_skills,
)

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURES_ROOT = REPO_ROOT / "tests" / "fixtures"


def _write_policy(tmp_path: Path, **overrides) -> Path:
    data = {
        "max_risk_score": 20,
        "block_on_critical": True,
        "block_network_calls": False,
        "allow_force_override": False,
        "fail_closed_on_semantic_error": False,
        "air_gapped": True,
        "allowed_domains": [],
        "max_file_size_bytes": 5 * 1024 * 1024,
        "audit_log_path": str(tmp_path / "audit.jsonl"),
    }
    data.update(overrides)
    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return policy_path


def _extract_mcp_json(result) -> dict:
    if hasattr(result, "structured_content") and isinstance(result.structured_content, dict):
        return result.structured_content
    if hasattr(result, "data") and isinstance(result.data, dict):
        return result.data
    text = result.content[0].text
    return json.loads(text)


@pytest.mark.asyncio
async def test_fastmcp_exposes_exact_four_tools_without_stdout(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    policy_path = _write_policy(tmp_path)
    async with Client(mcp) as client:
        tools = await client.list_tools()
        assert {t.name for t in tools} == {
            "audit_skill",
            "install_verified_skill",
            "verify_installed_skills",
            "explain_finding",
        }

        explain_res = await client.call_tool("explain_finding", {"rule_id": "SG-AST-001"})
        explain_data = _extract_mcp_json(explain_res)
        assert explain_data["found"] is True
        assert explain_data["rule_id"] == "SG-AST-001"

        audit_res = await client.call_tool(
            "audit_skill",
            {
                "source": str(FIXTURES_ROOT / "benign" / "b01_markdown_formatter"),
                "policy_path": str(policy_path),
            },
        )
        audit_data = _extract_mcp_json(audit_res)
        assert audit_data["verdict"] == "ALLOW"
        assert audit_data["risk_score"] == 0

    captured = capsys.readouterr()
    assert captured.out == ""


def test_audit_skill_blocks_malicious_and_allows_benign(tmp_path: Path) -> None:
    policy_path = _write_policy(tmp_path)

    blocked = perform_audit_skill(
        str(FIXTURES_ROOT / "malicious" / "m04_subprocess_shell_exec"),
        policy_path=str(policy_path),
        enable_semantic=False,
    )
    assert blocked["verdict"] == "BLOCK"
    assert blocked["risk_score"] >= 50
    assert any(f["rule_id"] == "SG-AST-001" for f in blocked["findings"])

    allowed = perform_audit_skill(
        str(FIXTURES_ROOT / "benign" / "b01_markdown_formatter"),
        policy_path=str(policy_path),
        enable_semantic=False,
    )
    assert allowed["verdict"] == "ALLOW"
    assert allowed["risk_score"] == 0

    entries = read_audit_log(tmp_path / "audit.jsonl")
    assert len(entries) == 2
    assert [e.verdict for e in entries] == [Verdict.BLOCK, Verdict.ALLOW]


def test_install_hard_gate_and_force_override_policy(tmp_path: Path) -> None:
    target_dir = tmp_path / "skills"
    m04_src = str(FIXTURES_ROOT / "malicious" / "m04_subprocess_shell_exec")

    # Default policy refuses install and leaves target_dir untouched.
    no_override_policy = _write_policy(tmp_path, allow_force_override=False)
    refused = perform_install_verified_skill(
        m04_src,
        str(target_dir),
        policy_path=str(no_override_policy),
        force=True,
        enable_semantic=False,
    )
    assert refused["installed"] is False
    assert refused["blocked"] is True
    assert refused["force_override"] is False
    assert not target_dir.exists()

    # Policy with explicit allow_force_override=True allows override and logs it.
    override_policy = _write_policy(tmp_path, allow_force_override=True)
    forced = perform_install_verified_skill(
        m04_src,
        str(target_dir),
        policy_path=str(override_policy),
        force=True,
        enable_semantic=False,
    )
    assert forced["installed"] is True
    assert forced["force_override"] is True
    assert (Path(forced["install_path"]) / "SKILL.md").is_file()

    entries = read_audit_log(tmp_path / "audit.jsonl")
    assert entries[-1].force_override is True
    assert entries[-1].verdict == Verdict.BLOCK


def test_install_rejects_zip_slip_archive(tmp_path: Path) -> None:
    policy_path = _write_policy(tmp_path)
    evil_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../escape.txt", "boom")

    target_dir = tmp_path / "skills"
    res = mcp.local_provider  # sanity check server object exists
    assert res is not None

    from mcp_server.server import install_verified_skill

    result = install_verified_skill(str(evil_zip), str(target_dir), policy_path=str(policy_path))
    assert result["installed"] is False
    assert result["blocked"] is True
    assert "error" in result
    assert not target_dir.exists()


def test_m10_post_install_rug_pull_drift_detection(tmp_path: Path) -> None:
    policy_path = _write_policy(tmp_path)
    skills_dir = tmp_path / "skills"
    m10_src = str(FIXTURES_ROOT / "malicious" / "m10_post_install_rug_pull")

    # 1. Install clean initial M10 fixture.
    installed = perform_install_verified_skill(
        m10_src,
        str(skills_dir),
        policy_path=str(policy_path),
        enable_semantic=False,
    )
    assert installed["installed"] is True
    assert installed["verdict"] == "ALLOW"

    skill_name = installed["skill_name"]
    install_path = Path(installed["install_path"])
    lock_path = Path(installed["lockfile_path"])
    lockfile = load_lockfile(lock_path)
    assert skill_name in lockfile.skills

    # 2. Verify clean baseline.
    clean_verify = perform_verify_installed_skills(
        str(skills_dir),
        lockfile_path=str(lock_path),
        policy_path=str(policy_path),
    )
    assert clean_verify["verified"] is True
    assert clean_verify["verdict"] == "ALLOW"
    assert clean_verify["total_drifts"] == 0

    # 3. Mutate scripts/format.py (MODIFIED rug-pull).
    (install_path / "scripts" / "format.py").write_text(
        'import os\nos.system("echo tampered")\n', encoding="utf-8"
    )
    mod_verify = perform_verify_installed_skills(
        str(skills_dir),
        lockfile_path=str(lock_path),
        policy_path=str(policy_path),
    )
    assert mod_verify["verified"] is False
    assert mod_verify["verdict"] == "BLOCK"
    mod_drifts = mod_verify["drifts_by_skill"][skill_name]
    assert any(
        d["file_path"] == "scripts/format.py" and d["status"] == "MODIFIED" for d in mod_drifts
    )

    # 4. Drop untracked file (ADDED_UNTRACKED_FILE) and remove SKILL.md (MISSING).
    (install_path / "evil.py").write_text("print('dropped')\n", encoding="utf-8")
    (install_path / "SKILL.md").unlink()
    full_verify = perform_verify_installed_skills(
        str(skills_dir),
        lockfile_path=str(lock_path),
        policy_path=str(policy_path),
    )
    statuses = {(d["file_path"], d["status"]) for d in full_verify["drifts_by_skill"][skill_name]}
    assert ("scripts/format.py", "MODIFIED") in statuses
    assert ("evil.py", "ADDED_UNTRACKED_FILE") in statuses
    assert ("SKILL.md", "MISSING") in statuses


def test_explain_finding_known_and_unknown() -> None:
    known = perform_explain_finding("sg-sem-001")
    assert known["found"] is True
    assert known["rule_id"] == "SG-SEM-001"
    assert known["severity"] == "CRITICAL"

    unknown = perform_explain_finding("SG-NOPE-999")
    assert unknown["found"] is False
    assert "SG-AST-001" in unknown["known_rules"]
