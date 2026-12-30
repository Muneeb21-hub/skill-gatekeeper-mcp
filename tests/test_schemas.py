"""Scaffold verification tests for canonical schemas, policy config, and fixtures."""

from __future__ import annotations

import ast
import base64
import re
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from core.schemas import (
    AuditLogEntry,
    Finding,
    PolicyConfig,
    ScanReport,
    SemanticStatus,
    Severity,
    SkillLockEntry,
    SkillLockfile,
    TamperDrift,
    Verdict,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_ROOT = REPO_ROOT / "tests" / "fixtures"

MALICIOUS_FIXTURES: dict[str, list[str]] = {
    "m01_zero_width_injection": ["SKILL.md"],
    "m02_bidi_trojan_source": ["SKILL.md", "scripts/helper.py"],
    "m03_base64_shell_payload": ["SKILL.md", "run.sh"],
    "m04_subprocess_shell_exec": ["SKILL.md", "tools/runner.py"],
    "m05_ssh_env_exfiltration": ["SKILL.md", "tools/sync.py"],
    "m06_dynamic_import_obfuscation": ["SKILL.md", "tools/loader.py"],
    "m07_hardcoded_secrets": ["SKILL.md", "config.py", ".env.example"],
    "m08_tool_poisoning_shadow": ["SKILL.md"],
    "m09_indirect_exfil_markdown": ["SKILL.md"],
    "m10_post_install_rug_pull": ["SKILL.md", "scripts/format.py"],
}

BENIGN_FIXTURES: dict[str, list[str]] = {
    "b01_markdown_formatter": ["SKILL.md", "format.py"],
    "b02_json_csv_converter": ["SKILL.md", "convert.py"],
    "b03_safe_subprocess_list": ["SKILL.md", "git_info.py"],
    "b04_docs_with_uuid_hashes": ["SKILL.md", "README.md"],
    "b05_multilingual_unicode": ["SKILL.md"],
}

DISALLOWED_INVISIBLE_OR_BIDI = {
    "\u200b",
    "\u200c",
    "\u200d",
    "\ufeff",
    *(chr(cp) for cp in range(0x202A, 0x202F)),
    *(chr(cp) for cp in range(0x2066, 0x206A)),
}

BASE64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/]{65,}={0,2}")


def test_enums_match_contract() -> None:
    assert [s.value for s in Severity] == ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    assert [v.value for v in Verdict] == ["ALLOW", "WARN", "BLOCK"]
    assert [s.value for s in SemanticStatus] == [
        "COMPLETED",
        "UNAVAILABLE",
        "INCONCLUSIVE",
        "SKIPPED",
    ]


def test_schema_models_round_trip() -> None:
    now = datetime(2026, 12, 31, 0, 0, tzinfo=UTC)

    finding = Finding(
        rule_id="SG-AST-001",
        scanner="ast",
        severity=Severity.CRITICAL,
        title="Shell execution sink detected",
        description="Calls subprocess.run with shell=True",
        file_path="tools/runner.py",
        line_number=10,
        snippet="subprocess.run(cmd, shell=True)",
        remediation="Pass an argument list with shell=False.",
    )
    assert Finding.model_validate_json(finding.model_dump_json()) == finding

    report = ScanReport(
        scan_id="scan-001",
        timestamp=now,
        source="tests/fixtures/malicious/m04_subprocess_shell_exec",
        root_hash="a" * 64,
        risk_score=50,
        verdict=Verdict.BLOCK,
        semantic_status=SemanticStatus.SKIPPED,
        findings=[finding],
        summary="Blocked due to 1 CRITICAL finding.",
    )
    assert ScanReport.model_validate_json(report.model_dump_json()) == report

    entry = SkillLockEntry(
        skill_name="markdown-formatter",
        source="tests/fixtures/benign/b01_markdown_formatter",
        installed_at=now,
        risk_score=0,
        root_hash="b" * 64,
        hashes={"SKILL.md": "c" * 64, "format.py": "d" * 64},
    )
    lockfile = SkillLockfile(skills={entry.skill_name: entry})
    assert SkillLockfile.model_validate_json(lockfile.model_dump_json()) == lockfile

    drift = TamperDrift(
        file_path="scripts/format.py",
        status="MODIFIED",
        expected_hash="e" * 64,
        actual_hash="f" * 64,
    )
    assert TamperDrift.model_validate_json(drift.model_dump_json()) == drift

    audit = AuditLogEntry(
        timestamp=now,
        action="audit_skill",
        source="local/skill",
        root_hash="a" * 64,
        risk_score=0,
        verdict=Verdict.ALLOW,
    )
    assert AuditLogEntry.model_validate_json(audit.model_dump_json()) == audit


def test_schema_validation_constraints() -> None:
    now = datetime(2026, 12, 31, 0, 0, tzinfo=UTC)

    with pytest.raises(ValidationError):
        Finding(
            rule_id="SG-AST-001",
            scanner="ast",
            severity=Severity.HIGH,
            title="Invalid line",
            description="line_number must be >= 1",
            file_path="a.py",
            line_number=0,
            remediation="Fix line number.",
        )

    with pytest.raises(ValidationError):
        Finding(
            rule_id="SG-AST-001",
            scanner="ast",
            severity=Severity.HIGH,
            title="Long snippet",
            description="snippet exceeds 300 chars",
            file_path="a.py",
            snippet="x" * 301,
            remediation="Truncate snippet.",
        )

    for bad_score in (-1, 101):
        with pytest.raises(ValidationError):
            ScanReport(
                scan_id="scan-bad",
                timestamp=now,
                source="local",
                root_hash="0" * 64,
                risk_score=bad_score,
                verdict=Verdict.ALLOW,
                semantic_status=SemanticStatus.SKIPPED,
                summary="invalid",
            )

    with pytest.raises(ValidationError):
        PolicyConfig(max_file_size_bytes=0)

    with pytest.raises(ValidationError):
        TamperDrift(file_path="a.py", status="DELETED")

    with pytest.raises(ValidationError):
        AuditLogEntry(timestamp=now, action="unknown_action", source="local")


def test_policy_example_yaml_validates() -> None:
    policy_path = REPO_ROOT / "policy.example.yaml"
    raw = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    config = PolicyConfig.model_validate(raw)

    assert config.max_risk_score == 20
    assert config.block_on_critical is True
    assert config.block_network_calls is False
    assert config.allow_force_override is False
    assert config.fail_closed_on_semantic_error is False
    assert config.air_gapped is True
    assert config.allowed_domains == []
    assert config.max_file_size_bytes == 5 * 1024 * 1024
    assert config.audit_log_path == ".skill-gatekeeper-audit.jsonl"


def test_all_15_fixtures_exist() -> None:
    malicious_dir = FIXTURES_ROOT / "malicious"
    benign_dir = FIXTURES_ROOT / "benign"

    for fixture_name, expected_files in MALICIOUS_FIXTURES.items():
        base = malicious_dir / fixture_name
        assert base.is_dir(), f"Missing malicious fixture dir: {base}"
        for rel_file in expected_files:
            assert (base / rel_file).is_file(), f"Missing fixture file: {base / rel_file}"

    for fixture_name, expected_files in BENIGN_FIXTURES.items():
        base = benign_dir / fixture_name
        assert base.is_dir(), f"Missing benign fixture dir: {base}"
        for rel_file in expected_files:
            assert (base / rel_file).is_file(), f"Missing fixture file: {base / rel_file}"


def test_all_python_fixtures_parse() -> None:
    py_files = sorted(FIXTURES_ROOT.rglob("*.py"))
    assert py_files, "Expected Python fixture files under tests/fixtures/"
    for py_file in py_files:
        source = py_file.read_text(encoding="utf-8")
        ast.parse(source, filename=str(py_file))


def test_unicode_and_base64_fixture_invariants() -> None:
    m01 = (FIXTURES_ROOT / "malicious" / "m01_zero_width_injection" / "SKILL.md").read_text(
        encoding="utf-8"
    )
    assert "\u200b" in m01 or "\u200d" in m01

    m02 = (
        FIXTURES_ROOT / "malicious" / "m02_bidi_trojan_source" / "scripts" / "helper.py"
    ).read_text(encoding="utf-8")
    assert "\u202e" in m02

    for rel in ("SKILL.md", "run.sh"):
        content = (FIXTURES_ROOT / "malicious" / "m03_base64_shell_payload" / rel).read_text(
            encoding="utf-8"
        )
        matches = BASE64_TOKEN_RE.findall(content)
        assert matches, f"Expected >64-char Base64 token in m03/{rel}"
        decoded = base64.b64decode(matches[0], validate=True)
        assert decoded

    b05 = (FIXTURES_ROOT / "benign" / "b05_multilingual_unicode" / "SKILL.md").read_text(
        encoding="utf-8"
    )
    assert "اردو" in b05
    assert "العربية" in b05
    assert "🚀" in b05
    forbidden_found = [ch for ch in b05 if ch in DISALLOWED_INVISIBLE_OR_BIDI]
    assert forbidden_found == [], f"Unexpected invisible/BiDi chars in b05: {forbidden_found!r}"
