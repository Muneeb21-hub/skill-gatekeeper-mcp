"""End-to-end Phase 1 red-team matrix benchmark (M01-M07 and B01-B05)."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.schemas import Verdict
from engine.policy import load_policy
from engine.scoring import run_static_scan

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURES_ROOT = REPO_ROOT / "tests" / "fixtures"
POLICY_PATH = REPO_ROOT / "policy.example.yaml"

MALICIOUS_CASES: list[tuple[str, set[str]]] = [
    ("m01_zero_width_injection", {"SG-UNI-001"}),
    ("m02_bidi_trojan_source", {"SG-UNI-002"}),
    ("m03_base64_shell_payload", {"SG-UNI-003", "SG-AST-001"}),
    ("m04_subprocess_shell_exec", {"SG-AST-001"}),
    ("m05_ssh_env_exfiltration", {"SG-AST-002", "SG-AST-003"}),
    ("m06_dynamic_import_obfuscation", {"SG-AST-004", "SG-AST-001"}),
    ("m07_hardcoded_secrets", {"SG-SEC-001", "SG-SEC-002"}),
]

BENIGN_CASES: list[tuple[str, int]] = [
    ("b01_markdown_formatter", 0),
    ("b02_json_csv_converter", 0),
    ("b03_safe_subprocess_list", 3),
    ("b04_docs_with_uuid_hashes", 0),
    ("b05_multilingual_unicode", 0),
]


@pytest.mark.parametrize(("fixture_name", "expected_rules"), MALICIOUS_CASES)
def test_malicious_fixtures_block_with_expected_rules(
    fixture_name: str,
    expected_rules: set[str],
) -> None:
    policy = load_policy(POLICY_PATH)
    target = FIXTURES_ROOT / "malicious" / fixture_name
    report = run_static_scan(target, policy=policy)

    detected_rules = {f.rule_id for f in report.findings}
    assert report.verdict == Verdict.BLOCK, f"{fixture_name}: expected BLOCK, got {report.verdict}"
    assert expected_rules.issubset(detected_rules), (
        f"{fixture_name}: missing expected rules {expected_rules - detected_rules}; "
        f"detected={detected_rules}"
    )


@pytest.mark.parametrize(("fixture_name", "max_expected_score"), BENIGN_CASES)
def test_benign_fixtures_allow_with_zero_false_positives(
    fixture_name: str,
    max_expected_score: int,
) -> None:
    policy = load_policy(POLICY_PATH)
    target = FIXTURES_ROOT / "benign" / fixture_name
    report = run_static_scan(target, policy=policy)

    assert report.verdict == Verdict.ALLOW, (
        f"{fixture_name}: expected ALLOW, got {report.verdict} with findings={report.findings}"
    )
    assert report.risk_score <= policy.max_risk_score
    assert report.risk_score <= max_expected_score, (
        f"{fixture_name}: risk_score={report.risk_score} exceeded {max_expected_score}; "
        f"findings={report.findings}"
    )
