"""Unit tests for risk scoring, policy loading, and verdict mapping."""

from __future__ import annotations

from pathlib import Path

from core.schemas import Finding, PolicyConfig, SemanticStatus, Severity, Verdict
from engine.policy import evaluate_policy, is_source_allowed, load_policy
from engine.scoring import calculate_risk_score, determine_verdict, run_static_scan

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _finding(severity: Severity, rule_id: str = "SG-TEST-001") -> Finding:
    return Finding(
        rule_id=rule_id,
        scanner="test",
        severity=severity,
        title="Test finding",
        description="Synthetic finding for scoring tests",
        file_path="SKILL.md",
        remediation="None",
    )


def test_calculate_risk_score_weights_and_cap() -> None:
    assert calculate_risk_score([]) == 0
    assert calculate_risk_score([_finding(Severity.INFO)]) == 0
    assert calculate_risk_score([_finding(Severity.LOW)]) == 3
    assert calculate_risk_score([_finding(Severity.MEDIUM)]) == 10
    assert calculate_risk_score([_finding(Severity.HIGH)]) == 25
    assert calculate_risk_score([_finding(Severity.CRITICAL)]) == 50
    assert (
        calculate_risk_score(
            [_finding(Severity.CRITICAL), _finding(Severity.CRITICAL), _finding(Severity.HIGH)]
        )
        == 100
    )


def test_verdict_mapping_and_policy_flags() -> None:
    policy = load_policy(REPO_ROOT / "policy.example.yaml")
    assert policy.max_risk_score == 20

    assert determine_verdict([], 0, policy) == Verdict.ALLOW
    assert determine_verdict([_finding(Severity.LOW)], 3, policy) == Verdict.ALLOW
    assert determine_verdict(
        [_finding(Severity.MEDIUM), _finding(Severity.MEDIUM)], 20, policy
    ) == (Verdict.ALLOW)
    assert (
        determine_verdict(
            [_finding(Severity.MEDIUM), _finding(Severity.MEDIUM), _finding(Severity.LOW)],
            23,
            policy,
        )
        == Verdict.WARN
    )
    assert determine_verdict([_finding(Severity.HIGH)], 25, policy) == Verdict.BLOCK
    assert determine_verdict([_finding(Severity.CRITICAL)], 10, policy) == Verdict.BLOCK

    # Disabling block_on_critical still honors score threshold.
    relaxed = PolicyConfig(block_on_critical=False, max_risk_score=60)
    assert evaluate_policy([_finding(Severity.CRITICAL)], 10, relaxed) == Verdict.ALLOW
    assert evaluate_policy([_finding(Severity.CRITICAL)], 50, relaxed) == Verdict.BLOCK

    # Fail-closed semantic judge handling.
    strict_sem = PolicyConfig(fail_closed_on_semantic_error=True)
    assert (
        evaluate_policy([], 0, strict_sem, semantic_status=SemanticStatus.UNAVAILABLE)
        == Verdict.BLOCK
    )
    assert (
        evaluate_policy([], 0, strict_sem, semantic_status=SemanticStatus.INCONCLUSIVE)
        == Verdict.BLOCK
    )
    assert (
        evaluate_policy([], 0, strict_sem, semantic_status=SemanticStatus.COMPLETED)
        == Verdict.ALLOW
    )


def test_is_source_allowed() -> None:
    open_policy = PolicyConfig(allowed_domains=[])
    assert is_source_allowed("https://github.com/any/repo", open_policy)

    restricted = PolicyConfig(allowed_domains=["github.com/my-enterprise-org"])
    assert is_source_allowed("https://github.com/my-enterprise-org/skill-a", restricted)
    assert not is_source_allowed("https://github.com/evil-org/skill-a", restricted)


def test_run_static_scan_is_deterministic() -> None:
    target = REPO_ROOT / "tests" / "fixtures" / "malicious" / "m05_ssh_env_exfiltration"
    policy = load_policy(REPO_ROOT / "policy.example.yaml")

    report1 = run_static_scan(target, policy=policy)
    report2 = run_static_scan(target, policy=policy)

    assert report1.root_hash == report2.root_hash
    assert report1.risk_score == report2.risk_score
    assert report1.verdict == report2.verdict
    assert report1.findings == report2.findings
    assert report1.semantic_status == SemanticStatus.SKIPPED
