"""Deterministic 0-100 risk scorer, verdict mapper, and static scan runner."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from core.hashing import hash_directory
from core.schemas import Finding, PolicyConfig, ScanReport, SemanticStatus, Severity, Verdict
from engine.policy import evaluate_policy
from engine.static import run_static_scanners

SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 50,
    Severity.HIGH: 25,
    Severity.MEDIUM: 10,
    Severity.LOW: 3,
    Severity.INFO: 0,
}


def calculate_risk_score(findings: list[Finding]) -> int:
    """Compute the deterministic 0-100 risk score capped at 100."""
    total = sum(SEVERITY_WEIGHTS[f.severity] for f in findings)
    return min(100, total)


def determine_verdict(
    findings: list[Finding],
    risk_score: int,
    policy: PolicyConfig | None = None,
    semantic_status: SemanticStatus = SemanticStatus.SKIPPED,
) -> Verdict:
    """Map findings and score to ALLOW, WARN, or BLOCK using policy defaults if omitted."""
    effective_policy = policy if policy is not None else PolicyConfig()
    return evaluate_policy(
        findings=findings,
        risk_score=risk_score,
        policy=effective_policy,
        semantic_status=semantic_status,
    )


def build_summary(findings: list[Finding], risk_score: int, verdict: Verdict) -> str:
    """Build a concise human-readable scan summary."""
    if not findings:
        return f"{verdict.value}: No findings detected (risk score {risk_score}/100)."

    counts: dict[Severity, int] = {sev: 0 for sev in Severity}
    for finding in findings:
        counts[finding.severity] += 1

    parts = [f"{counts[sev]} {sev.value}" for sev in Severity if counts[sev] > 0]
    return (
        f"{verdict.value}: {len(findings)} finding(s) ({', '.join(parts)}); "
        f"risk score {risk_score}/100."
    )


def run_static_scan(
    target_dir: Path,
    policy: PolicyConfig | None = None,
    source: str | None = None,
) -> ScanReport:
    """Run the deterministic static-only scan pipeline and return a ``ScanReport``."""
    effective_policy = policy if policy is not None else PolicyConfig()
    root_hash, _ = hash_directory(target_dir)
    findings = run_static_scanners(
        target_dir,
        max_file_size_bytes=effective_policy.max_file_size_bytes,
        block_network_calls=effective_policy.block_network_calls,
    )
    risk_score = calculate_risk_score(findings)
    verdict = determine_verdict(
        findings=findings,
        risk_score=risk_score,
        policy=effective_policy,
        semantic_status=SemanticStatus.SKIPPED,
    )
    return ScanReport(
        scan_id=f"scan-{uuid4().hex[:12]}",
        timestamp=datetime.now(UTC),
        source=source if source is not None else str(target_dir),
        root_hash=root_hash,
        risk_score=risk_score,
        verdict=verdict,
        semantic_status=SemanticStatus.SKIPPED,
        findings=findings,
        summary=build_summary(findings, risk_score, verdict),
    )
