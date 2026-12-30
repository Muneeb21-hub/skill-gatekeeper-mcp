"""Policy YAML loader and deterministic verdict evaluator."""

from __future__ import annotations

from pathlib import Path

import yaml

from core.schemas import Finding, PolicyConfig, SemanticStatus, Severity, Verdict


def load_policy(policy_path: Path | str | None = None) -> PolicyConfig:
    """Load and validate a YAML policy file, or return defaults when ``policy_path`` is None."""
    if policy_path is None:
        return PolicyConfig()

    path = Path(policy_path)
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    return PolicyConfig.model_validate(raw or {})


def evaluate_policy(
    findings: list[Finding],
    risk_score: int,
    policy: PolicyConfig,
    semantic_status: SemanticStatus = SemanticStatus.SKIPPED,
) -> Verdict:
    """Evaluate findings and risk score against ``policy`` to produce ALLOW, WARN, or BLOCK."""
    if policy.fail_closed_on_semantic_error and semantic_status in {
        SemanticStatus.UNAVAILABLE,
        SemanticStatus.INCONCLUSIVE,
    }:
        return Verdict.BLOCK

    has_critical = any(f.severity == Severity.CRITICAL for f in findings)
    if policy.block_on_critical and has_critical:
        return Verdict.BLOCK

    if risk_score >= 50:
        return Verdict.BLOCK

    has_high = any(f.severity == Severity.HIGH for f in findings)
    if has_high and risk_score > policy.max_risk_score:
        return Verdict.BLOCK

    if risk_score > policy.max_risk_score:
        return Verdict.WARN

    return Verdict.ALLOW


def is_source_allowed(source: str, policy: PolicyConfig) -> bool:
    """Return True if ``source`` is permitted under ``policy.allowed_domains``."""
    if not policy.allowed_domains:
        return True
    normalized = source.strip().lower().removeprefix("https://").removeprefix("http://")
    for allowed in policy.allowed_domains:
        pattern = allowed.strip().lower().removeprefix("https://").removeprefix("http://")
        if normalized == pattern or normalized.startswith(f"{pattern}/"):
            return True
    return False
