"""Unified skill scanning pipeline: Static -> Semantic -> Scoring -> Policy."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from core.hashing import hash_directory
from core.schemas import PolicyConfig, ScanReport, SemanticStatus
from engine.policy import evaluate_policy
from engine.scoring import build_summary, calculate_risk_score
from engine.semantic.ollama_judge import OllamaSemanticJudge
from engine.static import (
    AstScanner,
    BaseScanner,
    SecretScanner,
    UnicodeScanner,
    walk_skill_files,
)
from engine.static.base import sort_findings
from engine.supply_chain.osv_client import OsvClient


def scan_skill_directory(
    target_dir: Path | str,
    policy: PolicyConfig | None = None,
    source: str | None = None,
    *,
    enable_semantic: bool = True,
    semantic_judge: OllamaSemanticJudge | None = None,
    osv_client: OsvClient | None = None,
) -> ScanReport:
    """Orchestrate deterministic static analysis, optional local semantic judging, and scoring."""
    target_path = Path(target_dir)
    effective_policy = policy if policy is not None else PolicyConfig()

    root_hash, _ = hash_directory(target_path)
    scanned_files, system_findings = walk_skill_files(
        target_path,
        max_file_size_bytes=effective_policy.max_file_size_bytes,
    )

    scanners: list[BaseScanner] = [
        UnicodeScanner(),
        AstScanner(block_network_calls=effective_policy.block_network_calls),
        SecretScanner(),
    ]
    static_findings = []
    for scanner in scanners:
        static_findings.extend(scanner.scan(scanned_files))

    if enable_semantic:
        judge = semantic_judge if semantic_judge is not None else OllamaSemanticJudge()
        semantic_status, semantic_findings = judge.analyze_files(scanned_files)
    else:
        semantic_status = SemanticStatus.SKIPPED
        semantic_findings = []

    if effective_policy.air_gapped:
        osv_findings = []
    else:
        supply_chain_client = osv_client if osv_client is not None else OsvClient()
        osv_findings = supply_chain_client.scan_files(scanned_files, air_gapped=False)

    all_findings = sort_findings(
        [*system_findings, *static_findings, *semantic_findings, *osv_findings]
    )
    risk_score = calculate_risk_score(all_findings)
    verdict = evaluate_policy(
        findings=all_findings,
        risk_score=risk_score,
        policy=effective_policy,
        semantic_status=semantic_status,
    )

    return ScanReport(
        scan_id=f"scan-{uuid4().hex[:12]}",
        timestamp=datetime.now(UTC),
        source=source if source is not None else str(target_path),
        root_hash=root_hash,
        risk_score=risk_score,
        verdict=verdict,
        semantic_status=semantic_status,
        findings=all_findings,
        summary=build_summary(all_findings, risk_score, verdict),
    )
