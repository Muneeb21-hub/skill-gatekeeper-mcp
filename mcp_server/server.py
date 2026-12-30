"""FastMCP 4.2+ security gatekeeper server (strictly stdio-safe; zero stdout logging)."""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Any

from fastmcp import FastMCP

from core.acquisition import (
    AcquisitionError,
    PathTraversalError,
    acquire_skill,
    atomic_copy_skill,
    validate_safe_subpath,
)
from core.audit_log import record_audit_event
from core.lockfile import pin_skill_to_lockfile, verify_installed_directory
from core.schemas import ScanReport, Verdict
from engine.pipeline import scan_skill_directory
from engine.policy import load_policy
from engine.rules_catalog import explain_rule
from engine.semantic.ollama_judge import OllamaSemanticJudge
from engine.supply_chain.osv_client import OsvClient

# Configure logger exclusively on stderr so stdio JSON-RPC framing is never corrupted.
logger = logging.getLogger("skill_gatekeeper.mcp")
if not logger.handlers:
    _stderr_handler = logging.StreamHandler(sys.stderr)
    _stderr_handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    logger.addHandler(_stderr_handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False

mcp = FastMCP(
    "skill-gatekeeper",
    instructions=(
        "Enterprise security gatekeeper for AI agent skills. Audit skills before installation, "
        "enforce policy blocks, verify SHA-256 lockfiles for rug-pull tampering, and explain SG-* "
        "security rules."
    ),
)


def _compact_findings(report: ScanReport, limit: int = 25) -> list[dict[str, Any]]:
    """Format concise finding objects suitable for LLM tool-response budgets."""
    return [
        {
            "rule_id": f.rule_id,
            "scanner": f.scanner,
            "severity": f.severity.value,
            "file_path": f.file_path,
            "line_number": f.line_number,
            "title": f.title,
            "remediation": f.remediation,
        }
        for f in report.findings[:limit]
    ]


def audit_skill_with_report(
    source: str,
    policy_path: str | None = None,
    *,
    enable_semantic: bool = True,
    semantic_judge: OllamaSemanticJudge | None = None,
    osv_client: OsvClient | None = None,
) -> tuple[ScanReport, str]:
    """Acquire and scan a skill source, recording the audit log and returning the full report."""
    policy = load_policy(policy_path)
    with acquire_skill(source, policy=policy) as acquired:
        report = scan_skill_directory(
            acquired.path,
            policy=policy,
            source=source,
            enable_semantic=enable_semantic,
            semantic_judge=semantic_judge,
            osv_client=osv_client,
        )
        skill_name = acquired.skill_name

    record_audit_event(
        policy.audit_log_path,
        action="audit_skill",
        source=source,
        root_hash=report.root_hash,
        risk_score=report.risk_score,
        verdict=report.verdict,
        details={
            "scan_id": report.scan_id,
            "skill_name": skill_name,
            "semantic_status": report.semantic_status.value,
            "finding_count": len(report.findings),
        },
    )
    return report, skill_name


def perform_audit_skill(
    source: str,
    policy_path: str | None = None,
    *,
    enable_semantic: bool = True,
    semantic_judge: OllamaSemanticJudge | None = None,
    osv_client: OsvClient | None = None,
) -> dict[str, Any]:
    """Acquire and scan a skill source, returning a compact LLM-friendly summary dict."""
    report, skill_name = audit_skill_with_report(
        source=source,
        policy_path=policy_path,
        enable_semantic=enable_semantic,
        semantic_judge=semantic_judge,
        osv_client=osv_client,
    )

    return {
        "scan_id": report.scan_id,
        "skill_name": skill_name,
        "source": source,
        "root_hash": report.root_hash,
        "risk_score": report.risk_score,
        "verdict": report.verdict.value,
        "semantic_status": report.semantic_status.value,
        "finding_count": len(report.findings),
        "truncated_findings": len(report.findings) > 25,
        "summary": report.summary,
        "findings": _compact_findings(report),
    }


def perform_install_verified_skill(
    source: str,
    target_dir: str,
    policy_path: str | None = None,
    force: bool = False,
    *,
    enable_semantic: bool = True,
    semantic_judge: OllamaSemanticJudge | None = None,
) -> dict[str, Any]:
    """Run an internal security audit before atomically installing and lockfile-pinning a skill."""
    if not target_dir or "\x00" in target_dir:
        raise PathTraversalError(f"Invalid target directory: {target_dir!r}")

    policy = load_policy(policy_path)
    target_root = Path(target_dir).expanduser().resolve()

    with acquire_skill(source, policy=policy) as acquired:
        install_dest = validate_safe_subpath(target_root, acquired.skill_name)
        report = scan_skill_directory(
            acquired.path,
            policy=policy,
            source=source,
            enable_semantic=enable_semantic,
            semantic_judge=semantic_judge,
        )

        blocked_by_policy = (report.verdict == Verdict.BLOCK) or (
            report.risk_score > policy.max_risk_score
        )
        override_applied = False

        if blocked_by_policy:
            if force and policy.allow_force_override:
                override_applied = True
                logger.warning(
                    "Force override applied for '%s' (verdict=%s, score=%d)",
                    source,
                    report.verdict.value,
                    report.risk_score,
                )
            else:
                reason = (
                    f"Blocked by security gate (verdict={report.verdict.value}, "
                    f"risk_score={report.risk_score}/{policy.max_risk_score})."
                )
                if force and not policy.allow_force_override:
                    reason += " Policy allow_force_override is false; force=True was rejected."
                record_audit_event(
                    policy.audit_log_path,
                    action="install_verified_skill",
                    source=source,
                    root_hash=report.root_hash,
                    risk_score=report.risk_score,
                    verdict=report.verdict,
                    force_override=False,
                    details={
                        "installed": False,
                        "skill_name": acquired.skill_name,
                        "force_requested": force,
                        "allow_force_override": policy.allow_force_override,
                    },
                )
                return {
                    "installed": False,
                    "blocked": True,
                    "skill_name": acquired.skill_name,
                    "source": source,
                    "root_hash": report.root_hash,
                    "risk_score": report.risk_score,
                    "verdict": report.verdict.value,
                    "semantic_status": report.semantic_status.value,
                    "force_override": False,
                    "reason": reason,
                    "summary": report.summary,
                    "blocking_findings": _compact_findings(report),
                }

        target_root.mkdir(parents=True, exist_ok=True)
        atomic_copy_skill(acquired.path, install_dest)
        lockfile_path = target_root / "skill-lock.json"
        lock_entry = pin_skill_to_lockfile(
            lockfile_path,
            skill_name=acquired.skill_name,
            source=source,
            installed_dir=install_dest,
            risk_score=report.risk_score,
        )

    record_audit_event(
        policy.audit_log_path,
        action="install_verified_skill",
        source=source,
        root_hash=lock_entry.root_hash,
        risk_score=report.risk_score,
        verdict=report.verdict,
        force_override=override_applied,
        details={
            "installed": True,
            "skill_name": lock_entry.skill_name,
            "install_path": str(install_dest),
            "lockfile_path": str(lockfile_path),
            "file_count": len(lock_entry.hashes),
        },
    )

    return {
        "installed": True,
        "blocked": False,
        "skill_name": lock_entry.skill_name,
        "source": source,
        "install_path": str(install_dest),
        "lockfile_path": str(lockfile_path),
        "root_hash": lock_entry.root_hash,
        "risk_score": report.risk_score,
        "verdict": report.verdict.value,
        "semantic_status": report.semantic_status.value,
        "force_override": override_applied,
        "summary": report.summary,
    }


def perform_verify_installed_skills(
    skills_dir: str,
    lockfile_path: str = "skill-lock.json",
    policy_path: str | None = None,
) -> dict[str, Any]:
    """Re-hash installed skills against ``skill-lock.json`` and log any tamper drift."""
    policy = load_policy(policy_path)
    skills_root = Path(skills_dir).expanduser().resolve()
    lock_path = Path(lockfile_path)
    if not lock_path.is_absolute() and not lock_path.exists():
        lock_path = skills_root / lockfile_path
    lock_path = lock_path.resolve()

    skills_checked, drifts = verify_installed_directory(skills_root, lock_path)
    total_drifts = sum(len(items) for items in drifts.values())
    verified = total_drifts == 0
    verdict = Verdict.ALLOW if verified else Verdict.BLOCK

    record_audit_event(
        policy.audit_log_path,
        action="verify_installed_skills",
        source=str(skills_root),
        verdict=verdict,
        details={
            "lockfile_path": str(lock_path),
            "skills_checked": skills_checked,
            "total_drifts": total_drifts,
            "drifted_skills": sorted(drifts),
        },
    )

    return {
        "verified": verified,
        "verdict": verdict.value,
        "skills_dir": str(skills_root),
        "lockfile_path": str(lock_path),
        "skills_checked": skills_checked,
        "total_drifts": total_drifts,
        "drifts_by_skill": {
            skill: [drift.model_dump() for drift in items] for skill, items in drifts.items()
        },
    }


def perform_explain_finding(rule_id: str) -> dict[str, Any]:
    """Return description, severity, attack vector, and remediation for SG-* rules."""
    return explain_rule(rule_id)


@mcp.tool
def audit_skill(source: str, policy_path: str | None = None) -> dict[str, Any]:
    """Scan a local skill path, archive, or GitHub URL without installing it.

    Runs the deterministic static engine and optional local Ollama semantic judge inside an
    isolated temporary directory, cleans up temp files automatically, and logs the audit event.
    """
    try:
        return perform_audit_skill(source=source, policy_path=policy_path)
    except (AcquisitionError, PathTraversalError, FileNotFoundError) as exc:
        logger.warning("audit_skill rejected source '%s': %s", source, exc)
        return {"error": str(exc), "verdict": Verdict.BLOCK.value, "source": source}


@mcp.tool
def install_verified_skill(
    source: str,
    target_dir: str,
    policy_path: str | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Audit a skill internally, enforce policy gates, install atomically, and pin skill-lock.json.

    Always runs a fresh internal audit and never trusts caller-supplied scan reports. Refuses to
    write files when blocked unless policy.allow_force_override is explicitly true and force=True.
    """
    try:
        return perform_install_verified_skill(
            source=source,
            target_dir=target_dir,
            policy_path=policy_path,
            force=force,
        )
    except (AcquisitionError, PathTraversalError, FileNotFoundError) as exc:
        logger.warning("install_verified_skill rejected '%s': %s", source, exc)
        return {
            "installed": False,
            "blocked": True,
            "verdict": Verdict.BLOCK.value,
            "source": source,
            "error": str(exc),
        }


@mcp.tool
def verify_installed_skills(
    skills_dir: str,
    lockfile_path: str = "skill-lock.json",
) -> dict[str, Any]:
    """Verify SHA-256 hashes of all installed skills against skill-lock.json.

    Detects MODIFIED, ADDED_UNTRACKED_FILE, and MISSING files to catch post-install tampering.
    """
    try:
        return perform_verify_installed_skills(skills_dir=skills_dir, lockfile_path=lockfile_path)
    except (AcquisitionError, PathTraversalError, FileNotFoundError) as exc:
        logger.warning("verify_installed_skills failed for '%s': %s", skills_dir, exc)
        return {
            "verified": False,
            "verdict": Verdict.BLOCK.value,
            "skills_dir": skills_dir,
            "error": str(exc),
        }


@mcp.tool
def explain_finding(rule_id: str) -> dict[str, Any]:
    """Explain the severity, attack vector, and remediation steps for any SG-* rule ID."""
    return perform_explain_finding(rule_id)


def main() -> None:
    """Start the FastMCP gatekeeper server over stdio with banner disabled."""
    mcp.run(transport="stdio", show_banner=False)
