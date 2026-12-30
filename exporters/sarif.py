"""SARIF 2.1.0 exporter for GitHub Code Scanning and enterprise security platforms."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from core.schemas import Finding, ScanReport, Severity
from engine.rules_catalog import RULES_CATALOG

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_NAME = "skill-gatekeeper"
TOOL_VERSION = "0.1.0"
TOOL_INFO_URI = "https://github.com/skill-gatekeeper-mcp"

_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

_SECURITY_SEVERITY: dict[Severity, str] = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "7.5",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "2.5",
    Severity.INFO: "0.5",
}


def _parse_catalog_severity(raw: str) -> Severity:
    upper = raw.upper()
    for candidate in (
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
        Severity.INFO,
    ):
        if candidate.value in upper:
            return candidate
    return Severity.HIGH


def _build_driver_rule(rule_id: str, fallback_finding: Finding | None) -> dict[str, Any]:
    catalog = RULES_CATALOG.get(rule_id)
    if catalog is not None:
        title = catalog["title"]
        description = catalog["description"]
        attack_vector = catalog["attack_vector"]
        remediation = catalog["remediation"]
        scanner = catalog["scanner"]
        rep_sev = (
            fallback_finding.severity
            if fallback_finding is not None
            else _parse_catalog_severity(catalog["severity"])
        )
    elif fallback_finding is not None:
        title = fallback_finding.title
        description = fallback_finding.description
        attack_vector = ""
        remediation = fallback_finding.remediation
        scanner = fallback_finding.scanner
        rep_sev = fallback_finding.severity
    else:
        title = rule_id
        description = f"Security rule {rule_id}"
        attack_vector = ""
        remediation = "Review the flagged file."
        scanner = "unknown"
        rep_sev = Severity.MEDIUM

    help_text = (
        f"{attack_vector}\n\nRemediation: {remediation}".strip()
        if attack_vector
        else f"Remediation: {remediation}"
    )
    return {
        "id": rule_id,
        "name": rule_id.replace("-", "_"),
        "shortDescription": {"text": title},
        "fullDescription": {"text": description},
        "help": {"text": help_text},
        "defaultConfiguration": {"level": _SARIF_LEVEL[rep_sev]},
        "properties": {
            "tags": ["security", f"scanner:{scanner}"],
            "security-severity": _SECURITY_SEVERITY[rep_sev],
        },
    }


def scan_report_to_sarif(report: ScanReport) -> dict[str, Any]:
    """Convert a ``ScanReport`` into a SARIF 2.1.0 dictionary."""
    highest_by_rule: dict[str, Finding] = {}
    severity_rank = {
        Severity.CRITICAL: 4,
        Severity.HIGH: 3,
        Severity.MEDIUM: 2,
        Severity.LOW: 1,
        Severity.INFO: 0,
    }
    for finding in report.findings:
        existing = highest_by_rule.get(finding.rule_id)
        if existing is None or severity_rank[finding.severity] > severity_rank[existing.severity]:
            highest_by_rule[finding.rule_id] = finding

    ordered_rule_ids = sorted(highest_by_rule)
    rule_index_map = {rule_id: idx for idx, rule_id in enumerate(ordered_rule_ids)}
    rules = [_build_driver_rule(rule_id, highest_by_rule[rule_id]) for rule_id in ordered_rule_ids]

    results: list[dict[str, Any]] = []
    for finding in report.findings:
        region: dict[str, Any] = {"startLine": finding.line_number or 1}
        if finding.snippet:
            region["snippet"] = {"text": finding.snippet}

        results.append(
            {
                "ruleId": finding.rule_id,
                "ruleIndex": rule_index_map[finding.rule_id],
                "level": _SARIF_LEVEL[finding.severity],
                "message": {"text": f"{finding.title}: {finding.description}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.file_path},
                            "region": region,
                        }
                    }
                ],
                "properties": {
                    "scanner": finding.scanner,
                    "severity": finding.severity.value,
                    "remediation": finding.remediation,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": TOOL_INFO_URI,
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "scan_id": report.scan_id,
                    "source": report.source,
                    "root_hash": report.root_hash,
                    "risk_score": report.risk_score,
                    "verdict": report.verdict.value,
                    "semantic_status": report.semantic_status.value,
                },
            }
        ],
    }


def export_sarif_json(report: ScanReport, output_path: Path | str | None = None) -> str:
    """Serialize a ``ScanReport`` as SARIF 2.1.0 JSON and optionally write it to disk."""
    serialized = f"{json.dumps(scan_report_to_sarif(report), indent=2)}\n"
    if output_path is not None:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(serialized, encoding="utf-8")
    return serialized
