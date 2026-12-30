"""Typer + Rich command-line interface for Skill Security Gatekeeper."""

from __future__ import annotations

import json
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from core.acquisition import AcquisitionError, PathTraversalError
from exporters.sarif import export_sarif_json
from mcp_server.server import (
    audit_skill_with_report,
    perform_explain_finding,
    perform_install_verified_skill,
    perform_verify_installed_skills,
)

app = typer.Typer(
    name="skill-gatekeeper",
    help="Enterprise security scanner and install-time gatekeeper for AI agent skills.",
    no_args_is_help=True,
)
console = Console()


class OutputFormat(StrEnum):
    TABLE = "table"
    JSON = "json"
    SARIF = "sarif"


def _verdict_style(verdict: str) -> str:
    if verdict == "ALLOW":
        return "bold green"
    if verdict == "WARN":
        return "bold yellow"
    return "bold red"


def _emit_json(payload: dict[str, Any]) -> None:
    typer.echo(json.dumps(payload, indent=2))


def _render_findings_table(findings: list[dict[str, Any]], title: str = "Findings") -> None:
    table = Table(title=title, show_lines=False)
    table.add_column("Rule ID", style="cyan", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Scanner", no_wrap=True)
    table.add_column("Location")
    table.add_column("Title")
    for item in findings:
        line = f":{item['line_number']}" if item.get("line_number") else ""
        sev = item["severity"]
        sev_style = "bold red" if sev == "CRITICAL" else "red" if sev == "HIGH" else "yellow"
        table.add_row(
            item["rule_id"],
            f"[{sev_style}]{sev}[/{sev_style}]",
            item["scanner"],
            f"{item['file_path']}{line}",
            item["title"],
        )
    console.print(table)


@app.command()
def scan(
    source: Annotated[str, typer.Argument(help="Local path, archive, or GitHub URL to scan.")],
    policy: Annotated[Path | None, typer.Option("--policy", help="Path to policy YAML.")] = None,
    fmt: Annotated[
        OutputFormat, typer.Option("--format", help="Output format: table, json, or sarif.")
    ] = OutputFormat.TABLE,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write JSON or SARIF output to a file.")
    ] = None,
    no_semantic: Annotated[
        bool, typer.Option("--no-semantic", help="Skip optional local Ollama semantic judge.")
    ] = False,
) -> None:
    """Scan a skill source without installing it."""
    try:
        report, skill_name = audit_skill_with_report(
            source=source,
            policy_path=str(policy) if policy is not None else None,
            enable_semantic=not no_semantic,
        )
    except (AcquisitionError, PathTraversalError, FileNotFoundError) as exc:
        if fmt in {OutputFormat.JSON, OutputFormat.SARIF}:
            _emit_json({"error": str(exc), "verdict": "BLOCK", "source": source})
        else:
            console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    result = {
        "scan_id": report.scan_id,
        "skill_name": skill_name,
        "source": source,
        "root_hash": report.root_hash,
        "risk_score": report.risk_score,
        "verdict": report.verdict.value,
        "semantic_status": report.semantic_status.value,
        "finding_count": len(report.findings),
        "summary": report.summary,
        "findings": [
            {
                "rule_id": f.rule_id,
                "scanner": f.scanner,
                "severity": f.severity.value,
                "file_path": f.file_path,
                "line_number": f.line_number,
                "title": f.title,
                "remediation": f.remediation,
            }
            for f in report.findings
        ],
    }

    if fmt == OutputFormat.SARIF:
        sarif_text = export_sarif_json(report, output_path=output)
        if output is None:
            typer.echo(sarif_text, nl=False)
    elif fmt == OutputFormat.JSON:
        rendered = f"{json.dumps(result, indent=2)}\n"
        if output is not None:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(rendered, encoding="utf-8")
        else:
            typer.echo(rendered, nl=False)
    else:
        v_style = _verdict_style(result["verdict"])
        console.print(
            Panel(
                f"Verdict: [{v_style}]{result['verdict']}[/{v_style}]\n"
                f"Risk Score: [bold]{result['risk_score']}/100[/bold]\n"
                f"Semantic Status: {result['semantic_status']}\n"
                f"Root Hash: {result['root_hash'][:16]}...\n"
                f"Summary: {result['summary']}",
                title=f"Scan Result — {result['skill_name']}",
            )
        )
        if result["findings"]:
            _render_findings_table(result["findings"])

    if result["verdict"] == "BLOCK":
        raise typer.Exit(code=1)


@app.command()
def install(
    source: Annotated[str, typer.Argument(help="Local path, archive, or GitHub URL.")],
    target_dir: Annotated[Path, typer.Argument(help="Destination skills directory.")],
    policy: Annotated[Path | None, typer.Option("--policy", help="Path to policy YAML.")] = None,
    force: Annotated[
        bool, typer.Option("--force", help="Request override (requires policy opt-in).")
    ] = False,
    fmt: Annotated[
        OutputFormat, typer.Option("--format", help="Output format: table or json.")
    ] = OutputFormat.TABLE,
    no_semantic: Annotated[
        bool, typer.Option("--no-semantic", help="Skip optional local Ollama semantic judge.")
    ] = False,
) -> None:
    """Audit, gate, atomically install, and lockfile-pin a skill."""
    try:
        result = perform_install_verified_skill(
            source=source,
            target_dir=str(target_dir),
            policy_path=str(policy) if policy is not None else None,
            force=force,
            enable_semantic=not no_semantic,
        )
    except (AcquisitionError, PathTraversalError, FileNotFoundError) as exc:
        if fmt == OutputFormat.JSON:
            _emit_json({"installed": False, "blocked": True, "error": str(exc), "source": source})
        else:
            console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    if fmt == OutputFormat.JSON:
        _emit_json(result)
    else:
        v_style = _verdict_style(result["verdict"])
        status_label = "INSTALLED" if result["installed"] else "REFUSED"
        lines = [
            f"Status: [bold]{status_label}[/bold]",
            f"Verdict: [{v_style}]{result['verdict']}[/{v_style}]",
            f"Risk Score: {result['risk_score']}/100",
        ]
        if result["installed"]:
            lines.append(f"Install Path: {result['install_path']}")
            lines.append(f"Lockfile: {result['lockfile_path']}")
            if result["force_override"]:
                lines.append("[bold yellow]Force override recorded in audit log.[/bold yellow]")
        else:
            lines.append(f"Reason: {result['reason']}")
        console.print(Panel("\n".join(lines), title=f"Install — {result['skill_name']}"))
        if not result["installed"] and result.get("blocking_findings"):
            _render_findings_table(result["blocking_findings"], title="Blocking Findings")

    if not result["installed"]:
        raise typer.Exit(code=1)


@app.command()
def verify(
    skills_dir: Annotated[Path, typer.Argument(help="Installed skills directory.")],
    lockfile: Annotated[Path, typer.Option("--lockfile", help="Path to skill-lock.json.")] = Path(
        "skill-lock.json"
    ),
    policy: Annotated[Path | None, typer.Option("--policy", help="Path to policy YAML.")] = None,
    fmt: Annotated[
        OutputFormat, typer.Option("--format", help="Output format: table or json.")
    ] = OutputFormat.TABLE,
) -> None:
    """Verify installed skill integrity against skill-lock.json."""
    try:
        result = perform_verify_installed_skills(
            skills_dir=str(skills_dir),
            lockfile_path=str(lockfile),
            policy_path=str(policy) if policy is not None else None,
        )
    except (AcquisitionError, PathTraversalError, FileNotFoundError) as exc:
        if fmt == OutputFormat.JSON:
            _emit_json({"verified": False, "verdict": "BLOCK", "error": str(exc)})
        else:
            console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    if fmt == OutputFormat.JSON:
        _emit_json(result)
    else:
        v_style = _verdict_style(result["verdict"])
        console.print(
            Panel(
                f"Verified: [bold]{result['verified']}[/bold]\n"
                f"Verdict: [{v_style}]{result['verdict']}[/{v_style}]\n"
                f"Skills Checked: {result['skills_checked']}\n"
                f"Total Drifts: {result['total_drifts']}",
                title="Lockfile Integrity Verification",
            )
        )
        if result["drifts_by_skill"]:
            table = Table(title="Tamper Drift Detected")
            table.add_column("Skill", style="cyan")
            table.add_column("File")
            table.add_column("Status", style="bold red")
            for skill_name, drifts in result["drifts_by_skill"].items():
                for drift in drifts:
                    table.add_row(skill_name, drift["file_path"], drift["status"])
            console.print(table)

    if not result["verified"]:
        raise typer.Exit(code=1)


@app.command()
def explain(
    rule_id: Annotated[str, typer.Argument(help="Rule ID to explain (e.g. SG-AST-001).")],
    fmt: Annotated[
        OutputFormat, typer.Option("--format", help="Output format: table or json.")
    ] = OutputFormat.TABLE,
) -> None:
    """Display description, attack vector, and remediation for an SG-* rule ID."""
    result = perform_explain_finding(rule_id)

    if fmt == OutputFormat.JSON:
        _emit_json(result)
    elif result["found"]:
        console.print(
            Panel(
                f"Severity: [bold]{result['severity']}[/bold]\n"
                f"Scanner: {result['scanner']}\n\n"
                f"[bold]Description:[/bold] {result['description']}\n\n"
                f"[bold]Attack Vector:[/bold] {result['attack_vector']}\n\n"
                f"[bold]Remediation:[/bold] {result['remediation']}",
                title=f"{result['rule_id']} — {result['title']}",
            )
        )
    else:
        console.print(f"[bold red]{result['error']}[/bold red]")

    if not result["found"]:
        raise typer.Exit(code=1)
