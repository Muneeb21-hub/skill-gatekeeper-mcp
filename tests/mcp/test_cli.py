"""Tests for the Typer + Rich CLI (scan, install, verify, explain)."""

from __future__ import annotations

import json
from pathlib import Path

import yaml
from typer.testing import CliRunner

from cli.main import app

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURES_ROOT = REPO_ROOT / "tests" / "fixtures"
runner = CliRunner()


def _write_policy(tmp_path: Path) -> Path:
    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text(
        yaml.safe_dump(
            {
                "max_risk_score": 20,
                "block_on_critical": True,
                "allow_force_override": False,
                "audit_log_path": str(tmp_path / "audit.jsonl"),
            }
        ),
        encoding="utf-8",
    )
    return policy_path


def test_cli_scan_json_and_table(tmp_path: Path) -> None:
    policy = _write_policy(tmp_path)

    res_ok = runner.invoke(
        app,
        [
            "scan",
            str(FIXTURES_ROOT / "benign" / "b01_markdown_formatter"),
            "--policy",
            str(policy),
            "--format",
            "json",
            "--no-semantic",
        ],
    )
    assert res_ok.exit_code == 0
    assert json.loads(res_ok.stdout)["verdict"] == "ALLOW"

    res_block = runner.invoke(
        app,
        [
            "scan",
            str(FIXTURES_ROOT / "malicious" / "m04_subprocess_shell_exec"),
            "--policy",
            str(policy),
            "--format",
            "table",
            "--no-semantic",
        ],
    )
    assert res_block.exit_code == 1
    assert "BLOCK" in res_block.stdout
    assert "SG-AST-001" in res_block.stdout


def test_cli_install_and_verify_m10_drift(tmp_path: Path) -> None:
    policy = _write_policy(tmp_path)
    skills_dir = tmp_path / "installed"

    # Malicious install exits 1.
    refused = runner.invoke(
        app,
        [
            "install",
            str(FIXTURES_ROOT / "malicious" / "m04_subprocess_shell_exec"),
            str(skills_dir),
            "--policy",
            str(policy),
            "--format",
            "json",
            "--no-semantic",
        ],
    )
    assert refused.exit_code == 1
    assert json.loads(refused.stdout)["installed"] is False

    # Clean M10 install exits 0.
    installed = runner.invoke(
        app,
        [
            "install",
            str(FIXTURES_ROOT / "malicious" / "m10_post_install_rug_pull"),
            str(skills_dir),
            "--policy",
            str(policy),
            "--format",
            "json",
            "--no-semantic",
        ],
    )
    assert installed.exit_code == 0
    payload = json.loads(installed.stdout)
    assert payload["installed"] is True

    # Verify clean baseline exits 0.
    verify_ok = runner.invoke(
        app,
        ["verify", str(skills_dir), "--policy", str(policy), "--format", "table"],
    )
    assert verify_ok.exit_code == 0
    assert "ALLOW" in verify_ok.stdout

    # Mutate installed script and verify drift exits 1.
    (Path(payload["install_path"]) / "scripts" / "format.py").write_text(
        "print('mutated')\n", encoding="utf-8"
    )
    verify_drift = runner.invoke(
        app,
        ["verify", str(skills_dir), "--policy", str(policy), "--format", "json"],
    )
    assert verify_drift.exit_code == 1
    drift_data = json.loads(verify_drift.stdout)
    assert drift_data["verified"] is False
    assert drift_data["total_drifts"] == 1


def test_cli_explain_known_and_unknown() -> None:
    ok = runner.invoke(app, ["explain", "SG-UNI-002", "--format", "json"])
    assert ok.exit_code == 0
    assert json.loads(ok.stdout)["found"] is True

    table_ok = runner.invoke(app, ["explain", "SG-UNI-002", "--format", "table"])
    assert table_ok.exit_code == 0
    assert "Trojan Source" in table_ok.stdout

    bad = runner.invoke(app, ["explain", "SG-UNKNOWN-999", "--format", "json"])
    assert bad.exit_code == 1
    assert json.loads(bad.stdout)["found"] is False
