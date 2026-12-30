"""Phase 4 enterprise governance tests: SARIF 2.1.0, OSV.dev, Dockerfile, and CI workflow."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import yaml
from typer.testing import CliRunner

from cli.main import app
from core.schemas import PolicyConfig, Verdict
from engine.pipeline import scan_skill_directory
from engine.policy import load_policy
from engine.scoring import run_static_scan
from engine.supply_chain.osv_client import OsvClient
from exporters.sarif import SARIF_SCHEMA, SARIF_VERSION, export_sarif_json, scan_report_to_sarif

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_ROOT = REPO_ROOT / "tests" / "fixtures"
POLICY_PATH = REPO_ROOT / "policy.example.yaml"
runner = CliRunner()


def _write_policy(tmp_path: Path, **overrides) -> Path:
    data = {
        "max_risk_score": 20,
        "block_on_critical": True,
        "air_gapped": True,
        "audit_log_path": str(tmp_path / "audit.jsonl"),
    }
    data.update(overrides)
    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return policy_path


def test_sarif_export_structure_for_m05(tmp_path: Path) -> None:
    policy = load_policy(POLICY_PATH)
    report = run_static_scan(
        FIXTURES_ROOT / "malicious" / "m05_ssh_env_exfiltration",
        policy=policy,
    )
    sarif = scan_report_to_sarif(report)

    assert sarif["$schema"] == SARIF_SCHEMA
    assert sarif["version"] == SARIF_VERSION
    assert len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "skill-gatekeeper"

    rules = driver["rules"]
    rule_ids = {r["id"] for r in rules}
    assert {"SG-AST-002", "SG-AST-003"}.issubset(rule_ids)
    for rule in rules:
        assert rule["shortDescription"]["text"]
        assert rule["properties"]["security-severity"]

    results = run["results"]
    assert len(results) == len(report.findings)
    for result in results:
        idx = result["ruleIndex"]
        assert rules[idx]["id"] == result["ruleId"]
        loc = result["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == "tools/sync.py"
        assert loc["region"]["startLine"] >= 1

    out_path = tmp_path / "reports" / "m05.sarif"
    serialized = export_sarif_json(report, output_path=out_path)
    assert out_path.is_file()
    assert json.loads(serialized) == sarif


def test_cli_scan_format_sarif_and_output(tmp_path: Path) -> None:
    policy = _write_policy(tmp_path)
    sarif_out = tmp_path / "m05.sarif"

    res_block = runner.invoke(
        app,
        [
            "scan",
            str(FIXTURES_ROOT / "malicious" / "m05_ssh_env_exfiltration"),
            "--policy",
            str(policy),
            "--format",
            "sarif",
            "--output",
            str(sarif_out),
            "--no-semantic",
        ],
    )
    assert res_block.exit_code == 1
    assert sarif_out.is_file()
    data = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert data["version"] == "2.1.0"
    assert {r["ruleId"] for r in data["runs"][0]["results"]} >= {"SG-AST-002", "SG-AST-003"}

    res_ok = runner.invoke(
        app,
        [
            "scan",
            str(FIXTURES_ROOT / "benign" / "b01_markdown_formatter"),
            "--policy",
            str(policy),
            "--format",
            "sarif",
            "--no-semantic",
        ],
    )
    assert res_ok.exit_code == 0
    ok_sarif = json.loads(res_ok.stdout)
    assert ok_sarif["version"] == "2.1.0"
    assert ok_sarif["runs"][0]["results"] == []


def test_osv_air_gapped_bypass_and_mocked_cve_detection(tmp_path: Path) -> None:
    (tmp_path / "SKILL.md").write_text("---\nname: dep-demo\n---\n# Deps\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\ndependencies = ["urllib3==1.25.0"]\n',
        encoding="utf-8",
    )
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "demo", "dependencies": {"lodash": "^4.17.15"}}, indent=2),
        encoding="utf-8",
    )

    # Air-gapped=True MUST skip OSV completely.
    def fail_if_called(request: httpx.Request) -> httpx.Response:
        raise AssertionError("OSV.dev must never be called in air-gapped mode")

    air_gapped_report = scan_skill_directory(
        tmp_path,
        policy=PolicyConfig(air_gapped=True),
        enable_semantic=False,
        osv_client=OsvClient(transport=httpx.MockTransport(fail_if_called)),
    )
    assert air_gapped_report.verdict == Verdict.ALLOW
    assert air_gapped_report.findings == []

    # Air-gapped=False queries OSV batch endpoint and flags vulnerable packages.
    captured_queries: list[dict] = []

    def mock_osv_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_queries.extend(body["queries"])
        return httpx.Response(
            200,
            json={
                "results": [
                    {
                        "vulns": [
                            {
                                "id": "GHSA-req-0001",
                                "database_specific": {"severity": "HIGH"},
                            }
                        ]
                    },
                    {
                        "vulns": [
                            {
                                "id": "GHSA-url-0002",
                                "database_specific": {"severity": "CRITICAL"},
                            }
                        ]
                    },
                    {
                        "vulns": [
                            {
                                "id": "GHSA-lod-0003",
                                "database_specific": {"severity": "HIGH"},
                            }
                        ]
                    },
                ]
            },
        )

    online_report = scan_skill_directory(
        tmp_path,
        policy=PolicyConfig(air_gapped=False),
        enable_semantic=False,
        osv_client=OsvClient(transport=httpx.MockTransport(mock_osv_handler)),
    )
    assert len(captured_queries) == 3
    assert online_report.verdict == Verdict.BLOCK
    osv_findings = [f for f in online_report.findings if f.rule_id == "SG-OSV-001"]
    assert {f.file_path for f in osv_findings} == {
        "requirements.txt",
        "pyproject.toml",
        "package.json",
    }

    # Offline / network failure degrades gracefully without crashing.
    def offline_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("offline", request=request)

    offline_report = scan_skill_directory(
        tmp_path,
        policy=PolicyConfig(air_gapped=False),
        enable_semantic=False,
        osv_client=OsvClient(transport=httpx.MockTransport(offline_handler)),
    )
    assert offline_report.verdict == Verdict.ALLOW


def test_dockerfile_and_github_workflow_contracts() -> None:
    dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "AS builder" in dockerfile
    assert "AS runtime" in dockerfile
    assert "USER appuser" in dockerfile
    assert 'ENTRYPOINT ["skill-gatekeeper"]' in dockerfile

    workflow_path = REPO_ROOT / ".github" / "workflows" / "skill-security-gate.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    # PyYAML parses top-level YAML `on:` as boolean True.
    triggers = workflow.get("on", workflow.get(True, {}))
    assert "workflow_call" in triggers
    assert workflow["permissions"]["security-events"] == "write"
    steps = workflow["jobs"]["skill-security-gate"]["steps"]
    assert any(s.get("uses") == "github/codeql-action/upload-sarif@v3" for s in steps)
