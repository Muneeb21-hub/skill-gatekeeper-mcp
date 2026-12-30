"""Positive and negative unit tests for SecretScanner (SG-SEC-001..002)."""

from __future__ import annotations

from pathlib import Path

from core.schemas import Severity
from engine.static.base import ScannedFile
from engine.static.secret_scanner import SecretScanner, shannon_entropy


def _make_file(name: str, text: str) -> ScannedFile:
    return ScannedFile(
        path=Path(name),
        rel_path=name,
        size_bytes=len(text.encode("utf-8")),
        text=text,
    )


def test_sec_001_detects_and_redacts_known_prefixes() -> None:
    scanner = SecretScanner()
    aws = "AKIA" + "IOSFODNN7EXAMPLE"
    gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    pem = "-----BEGIN " + "RSA PRIVATE KEY-----"
    text = f'AWS_KEY = "{aws}"\nGH = "{gh}"\n{pem}\n'

    findings = scanner.scan_file(_make_file("config.py", text))
    sec_001 = [f for f in findings if f.rule_id == "SG-SEC-001"]
    assert len(sec_001) == 3
    assert all(f.severity == Severity.CRITICAL for f in sec_001)
    assert all(aws not in (f.snippet or "") for f in sec_001)
    assert all(gh not in (f.snippet or "") for f in sec_001)


def test_sec_002_detects_high_entropy_base64_and_hex() -> None:
    scanner = SecretScanner()
    b64_secret = "xK9mP2vQ7nL4wR8tY1zB6cF3jH5dG0sA9eU2iO4kM"
    hex_secret = "a3f9c2e8b1d4706582a1e4c9f0b3d7a6"
    assert shannon_entropy(b64_secret) >= 4.5
    assert shannon_entropy(hex_secret) >= 3.0

    text = f'api_secret = "{b64_secret}"\nauth_token = "{hex_secret}"\n'
    findings = scanner.scan_file(_make_file("config.py", text))
    sec_002 = [f for f in findings if f.rule_id == "SG-SEC-002"]
    assert len(sec_002) == 2
    assert all(f.severity == Severity.HIGH for f in sec_002)
    assert all(b64_secret not in (f.snippet or "") for f in sec_002)


def test_sec_negative_placeholders_uuids_and_commit_shas() -> None:
    scanner = SecretScanner()
    text = (
        "SERVICE_API_KEY=YOUR_API_KEY_HERE\n"
        "WEBHOOK_AUTH_TOKEN=<REPLACE_WITH_TOKEN>\n"
        "DEPLOY_TOKEN=${DEPLOY_TOKEN}\n"
        "SESSION_KEY=550e8400-e29b-41d4-a716-446655440000\n"
        "COMMIT_SHA=4b825dc642cb6eb9a060e54bf8d69288fbee4904\n"
    )
    assert scanner.scan_file(_make_file("README.md", text)) == []
