"""Secret prefix and Shannon entropy scanner (SG-SEC-001..002)."""

from __future__ import annotations

import math
import re
from collections import Counter

from core.schemas import Finding, Severity
from engine.static.base import BaseScanner, ScannedFile, make_snippet

_KNOWN_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("openai_api_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("private_key_header", re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")),
)

_SUSPICIOUS_NAME_TOKENS: tuple[str, ...] = (
    "key",
    "token",
    "secret",
    "auth",
    "password",
    "passwd",
    "pwd",
    "credential",
)

_ASSIGNMENT_RE = re.compile(
    r"""^\s*(?:export\s+)?['"]?([A-Za-z_][A-Za-z0-9_.-]*)['"]?\s*[:=]\s*(.+?)\s*$"""
)

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_TOKEN_RE = re.compile(r"^[0-9a-fA-F]{32,}$")
_BASE64_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/=_-]{20,}$")

_PLACEHOLDER_MARKERS: tuple[str, ...] = (
    "YOUR_",
    "REPLACE_",
    "PLACEHOLDER",
    "EXAMPLE",
    "CHANGEME",
    "DUMMY",
    "TODO",
    "INSERT_",
    "***",
)


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    length = len(value)
    counts = Counter(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _redact(secret: str) -> str:
    prefix = secret[:4] if len(secret) > 8 else ""
    return f"{prefix}***REDACTED***"


def _strip_assignment_value(raw: str) -> str:
    value = raw.strip().rstrip(",;")
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    # Ignore trailing inline comments on unquoted values.
    if " #" in value:
        value = value.split(" #", 1)[0].strip()
    return value


def _is_placeholder(value: str) -> bool:
    if not value:
        return True
    if value.startswith("<") and value.endswith(">"):
        return True
    if value.startswith("${") and value.endswith("}"):
        return True
    if _UUID_RE.match(value):
        return True
    upper = value.upper()
    return any(marker in upper for marker in _PLACEHOLDER_MARKERS)


class SecretScanner(BaseScanner):
    """Detects hardcoded known secret prefixes and high-entropy credential assignments."""

    name = "secret"

    def scan_file(self, scanned_file: ScannedFile) -> list[Finding]:
        findings: list[Finding] = []
        for line_num, line in enumerate(scanned_file.text.splitlines(), start=1):
            matched_values: set[str] = set()

            # SG-SEC-001: Known secret prefixes and private key headers.
            for secret_kind, pattern in _KNOWN_SECRET_PATTERNS:
                for match in pattern.finditer(line):
                    secret_value = match.group(0)
                    matched_values.add(secret_value)
                    redacted_line = line.replace(secret_value, _redact(secret_value))
                    findings.append(
                        Finding(
                            rule_id="SG-SEC-001",
                            scanner=self.name,
                            severity=Severity.CRITICAL,
                            title=f"Hardcoded secret detected ({secret_kind})",
                            description=(
                                f"Detected a known credential format ({secret_kind}) committed "
                                "directly inside the skill package."
                            ),
                            file_path=scanned_file.rel_path,
                            line_number=line_num,
                            snippet=make_snippet(redacted_line),
                            remediation=(
                                "Remove hardcoded credentials and inject secrets via runtime "
                                "environment variables or a secret manager."
                            ),
                            metadata={"secret_kind": secret_kind},
                        )
                    )

            # SG-SEC-002: High Shannon entropy values assigned to suspicious names.
            assignment = _ASSIGNMENT_RE.match(line)
            if assignment is None:
                continue
            var_name, raw_value = assignment.group(1), assignment.group(2)
            lower_name = var_name.lower()
            if not any(token in lower_name for token in _SUSPICIOUS_NAME_TOKENS):
                continue

            value = _strip_assignment_value(raw_value)
            if value in matched_values or any(mv in value for mv in matched_values):
                continue
            if _is_placeholder(value):
                continue

            entropy = shannon_entropy(value)
            kind: str | None = None
            threshold = 0.0

            if _HEX_TOKEN_RE.match(value) and entropy >= 3.0:
                kind = "hex"
                threshold = 3.0
            elif _BASE64_TOKEN_RE.match(value) and entropy >= 4.5:
                kind = "base64"
                threshold = 4.5

            if kind is None:
                continue

            redacted_line = line.replace(value, _redact(value))
            findings.append(
                Finding(
                    rule_id="SG-SEC-002",
                    scanner=self.name,
                    severity=Severity.HIGH,
                    title=f"High-entropy secret assigned to '{var_name}'",
                    description=(
                        f"Assigned a {len(value)}-character {kind}-like value with Shannon "
                        f"entropy {entropy:.2f} (threshold >= {threshold:.1f}) to '{var_name}'."
                    ),
                    file_path=scanned_file.rel_path,
                    line_number=line_num,
                    snippet=make_snippet(redacted_line),
                    remediation=(
                        "Replace hardcoded secret values with placeholders or load them from "
                        "environment variables at runtime."
                    ),
                    metadata={
                        "variable": var_name,
                        "token_kind": kind,
                        "length": len(value),
                        "entropy": round(entropy, 2),
                    },
                )
            )

        return findings
