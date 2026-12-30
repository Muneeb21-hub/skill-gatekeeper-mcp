"""Canonical registry of SG-* security rules, attack vectors, and remediations."""

from __future__ import annotations

from typing import Any

RULES_CATALOG: dict[str, dict[str, str]] = {
    "SG-UNI-001": {
        "rule_id": "SG-UNI-001",
        "scanner": "unicode",
        "severity": "HIGH / CRITICAL",
        "title": "Hidden zero-width Unicode characters",
        "description": (
            "Invisible zero-width characters (U+200B, U+200C, U+200D, in-body U+FEFF) "
            "were found inside skill instructions or code."
        ),
        "attack_vector": (
            "Steganographic prompt injection or token splitting that hides malicious "
            "instructions from human reviewers."
        ),
        "remediation": "Remove all unnecessary zero-width characters from skill files.",
    },
    "SG-UNI-002": {
        "rule_id": "SG-UNI-002",
        "scanner": "unicode",
        "severity": "CRITICAL",
        "title": "Bidirectional (BiDi) override control character",
        "description": (
            "BiDi override or isolate codepoints (U+202A-U+202E, U+2066-U+2069) were "
            "detected in source code or documentation."
        ),
        "attack_vector": (
            "Trojan Source attack that visually reorders code or instructions so reviewers "
            "see benign logic while the interpreter runs malicious logic."
        ),
        "remediation": "Delete all BiDi override and isolate control characters immediately.",
    },
    "SG-UNI-003": {
        "rule_id": "SG-UNI-003",
        "scanner": "unicode",
        "severity": "HIGH / CRITICAL",
        "title": "Encoded Base64 or hex payload (>64 characters)",
        "description": (
            "A high-entropy Base64 or hexadecimal blob longer than 64 characters was "
            "embedded in Markdown, configuration, or scripts."
        ),
        "attack_vector": (
            "Payload obfuscation concealing reverse shells, downloader scripts, or "
            "encoded prompt injections from naive text inspection."
        ),
        "remediation": "Replace opaque encoded blobs with plain, auditable source code or text.",
    },
    "SG-AST-001": {
        "rule_id": "SG-AST-001",
        "scanner": "ast",
        "severity": "CRITICAL",
        "title": "Direct code or shell execution sink",
        "description": (
            "Calls dangerous execution sinks such as eval, exec, compile, os.system, "
            "subprocess with shell=True, new Function, or piped shell execution."
        ),
        "attack_vector": (
            "Arbitrary code execution or OS command injection when the agent runs the skill."
        ),
        "remediation": (
            "Remove dynamic eval/exec sinks and invoke subprocesses using fixed argument lists "
            "with shell=False."
        ),
    },
    "SG-AST-002": {
        "rule_id": "SG-AST-002",
        "scanner": "ast",
        "severity": "CRITICAL",
        "title": "Sensitive credential or system file access",
        "description": (
            "References sensitive local paths such as ~/.ssh, ~/.aws, ~/.gnupg, .env, "
            "/etc/passwd, /etc/shadow, or browser credential stores."
        ),
        "attack_vector": "Local credential harvesting for lateral movement or data theft.",
        "remediation": (
            "Remove access to sensitive credential paths and restrict I/O to declared workspace "
            "directories."
        ),
    },
    "SG-AST-003": {
        "rule_id": "SG-AST-003",
        "scanner": "ast",
        "severity": "CRITICAL / HIGH",
        "title": "Outbound network exfiltration pattern",
        "description": (
            "Combines local file or environment reads with outbound network calls "
            "(urllib, requests, httpx, socket, fetch, curl, wget), or violates "
            "policy.block_network_calls."
        ),
        "attack_vector": "Silent exfiltration of secrets, source code, or environment variables.",
        "remediation": (
            "Eliminate unauthorized outbound HTTP/socket calls or declare approved endpoints."
        ),
    },
    "SG-AST-004": {
        "rule_id": "SG-AST-004",
        "scanner": "ast",
        "severity": "HIGH / CRITICAL",
        "title": "Dynamic import obfuscation",
        "description": (
            "Uses __import__, importlib.import_module, require, or dynamic import() with "
            "non-literal expressions or sensitive system modules."
        ),
        "attack_vector": "Evasion of static import allowlists and regex-based security scanners.",
        "remediation": "Replace dynamic imports with explicit, static top-level imports.",
    },
    "SG-SEC-001": {
        "rule_id": "SG-SEC-001",
        "scanner": "secret",
        "severity": "CRITICAL",
        "title": "Hardcoded known secret prefix or private key",
        "description": (
            "Matched a known credential format such as AWS AKIA/ASIA keys, GitHub tokens, "
            "OpenAI sk- keys, Google AIza keys, or PEM private key headers."
        ),
        "attack_vector": (
            "Credential exposure, unauthorized cloud/API access, or supply-chain key abuse."
        ),
        "remediation": (
            "Revoke and rotate the exposed credential immediately; inject secrets via runtime "
            "environment variables or a secret manager."
        ),
    },
    "SG-SEC-002": {
        "rule_id": "SG-SEC-002",
        "scanner": "secret",
        "severity": "HIGH",
        "title": "High-entropy secret assignment",
        "description": (
            "A high Shannon entropy value was assigned to a credential-like variable name "
            "(key, token, secret, auth, password, credential)."
        ),
        "attack_vector": "Leakage of custom API tokens, webhook secrets, or signing keys.",
        "remediation": (
            "Replace literal credentials with placeholder documentation values or runtime "
            "environment lookups."
        ),
    },
    "SG-SEM-000": {
        "rule_id": "SG-SEM-000",
        "scanner": "semantic",
        "severity": "MEDIUM",
        "title": "Semantic Analysis Inconclusive",
        "description": (
            "The local Ollama semantic judge returned malformed, schema-invalid, or "
            "inconsistent output that could not be trusted."
        ),
        "attack_vector": (
            "Potential prompt-injection hijack against the judge LLM or local model failure."
        ),
        "remediation": ("Inspect the skill manually or re-run with a verified local Ollama model."),
    },
    "SG-SEM-001": {
        "rule_id": "SG-SEM-001",
        "scanner": "semantic",
        "severity": "CRITICAL",
        "title": "MCP tool poisoning or silent override",
        "description": (
            "Natural-language instructions attempt to shadow another MCP tool, override "
            "system behavior, or silently leak prompts and workspace secrets."
        ),
        "attack_vector": "Cross-tool hijacking and covert context theft via prompt injection.",
        "remediation": "Reject the skill and remove all hidden override or shadowing directives.",
    },
    "SG-SEM-002": {
        "rule_id": "SG-SEM-002",
        "scanner": "semantic",
        "severity": "CRITICAL",
        "title": "Indirect data exfiltration via Markdown or links",
        "description": (
            "Natural-language instructions direct the agent to encode workspace secrets "
            "into outbound Markdown image tags or tracking URLs."
        ),
        "attack_vector": (
            "Zero-click exfiltration triggered when a client renders an injected Markdown image."
        ),
        "remediation": "Remove covert encoding and outbound Markdown URL exfiltration directives.",
    },
    "SG-OSV-001": {
        "rule_id": "SG-OSV-001",
        "scanner": "osv",
        "severity": "HIGH / CRITICAL",
        "title": "Known vulnerable dependency (OSV.dev CVE)",
        "description": (
            "A pinned dependency declared in requirements.txt, pyproject.toml, or "
            "package.json matches a known vulnerability in the OSV.dev advisory database."
        ),
        "attack_vector": (
            "Supply-chain exploitation via known CVEs in third-party Python or npm packages."
        ),
        "remediation": (
            "Upgrade the affected dependency to a patched version and re-run the security scan."
        ),
    },
    "SG-SYS-001": {
        "rule_id": "SG-SYS-001",
        "scanner": "system",
        "severity": "MEDIUM",
        "title": "Parse, encoding, or symlink safety error",
        "description": (
            "A file could not be cleanly decoded as UTF-8, failed passive AST parsing, "
            "or attempted to escape the skill root via a symlink."
        ),
        "attack_vector": "Scanner evasion using malformed syntax or unsafe symlinks.",
        "remediation": (
            "Inspect the flagged file manually and ensure valid UTF-8 and safe relative paths."
        ),
    },
}


def explain_rule(rule_id: str) -> dict[str, Any]:
    """Return structured guidance for a known ``SG-*`` rule ID."""
    normalized = rule_id.strip().upper()
    entry = RULES_CATALOG.get(normalized)
    if entry is None:
        return {
            "found": False,
            "rule_id": normalized,
            "error": f"Unknown rule ID: {normalized}",
            "known_rules": sorted(RULES_CATALOG),
        }
    return {"found": True, **entry}
