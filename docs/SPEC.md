# Skill Security Gatekeeper MCP — Master Architecture Specification

## 1. Purpose
Skill Security Gatekeeper is an enterprise, air-gap-ready security scanner and install-time enforcement layer for AI agent skills (`SKILL.md`, scripts, configs, and MCP definitions). It runs **outside** the LLM's prompt context via a FastMCP 4.2+ server and CLI, blocking malicious skills before installation and detecting post-install tampering ("rug-pulls") via SHA-256 lockfile verification.

## 2. System Data Flow
```text

        │
        ▼
[1. Safe Acquisition] ──► Isolated temp dir (git clone --depth 1, hooks disabled, path-traversal checks)
        │
        ▼
[2. Deterministic Static Engine] ──► Unicode/BiDi, Python/JS AST Taint, Secret/Entropy (Zero Network)
        │
        ▼
[3. Local Semantic Judge (Optional)] ──► Ollama (XML-delimited untrusted payload, Pydantic structured output)
        │
        ▼
[4. Risk Scorer & Policy Evaluator] ──► 0–100 Score + policy.yaml -> ALLOW | WARN | BLOCK
        │
        ├──► [MCP Gatekeeper / CLI] ──► Refuses install on BLOCK; writes skill-lock.json on ALLOW
        ├──► [Exporters] ──► Compact JSON, Rich Terminal Table, SARIF 2.1.0
        └──► [Audit Trail] ──► Append-only JSONL compliance log
```

## 3. Repository Directory Structure
skill-gatekeeper-mcp/
├── AGENTS.md
├── REDTEAM_MATRIX.md
├── policy.example.yaml
├── pyproject.toml
├── Dockerfile                      # Non-root, read-only sandbox container
├── .agents/
│   └── rules/
│       ├── static-engine.md
│       ├── mcp-server.md
│       └── security-audit.md
├── docs/
│   ├── SPEC.md
│   ├── SCHEMA.md
│   └── REDTEAM_MATRIX.md
├── core/
│   ├── __init__.py
│   ├── schemas.py                  # Canonical Pydantic v2 models (see SCHEMA.md)
│   ├── hashing.py                  # Deterministic SHA-256 directory & lockfile hashing
│   ├── audit_log.py                # Append-only JSONL audit trail writer
│   └── acquisition.py              # Safe git clone / path validation / Zip Slip protection
├── engine/
│   ├── __init__.py
│   ├── pipeline.py                 # Orchestrates Static -> Semantic -> Scoring -> Policy
│   ├── scoring.py                  # Deterministic 0–100 risk scorer & verdict mapper
│   ├── policy.py                   # policy.yaml loader & rule evaluator
│   ├── static/
│   │   ├── __init__.py
│   │   ├── base.py                 # BaseScanner ABC & file walker (5 MB limit, binary skip)
│   │   ├── unicode_scanner.py      # SG-UNI-001, SG-UNI-002, SG-UNI-003
│   │   ├── ast_scanner.py          # SG-AST-001..004 (Python ast + tree-sitter)
│   │   └── secret_scanner.py       # SG-SEC-001, SG-SEC-002 (regex + Shannon entropy)
│   ├── semantic/
│   │   ├── __init__.py
│   │   └── ollama_judge.py         # Local LLM prompt-injection & intent classifier
│   └── supply_chain/
│       ├── __init__.py
│       └── osv_client.py           # Optional OSV.dev CVE lookup (disabled in air-gapped mode)
├── exporters/
│   ├── __init__.py
│   └── sarif.py                    # SARIF 2.1.0 exporter for GitHub Security tab
├── mcp_server/
│   ├── __init__.py
│   └── server.py                   # FastMCP server exposing the 4 core gatekeeper tools
├── cli/
│   ├── __init__.py
│   └── main.py                     # Typer CLI: scan, install, verify, explain
└── tests/
    ├── static/                     # Positive & negative unit tests per rule ID
    ├── mcp/                        # FastMCP tool & lockfile tamper tests
    └── fixtures/
        ├── malicious/              # 10 red-team malicious skill fixtures
        └── benign/                 # 5 clean skill fixtures (0 false positives)


## 4. Phased Milestones & Definition of Done
* Phase 1 (Static Engine Core): core/schemas.py, engine/static/*, engine/scoring.py, and tests/static/ pass 100% against tests/fixtures/ with zero network calls.

* Phase 2 (Local Semantic Judge): engine/semantic/ollama_judge.py classifies natural-language prompt injection using XML delimiters, handles offline Ollama gracefully, and respects fail_closed_on_semantic_error.

* Phase 3 (MCP Gatekeeper & Lockfile): mcp_server/server.py (FastMCP 4.2+, stdio-safe) and cli/main.py enforce install-time blocking, write skill-lock.json, and detect post-install file tampering.

* Phase 4 (Enterprise Governance): exporters/sarif.py outputs valid SARIF 2.1.0, core/audit_log.py logs all actions, and Dockerfile runs scans as a non-root user with --network=none.

