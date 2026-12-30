# Workspace Rules: Skill Security Gatekeeper MCP

## Canonical References
Always align implementations with these workspace specifications:
- Architecture & directory layout: @docs/SPEC.md
- Shared Pydantic v2 & JSON data contracts: @docs/SCHEMA.md
- Enterprise policy defaults: @policy.example.yaml
- Red-team benchmark fixtures: @docs/REDTEAM_MATRIX.md

## Tech Stack & Standards
- **Language:** Python 3.11+ with strict type annotations (`from __future__ import annotations`).
- **Core Libraries:** `fastmcp>=4.2.0` (MCP server), `pydantic>=2.7` (schemas), `typer` + `rich` (CLI), `pyyaml` (policy), `httpx` (Ollama/OSV clients), `pytest` (testing), `ruff` (linting/formatting).
- **Formatting & Linting:** All code must pass `ruff check .` and `ruff format --check .`.

## Non-Negotiable Architectural Boundaries
1. **Static Engine Isolation:** `engine/static/` MUST remain 100% deterministic, zero-network, and zero-execution. Never import `engine/semantic/`, `mcp_server/`, or `httpx` inside `engine/static/`.
2. **Single Source of Truth:** All data models (`Finding`, `ScanReport`, `PolicyConfig`, `SkillLockfile`) live in `core/schemas.py`. Never duplicate or invent ad-hoc dictionaries across modules.
3. **MCP Stdout Hygiene:** In `mcp_server/`, NEVER print or log to `stdout`. All logs go to `stderr` or the JSONL audit log.
4. **Defense-in-Depth:** Treat every scanned skill file as hostile. Never `eval`, `exec`, import, or run git hooks on scanned repositories.

## Verification Protocol
Before marking any task complete:
1. Run `pytest` and confirm all unit, static, and red-team tests pass.
2. Run `ruff check .` with zero warnings or errors.
3. Update or add tests for every new rule ID, MCP tool, or schema change.