---
trigger: glob
globs: ["mcp_server/**/*.py", "cli/**/*.py", "tests/mcp/**/*.py"]
description: Rules for FastMCP tool contracts, install-time gating, SHA-256 lockfile verification, and sandboxing
---

# MCP Gatekeeper & CLI Rules

## MCP Server Architecture (FastMCP)
- Use `FastMCP` with strict Pydantic v2 input/output schemas imported from `core/schemas.py`.
- **Stdout Hygiene (CRITICAL):** In `stdio` transport mode, NEVER write logs, print statements, or rich tables to `stdout`—that corrupts the JSON-RPC stream. All logging MUST go to `stderr` or the structured audit log file.
- **Compact Tool Responses:** MCP tool outputs are consumed by LLMs. Return structured, concise JSON (risk score, verdict, top findings with file/line/rule_id) rather than dumping raw file contents.

## Required MCP Tools
Expose exactly these four tools with clear, unambiguous docstrings:

1. `audit_skill(source: str, policy_path: str | None = None)`
   - Accepts a local path or GitHub repository URL.
   - Clones remote repos into an isolated temporary directory (`tempfile.TemporaryDirectory`) with `--depth 1` and **no git hooks executed** (`-c core.hooksPath=/dev/null`).
   - Runs Static Engine -> (Optional) Local Semantic Judge -> Policy Evaluator.
   - Always cleans up temporary directories in a `finally` block.

2. `install_verified_skill(source: str, target_dir: str, policy_path: str | None = None, force: bool = False)`
   - MUST run `audit_skill` internally first; NEVER trust a pre-computed report passed by the calling agent.
   - **Hard Gate:** If `verdict == "BLOCK"` (or risk score exceeds `policy.max_risk_score`), refuse to write any files to `target_dir` and return the blocking findings.
   - `force=True` is ONLY allowed if `policy.allow_force_override` is explicitly `true` in `policy.yaml`; log all overrides to the audit trail.
   - On `ALLOW`, copy verified files atomically into `target_dir` and update `skill-lock.json`.

3. `verify_installed_skills(skills_dir: str, lockfile_path: str = "skill-lock.json")`
   - Re-computes SHA-256 hashes of every file in each installed skill directory.
   - Flags `MODIFIED`, `ADDED_UNTRACKED_FILE`, or `MISSING` files to detect post-install tampering (rug-pulls).

4. `explain_finding(rule_id: str)`
   - Returns the human-readable description, severity, attack vector, and remediation steps for any `SG-*` rule ID.

## Integrity & Lockfile (`skill-lock.json`)
- Compute deterministic SHA-256 hashes over sorted relative file paths (normalized to POSIX `/` separators) and file contents.
- Store `skill_name`, `source`, `installed_at` (UTC ISO-8601), `risk_score`, `root_hash`, and per-file `hashes` in `skill-lock.json`.

## Path Traversal & Security Hygiene
- Validate and resolve all `target_dir` and extracted archive paths using `Path.resolve()`. Reject any path escaping the intended root directory (Zip Slip / path traversal).
- Never pass unsanitized user/agent strings to `subprocess` with `shell=True`. Always use argument lists.