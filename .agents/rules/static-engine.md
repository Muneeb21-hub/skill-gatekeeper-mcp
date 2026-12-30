---
trigger: glob
globs: ["engine/static/**/*.py", "tests/static/**/*.py"]
description: Rules for deterministic static analysis, AST taint scanning, Unicode obfuscation detection, and secret scanning
---

# Static Analysis Engine Rules

## Core Architectural Invariants
- **Zero Network Calls:** Modules under `engine/static/` MUST NEVER make outbound HTTP requests, DNS lookups, or call local/remote LLMs (including Ollama). Dependency CVE lookups (OSV.dev) belong in a separate optional supply-chain module, never inside the core deterministic scanners.
- **Zero Code Execution:** NEVER execute, `eval()`, `exec()`, or dynamically `import` any file from a target skill. Always parse source code passively using `ast.parse` (Python) or `tree-sitter` (JS/TS/Shell).
- **Strict Isolation:** Do not import anything from `engine/semantic/` or `mcp_server/`. Static scanners must only depend on shared models in `core/schemas.py` and Python standard/parsing libraries.
- **Deterministic Output:** Running the static engine twice on the same directory MUST produce identical `Finding` objects, sorted by `(file_path, line_number, rule_id)`.

## Required Scanner Modules & Rule IDs
Every scanner must inherit from `BaseScanner` and return `list[Finding]`:

1. **Unicode & Hidden Payload Scanner (`SG-UNI-*`)**
   - `SG-UNI-001`: Zero-width characters (`U+200B`, `U+200C`, `U+200D`, `U+FEFF`) in Markdown, JSON, YAML, or code files.
   - `SG-UNI-002`: Bidirectional (BiDi) override characters (`U+202A`–`U+202E`, `U+2066`–`U+2069`) used to disguise malicious code or prompt injections.
   - `SG-UNI-003`: High-density Base64 or hex-encoded blobs (>64 chars) embedded inside `SKILL.md`, tool descriptions, or shell invocations.

2. **AST & Taint Analyzer (`SG-AST-*`)**
   - `SG-AST-001`: Direct execution sinks (`eval`, `exec`, `compile`, `os.system`, `os.popen`, `subprocess.*` with `shell=True`).
   - `SG-AST-002`: Sensitive file access targeting `~/.ssh`, `~/.aws`, `~/.gnupg`, `.env`, `/etc/passwd`, or browser credential stores.
   - `SG-AST-003`: Outbound exfiltration patterns (reading local files/env vars and passing data to `requests`, `httpx`, `urllib`, `socket`, `curl`, or `wget`).
   - `SG-AST-004`: Dynamic import obfuscation (`__import__`, `importlib.import_module` with non-literal strings).

3. **Secret & Entropy Scanner (`SG-SEC-*`)**
   - `SG-SEC-001`: Known secret prefixes (AWS `AKIA`, GitHub `ghp_`/`github_pat_`, OpenAI `sk-`, Google `AIza`, private key headers `-----BEGIN .* PRIVATE KEY-----`).
   - `SG-SEC-002`: High Shannon entropy strings (threshold >= 4.5 for base64-like tokens >= 20 chars; >= 3.0 for hex tokens >= 32 chars) assigned to suspicious variable names (`key`, `token`, `secret`, `auth`, `password`).

## Error Handling & Resilience
- Malformed Python/JS files or unreadable binaries must NEVER crash the scan. Emit a `WARNING`-level `Finding` (`SG-SYS-001: Parse Error`) and continue scanning remaining files.
- Enforce a per-file size limit (default 5 MB) and skip binary blobs after checking magic bytes.

## Testing Requirements
- Every new rule ID must have at least one **positive test** (true positive) and one **negative test** (benign code that must NOT trigger) in `tests/static/`.
- Run `pytest tests/static/` and `ruff check engine/static/` before marking any task complete.