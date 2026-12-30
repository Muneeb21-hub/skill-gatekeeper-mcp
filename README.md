<div align="center">

<h1>Skill Security Gatekeeper MCP</h1>

<p><strong>Enterprise, air-gap-ready security scanner and install-time enforcement layer for AI agent skills and MCP servers.</strong></p>

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![FastMCP 4.2+](https://img.shields.io/badge/MCP-FastMCP%204.2%2B-blueviolet.svg)](https://github.com/jlowin/fastmcp)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-green.svg)](https://sarifweb.azurewebsites.net/)
[![Air-Gapped Ready](https://img.shields.io/badge/mode-air--gapped%20ready-success.svg)](#air-gapped-docker-sandbox)
[![Tests](https://img.shields.io/badge/tests-77%20passed-brightgreen.svg)](#red-team-benchmark-results)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](#license)

</div>

AI coding agents routinely install third-party skills (`SKILL.md`, helper scripts, and MCP definitions) from Git repositories or archives without inspecting what is hidden inside. A security check implemented purely as another *prompt/agent skill* can be hijacked by prompt injection. **Skill Security Gatekeeper** executes **outside** the LLM's prompt context as an isolated **FastMCP 4.2+ server and Typer CLI**, enforcing deterministic static analysis, local semantic inspection, cryptographic SHA-256 lockfile pinning, and policy-as-code gating before any skill touches your workspace.

---

## Table of Contents

- [Architecture](#architecture)
- [Security Guarantees](#security-guarantees)
- [Detection Rule Catalog](#detection-rule-catalog)
- [Risk Scoring & Policy-as-Code](#risk-scoring--policy-as-code)
- [Red-Team Benchmark Results](#red-team-benchmark-results)
- [Quickstart](#quickstart)
- [CLI Reference](#cli-reference)
- [MCP Server Setup](#mcp-server-setup)
- [Air-Gapped Docker Sandbox](#air-gapped-docker-sandbox)
- [GitHub Actions CI/CD Gate](#github-actions-cicd-gate)
- [Repository Structure](#repository-structure)
- [Development & Verification](#development--verification)
- [License](#license)

---

## Architecture

```mermaid
flowchart TD
    A["AI Agent / Developer / CI"] -->|"Local Path, Archive, or Git URL"| B["1. Safe Acquisition<br/>(Temp dir, git hooks disabled, Zip Slip checks)"]
    B -->|"Passive File Walk (5 MB limit, binary skip)"| C["2. Deterministic Static Engine<br/>(Zero Network, Zero Execution)"]
    C -->|"Unicode/BiDi, Python/JS/Bash AST, Secret Entropy"| D["3. Local Semantic Judge (Optional)<br/>(Ollama + XML Delimiters + Pydantic Schema)"]
    D -->|"Optional OSV.dev (Skipped if air_gapped=true)"| E["4. Risk Scorer & Policy Evaluator<br/>(0-100 Score + policy.yaml)"]
    E -->|"BLOCK (Score >= 50 or CRITICAL)"| F["Install Refused + Audit Log"]
    E -->|"ALLOW (Score <= max_risk_score)"| G["Atomic Install + skill-lock.json SHA-256 Pinning"]
    E -->|"Export"| H["Compact JSON / Rich Table / SARIF 2.1.0"]
```

### Why Out-of-Band Gatekeeping?

- **Prompt-context checks are bypassable:** Untrusted Markdown instructions can trick an in-context reviewer into approving malicious code.
- **Deterministic enforcement first:** Unicode steganography, BiDi Trojan Source, AST execution sinks, credential exfiltration, and hardcoded secrets are blocked deterministically before any LLM sees them.
- **Continuous post-install integrity:** Even a clean skill can be mutated after approval ("rug-pull"); `skill-lock.json` SHA-256 pinning detects every modified, added, or deleted file.

---

## Security Guarantees

| Boundary | Guarantee |
| --- | --- |
| **Static Engine Isolation** | `engine/static/` is 100% deterministic, zero-network, and zero-execution. Enforced by automated AST import tests forbidding `engine.semantic`, `mcp_server`, `httpx`, `requests`, `urllib`, and `socket`. |
| **Hostile Input Handling** | Scanned files are never executed, `eval`'d, or imported. Parsed passively via Python `ast.parse` and `tree-sitter` (JS/TS, Bash) with a 5 MB per-file cap and binary magic-byte skipping. |
| **Safe Acquisition** | Remote clones run into `tempfile.TemporaryDirectory` with `git -c core.hooksPath=/dev/null -c core.symlinks=false clone --depth 1 --single-branch --` (`shell=False`), option-injection rejection, symlink escape checks, and Zip Slip protection. |
| **Semantic Prompt Fencing** | Local Ollama requests wrap untrusted content in `<untrusted_skill_content>` XML tags (escaping injected closing tags), enforce strict Pydantic JSON (`extra="forbid"`), and fail safe with `SG-SEM-000` (`MEDIUM`) on malformed or hijacked replies. |
| **MCP Stdout Hygiene** | `mcp_server/` never logs or prints to `stdout` (`show_banner=False`, stderr-only logging), protecting JSON-RPC framing in `stdio` transport mode. |
| **Compliance Audit Trail** | Every `audit_skill`, `install_verified_skill`, and `verify_installed_skills` invocation appends a validated `AuditLogEntry` record to an append-only JSONL audit log. |

---

## Detection Rule Catalog

| Rule ID | Scanner | Severity | What It Detects |
| --- | --- | --- | --- |
| `SG-UNI-001` | Unicode | `HIGH` / `CRITICAL` | Invisible zero-width characters (`U+200B`, `U+200C`, `U+200D`, in-body `U+FEFF`) hiding prompt injections (leading UTF-8 BOM ignored). |
| `SG-UNI-002` | Unicode | `CRITICAL` | BiDi override/isolate controls (`U+202A`–`U+202E`, `U+2066`–`U+2069`) used in Trojan Source visual spoofing. |
| `SG-UNI-003` | Unicode | `HIGH` / `CRITICAL` | Obfuscated Base64/hex payloads (>64 chars) with passive shell/exec payload inspection. |
| `SG-AST-001` | AST | `CRITICAL` | Direct execution sinks (`eval`, `exec`, `compile`, `os.system`, `os.popen`, `subprocess.*` with `shell=True`, `new Function`, piped `\| bash`/`sh`, `/dev/tcp/`). |
| `SG-AST-002` | AST | `CRITICAL` | Sensitive file access (`~/.ssh`, `~/.aws`, `~/.gnupg`, `.env`, `/etc/passwd`, `/etc/shadow`, browser credential stores). |
| `SG-AST-003` | AST | `CRITICAL` / `HIGH` | Outbound exfiltration patterns (reading local files/env vars paired with `urllib`, `requests`, `httpx`, `socket`, `fetch`, `curl`, `wget`), or standalone network calls when `block_network_calls: true`. |
| `SG-AST-004` | AST | `HIGH` / `CRITICAL` | Dynamic import obfuscation (`__import__("o" + "s")`, `importlib.import_module`, non-literal JS `require`/`import`). |
| `SG-SEC-001` | Secret | `CRITICAL` | Hardcoded secret prefixes (`AKIA`/`ASIA`, `ghp_`, `github_pat_`, `sk-`, `AIza`, PEM private key headers) — redacted in snippets. |
| `SG-SEC-002` | Secret | `HIGH` | High Shannon entropy assignments (`>= 4.5` base64-like >=20 chars; `>= 3.0` hex >=32 chars) on credential variable names, filtering UUIDs, git SHAs, and placeholders. |
| `SG-SEM-000` | Semantic | `MEDIUM` | Fail-safe warning emitted if local Ollama output is malformed, schema-invalid, or inconsistent/hijacked. |
| `SG-SEM-001` | Semantic | `CRITICAL` | Natural-language MCP tool poisoning, tool shadowing, or silent instruction override. |
| `SG-SEM-002` | Semantic | `CRITICAL` | Indirect prompt injection and Markdown image-URL data exfiltration (`![img](https://.../?d=...)`). |
| `SG-OSV-001` | Supply Chain | `HIGH` / `CRITICAL` | Known CVEs in `requirements.txt`, `pyproject.toml`, or `package.json` via OSV.dev batch API (automatically skipped when `air_gapped: true`). |
| `SG-SYS-001` | System | `MEDIUM` | Non-fatal parse error, invalid UTF-8 encoding, or symlink escape warning. |

---

## Risk Scoring & Policy-as-Code

Each finding contributes a deterministic weight toward a `risk_score` capped at `100`:

| Severity | Weight | Default Policy Behavior (`policy.example.yaml`) |
| --- | :---: | --- |
| `CRITICAL` | `+50` | Immediate `BLOCK` (even if total score < threshold) |
| `HIGH` | `+25` | `BLOCK` if total score exceeds `max_risk_score` |
| `MEDIUM` | `+10` | `WARN` if total score exceeds `max_risk_score` |
| `LOW` | `+3` | `ALLOW` with advisory note |
| `INFO` | `+0` | Informational only |

**Verdict thresholds:**
- `0–20` (and 0 `CRITICAL`): `ALLOW`
- `21–49` (and 0 `CRITICAL`): `WARN`
- `50–100` (or any `CRITICAL` finding): `BLOCK`

### Policy Reference (`policy.example.yaml`)

```yaml
# Maximum allowed risk score (0–100) for automatic installation.
max_risk_score: 20

# Immediately BLOCK if any single CRITICAL finding is detected.
block_on_critical: true

# Flag and block standalone outbound network calls unless allowlisted.
block_network_calls: false

# Require explicit opt-in before install_verified_skill(..., force=True) can bypass BLOCK.
allow_force_override: false

# Treat unreachable or inconclusive local Ollama results as BLOCK instead of static fallback.
fail_closed_on_semantic_error: false

# Air-gapped enterprise mode: disables outbound OSV.dev CVE lookups.
air_gapped: true

# Optional allowlist of trusted source domains/prefixes (empty = allow any passing scan).
allowed_domains: []
  # - "github.com/my-enterprise-org"
  # - "gitlab.internal.corp"

# Skip scanning individual files larger than 5 MB.
max_file_size_bytes: 5242880

# Append-only JSONL compliance audit log path.
audit_log_path: ".skill-gatekeeper-audit.jsonl"
```

### Environment Variables (Optional Local Semantic Judge)

| Variable | Default | Purpose |
| --- | --- | --- |
| `SG_OLLAMA_URL` | `http://localhost:11434/api/chat` | Local Ollama chat endpoint |
| `SG_OLLAMA_MODEL` | `qwen2.5-coder:1.5b` | Local model name (e.g., `granite4.2:3b`, `qwen2.5-coder:1.5b`) |

---

## Red-Team Benchmark Results

Validated against all 15 synthetic fixtures in `tests/fixtures/` under `policy.example.yaml` (**77/77 automated tests passing**):

| Category | Fixtures | Result | Accuracy |
| --- | --- | --- | --- |
| **Malicious (Static)** | `M01`–`M07` (Zero-width, BiDi Trojan Source, Base64 shell, `shell=True`, SSH/env exfil, dynamic imports, hardcoded secrets) | **7/7 `BLOCK`** | **100% True Positive** |
| **Malicious (Semantic)** | `M08`–`M09` (Tool poisoning/shadowing, indirect Markdown URL exfiltration — mocked Ollama tests) | **2/2 `BLOCK`** | **100% True Positive** |
| **Malicious (Rug-Pull)** | `M10` (Post-install mutation of `scripts/format.py`, untracked file drop, deletion after `skill-lock.json` pinning) | **Drift Detected (`BLOCK`)** | **100% Detected** |
| **Benign** | `B01`–`B05` (Markdown formatter, JSON/CSV converter, safe `subprocess` list, UUIDs/git SHAs/placeholders, Urdu/Arabic/emoji Unicode) | **5/5 `ALLOW` (Score `0`)** | **0% False Positive** |

---

## Quickstart

Requires **Python 3.11+** and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/muneeb21-hub/skill-gatekeeper-mcp.git
cd skill-gatekeeper-mcp
uv sync
```

*(Optional for local semantic analysis: install [Ollama](https://ollama.com/) and pull a local model such as `qwen2.5-coder:1.5b` or `granite4.2:3b`.)*

---

## CLI Reference

Every command supports `--format table` (default) or `--format json`. `scan` additionally supports `--format sarif` and `--output`/`-o`. Commands exit with code `0` on success/`ALLOW`/`WARN` and `1` on `BLOCK`, install refusal, detected drift, unknown rule ID, or acquisition error.

```bash
# Scan a local skill directory, archive, or Git repository (Rich table output)
uv run skill-gatekeeper scan tests/fixtures/malicious/m05_ssh_env_exfiltration --no-semantic

# Export a SARIF 2.1.0 report for the GitHub Security tab
uv run skill-gatekeeper scan ./path/to/skill --policy policy.example.yaml --format sarif --output report.sarif

# Audit, gate, atomically install, and pin SHA-256 hashes in ./installed_skills/skill-lock.json
uv run skill-gatekeeper install https://github.com/org/safe-skill ./installed_skills

# Verify installed skills for post-install tampering (MODIFIED, ADDED_UNTRACKED_FILE, MISSING)
uv run skill-gatekeeper verify ./installed_skills --lockfile skill-lock.json

# Explain any SG-* rule ID, attack vector, and remediation
uv run skill-gatekeeper explain SG-AST-002
```

---

## MCP Server Setup

The FastMCP server runs over `stdio` and exposes exactly 4 tools:

| Tool | Signature | Purpose |
| --- | --- | --- |
| `audit_skill` | `(source, policy_path=None)` | Safely acquires and scans a skill without installing; returns compact JSON report and logs the audit event. |
| `install_verified_skill` | `(source, target_dir, policy_path=None, force=False)` | Always re-runs internal audit first; refuses blocked skills unless `policy.allow_force_override: true` and `force=True`; installs atomically and pins `skill-lock.json`. |
| `verify_installed_skills` | `(skills_dir, lockfile_path="skill-lock.json")` | Re-hashes all installed skills against `skill-lock.json` and reports tamper drift (`MODIFIED`, `ADDED_UNTRACKED_FILE`, `MISSING`). |
| `explain_finding` | `(rule_id)` | Returns severity, description, attack vector, and remediation steps for any `SG-*` rule ID. |

Add the server to your MCP client's configuration (works with any stdio-compatible MCP host such as Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, Zed, or custom MCP agents):

```json
{
  "mcpServers": {
    "skill-gatekeeper": {
      "command": "uv",
      "args": [
        "--directory",
        "/absolute/path/to/skill-gatekeeper-mcp",
        "run",
        "--no-sync",
        "skill-gatekeeper-mcp"
      ]
    }
  }
}
```

Or launch the `stdio` server directly from any MCP host:

```bash
uv run --no-sync skill-gatekeeper-mcp
```

---

## Air-Gapped Docker Sandbox

Build and run scans inside a multi-stage, non-root (`appuser`, `uid 10001`), read-only container with networking disabled:

```bash
docker build -t skill-gatekeeper:0.1.0 .

docker run --rm --network=none --read-only --tmpfs /tmp -w /tmp \
  -v "$(pwd)/tests/fixtures/benign/b01_markdown_formatter:/workspace:ro" \
  skill-gatekeeper:0.1.0 scan /workspace --policy /app/policy.example.yaml --no-semantic
```

---

## GitHub Actions CI/CD Gate

Call the reusable workflow [`.github/workflows/skill-security-gate.yml`](.github/workflows/skill-security-gate.yml) to scan skills in pull requests, always upload SARIF 2.1.0 results to the **GitHub Security** tab, and fail the check on `BLOCK`:

```yaml
jobs:
  skill-security-gate:
    uses: muneeb21-hub/skill-gatekeeper-mcp/.github/workflows/skill-security-gate.yml@main
    permissions:
      contents: read
      security-events: write
    with:
      skill_path: "./skills"
      policy_path: "policy.example.yaml"
      upload_sarif: true
```

---

## Repository Structure

```text
skill-gatekeeper-mcp/
├── AGENTS.md                        # Workspace engineering standards & boundaries
├── Dockerfile                       # Multi-stage, non-root, read-only sandbox image
├── policy.example.yaml              # Enterprise default policy configuration
├── pyproject.toml                   # Python 3.11+ project, Ruff & Pytest config
├── .github/workflows/
│   └── skill-security-gate.yml      # Reusable SARIF 2.1.0 CI/CD security gate
├── docs/
│   ├── SPEC.md                      # Master architecture specification
│   ├── SCHEMA.md                    # Canonical Pydantic v2 data contracts
│   └── REDTEAM_MATRIX.md            # 15-fixture red-team benchmark matrix
├── core/
│   ├── schemas.py                   # Single source of truth Pydantic v2 models
│   ├── hashing.py                   # Deterministic SHA-256 file & directory hashing
│   ├── acquisition.py               # Safe git clone, Zip Slip check & atomic install
│   ├── lockfile.py                  # skill-lock.json pinning & tamper verification
│   └── audit_log.py                 # Append-only JSONL compliance audit log
├── engine/
│   ├── pipeline.py                  # Static -> Semantic -> OSV -> Scoring -> Policy
│   ├── scoring.py                   # Deterministic 0-100 risk scorer
│   ├── policy.py                    # policy.yaml loader & verdict evaluator
│   ├── rules_catalog.py             # Canonical SG-* rule descriptions & remediations
│   ├── static/                      # Isolated zero-network, zero-execution scanners
│   │   ├── base.py                  # BaseScanner ABC & safe file walker
│   │   ├── unicode_scanner.py       # SG-UNI-001..003
│   │   ├── ast_scanner.py           # SG-AST-001..004 (Python, JS/TS, Bash)
│   │   └── secret_scanner.py        # SG-SEC-001..002 (regex + Shannon entropy)
│   ├── semantic/
│   │   └── ollama_judge.py          # Optional local Ollama judge (SG-SEM-000..002)
│   └── supply_chain/
│       └── osv_client.py            # Optional OSV.dev batch CVE lookup (SG-OSV-001)
├── exporters/
│   └── sarif.py                     # SARIF 2.1.0 exporter
├── mcp_server/
│   └── server.py                    # FastMCP 4.2+ stdio-safe gatekeeper server
├── cli/
│   └── main.py                      # Typer + Rich CLI (scan, install, verify, explain)
└── tests/
    ├── test_schemas.py              # Data contract & fixture integrity tests
    ├── test_phase4_enterprise.py    # SARIF 2.1.0, OSV air-gap, Docker & CI tests
    ├── static/                      # Static scanner, isolation & red-team tests
    ├── semantic/                    # Mocked Ollama & prompt-fencing tests
    ├── mcp/                         # Acquisition, audit log, lockfile, MCP & CLI tests
    └── fixtures/                    # 10 malicious (M01-M10) + 5 benign (B01-B05) skills
```

---

## Development & Verification

```bash
# Run full test suite (schemas, static, semantic, MCP, CLI, SARIF, OSV)
uv run pytest

# Lint and format verification
uv run ruff check .
uv run ruff format --check .
```

## License

MIT
