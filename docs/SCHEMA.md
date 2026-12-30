```markdown
# Data Contracts & Schemas (`core/schemas.py`)

All modules MUST import and validate against these exact Pydantic v2 models.

## 1. Enums
```python
from enum import StrEnum

class Severity(StrEnum):
    CRITICAL = "CRITICAL"  # +50 pts, immediate BLOCK
    HIGH = "HIGH"          # +25 pts
    MEDIUM = "MEDIUM"      # +10 pts
    LOW = "LOW"            # +3 pts
    INFO = "INFO"          # +0 pts

class Verdict(StrEnum):
    ALLOW = "ALLOW"
    WARN = "WARN"
    BLOCK = "BLOCK"

class SemanticStatus(StrEnum):
    COMPLETED = "COMPLETED"
    UNAVAILABLE = "UNAVAILABLE"
    INCONCLUSIVE = "INCONCLUSIVE"
    SKIPPED = "SKIPPED"

```

## 2. Core Scan Models

```python
from datetime import datetime
from typing import Any
from pydantic import BaseModel, Field

class Finding(BaseModel):
    rule_id: str = Field(..., examples=["SG-AST-001", "SG-UNI-002", "SG-SEM-001"])
    scanner: str = Field(..., examples=["unicode", "ast", "secret", "semantic", "osv"])
    severity: Severity
    title: str
    description: str
    file_path: str = Field(..., description="POSIX relative path inside the skill directory")
    line_number: int | None = Field(default=None, ge=1)
    snippet: str | None = Field(default=None, max_length=300)
    remediation: str
    metadata: dict[str, Any] = Field(default_factory=dict)

class ScanReport(BaseModel):
    scan_id: str
    timestamp: datetime
    source: str
    root_hash: str = Field(..., description="Deterministic SHA-256 hash of all scanned files")
    risk_score: int = Field(..., ge=0, le=100)
    verdict: Verdict
    semantic_status: SemanticStatus
    findings: list[Finding] = Field(default_factory=list)
    summary: str

```

## 3. Policy Configuration (`policy.yaml`)

```python
class PolicyConfig(BaseModel):
    max_risk_score: int = Field(default=20, ge=0, le=100)
    block_on_critical: bool = True
    block_network_calls: bool = False
    allow_force_override: bool = False
    fail_closed_on_semantic_error: bool = False
    air_gapped: bool = True
    allowed_domains: list[str] = Field(default_factory=list)
    max_file_size_bytes: int = Field(default=5 * 1024 * 1024, gt=0)
    audit_log_path: str = Field(default=".skill-gatekeeper-audit.jsonl")

```

## 4. Integrity Lockfile (`skill-lock.json`)

```python
class SkillLockEntry(BaseModel):
    skill_name: str
    source: str
    installed_at: datetime
    risk_score: int = Field(..., ge=0, le=100)
    root_hash: str
    hashes: dict[str, str] = Field(
        ..., description="Map of POSIX relative file path -> SHA-256 hex digest"
    )

class SkillLockfile(BaseModel):
    version: str = "1.0"
    skills: dict[str, SkillLockEntry] = Field(default_factory=dict)

```

## 5. Verification & Audit Trail Models

```python
class TamperDrift(BaseModel):
    file_path: str
    status: str = Field(..., pattern="^(MODIFIED|ADDED_UNTRACKED_FILE|MISSING)$")
    expected_hash: str | None = None
    actual_hash: str | None = None

class AuditLogEntry(BaseModel):
    timestamp: datetime
    action: str = Field(..., pattern="^(audit_skill|install_verified_skill|verify_installed_skills)$")
    source: str
    root_hash: str | None = None
    risk_score: int | None = None
    verdict: Verdict | None = None
    force_override: bool = False
    details: dict[str, Any] = Field(default_factory=dict)

```