"""Optional OSV.dev batch CVE lookup client (automatically skipped in air-gapped mode)."""

from __future__ import annotations

import json
import logging
import re
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from core.schemas import Finding, Severity
from engine.static.base import ScannedFile, make_snippet, sort_findings

DEFAULT_OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
DEFAULT_OSV_TIMEOUT = 10.0

_PY_PIN_RE = re.compile(r"^([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*===?\s*([A-Za-z0-9._+-]+)")
_NPM_SEMVER_RE = re.compile(r"^[~^=]?(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?)$")

logger = logging.getLogger("skill_gatekeeper.osv")
if not logger.handlers:
    _stderr_handler = logging.StreamHandler(sys.stderr)
    _stderr_handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    logger.addHandler(_stderr_handler)
    logger.setLevel(logging.WARNING)
    logger.propagate = False


@dataclass(frozen=True)
class DependencySpec:
    """A pinned dependency extracted passively from a manifest file."""

    ecosystem: str
    name: str
    version: str
    file_path: str
    line_number: int


def _find_line_number(lines: list[str], name: str, version: str) -> int:
    lower_name = name.lower()
    for idx, line in enumerate(lines, start=1):
        if lower_name in line.lower() and version in line:
            return idx
    for idx, line in enumerate(lines, start=1):
        if lower_name in line.lower():
            return idx
    return 1


def _parse_requirements_txt(scanned_file: ScannedFile) -> list[DependencySpec]:
    specs: list[DependencySpec] = []
    for line_num, raw_line in enumerate(scanned_file.text.splitlines(), start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "--")):
            continue
        match = _PY_PIN_RE.match(line)
        if match:
            specs.append(
                DependencySpec(
                    ecosystem="PyPI",
                    name=match.group(1),
                    version=match.group(2),
                    file_path=scanned_file.rel_path,
                    line_number=line_num,
                )
            )
    return specs


def _parse_pyproject_toml(scanned_file: ScannedFile) -> list[DependencySpec]:
    try:
        data = tomllib.loads(scanned_file.text)
    except tomllib.TOMLDecodeError:
        return []

    raw_items: list[str] = []
    project = data.get("project")
    if isinstance(project, dict):
        deps = project.get("dependencies")
        if isinstance(deps, list):
            raw_items.extend(item for item in deps if isinstance(item, str))
        opt_deps = project.get("optional-dependencies")
        if isinstance(opt_deps, dict):
            for group in opt_deps.values():
                if isinstance(group, list):
                    raw_items.extend(item for item in group if isinstance(item, str))

    dep_groups = data.get("dependency-groups")
    if isinstance(dep_groups, dict):
        for group in dep_groups.values():
            if isinstance(group, list):
                raw_items.extend(item for item in group if isinstance(item, str))

    lines = scanned_file.text.splitlines()
    specs: list[DependencySpec] = []
    for entry in raw_items:
        req = entry.split(";", 1)[0].strip()
        match = _PY_PIN_RE.match(req)
        if match:
            name, version = match.group(1), match.group(2)
            specs.append(
                DependencySpec(
                    ecosystem="PyPI",
                    name=name,
                    version=version,
                    file_path=scanned_file.rel_path,
                    line_number=_find_line_number(lines, name, version),
                )
            )
    return specs


def _parse_package_json(scanned_file: ScannedFile) -> list[DependencySpec]:
    try:
        data = json.loads(scanned_file.text)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []

    lines = scanned_file.text.splitlines()
    specs: list[DependencySpec] = []
    for section in ("dependencies", "devDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for name, raw_ver in deps.items():
            if not isinstance(name, str) or not isinstance(raw_ver, str):
                continue
            match = _NPM_SEMVER_RE.match(raw_ver.strip())
            if match:
                version = match.group(1)
                specs.append(
                    DependencySpec(
                        ecosystem="npm",
                        name=name,
                        version=version,
                        file_path=scanned_file.rel_path,
                        line_number=_find_line_number(lines, name, version),
                    )
                )
    return specs


def extract_dependencies(files: list[ScannedFile]) -> list[DependencySpec]:
    """Passively extract pinned PyPI and npm dependencies from scanned manifests."""
    collected: list[DependencySpec] = []
    seen: set[tuple[str, str, str, str]] = set()

    for scanned_file in files:
        filename = Path(scanned_file.rel_path).name.lower()
        if filename == "pyproject.toml":
            parsed = _parse_pyproject_toml(scanned_file)
        elif filename == "package.json":
            parsed = _parse_package_json(scanned_file)
        elif filename == "requirements.txt" or (
            "requirements" in filename and filename.endswith(".txt")
        ):
            parsed = _parse_requirements_txt(scanned_file)
        else:
            continue

        for spec in parsed:
            key = (spec.ecosystem, spec.name.lower(), spec.version, spec.file_path)
            if key not in seen:
                seen.add(key)
                collected.append(spec)

    return collected


def _vuln_severity(vuln: dict[str, Any]) -> Severity:
    db_specific = vuln.get("database_specific")
    raw = db_specific.get("severity", "") if isinstance(db_specific, dict) else ""
    upper = str(raw).upper()
    if upper == "CRITICAL":
        return Severity.CRITICAL
    if upper == "HIGH":
        return Severity.HIGH
    if upper in {"MODERATE", "MEDIUM"}:
        return Severity.MEDIUM
    if upper == "LOW":
        return Severity.LOW
    return Severity.HIGH


class OsvClient:
    """Batch CVE lookup client for OSV.dev with strict air-gap bypass and offline fallback."""

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_OSV_BATCH_URL,
        timeout: float = DEFAULT_OSV_TIMEOUT,
        transport: httpx.BaseTransport | None = None,
        client: httpx.Client | None = None,
    ) -> None:
        self.base_url = base_url
        self.timeout = timeout
        self._transport = transport
        self._injected_client = client

    def _post_batch(self, payload: dict[str, Any]) -> httpx.Response:
        if self._injected_client is not None:
            response = self._injected_client.post(self.base_url, json=payload)
            response.raise_for_status()
            return response

        with httpx.Client(timeout=self.timeout, transport=self._transport) as client:
            response = client.post(self.base_url, json=payload)
            response.raise_for_status()
            return response

    def scan_files(self, files: list[ScannedFile], *, air_gapped: bool = True) -> list[Finding]:
        """Query OSV.dev for known CVEs unless ``air_gapped`` is True."""
        if air_gapped:
            return []

        deps = extract_dependencies(files)
        if not deps:
            return []

        payload = {
            "queries": [
                {
                    "package": {"name": dep.name, "ecosystem": dep.ecosystem},
                    "version": dep.version,
                }
                for dep in deps
            ]
        }

        try:
            response = self._post_batch(payload)
            body = response.json()
        except (
            httpx.ConnectError,
            httpx.TimeoutException,
            httpx.NetworkError,
            httpx.HTTPStatusError,
            httpx.RequestError,
            ValueError,
        ) as exc:
            logger.warning("OSV.dev lookup unavailable; continuing offline: %s", exc)
            return []

        results = body.get("results") if isinstance(body, dict) else None
        if not isinstance(results, list):
            return []

        severity_rank = {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }
        findings: list[Finding] = []
        for dep, entry in zip(deps, results, strict=False):
            if not isinstance(entry, dict):
                continue
            vulns = entry.get("vulns")
            if not isinstance(vulns, list) or not vulns:
                continue

            vuln_ids = sorted({str(v["id"]) for v in vulns if isinstance(v, dict) and v.get("id")})
            highest = max(
                (_vuln_severity(v) for v in vulns if isinstance(v, dict)),
                key=lambda s: severity_rank[s],
                default=Severity.HIGH,
            )
            snippet = (
                f'"{dep.name}": "{dep.version}"'
                if dep.ecosystem == "npm"
                else f"{dep.name}=={dep.version}"
            )
            advisory_summary = ", ".join(vuln_ids[:5]) if vuln_ids else f"{len(vulns)} advisory"
            findings.append(
                Finding(
                    rule_id="SG-OSV-001",
                    scanner="osv",
                    severity=highest,
                    title=f"Vulnerable dependency {dep.name} ({dep.version})",
                    description=(
                        f"{dep.ecosystem} package '{dep.name}@{dep.version}' matched "
                        f"{len(vulns)} OSV.dev advisory/ies: {advisory_summary}."
                    ),
                    file_path=dep.file_path,
                    line_number=dep.line_number,
                    snippet=make_snippet(snippet),
                    remediation=f"Upgrade '{dep.name}' to a patched version.",
                    metadata={
                        "ecosystem": dep.ecosystem,
                        "package": dep.name,
                        "version": dep.version,
                        "advisories": vuln_ids,
                    },
                )
            )

        return sort_findings(findings)
