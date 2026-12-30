"""Optional supply-chain CVE lookup clients (disabled in air-gapped mode)."""

from __future__ import annotations

from engine.supply_chain.osv_client import DependencySpec, OsvClient, extract_dependencies

__all__ = [
    "DependencySpec",
    "OsvClient",
    "extract_dependencies",
]
