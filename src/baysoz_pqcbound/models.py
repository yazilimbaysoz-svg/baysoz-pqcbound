"""Core data models for baysoz-pqcbound, by Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from enum import Enum
from typing import Any

ATTRIBUTION = "Baysöz Labs <baysozlabs@proton.me>"
PROJECT_NAME = "baysoz-pqcbound"
__version__ = "1.0.0"

DEPRECATION_YEAR = 2030
DISALLOWANCE_YEAR = 2035
FEDERAL_HVA_KEM_DEADLINE = date(2030, 12, 31)
FEDERAL_HVA_SIG_DEADLINE = date(2031, 12, 31)


class Severity(str, Enum):
    """Ordered finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }[self]


class QuantumStatus(str, Enum):
    """Quantum-resistance classification of a cryptographic primitive."""

    PQ = "post-quantum"
    HYBRID = "hybrid-post-quantum"
    CLASSICAL = "classical"
    BROKEN = "broken"
    UNKNOWN = "unknown"


class AssetKind(str, Enum):
    """Normalized cryptographic asset category."""

    KEX = "key-exchange"
    SIGNATURE = "signature"
    CIPHER = "symmetric-cipher"
    MAC = "message-authentication"
    PROTOCOL = "protocol-version"
    KEM = "kem"
    CERTIFICATE = "x509-certificate"
    CBOM_COMPONENT = "cbom-component"
    CONFIG_FLAG = "config-flag"
    HASH = "hash"


@dataclass(frozen=True)
class AlgorithmSpec:
    """Authoritative property record for a named cryptographic algorithm."""

    name: str
    family: str
    primitive: str
    status: QuantumStatus
    classical_bits: int = 128
    cwe: str = "CWE-327"
    replacement: str = "ML-KEM-768 / ML-DSA-65 / AES-256-GCM"
    reference: str = "NIST IR 8547 (October 2026)"
    deprecated_after: int | None = None
    disallowed_after: int | None = None
    obsolete: bool = False
    aliases: tuple[str, ...] = ()


@dataclass(frozen=True)
class Policy:
    """Deterministic policy context for one analysis invocation."""

    as_of: date
    lifetime_years: int = 10
    profile: str = "general"
    require_pq_kex: bool = True
    require_pq_sig: bool = True

    def __post_init__(self) -> None:
        if self.profile not in {"general", "federal_hva", "cnsa2"}:
            msg = f"unknown profile: {self.profile}"
            raise ValueError(msg)
        if self.lifetime_years < 0 or self.lifetime_years > 100:
            msg = "lifetime_years must be between 0 and 100"
            raise ValueError(msg)

    @property
    def horizon(self) -> date:
        return date(self.as_of.year + self.lifetime_years, self.as_of.month, self.as_of.day)

    @property
    def kex_deadline(self) -> date:
        if self.profile in {"federal_hva", "cnsa2"}:
            return FEDERAL_HVA_KEM_DEADLINE
        return date(DISALLOWANCE_YEAR, 12, 31)

    @property
    def signature_deadline(self) -> date:
        if self.profile in {"federal_hva", "cnsa2"}:
            return FEDERAL_HVA_SIG_DEADLINE
        return date(DISALLOWANCE_YEAR, 12, 31)


@dataclass(frozen=True)
class Asset:
    """One concrete cryptographic algorithm occurrence in a parsed input."""

    source: str
    line: int
    context: str
    kind: AssetKind
    name: str
    normalized: str
    spec: AlgorithmSpec | None = None
    metadata: dict[str, str] = field(default_factory=dict)

    @property
    def location(self) -> str:
        return f"{self.source}:{self.line}"


@dataclass(frozen=True)
class Finding:
    """One deterministic rule violation with evidence and remediation."""

    rule_id: str
    title: str
    severity: Severity
    asset: Asset
    evidence: str
    rationale: str
    remediation: str
    cwe: str
    references: tuple[str, ...]

    def sort_key(self) -> tuple[int, str, str, int]:
        return (-self.severity.rank, self.rule_id, self.asset.source, self.asset.line)


@dataclass(frozen=True)
class AnalysisReport:
    """Complete deterministic analysis result."""

    policy: Policy
    inputs: tuple[str, ...]
    assets: tuple[Asset, ...]
    findings: tuple[Finding, ...]
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )

    def counts(self) -> dict[str, int]:
        result = {level.value: 0 for level in Severity}
        for finding in self.findings:
            result[finding.severity.value] += 1
        return result

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": PROJECT_NAME,
            "version": __version__,
            "attribution": ATTRIBUTION,
            "generated_at": self.generated_at,
            "policy": {
                "as_of": self.policy.as_of.isoformat(),
                "lifetime_years": self.policy.lifetime_years,
                "confidentiality_horizon": self.policy.horizon.isoformat(),
                "profile": self.policy.profile,
                "kex_deadline": self.policy.kex_deadline.isoformat(),
                "signature_deadline": self.policy.signature_deadline.isoformat(),
            },
            "inputs": list(self.inputs),
            "inventory": [
                {
                    "location": asset.location,
                    "context": asset.context,
                    "kind": asset.kind.value,
                    "name": asset.name,
                    "normalized": asset.normalized,
                    "quantum_status": asset.spec.status.value if asset.spec else "unknown",
                    "metadata": dict(sorted(asset.metadata.items())),
                }
                for asset in self.assets
            ],
            "findings": [
                {
                    "rule_id": finding.rule_id,
                    "title": finding.title,
                    "severity": finding.severity.value,
                    "location": finding.asset.location,
                    "context": finding.asset.context,
                    "algorithm": finding.asset.name,
                    "evidence": finding.evidence,
                    "rationale": finding.rationale,
                    "remediation": finding.remediation,
                    "cwe": finding.cwe,
                    "references": list(finding.references),
                }
                for finding in self.findings
            ],
            "counts": self.counts(),
        }
