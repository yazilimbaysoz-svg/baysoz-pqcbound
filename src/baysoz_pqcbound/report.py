"""Text, JSON and SARIF 2.1.0 renderers, by Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json
from typing import Any

from .models import ATTRIBUTION, PROJECT_NAME, AnalysisReport, Finding, Severity, __version__

REPO_URL = "https://github.com/yazilimbaysoz-svg/baysoz-pqcbound"


def render_text(report: AnalysisReport) -> str:
    """Render a human-readable audit report."""
    lines: list[str] = [
        f"{PROJECT_NAME} {__version__} — {ATTRIBUTION}",
        f"Policy: as_of={report.policy.as_of.isoformat()} "
        f"profile={report.policy.profile} lifetime={report.policy.lifetime_years}y "
        f"horizon={report.policy.horizon.isoformat()}",
        f"KEX deadline={report.policy.kex_deadline.isoformat()} "
        f"signature deadline={report.policy.signature_deadline.isoformat()}",
        f"Inputs ({len(report.inputs)}): {', '.join(report.inputs) if report.inputs else '<none>'}",
        f"Inventory: {len(report.assets)} cryptographic asset(s) parsed",
        "",
    ]
    counts = report.counts()
    lines.append(
        "Findings: "
        + ", ".join(f"{level}={counts[level]}" for level in ("critical", "high", "medium", "low", "info"))
    )
    lines.append("")
    if not report.findings:
        lines.append("PASS — zero cryptographic-agility violations detected.")
        lines.append(f"Attribution: {ATTRIBUTION}")
        return "\n".join(lines) + "\n"
    for index, finding in enumerate(report.findings, start=1):
        lines.extend(
            [
                f"[{index:02d}] {finding.severity.value.upper()} {finding.rule_id} — {finding.title}",
                f"     location : {finding.asset.location} ({finding.asset.context})",
                f"     algorithm: {finding.asset.name}",
                f"     evidence : {finding.evidence}",
                f"     rationale: {finding.rationale}",
                f"     remediate: {finding.remediation}",
                f"     standard : {finding.cwe}; {'; '.join(finding.references)}",
                "",
            ]
        )
    lines.append(f"Attribution: {ATTRIBUTION}")
    return "\n".join(lines) + "\n"


def render_json(report: AnalysisReport) -> str:
    """Render canonical deterministic JSON output."""
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False, sort_keys=False) + "\n"


def _sarif_level(severity: Severity) -> str:
    return {
        Severity.CRITICAL: "error",
        Severity.HIGH: "error",
        Severity.MEDIUM: "warning",
        Severity.LOW: "note",
        Severity.INFO: "note",
    }[severity]


def _rule_metadata(findings: tuple[Finding, ...]) -> list[dict[str, Any]]:
    seen: dict[str, Finding] = {}
    for finding in findings:
        seen.setdefault(finding.rule_id, finding)
    return [
        {
            "id": rule_id,
            "name": finding.title.replace(" ", "").replace("-", "_")[:64],
            "shortDescription": {"text": finding.title},
            "fullDescription": {"text": finding.rationale},
            "defaultConfiguration": {"level": _sarif_level(finding.severity)},
            "helpUri": REPO_URL,
            "properties": {
                "tags": ["security", "post-quantum", "crypto-agility", finding.cwe],
                "remediation": finding.remediation,
                "attribution": ATTRIBUTION,
            },
        }
        for rule_id, finding in sorted(seen.items())
    ]


def render_sarif(report: AnalysisReport) -> str:
    """Render a strictly conformant SARIF 2.1.0 document for CI gates."""
    results: list[dict[str, Any]] = [
        {
            "ruleId": finding.rule_id,
            "level": _sarif_level(finding.severity),
            "message": {
                "text": f"{finding.title}: {finding.evidence}",
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding.asset.source},
                        "region": {"startLine": finding.asset.line},
                    }
                }
            ],
            "properties": {
                "severity": finding.severity.value,
                "cwe": finding.cwe,
                "context": finding.asset.context,
                "algorithm": finding.asset.name,
                "evidence": finding.evidence,
                "rationale": finding.rationale,
                "remediation": finding.remediation,
                "references": list(finding.references),
                "attribution": ATTRIBUTION,
            },
        }
        for finding in report.findings
    ]
    document: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": PROJECT_NAME,
                        "version": __version__,
                        "organization": ATTRIBUTION,
                        "informationUri": REPO_URL,
                        "rules": _rule_metadata(report.findings),
                        "properties": {"attribution": ATTRIBUTION},
                    }
                },
                "columnKind": "utf16CodeUnits",
                "results": results,
                "properties": {
                    "policy": report.to_dict()["policy"],
                    "counts": report.counts(),
                    "attribution": ATTRIBUTION,
                },
            }
        ],
    }
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"
