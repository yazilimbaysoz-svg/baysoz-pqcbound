"""Rule engine determinism and report renderer tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json
from datetime import date

from baysoz_pqcbound.engine import RULES, analyze, evaluate
from baysoz_pqcbound.fixtures import CLASSICAL_LONG_CERT, PQ_MLDSA44_CERT, SHA1_RSA_CERT
from baysoz_pqcbound.models import ATTRIBUTION, Policy
from baysoz_pqcbound.parsers import parse_artifact
from baysoz_pqcbound.report import render_json, render_sarif, render_text
from baysoz_pqcbound.witnesses import CBOM_SAFE, SSH_SAFE, TLS_SAFE, verify_witnesses


def check(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def test_all_23_rules_registered_and_unique() -> None:
    check(len(RULES) == 23, f"expected 23 rules, got {len(RULES)}")
    ids = [fn.__name__ for fn in RULES]
    check(len(set(ids)) == 23, "duplicate rule")


def test_clean_baselines_produce_zero_findings() -> None:
    policy = Policy(as_of=date(2026, 12, 29))
    inputs = tuple(
        parse_artifact(text, name, fmt)
        for name, text, fmt in (
            ("sshd_config", SSH_SAFE, "ssh_config"),
            ("tls.conf", TLS_SAFE, "tls_config"),
            ("cbom.json", CBOM_SAFE, "cbom"),
            ("pq.pem", PQ_MLDSA44_CERT, "x509_pem"),
        )
    )
    report = analyze(inputs, policy)
    check(not report.findings, f"clean baselines produced findings: {[f.rule_id for f in report.findings]}")


def test_deterministic_evaluation_and_ordering() -> None:
    policy = Policy(as_of=date(2026, 12, 29), lifetime_years=10, profile="federal_hva")
    inputs = (
        parse_artifact(CLASSICAL_LONG_CERT, "long.pem", "x509_pem"),
        parse_artifact(SHA1_RSA_CERT, "sha1.pem", "x509_pem"),
    )
    first = evaluate(inputs, policy)
    second = evaluate(inputs, policy)
    check(first == second, "evaluation is not deterministic")
    keys = [finding.sort_key() for finding in first]
    check(keys == sorted(keys), "findings are not sorted")
    check(any(f.rule_id == "PQC008" for f in first), "SHA-1 signature not detected")
    check(any(f.rule_id == "PQC013" for f in first), "classical cert signature not detected")
    check(any(f.rule_id == "PQC015" for f in first), "federal HVA deadline not enforced")


def test_renderers_are_valid_and_attributed() -> None:
    policy = Policy(as_of=date(2026, 12, 29))
    inputs = (parse_artifact(SHA1_RSA_CERT, "sha1.pem", "x509_pem"),)
    report = analyze(inputs, policy)

    text = render_text(report)
    check(ATTRIBUTION in text, "text report missing attribution")
    check("PQC008" in text, "text report missing finding")

    payload = json.loads(render_json(report))
    check(payload["attribution"] == ATTRIBUTION, "JSON attribution missing")
    check(payload["counts"]["high"] + payload["counts"]["critical"] >= 1, "JSON counts wrong")
    check(len(payload["inventory"]) >= 2, "JSON inventory incomplete")

    sarif = json.loads(render_sarif(report))
    check(sarif["version"] == "2.1.0", "SARIF version wrong")
    check(sarif["$schema"].endswith("sarif-2.1.0.json"), "SARIF schema wrong")
    driver = sarif["runs"][0]["tool"]["driver"]
    check(ATTRIBUTION in str(driver.get("organization", "")), "SARIF attribution missing")
    check(len(driver["rules"]) >= 1, "SARIF rules empty")
    result = sarif["runs"][0]["results"][0]
    check("locations" in result and "ruleId" in result, "SARIF result incomplete")


def test_live_witness_corpus_passes() -> None:
    verdicts = verify_witnesses(Policy(as_of=date(2026, 12, 29)))
    check(len(verdicts) == 16, "witness corpus size changed")
    check(all(verdict.passed for verdict in verdicts), "witness failure")
