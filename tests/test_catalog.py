"""Catalog and policy contract tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from datetime import date

import pytest

from baysoz_pqcbound.catalog import (
    CATALOG,
    OID_TO_ALGORITHM,
    SLH_DSA_SPECS,
    canonical_name,
    classify_cipher_suite,
    is_hybrid_kex,
    is_hybrid_signature,
    is_pq_or_hybrid,
    lookup,
    split_algorithm_list,
)
from baysoz_pqcbound.models import ATTRIBUTION, Policy, QuantumStatus

ATTRIBUTION_EXPECTED = "Baysöz Labs <baysozlabs@proton.me>"


def check(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def test_attribution_is_explicit() -> None:
    check(ATTRIBUTION == ATTRIBUTION_EXPECTED, "attribution mismatch")


def test_fips_203_204_205_oids() -> None:
    expected = {
        "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
        "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
        "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
        "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    }
    for oid, name in expected.items():
        check(OID_TO_ALGORITHM.get(oid) == name, f"missing OID {oid} -> {name}")
        spec = lookup(name)
        check(spec is not None and spec.status == QuantumStatus.PQ, f"bad PQ spec {name}")
    check(len(SLH_DSA_SPECS) == 12, "SLH-DSA must cover all 12 FIPS 205 parameter sets")
    check(all(spec.classical_bits >= 128 for spec in SLH_DSA_SPECS), "bad SLH-DSA bits")


def test_aliases_and_hybrid_classification() -> None:
    check(canonical_name("x25519mlkem768".upper()) == "X25519MLKEM768", "alias failed")
    check(canonical_name("ssh-rsa-cert-v01@openssh.com") == "ssh-rsa", "cert alias failed")
    check(canonical_name("X25519MLKEM768") == "X25519MLKEM768", "canonicalization failed")
    check(is_hybrid_kex("mlkem768x25519-sha256"), "TLS hybrid KEX missed")
    check(is_hybrid_kex("sntrup761x25519-sha512"), "OpenSSH hybrid KEX missed")
    check(is_hybrid_signature("ssh-mldsa44-ed25519"), "ML-DSA hybrid sig missed")
    check(not is_hybrid_kex("curve25519-sha256"), "classical KEX misclassified as hybrid")
    check(is_pq_or_hybrid(lookup("ML-KEM-768")), "ML-KEM missed")
    check(not is_pq_or_hybrid(lookup("RSA-2048")), "RSA misclassified as PQ")


def test_draft_and_broken_catalog_entries() -> None:
    draft = lookup("X25519Kyber768Draft00")
    check(draft is not None and draft.obsolete, "Kyber draft must be marked obsolete")
    broken = lookup("diffie-hellman-group1-sha1")
    check(broken is not None and broken.status == QuantumStatus.BROKEN, "group1 must be broken")
    check(len(CATALOG) >= 60, "catalog unexpectedly small")


def test_cipher_suite_classification_and_list_splitting() -> None:
    gcm = classify_cipher_suite("TLS_AES_256_GCM_SHA384")
    check(gcm is not None and gcm.classical_bits == 256, "AES-256-GCM suite failed")
    cbc = classify_cipher_suite("TLS_RSA_WITH_3DES_EDE_CBC_SHA")
    check(cbc is not None and cbc.status == QuantumStatus.BROKEN, "3DES CBC suite failed")
    check(
        split_algorithm_list("mlkem768x25519-sha256,curve25519-sha256")
        == ["mlkem768x25519-sha256", "curve25519-sha256"],
        "comma list split failed",
    )
    check(
        split_algorithm_list("TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256")
        == ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"],
        "colon list split failed",
    )


def test_policy_deadlines_and_validation() -> None:
    general = Policy(as_of=date(2026, 12, 29), lifetime_years=10)
    check(general.kex_deadline == date(2035, 12, 31), "general KEX deadline wrong")
    check(general.horizon == date(2036, 12, 29), "horizon wrong")
    hva = Policy(as_of=date(2026, 12, 29), profile="federal_hva")
    check(hva.kex_deadline == date(2030, 12, 31), "HVA KEM deadline wrong")
    check(hva.signature_deadline == date(2031, 12, 31), "HVA signature deadline wrong")
    cnsa2 = Policy(as_of=date(2026, 12, 29), profile="cnsa2")
    check(cnsa2.signature_deadline == date(2031, 12, 31), "CNSA 2.0 deadline wrong")
    with pytest.raises(ValueError):
        Policy(as_of=date(2026, 1, 1), profile="unknown")
    with pytest.raises(ValueError):
        Policy(as_of=date(2026, 1, 1), lifetime_years=101)
