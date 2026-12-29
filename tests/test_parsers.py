"""Parser fidelity and malformed-input tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json

import pytest

from baysoz_pqcbound.fixtures import (
    CLASSICAL_LONG_CERT,
    PQ_MLDSA44_CERT,
    SHA1_RSA_CERT,
    WEAK_RSA_CERT,
)
from baysoz_pqcbound.parsers import (
    ParseError,
    detect_format,
    parse_artifact,
    parse_cbom_json,
    parse_ssh_config,
    parse_tls_config,
    parse_x509_pem,
)


def check(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def test_ssh_config_parser_contexts_and_modifiers() -> None:
    text = (
        "KexAlgorithms +mlkem768x25519-sha256,curve25519-sha256\n"
        "HostKeyAlgorithms ssh-mldsa44-ed25519,ssh-rsa\n"
        "WarnWeakCrypto yes\n"
    )
    parsed = parse_ssh_config(text, "sshd_config")
    contexts = {asset.context for asset in parsed.assets}
    check("ssh.kexalgorithms" in contexts, "KEX context missing")
    check("ssh.hostkeyalgorithms" in contexts, "host key context missing")
    check("ssh.warnweakcrypto" in contexts, "WarnWeakCrypto context missing")
    check(
        any(asset.name == "mlkem768x25519-sha256" for asset in parsed.assets),
        "leading + modifier not stripped",
    )


def test_tls_config_parser_groups_and_suites() -> None:
    text = (
        "ssl_protocols TLSv1.3;\n"
        "ssl_conf_command Groups X25519MLKEM768;\n"
        "ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_RSA_WITH_3DES_EDE_CBC_SHA;\n"
    )
    parsed = parse_tls_config(text, "nginx.conf")
    names = {asset.name for asset in parsed.assets}
    check("X25519MLKEM768" in names, "hybrid group missing")
    check("TLS_AES_256_GCM_SHA384" in names, "TLS 1.3 suite missing")
    check("TLS_RSA_WITH_3DES_EDE_CBC_SHA" in names, "CBC suite missing")


def test_x509_parsers_extract_real_key_sizes_and_oids() -> None:
    pq = parse_x509_pem(PQ_MLDSA44_CERT, "pq.pem")
    pq_cert = [a for a in pq.assets if a.kind.value == "x509-certificate"]
    check(len(pq_cert) == 1, "PQ cert asset missing")
    check(pq_cert[0].metadata.get("key_family") == "ML-DSA", "ML-DSA family missing")

    weak = parse_x509_pem(WEAK_RSA_CERT, "weak.pem")
    weak_cert = [a for a in weak.assets if a.kind.value == "x509-certificate"]
    check(weak_cert[0].metadata.get("key_bits") == "1024", "RSA-1024 key size not preserved")
    check(weak_cert[0].metadata.get("key_family") == "RSA", "RSA family missing")

    sha1 = parse_x509_pem(SHA1_RSA_CERT, "sha1.pem")
    sigs = [a for a in sha1.assets if a.context.endswith(".signatureAlgorithm")]
    check(sigs and sigs[0].name == "sha1WithRSAEncryption", "SHA-1 signature OID missing")

    long_cert = parse_x509_pem(CLASSICAL_LONG_CERT, "long.pem")
    check(
        any(a.metadata.get("not_after", "") > "2035" for a in long_cert.assets),
        "not_after metadata missing",
    )


def test_cbom_parser_and_format_detection() -> None:
    cbom = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {
                    "bom-ref": "a",
                    "type": "cryptographic-asset",
                    "name": "ML-KEM-768",
                    "cryptoProperties": {
                        "algorithm": {
                            "name": "ML-KEM-768",
                            "oid": "2.16.840.1.101.3.4.4.2",
                            "primitive": "key-encapsulation",
                        }
                    },
                }
            ],
        }
    )
    parsed = parse_cbom_json(cbom, "cbom.json")
    check(any(a.name == "ML-KEM-768" for a in parsed.assets), "CBOM algorithm missing")
    check(detect_format("cbom.json", cbom) == "cbom", "CBOM detection failed")
    check(detect_format("sshd_config", "KexAlgorithms mlkem768x25519-sha256") == "ssh_config",
          "SSH detection failed")
    check(detect_format("cert.pem", PQ_MLDSA44_CERT) == "x509_pem", "PEM detection failed")


def test_malformed_inputs_raise_parse_error() -> None:
    with pytest.raises(ParseError):
        parse_x509_pem("-----BEGIN CERTIFICATE-----\nnot-a-cert\n-----END CERTIFICATE-----\n")
    with pytest.raises(ParseError):
        parse_cbom_json("{invalid json", "broken.json")
    with pytest.raises(ParseError):
        parse_artifact("-----BEGIN CERTIFICATE-----\nnot-a-cert\n-----END CERTIFICATE-----\n",
                       "broken.pem")
    with pytest.raises(ParseError):
        parse_artifact("{invalid json", "broken.json", fmt="cbom")
    with pytest.raises(ParseError):
        parse_artifact("anything", "broken.bin", fmt="unknown")
