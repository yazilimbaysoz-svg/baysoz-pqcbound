"""Authoritative cryptographic algorithm catalog, by Baysöz Labs <baysozlabs@proton.me>.

Grounded in NIST FIPS 203/204/205, NIST IR 8547 (final, 27 October 2026),
NIST CSOR OIDs (RFC 9881, RFC 9909, RFC 9935), CNSA 2.0, EO 14412 / OMB M-26-15,
IETF TLS hybrid ECDHE-MLKEM, RFC 9370 and OpenSSH 9.0-10.6 release notes.
"""

from __future__ import annotations

import re
from typing import Final

from .models import AlgorithmSpec, QuantumStatus

PQ_STD: Final[str] = "FIPS 203/204/205; NIST IR 8547 (October 2026)"
IR8547: Final[str] = "NIST IR 8547 (October 2026), Tables 2-5"
CNSA2: Final[str] = "NSA CNSA 2.0; EO 14412; OMB M-26-15"

_SPECS: list[AlgorithmSpec] = [
    AlgorithmSpec("ML-KEM-512", "ML-KEM", "kem", QuantumStatus.PQ, 128, "CWE-327",
                  reference="FIPS 203; RFC 9935; OID 2.16.840.1.101.3.4.4.1"),
    AlgorithmSpec("ML-KEM-768", "ML-KEM", "kem", QuantumStatus.PQ, 192, "CWE-327",
                  reference="FIPS 203; RFC 9935; OID 2.16.840.1.101.3.4.4.2"),
    AlgorithmSpec("ML-KEM-1024", "ML-KEM", "kem", QuantumStatus.PQ, 256, "CWE-327",
                  reference="FIPS 203; RFC 9935; OID 2.16.840.1.101.3.4.4.3"),
    AlgorithmSpec("ML-DSA-44", "ML-DSA", "signature", QuantumStatus.PQ, 128, "CWE-327",
                  reference="FIPS 204; RFC 9881; OID 2.16.840.1.101.3.4.3.17"),
    AlgorithmSpec("ML-DSA-65", "ML-DSA", "signature", QuantumStatus.PQ, 192, "CWE-327",
                  reference="FIPS 204; RFC 9881; OID 2.16.840.1.101.3.4.3.18"),
    AlgorithmSpec("ML-DSA-87", "ML-DSA", "signature", QuantumStatus.PQ, 256, "CWE-327",
                  reference="FIPS 204; RFC 9881; OID 2.16.840.1.101.3.4.3.19"),
    AlgorithmSpec("X25519MLKEM768", "ECDHE-ML-KEM", "kex", QuantumStatus.HYBRID, 192,
                  "CWE-327", "X25519MLKEM768", reference="IETF TLS hybrid ECDHE-MLKEM; OpenSSH/PuTTY/Chrome quantum-safe TLS"),
    AlgorithmSpec("SecP256r1MLKEM768", "ECDHE-ML-KEM", "kex", QuantumStatus.HYBRID, 192,
                  "CWE-327", reference="IETF TLS hybrid ECDHE-MLKEM"),
    AlgorithmSpec("mlkem768x25519-sha256", "ML-KEM+X25519", "kex", QuantumStatus.HYBRID, 192,
                  "CWE-327", "mlkem768x25519-sha256", reference="OpenSSH 10.0+ default hybrid KEX; FIPS 203 + X25519"),
    AlgorithmSpec("sntrup761x25519-sha512", "NTRU Prime+X25519", "kex", QuantumStatus.HYBRID, 128,
                  "CWE-327", "mlkem768x25519-sha256", reference="RFC 9370; OpenSSH 9.0+ default hybrid KEX"),
    AlgorithmSpec("sntrup761x25519-sha512@openssh.com", "NTRU Prime+X25519", "kex",
                  QuantumStatus.HYBRID, 128, "CWE-327", reference="RFC 9370; OpenSSH vendor suffix"),
    AlgorithmSpec("ssh-mldsa44-ed25519", "ML-DSA-44+Ed25519", "signature",
                  QuantumStatus.HYBRID, 128, "CWE-327", "ssh-mldsa44-ed25519", reference="OpenSSH 10.6 release notes (6 October 2026)"),
    AlgorithmSpec("ssh-mldsa44-ed25519-cert", "ML-DSA-44+Ed25519", "signature",
                  QuantumStatus.HYBRID, 128, "CWE-327", "ssh-mldsa44-ed25519-cert", reference="OpenSSH 10.6p2 release notes"),
    AlgorithmSpec("X25519Kyber768Draft00", "X25519+Kyber768", "kex", QuantumStatus.BROKEN, 128,
                  "CWE-327", reference="Pre-FIPS 203 Kyber draft; replaced by ML-KEM", obsolete=True),
    AlgorithmSpec("SecP256r1Kyber768Draft00", "P-256+Kyber768", "kex", QuantumStatus.BROKEN, 128,
                  "CWE-327", reference="Pre-FIPS 203 Kyber draft; replaced by ML-KEM", obsolete=True),
    AlgorithmSpec("ssh-mldsa44-ed25519@openssh.com", "ML-DSA-44+Ed25519", "signature",
                  QuantumStatus.BROKEN, 128, "CWE-327", reference="OpenSSH 10.6 release notes: regenerate keys",
                  obsolete=True),
    AlgorithmSpec("curve25519-sha256", "ECDH", "kex", QuantumStatus.CLASSICAL, 128,
                  "CWE-327", "mlkem768x25519-sha256", IR8547, 2030, 2035),
    AlgorithmSpec("curve25519-sha256@libssh.org", "ECDH", "kex", QuantumStatus.CLASSICAL, 128,
                  "CWE-327", "mlkem768x25519-sha256", IR8547, 2030, 2035),
    AlgorithmSpec("ecdh-sha2-nistp256", "ECDH", "kex", QuantumStatus.CLASSICAL, 128,
                  "CWE-327", "mlkem768x25519-sha256", IR8547, 2030, 2035),
    AlgorithmSpec("ecdh-sha2-nistp384", "ECDH", "kex", QuantumStatus.CLASSICAL, 192,
                  "CWE-327", "mlkem768x25519-sha256", IR8547, 2030, 2035),
    AlgorithmSpec("ecdh-sha2-nistp521", "ECDH", "kex", QuantumStatus.CLASSICAL, 256,
                  "CWE-327", "mlkem768x25519-sha256", IR8547, 2030, 2035),
    AlgorithmSpec("diffie-hellman-group14-sha256", "FFDH", "kex", QuantumStatus.CLASSICAL, 112,
                  "CWE-327", "mlkem768x25519-sha256", IR8547, 2030, 2035),
    AlgorithmSpec("diffie-hellman-group16-sha512", "FFDH", "kex", QuantumStatus.CLASSICAL, 128,
                  "CWE-327", "mlkem768x25519-sha256", IR8547, 2030, 2035),
    AlgorithmSpec("diffie-hellman-group18-sha512", "FFDH", "kex", QuantumStatus.CLASSICAL, 128,
                  "CWE-327", "mlkem768x25519-sha256", IR8547, 2030, 2035),
    AlgorithmSpec("diffie-hellman-group-exchange-sha256", "FFDH", "kex",
                  QuantumStatus.CLASSICAL, 112, "CWE-327", "mlkem768x25519-sha256", IR8547, 2030, 2035),
    AlgorithmSpec("diffie-hellman-group1-sha1", "FFDH", "kex", QuantumStatus.BROKEN, 80,
                  "CWE-327", "mlkem768x25519-sha256", reference="CWE-327; SSH weak KEX deprecation"),
    AlgorithmSpec("diffie-hellman-group14-sha1", "FFDH", "kex", QuantumStatus.BROKEN, 112,
                  "CWE-327", "mlkem768x25519-sha256", reference="CWE-327; OpenSSH deprecated SHA-1 KEX"),
    AlgorithmSpec("diffie-hellman-group-exchange-sha1", "FFDH", "kex", QuantumStatus.BROKEN, 80,
                  "CWE-327", "mlkem768x25519-sha256", reference="CWE-327; OpenSSH deprecated SHA-1 KEX"),
    AlgorithmSpec("X25519", "ECDH", "kex", QuantumStatus.CLASSICAL, 128, "CWE-327",
                  "X25519MLKEM768", IR8547, 2030, 2035),
    AlgorithmSpec("x448", "ECDH", "kex", QuantumStatus.CLASSICAL, 224, "CWE-327",
                  "X25519MLKEM768", IR8547, 2030, 2035),
    AlgorithmSpec("secp256r1", "ECDH", "kex", QuantumStatus.CLASSICAL, 128, "CWE-327",
                  "SecP256r1MLKEM768", IR8547, 2030, 2035),
    AlgorithmSpec("secp384r1", "ECDH", "kex", QuantumStatus.CLASSICAL, 192, "CWE-327",
                  "X25519MLKEM768", IR8547, 2030, 2035),
    AlgorithmSpec("secp521r1", "ECDH", "kex", QuantumStatus.CLASSICAL, 256, "CWE-327",
                  "X25519MLKEM768", IR8547, 2030, 2035),
    AlgorithmSpec("prime256v1", "ECDH", "kex", QuantumStatus.CLASSICAL, 128, "CWE-327",
                  "SecP256r1MLKEM768", IR8547, 2030, 2035),
    AlgorithmSpec("ffdhe2048", "FFDH", "kex", QuantumStatus.CLASSICAL, 112, "CWE-327",
                  "X25519MLKEM768", IR8547, 2030, 2035),
    AlgorithmSpec("ffdhe3072", "FFDH", "kex", QuantumStatus.CLASSICAL, 128, "CWE-327",
                  "X25519MLKEM768", IR8547, 2030, 2035),
    AlgorithmSpec("ffdhe4096", "FFDH", "kex", QuantumStatus.CLASSICAL, 128, "CWE-327",
                  "X25519MLKEM768", IR8547, 2030, 2035),
    AlgorithmSpec("RSA", "RSA", "signature", QuantumStatus.CLASSICAL, 128, "CWE-327",
                  "ML-DSA-65", IR8547, 2030, 2035),
    AlgorithmSpec("RSA-PSS", "RSA", "signature", QuantumStatus.CLASSICAL, 128, "CWE-327",
                  "ML-DSA-65", IR8547, 2030, 2035),
    AlgorithmSpec("ECDSA", "ECDSA", "signature", QuantumStatus.CLASSICAL, 128, "CWE-327",
                  "ML-DSA-65", IR8547, 2030, 2035),
    AlgorithmSpec("EdDSA", "EdDSA", "signature", QuantumStatus.CLASSICAL, 128, "CWE-327",
                  "ML-DSA-65", IR8547, 2030, 2035),
    AlgorithmSpec("ssh-ed25519", "EdDSA", "signature", QuantumStatus.CLASSICAL, 128, "CWE-327",
                  "ssh-mldsa44-ed25519", IR8547, 2030, 2035),
    AlgorithmSpec("ssh-ed25519-cert-v01@openssh.com", "EdDSA", "signature",
                  QuantumStatus.CLASSICAL, 128, "CWE-327", "ssh-mldsa44-ed25519-cert",
                  IR8547, 2030, 2035),
    AlgorithmSpec("rsa-sha2-256", "RSA", "signature", QuantumStatus.CLASSICAL, 128, "CWE-327",
                  "ssh-mldsa44-ed25519", IR8547, 2030, 2035),
    AlgorithmSpec("rsa-sha2-512", "RSA", "signature", QuantumStatus.CLASSICAL, 128, "CWE-327",
                  "ssh-mldsa44-ed25519", IR8547, 2030, 2035),
    AlgorithmSpec("rsa-sha2-512-cert-v01@openssh.com", "RSA", "signature",
                  QuantumStatus.CLASSICAL, 128, "CWE-327", "ssh-mldsa44-ed25519-cert",
                  IR8547, 2030, 2035),
    AlgorithmSpec("ecdsa-sha2-nistp256", "ECDSA", "signature", QuantumStatus.CLASSICAL, 128,
                  "CWE-327", "ssh-mldsa44-ed25519", IR8547, 2030, 2035),
    AlgorithmSpec("ecdsa-sha2-nistp384", "ECDSA", "signature", QuantumStatus.CLASSICAL, 192,
                  "CWE-327", "ssh-mldsa44-ed25519", IR8547, 2030, 2035),
    AlgorithmSpec("ecdsa-sha2-nistp521", "ECDSA", "signature", QuantumStatus.CLASSICAL, 256,
                  "CWE-327", "ssh-mldsa44-ed25519", IR8547, 2030, 2035),
    AlgorithmSpec("sk-ssh-ed25519@openssh.com", "EdDSA", "signature", QuantumStatus.CLASSICAL, 128,
                  "CWE-327", "ssh-mldsa44-ed25519", IR8547, 2030, 2035),
    AlgorithmSpec("ssh-rsa", "RSA", "signature", QuantumStatus.BROKEN, 80, "CWE-327",
                  "ssh-mldsa44-ed25519", reference="RFC 8332; OpenSSH disabled ssh-rsa by default"),
    AlgorithmSpec("ssh-dss", "DSA", "signature", QuantumStatus.BROKEN, 80, "CWE-327",
                  "ssh-mldsa44-ed25519", reference="OpenSSH removed ssh-dss support"),
    AlgorithmSpec("sha1WithRSAEncryption", "RSA", "signature", QuantumStatus.BROKEN, 80,
                  "CWE-327", "ML-DSA-65", "SHA-1 signature"),
    AlgorithmSpec("md5WithRSAEncryption", "RSA", "signature", QuantumStatus.BROKEN, 56,
                  "CWE-327", "ML-DSA-65", "MD5 signature"),
    AlgorithmSpec("TLS_AES_256_GCM_SHA384", "AES-256-GCM", "cipher", QuantumStatus.PQ, 256,
                  "CWE-327", "TLS_AES_256_GCM_SHA384", reference="RFC 8446; CNSA 2.0 AES-256 / SHA-384"),
    AlgorithmSpec("TLS_CHACHA20_POLY1305_SHA256", "ChaCha20-Poly1305", "cipher",
                  QuantumStatus.PQ, 256, "CWE-327", "TLS_CHACHA20_POLY1305_SHA256", reference="RFC 8446; RFC 8439"),
    AlgorithmSpec("TLS_AES_128_GCM_SHA256", "AES-128-GCM", "cipher", QuantumStatus.CLASSICAL, 128,
                  "CWE-327", "TLS_AES_256_GCM_SHA384", reference="RFC 8446; Grover halves symmetric margin; CNSA 2.0 requires AES-256"),
    AlgorithmSpec("TLS_AES_128_CCM_SHA256", "AES-128-CCM", "cipher", QuantumStatus.CLASSICAL, 128,
                  "CWE-327", "TLS_AES_256_GCM_SHA384", reference="RFC 8446; Grover halves symmetric margin"),
    AlgorithmSpec("aes256-gcm@openssh.com", "AES-256-GCM", "cipher", QuantumStatus.PQ, 256,
                  "CWE-327", reference="OpenSSH AEAD cipher"),
    AlgorithmSpec("chacha20-poly1305@openssh.com", "ChaCha20-Poly1305", "cipher",
                  QuantumStatus.PQ, 256, "CWE-327", "chacha20-poly1305@openssh.com", reference="OpenSSH AEAD cipher"),
    AlgorithmSpec("aes128-gcm@openssh.com", "AES-128-GCM", "cipher", QuantumStatus.CLASSICAL, 128,
                  "CWE-327", "aes256-gcm@openssh.com", reference="Grover halves symmetric margin"),
    AlgorithmSpec("aes256-ctr", "AES-256-CTR", "cipher", QuantumStatus.PQ, 256, "CWE-327", reference="CTR with separate MAC"),
    AlgorithmSpec("aes128-ctr", "AES-128-CTR", "cipher", QuantumStatus.CLASSICAL, 128,
                  "CWE-327", "aes256-gcm@openssh.com", reference="Grover halves symmetric margin"),
    AlgorithmSpec("aes256-cbc", "AES-256-CBC", "cipher", QuantumStatus.BROKEN, 256,
                  "CWE-327", "aes256-gcm@openssh.com", reference="CWE-327; SSH CBC weakness"),
    AlgorithmSpec("aes128-cbc", "AES-128-CBC", "cipher", QuantumStatus.BROKEN, 128,
                  "CWE-327", "aes256-gcm@openssh.com", reference="CWE-327; SSH CBC weakness"),
    AlgorithmSpec("3des-cbc", "3DES", "cipher", QuantumStatus.BROKEN, 112, "CWE-327",
                  "aes256-gcm@openssh.com", reference="NIST SP 800-131A; 3DES retired"),
    AlgorithmSpec("RC4", "RC4", "cipher", QuantumStatus.BROKEN, 40, "CWE-327", reference="RFC 7465 prohibits RC4"),
    AlgorithmSpec("none", "NULL", "cipher", QuantumStatus.BROKEN, 0, "CWE-327",
                  "aes256-gcm@openssh.com", reference="CWE-327; null cipher"),
    AlgorithmSpec("TLS_RSA_WITH_AES_128_CBC_SHA", "RSA+CBC", "cipher", QuantumStatus.BROKEN, 112,
                  "CWE-327", "TLS_AES_256_GCM_SHA384", reference="CWE-327; BEAST/POODLE class"),
    AlgorithmSpec("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "ECDHE+CBC", "cipher",
                  QuantumStatus.BROKEN, 112, "CWE-327", reference="CWE-327; BEAST/POODLE class"),
    AlgorithmSpec("TLS_RSA_WITH_3DES_EDE_CBC_SHA", "RSA+3DES", "cipher", QuantumStatus.BROKEN,
                  112, "CWE-327", "TLS_AES_256_GCM_SHA384", reference="RFC 7465; NIST SP 800-131A"),
    AlgorithmSpec("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE+ChaCha20", "cipher",
                  QuantumStatus.CLASSICAL, 128, "CWE-327", "TLS_AES_256_GCM_SHA384",
                  IR8547, 2030, 2035),
    AlgorithmSpec("TLSv1.3", "TLS", "protocol", QuantumStatus.PQ, 256, "CWE-327", reference="RFC 8446"),
    AlgorithmSpec("TLSv1.2", "TLS", "protocol", QuantumStatus.CLASSICAL, 128, "CWE-327",
                  "TLSv1.3 + X25519MLKEM768", reference="RFC 8446; IETF hybrid ECDHE-MLKEM requires TLS 1.3"),
    AlgorithmSpec("TLSv1.1", "TLS", "protocol", QuantumStatus.BROKEN, 112, "CWE-327",
                  "TLSv1.3 + X25519MLKEM768", reference="RFC 8996"),
    AlgorithmSpec("TLSv1", "TLS", "protocol", QuantumStatus.BROKEN, 112, "CWE-327",
                  "TLSv1.3 + X25519MLKEM768", reference="RFC 8996"),
    AlgorithmSpec("SSLv3", "SSL", "protocol", QuantumStatus.BROKEN, 80, "CWE-327",
                  "TLSv1.3 + X25519MLKEM768", reference="RFC 7568"),
    AlgorithmSpec("SSLv2", "SSL", "protocol", QuantumStatus.BROKEN, 40, "CWE-327",
                  "TLSv1.3 + X25519MLKEM768", reference="RFC 6176"),
    AlgorithmSpec("hmac-sha2-256", "HMAC-SHA256", "mac", QuantumStatus.PQ, 256, "CWE-327", reference="Grover-resistant at 256-bit digest"),
    AlgorithmSpec("hmac-sha2-512", "HMAC-SHA512", "mac", QuantumStatus.PQ, 512, "CWE-327", reference="Grover-resistant at 512-bit digest"),
    AlgorithmSpec("hmac-sha1", "HMAC-SHA1", "mac", QuantumStatus.BROKEN, 160, "CWE-327", reference="CWE-327"),
    AlgorithmSpec("SHA-256", "SHA-2", "hash", QuantumStatus.PQ, 256, "CWE-327", reference="FIPS 180-4; CNSA 2.0 SHA-384"),
    AlgorithmSpec("SHA-384", "SHA-2", "hash", QuantumStatus.PQ, 384, "CWE-327", reference="FIPS 180-4; CNSA 2.0 minimum"),
    AlgorithmSpec("SHA-512", "SHA-2", "hash", QuantumStatus.PQ, 512, "CWE-327", reference="FIPS 180-4"),
    AlgorithmSpec("SHA-1", "SHA-1", "hash", QuantumStatus.BROKEN, 160, "CWE-327", reference="NIST SP 800-131A; SHAttered"),
    AlgorithmSpec("MD5", "MD5", "hash", QuantumStatus.BROKEN, 128, "CWE-327", reference="RFC 6151"),
]

CATALOG: Final[dict[str, AlgorithmSpec]] = {spec.name: spec for spec in _SPECS}

_ALIAS_INDEX: Final[dict[str, str]] = {
    "ssh-rsa-cert-v01@openssh.com": "ssh-rsa",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com": "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com": "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com": "ecdsa-sha2-nistp521",
    "rsa-sha2-256-cert-v01@openssh.com": "rsa-sha2-256",
    "sk-ecdsa-sha2-nistp256@openssh.com": "ecdsa-sha2-nistp256",
    "x25519mlkem768": "X25519MLKEM768",
    "secp256r1mlkem768": "SecP256r1MLKEM768",
    "mlkem768x25519-sha256": "mlkem768x25519-sha256",
    "sntrup761x25519-sha512@openssh.com": "sntrup761x25519-sha512@openssh.com",
    "aes-256-gcm": "TLS_AES_256_GCM_SHA384",
    "aes-128-gcm": "TLS_AES_128_GCM_SHA256",
    "aes-256-cbc": "aes256-cbc",
    "aes-128-cbc": "aes128-cbc",
    "chacha20-poly1305": "TLS_CHACHA20_POLY1305_SHA256",
    "tls_aes_128_ccm_8_sha256": "TLS_AES_128_CCM_SHA256",
    "sslv23": "TLSv1.2",
    "tls1.2": "TLSv1.2",
    "tls1.3": "TLSv1.3",
    "tlsv1.2": "TLSv1.2",
    "tlsv1.3": "TLSv1.3",
    "sslv3": "SSLv3",
    "sslv2": "SSLv2",
}

OID_TO_ALGORITHM: Final[dict[str, str]] = {
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    **{
        f"2.16.840.1.101.3.4.3.{index}": name
        for index, name in enumerate(
            (
                "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f",
                "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f",
                "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f",
                "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f",
                "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f",
                "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f",
            ),
            start=20,
        )
    },
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.11": "RSA",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.10045.4.3.2": "ECDSA",
    "1.2.840.10045.4.3.3": "ECDSA",
    "1.2.840.10045.4.3.4": "ECDSA",
    "1.3.101.112": "EdDSA",
}

SLH_DSA_SPECS: Final[tuple[AlgorithmSpec, ...]] = tuple(
    AlgorithmSpec(
        name,
        "SLH-DSA",
        "signature",
        QuantumStatus.PQ,
        int(name.split("-")[-1][:3]),
        "CWE-327",
        name,
                   reference="FIPS 205; RFC 9909; NIST CSOR",
    )
    for name in OID_TO_ALGORITHM.values()
    if name.startswith("SLH-DSA-")
)

for _slh in SLH_DSA_SPECS:
    CATALOG[_slh.name] = _slh


def canonical_name(raw: str) -> str:
    """Resolve a raw algorithm identifier to its canonical catalog name."""
    token = raw.strip().strip("\"'+,!\\")
    lowered = token.lower()
    if lowered in _ALIAS_INDEX:
        return _ALIAS_INDEX[lowered]
    for spec in _SPECS:
        if spec.name.lower() == lowered:
            return spec.name
    if token in OID_TO_ALGORITHM:
        return OID_TO_ALGORITHM[token]
    return token


def lookup(raw: str) -> AlgorithmSpec | None:
    """Return the catalog specification for a raw identifier, if known."""
    canonical = canonical_name(raw)
    if canonical in OID_TO_ALGORITHM:
        canonical = OID_TO_ALGORITHM[canonical]
    return CATALOG.get(canonical)


def classify_cipher_suite(suite: str) -> AlgorithmSpec | None:
    """Classify a TLS cipher suite token by its negotiated primitive properties."""
    upper = suite.upper().strip()
    direct = lookup(upper)
    if direct is not None and direct.primitive == "cipher":
        return direct
    if "NULL" in upper or "RC4" in upper or "3DES" in upper or "DES" in upper:
        return CATALOG["TLS_RSA_WITH_3DES_EDE_CBC_SHA"]
    if "CBC" in upper or "SHA1" in upper or "MD5" in upper or "EXPORT" in upper or "ANON" in upper:
        return CATALOG["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"]
    if "CHACHA20_POLY1305" in upper:
        return CATALOG["TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"]
    if "_128_" in upper:
        return CATALOG["TLS_AES_128_GCM_SHA256"]
    if "_256_" in upper:
        return CATALOG["TLS_AES_256_GCM_SHA384"]
    return None


def is_pq_or_hybrid(spec: AlgorithmSpec | None) -> bool:
    """Whether a specification provides post-quantum protection."""
    return spec is not None and spec.status in {QuantumStatus.PQ, QuantumStatus.HYBRID}


def is_hybrid_kex(name: str) -> bool:
    """Whether an identifier is a vetted hybrid post-quantum key-exchange method."""
    spec = lookup(name)
    return spec is not None and spec.status == QuantumStatus.HYBRID and spec.primitive == "kex"


def is_hybrid_signature(name: str) -> bool:
    """Whether an identifier is a hybrid post-quantum signature method."""
    spec = lookup(name)
    return spec is not None and spec.status == QuantumStatus.HYBRID and spec.primitive == "signature"


NON_CRYPTO_KEYWORDS: Final[tuple[str, ...]] = (
    "port", "protocol", "address", "listen", "hostname", "user", "group",
    "pam", "x11", "agent", "banner", "log", "include", "match", "host",
    "permit", "max", "timeout", "clientalive", "login", "forcecommand",
    "authorizedkeys", "strictmodes", "usepam", "printmotd", "subsystem",
)

TOKEN_SPLIT: Final[re.Pattern[str]] = re.compile(r"[,\s:]+")


def split_algorithm_list(value: str) -> list[str]:
    """Split OpenSSH / OpenSSL style algorithm lists, dropping modifiers."""
    result: list[str] = []
    for raw in TOKEN_SPLIT.split(value.strip()):
        token = raw.strip().strip(";,()[]\"'")
        if not token:
            continue
        if token.startswith("-"):
            continue
        if token in {"+", "none", "ANY", "ALL"}:
            result.append(token)
            continue
        if token.startswith("+"):
            token = token[1:]
        result.append(token)
    return result
