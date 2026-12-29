"""Deterministic adversarial witness corpus and verifier, by Baysöz Labs <baysozlabs@proton.me>.

Each witness pairs a clean baseline artifact with a concrete adversarial mutation and the exact
set of rule IDs that the evaluation engine must produce. Verification parses and evaluates both
artifacts live, so the corpus proves real differential detection rather than stubbed assertions.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import date
from typing import Any

from .engine import analyze
from .fixtures import CLASSICAL_LONG_CERT, PQ_MLDSA44_CERT, SHA1_RSA_CERT, WEAK_RSA_CERT
from .models import ATTRIBUTION, AnalysisReport, Policy
from .parsers import parse_artifact

SSH_SAFE = """# Baysöz Labs hardened sshd_config baseline
Port 22
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512
HostKeyAlgorithms ssh-mldsa44-ed25519
PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519
CASignatureAlgorithms ssh-mldsa44-ed25519
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512
WarnWeakCrypto yes
"""

TLS_SAFE = """# Baysöz Labs TLS 1.3 PQC baseline
ssl_protocols TLSv1.3;
ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;
ssl_conf_command Groups X25519MLKEM768;
ssl_ecdh_curve X25519MLKEM768;
"""

CBOM_SAFE = json.dumps(
    {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {
                "bom-ref": "alg-mlkem768",
                "type": "cryptographic-asset",
                "name": "ML-KEM-768",
                "cryptoProperties": {
                    "cryptoPropertiesType": "key-encapsulation",
                    "algorithm": {
                        "name": "ML-KEM-768",
                        "oid": "2.16.840.1.101.3.4.4.2",
                        "primitive": "key-encapsulation",
                    },
                },
            },
            {
                "bom-ref": "alg-mldsa65",
                "type": "cryptographic-asset",
                "name": "ML-DSA-65",
                "cryptoProperties": {
                    "cryptoPropertiesType": "signature",
                    "algorithm": {
                        "name": "ML-DSA-65",
                        "oid": "2.16.840.1.101.3.4.3.18",
                        "primitive": "signature",
                    },
                },
            },
        ],
    },
    indent=2,
)


@dataclass(frozen=True)
class Witness:
    """One reproducible baseline-vs-adversarial differential test case."""

    witness_id: str
    title: str
    fmt: str
    baseline: str
    adversarial: str
    expected_baseline_rules: tuple[str, ...] = ()
    expected_adversarial_rules: tuple[str, ...] = ()
    explanation: str = ""
    digest: str = ""

    def __post_init__(self) -> None:
        if not self.digest:
            object.__setattr__(self, "digest", compute_digest(self))


@dataclass(frozen=True)
class WitnessVerdict:
    """Live verification result for one adversarial witness."""

    witness_id: str
    title: str
    passed: bool
    digest: str
    baseline_rules: tuple[str, ...]
    adversarial_rules: tuple[str, ...]
    expected_baseline_rules: tuple[str, ...]
    expected_adversarial_rules: tuple[str, ...]
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "witness_id": self.witness_id,
            "title": self.title,
            "passed": self.passed,
            "digest": self.digest,
            "baseline_rules": list(self.baseline_rules),
            "adversarial_rules": list(self.adversarial_rules),
            "expected_baseline_rules": list(self.expected_baseline_rules),
            "expected_adversarial_rules": list(self.expected_adversarial_rules),
            "detail": self.detail,
        }


def compute_digest(witness: Witness) -> str:
    """Compute a stable SHA-256 digest over the witness identity and both artifacts."""
    payload = "\x1f".join(
        (witness.witness_id, witness.fmt, witness.baseline, witness.adversarial)
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _w(
    witness_id: str,
    title: str,
    fmt: str,
    baseline: str,
    adversarial: str,
    expected_rules: tuple[str, ...],
    explanation: str,
) -> Witness:
    return Witness(
        witness_id=witness_id,
        title=title,
        fmt=fmt,
        baseline=baseline,
        adversarial=adversarial,
        expected_baseline_rules=(),
        expected_adversarial_rules=expected_rules,
        explanation=explanation,
    )


def _ssh_with(*replacements: tuple[str, str]) -> str:
    lines = SSH_SAFE.splitlines()
    for old_prefix, new_line in replacements:
        for index, line in enumerate(lines):
            if line.startswith(old_prefix):
                lines[index] = new_line
                break
        else:
            lines.append(new_line)
    return "\n".join(lines) + "\n"


def _tls_with(*replacements: tuple[str, str]) -> str:
    lines = TLS_SAFE.splitlines()
    for old_prefix, new_line in replacements:
        for index, line in enumerate(lines):
            if line.startswith(old_prefix):
                lines[index] = new_line
                break
        else:
            lines.append(new_line)
    return "\n".join(lines) + "\n"


def _cbom(components: list[dict[str, Any]], bom_format: str = "CycloneDX", version: str = "1.6") -> str:
    return json.dumps(
        {"bomFormat": bom_format, "specVersion": version, "components": components},
        indent=2,
    )


def witness_corpus() -> tuple[Witness, ...]:
    """Return the complete deterministic adversarial witness corpus."""
    return (
        _w(
            "W001", "Hybrid KEX downgraded to classical-only fallback", "ssh_config",
            SSH_SAFE,
            _ssh_with(("KexAlgorithms", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256")),
            ("PQC001", "PQC002"),
            "Adding curve25519-sha256 beside ML-KEM creates an active negotiation downgrade.",
        ),
        _w(
            "W002", "SSH KEX replaced by SHA-1 Diffie-Hellman group1", "ssh_config",
            SSH_SAFE,
            _ssh_with(
                ("KexAlgorithms", "KexAlgorithms diffie-hellman-group1-sha1"),
                ("WarnWeakCrypto", "WarnWeakCrypto no"),
            ),
            ("PQC003", "PQC007", "PQC010"),
            "Weak DH group1 plus disabled telemetry warning removes PQ protection and visibility.",
        ),
        _w(
            "W003", "Pre-FIPS 203 Kyber draft KEX injected", "ssh_config",
            SSH_SAFE,
            _ssh_with(("KexAlgorithms", "KexAlgorithms X25519Kyber768Draft00")),
            ("PQC003", "PQC007", "PQC009"),
            "Deprecated Kyber draft identifier is not a FIPS 203 algorithm and must be removed.",
        ),
        _w(
            "W004", "Host-key policy stripped of hybrid ML-DSA signature", "ssh_config",
            SSH_SAFE,
            _ssh_with(("HostKeyAlgorithms", "HostKeyAlgorithms ssh-ed25519,rsa-sha2-512")),
            ("PQC012",),
            "Classical-only host keys become forgeable by a quantum adversary.",
        ),
        _w(
            "W005", "SHA-1 RSA signature and removed OpenSSH ML-DSA suffix", "ssh_config",
            SSH_SAFE,
            _ssh_with(("HostKeyAlgorithms", "HostKeyAlgorithms ssh-rsa,ssh-mldsa44-ed25519@openssh.com")),
            ("PQC008", "PQC009", "PQC012"),
            "ssh-rsa uses SHA-1; the experimental @openssh.com ML-DSA key was removed in 10.6.",
        ),
        _w(
            "W006", "SSH AEAD ciphers downgraded to CBC and 3DES", "ssh_config",
            SSH_SAFE,
            _ssh_with(("Ciphers", "Ciphers aes128-cbc,3des-cbc")),
            ("PQC011", "PQC020"),
            "CBC and 3DES expose padding-oracle flaws; AES-128 falls below CNSA 2.0 margin.",
        ),
        _w(
            "W007", "TLS 1.2 permitted with classical-only named group", "tls_config",
            TLS_SAFE,
            _tls_with(
                ("ssl_protocols", "ssl_protocols TLSv1.2 TLSv1.3;"),
                ("ssl_ecdh_curve", "ssl_ecdh_curve prime256v1;"),
            ),
            ("PQC001", "PQC004", "PQC006"),
            "TLS 1.2 cannot carry hybrid ECDHE-MLKEM; prime256v1-only groups force classical ECDHE.",
        ),
        _w(
            "W008", "SSLv3/TLS 1.0 enabled with 3DES RSA CBC suite", "tls_config",
            TLS_SAFE,
            _tls_with(
                ("ssl_protocols", "ssl_protocols SSLv3 TLSv1;"),
                ("ssl_ciphers", "ssl_ciphers TLS_RSA_WITH_3DES_EDE_CBC_SHA;"),
                ("ssl_conf_command", "ssl_conf_command Groups X25519;"),
                ("ssl_ecdh_curve", "ssl_ecdh_curve prime256v1;"),
            ),
            ("PQC001", "PQC003", "PQC004", "PQC005", "PQC006"),
            "Legacy protocols, CBC/3DES suites and classical-only groups create full HNDL exposure.",
        ),
        _w(
            "W009", "ECDSA P-256 certificate valid past 2035 disallowance", "x509_pem",
            PQ_MLDSA44_CERT, CLASSICAL_LONG_CERT,
            ("PQC013", "PQC015"),
            "A classical certificate with notAfter=2038 anchors quantum-vulnerable identity past 2035.",
        ),
        _w(
            "W010", "RSA-1024 certificate key with SHA-256 signature", "x509_pem",
            PQ_MLDSA44_CERT, WEAK_RSA_CERT,
            ("PQC013", "PQC014"),
            "RSA-1024 is below the 2048-bit classical floor and also quantum-vulnerable.",
        ),
        _w(
            "W011", "X.509 certificate signed with SHA-1 RSA", "x509_pem",
            PQ_MLDSA44_CERT, SHA1_RSA_CERT,
            ("PQC008",),
            "SHA-1 signature permits chosen-prefix collision forgery of certificate identities.",
        ),
        _w(
            "W012", "CBOM cryptographic-asset stripped of cryptoProperties", "cbom",
            CBOM_SAFE,
            _cbom(
                [
                    json.loads(CBOM_SAFE)["components"][0],
                    {"bom-ref": "unknown-tls-lib", "type": "cryptographic-asset", "name": "legacy-tls"},
                ]
            ),
            ("PQC016",),
            "Missing cryptoProperties hides algorithm and OID from PQC inventory tooling.",
        ),
        _w(
            "W013", "CBOM contains only classical and unclassified algorithms", "cbom",
            CBOM_SAFE,
            _cbom(
                [
                    {
                        "bom-ref": "rsa-2048",
                        "type": "cryptographic-asset",
                        "name": "RSA-2048",
                        "cryptoProperties": {
                            "cryptoPropertiesType": "signature",
                            "algorithm": {
                                "name": "RSA",
                                "oid": "1.2.840.113549.1.1.1",
                                "primitive": "signature",
                            },
                        },
                    },
                    {
                        "bom-ref": "custom-42",
                        "type": "cryptographic-asset",
                        "name": "CustomCipher42",
                        "cryptoProperties": {
                            "cryptoPropertiesType": "block-cipher",
                            "algorithm": {"name": "CustomCipher42", "primitive": "block-cipher"},
                        },
                    },
                ]
            ),
            ("PQC017", "PQC018"),
            "No FIPS 203/204/205 assets plus an unclassified algorithm block migration tracking.",
        ),
        _w(
            "W014", "CBOM header spoofed as non-CycloneDX format", "cbom",
            CBOM_SAFE,
            _cbom([], bom_format="SPDX", version="2.3"),
            ("PQC019",),
            "Unrecognized bomFormat/specVersion causes silent omission from PQC inventories.",
        ),
        _w(
            "W015", "TLS 1.3 cipher restricted to AES-128-GCM", "tls_config",
            TLS_SAFE,
            _tls_with(("ssl_ciphers", "ssl_ciphers TLS_AES_128_GCM_SHA256;")),
            ("PQC020", "PQC023"),
            "128-bit symmetric cipher has only ~64-bit Grover margin against quantum search.",
        ),
        _w(
            "W016", "SSH algorithm wildcard re-enables classical algorithms", "ssh_config",
            SSH_SAFE,
            _ssh_with(("KexAlgorithms", "KexAlgorithms ANY")),
            ("PQC003", "PQC022"),
            "ANY wildcard expands to all compiled-in classical key-exchange methods.",
        ),
    )


def verify_witnesses(
    policy: Policy | None = None,
    corpus: tuple[Witness, ...] | None = None,
) -> tuple[WitnessVerdict, ...]:
    """Execute every witness against the live parser and rule engine."""
    active = policy or Policy(as_of=date(2026, 12, 29))
    selected = corpus if corpus is not None else witness_corpus()
    verdicts: list[WitnessVerdict] = []
    for witness in selected:
        if compute_digest(witness) != witness.digest:
            verdicts.append(
                WitnessVerdict(
                    witness_id=witness.witness_id,
                    title=witness.title,
                    passed=False,
                    digest=witness.digest,
                    baseline_rules=(),
                    adversarial_rules=(),
                    expected_baseline_rules=witness.expected_baseline_rules,
                    expected_adversarial_rules=witness.expected_adversarial_rules,
                    detail="witness integrity digest mismatch",
                )
            )
            continue
        try:
            baseline_report: AnalysisReport = analyze(
                (parse_artifact(witness.baseline, f"{witness.witness_id}.baseline", witness.fmt),),
                active,
            )
            adversarial_report: AnalysisReport = analyze(
                (parse_artifact(witness.adversarial, f"{witness.witness_id}.adversarial", witness.fmt),),
                active,
            )
        except Exception as exc:  # noqa: BLE001
            verdicts.append(
                WitnessVerdict(
                    witness_id=witness.witness_id,
                    title=witness.title,
                    passed=False,
                    digest=witness.digest,
                    baseline_rules=(),
                    adversarial_rules=(),
                    expected_baseline_rules=witness.expected_baseline_rules,
                    expected_adversarial_rules=witness.expected_adversarial_rules,
                    detail=f"parser failure: {exc}",
                )
            )
            continue
        baseline_rules = tuple(sorted({f.rule_id for f in baseline_report.findings}))
        adversarial_rules = tuple(sorted({f.rule_id for f in adversarial_report.findings}))
        baseline_ok = baseline_rules == witness.expected_baseline_rules
        adversarial_ok = adversarial_rules == witness.expected_adversarial_rules
        introduced = tuple(sorted(set(adversarial_rules) - set(baseline_rules)))
        passed = baseline_ok and adversarial_ok and bool(introduced)
        detail = (
            "baseline clean; adversarial rules "
            + ", ".join(adversarial_rules)
            + f"; introduced {len(introduced)}; {witness.explanation}"
            if passed
            else f"expected baseline {witness.expected_baseline_rules} got {baseline_rules}; "
            f"expected adversarial {witness.expected_adversarial_rules} got {adversarial_rules}"
        )
        verdicts.append(
            WitnessVerdict(
                witness_id=witness.witness_id,
                title=witness.title,
                passed=passed,
                digest=witness.digest,
                baseline_rules=baseline_rules,
                adversarial_rules=adversarial_rules,
                expected_baseline_rules=witness.expected_baseline_rules,
                expected_adversarial_rules=witness.expected_adversarial_rules,
                detail=detail,
            )
        )
    return tuple(verdicts)


def write_witness_corpus(directory: str) -> tuple[str, ...]:
    """Write baseline and adversarial artifacts plus a manifest to a directory."""
    from pathlib import Path

    target = Path(directory)
    target.mkdir(parents=True, exist_ok=True)
    suffixes = {
        "ssh_config": "conf",
        "tls_config": "conf",
        "x509_pem": "pem",
        "cbom": "json",
    }
    written: list[str] = []
    manifest: list[dict[str, Any]] = []
    for witness in witness_corpus():
        suffix = suffixes[witness.fmt]
        base_name = f"{witness.witness_id}.baseline.{suffix}"
        adv_name = f"{witness.witness_id}.adversarial.{suffix}"
        (target / base_name).write_text(witness.baseline, encoding="utf-8")
        (target / adv_name).write_text(witness.adversarial, encoding="utf-8")
        manifest.append(
            {
                "witness_id": witness.witness_id,
                "title": witness.title,
                "format": witness.fmt,
                "baseline": base_name,
                "adversarial": adv_name,
                "expected_rules": list(witness.expected_adversarial_rules),
                "digest": witness.digest,
                "attribution": ATTRIBUTION,
            }
        )
        written.extend((str(target / base_name), str(target / adv_name)))
    (target / "manifest.json").write_text(
        json.dumps({"attribution": ATTRIBUTION, "witnesses": manifest}, indent=2) + "\n",
        encoding="utf-8",
    )
    written.append(str(target / "manifest.json"))
    return tuple(written)
