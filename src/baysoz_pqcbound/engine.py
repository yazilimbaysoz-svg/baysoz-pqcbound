"""Deterministic post-quantum crypto-agility evaluation engine, by Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from collections import defaultdict
from datetime import date
from typing import Callable

from .catalog import is_hybrid_kex, is_hybrid_signature, is_pq_or_hybrid
from .models import (
    DEPRECATION_YEAR,
    DISALLOWANCE_YEAR,
    AnalysisReport,
    Asset,
    AssetKind,
    Finding,
    Policy,
    QuantumStatus,
    Severity,
)
from .parsers import ParsedInput

RuleFn = Callable[[tuple[ParsedInput, ...], Policy], list[Finding]]


def _finding(
    rule_id: str,
    title: str,
    severity: Severity,
    asset: Asset,
    evidence: str,
    rationale: str,
    remediation: str,
    cwe: str = "CWE-327",
    references: tuple[str, ...] = ("NIST IR 8547 (October 2026)",),
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=title,
        severity=severity,
        asset=asset,
        evidence=evidence,
        rationale=rationale,
        remediation=remediation,
        cwe=cwe,
        references=references,
    )


def _all_assets(inputs: tuple[ParsedInput, ...]) -> list[Asset]:
    return [asset for parsed in inputs for asset in parsed.assets]


def _group_by_context(assets: list[Asset]) -> dict[tuple[str, str], list[Asset]]:
    grouped: dict[tuple[str, str], list[Asset]] = defaultdict(list)
    for asset in assets:
        grouped[(asset.source, asset.context)].append(asset)
    return grouped


def _r001_hndl_classical_kex(inputs: tuple[ParsedInput, ...], policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    for asset in _all_assets(inputs):
        if asset.kind != AssetKind.KEX or asset.spec is None:
            continue
        if asset.spec.status != QuantumStatus.CLASSICAL:
            continue
        if policy.horizon < date(2030, 1, 1) and policy.profile == "general":
            continue
        findings.append(
            _finding(
                "PQC001",
                "Harvest-now-decrypt-later exposure from classical-only key exchange",
                Severity.HIGH,
                asset,
                f"{asset.context}={asset.name}; confidentiality horizon "
                f"{policy.horizon.isoformat()} reaches the NIST IR 8547 transition window "
                f"(deprecation {DEPRECATION_YEAR}, disallowance {DISALLOWANCE_YEAR}; "
                f"kex_deadline={policy.kex_deadline.isoformat()})",
                "A recorder of encrypted sessions today can decrypt the archived ciphertext once "
                "cryptographically relevant quantum computers break ECDH/FFDH via Shor's algorithm.",
                "Negotiate a hybrid post-quantum KEX such as mlkem768x25519-sha256 (SSH) or "
                "X25519MLKEM768 (TLS 1.3) and remove classical-only groups from the active list.",
                references=("NIST IR 8547 (October 2026)", "NIST FIPS 203", "OpenSSH 10.0 release notes"),
            )
        )
    return findings


def _r002_hybrid_downgrade(inputs: tuple[ParsedInput, ...], policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    for (source, context), group in _group_by_context(_all_assets(inputs)).items():
        hybrid = [a for a in group if a.kind == AssetKind.KEX and is_hybrid_kex(a.name)]
        classical = [
            a for a in group
            if a.kind == AssetKind.KEX
            and a.spec is not None
            and a.spec.status in {QuantumStatus.CLASSICAL, QuantumStatus.BROKEN}
        ]
        if not hybrid or not classical:
            continue
        fallback = ", ".join(sorted({a.name for a in classical}))
        primary = ", ".join(sorted({a.name for a in hybrid}))
        anchor = classical[0]
        findings.append(
            _finding(
                "PQC002",
                "Active downgrade path in hybrid post-quantum key-exchange negotiation",
                Severity.CRITICAL,
                anchor,
                f"{source} {context} offers hybrid [{primary}] together with classical-only [{fallback}]",
                "Negotiation lists are an OR-set: a peer or active network attacker that controls "
                "algorithm ordering can force the classical-only proposal, nullifying ML-KEM/NTRU "
                "protection while the configuration appears quantum-safe.",
                "Remove all classical-only KEX/groups from this directive so only vetted hybrid "
                "post-quantum methods remain; prefer mlkem768x25519-sha256 or X25519MLKEM768.",
                cwe="CWE-757",
                references=("NIST IR 8547 (October 2026)", "RFC 9370", "OpenSSH 10.0 release notes"),
            )
        )
    return findings


def _r003_no_pq_kex(inputs: tuple[ParsedInput, ...], policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    if not policy.require_pq_kex:
        return findings
    for parsed in inputs:
        kex_assets = [a for a in parsed.assets if a.kind == AssetKind.KEX]
        if not kex_assets:
            continue
        if any(is_pq_or_hybrid(a.spec) for a in kex_assets):
            continue
        anchor = kex_assets[0]
        findings.append(
            _finding(
                "PQC003",
                "No post-quantum key-establishment algorithm configured",
                Severity.HIGH,
                anchor,
                f"{parsed.source} declares {len(kex_assets)} key-exchange/spread group(s) "
                f"without any post-quantum or hybrid algorithm",
                "The declared negotiation policy provides zero quantum-resistant key establishment "
                "and fails NIST IR 8547 / EO 14412 migration requirements for high-value systems.",
                "Enable mlkem768x25519-sha256 (SSH) or X25519MLKEM768 (TLS 1.3) as the mandatory "
                "key-agreement algorithm before the 2030 federal high-value asset deadline.",
                references=("NIST IR 8547 (October 2026)", "EO 14412 / OMB M-26-15"),
            )
        )
    return findings


def _r004_tls_legacy_protocol(inputs: tuple[ParsedInput, ...], policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    for asset in _all_assets(inputs):
        if asset.kind != AssetKind.PROTOCOL or asset.spec is None:
            continue
        if asset.spec.status == QuantumStatus.BROKEN:
            findings.append(
                _finding(
                    "PQC004",
                    "Deprecated SSL/TLS protocol version enabled",
                    Severity.CRITICAL,
                    asset,
                    f"{asset.context} enables {asset.name}",
                    "Legacy protocol versions lack AEAD-only cipher suites and cannot negotiate "
                    "post-quantum hybrid key exchange; they are prohibited by RFC 8996 / 7568.",
                    "Disable all versions below TLS 1.3 and permit TLSv1.3 exclusively.",
                    cwe="CWE-327",
                    references=("RFC 8996", "RFC 7568", "NIST IR 8547 (October 2026)"),
                )
            )
        elif asset.name == "TLSv1.2":
            findings.append(
                _finding(
                    "PQC004",
                    "TLS 1.2 permitted alongside post-quantum migration target",
                    Severity.HIGH,
                    asset,
                    f"{asset.context} enables {asset.name}",
                    "IETF hybrid ECDHE-MLKEM key exchange requires TLS 1.3. Allowing TLS 1.2 "
                    "creates a protocol-level downgrade target for capture-now-decrypt-later adversaries.",
                    "Set ssl_protocols TLSv1.3 (or SSLProtocol -all +TLSv1.3) and remove TLS 1.2.",
                    references=("RFC 8446", "NIST IR 8547 (October 2026)"),
                )
            )
    return findings


def _r005_tls_weak_cipher(inputs: tuple[ParsedInput, ...], policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    for asset in _all_assets(inputs):
        if asset.kind != AssetKind.CIPHER or asset.spec is None:
            continue
        if not asset.context.startswith("tls."):
            continue
        if asset.spec.status == QuantumStatus.BROKEN:
            findings.append(
                _finding(
                    "PQC005",
                    "Broken or non-AEAD TLS cipher suite accepted",
                    Severity.CRITICAL,
                    asset,
                    f"{asset.context} accepts {asset.name} "
                    f"({asset.spec.family}, {asset.spec.classical_bits}-bit classical strength)",
                    "CBC, RC4, 3DES, NULL and SHA-1/MD5 MAC suites expose padding-oracle, "
                    "collision and trivial confidentiality failures under CWE-327.",
                    "Restrict TLS 1.3 suites to TLS_AES_256_GCM_SHA384 or "
                    "TLS_CHACHA20_POLY1305_SHA256 with hybrid ML-KEM key agreement.",
                    references=("CWE-327", "RFC 8446", "NIST IR 8547 (October 2026)"),
                )
            )
    return findings


def _r006_classical_only_groups(inputs: tuple[ParsedInput, ...], policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    for (source, context), group in _group_by_context(_all_assets(inputs)).items():
        if not any(
            token in context
            for token in ("ssl_ecdh_curve", "sslellipticcurve", "curves", "bind-curves",
                          "ssl_conf_command.groups")
        ):
            continue
        if not group or any(is_pq_or_hybrid(a.spec) for a in group):
            continue
        anchor = group[0]
        findings.append(
            _finding(
                "PQC006",
                "Classical-only elliptic-curve / named-group list",
                Severity.MEDIUM,
                anchor,
                f"{source} {context} lists only "
                f"{', '.join(sorted({a.name for a in group}))}",
                "Named-group directives that omit ML-KEM hybrid groups force classical ECDHE "
                "on stacks that derive TLS 1.3 groups from this setting.",
                "Add X25519MLKEM768 (or SecP256r1MLKEM768) to ssl_ecdh_curve / curves.",
                references=("NIST FIPS 203", "NIST IR 8547 (October 2026)"),
            )
        )
    return findings


def _r007_ssh_broken_kex(inputs: tuple[ParsedInput, ...], policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    for asset in _all_assets(inputs):
        if (
            asset.kind == AssetKind.KEX
            and asset.spec is not None
            and asset.spec.status == QuantumStatus.BROKEN
        ):
            findings.append(
                _finding(
                    "PQC007",
                    "Broken SSH key-exchange method permitted",
                    Severity.CRITICAL,
                    asset,
                    f"{asset.context} includes {asset.name}",
                    "SHA-1 based or small-modulus Diffie-Hellman groups are vulnerable to "
                    "precomputation and collision attacks (Logjam / SHA-1 breaks).",
                    "Remove the SHA-1 / small-DH method and require mlkem768x25519-sha256.",
                    references=("CWE-327", "OpenSSH release notes", "NIST IR 8547 (October 2026)"),
                )
            )
    return findings


def _r008_ssh_broken_signature(inputs: tuple[ParsedInput, ...], policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    for asset in _all_assets(inputs):
        if (
            asset.kind == AssetKind.SIGNATURE
            and asset.spec is not None
            and asset.spec.status == QuantumStatus.BROKEN
        ):
            findings.append(
                _finding(
                    "PQC008",
                    "Broken SSH or X.509 signature algorithm permitted",
                    Severity.CRITICAL,
                    asset,
                    f"{asset.context} includes {asset.name}",
                    "SHA-1 / DSA / MD5 signatures allow chosen-prefix collision forgery of "
                    "host keys, user authentication and certificates.",
                    "Remove broken signature identifiers and adopt ssh-mldsa44-ed25519 or ML-DSA-65.",
                    references=("CWE-327", "RFC 8332", "NIST IR 8547 (October 2026)"),
                )
            )
    return findings


def _r009_obsolete_pq_draft(inputs: tuple[ParsedInput, ...], policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    for asset in _all_assets(inputs):
        obsolete = asset.spec is not None and asset.spec.obsolete
        draft_marker = "draft00" in asset.name.lower() or "@openssh.com" in asset.name and "mldsa" in asset.name.lower()
        if not (obsolete or draft_marker):
            continue
        findings.append(
            _finding(
                "PQC009",
                "Obsolete pre-standard or removed post-quantum algorithm identifier",
                Severity.HIGH,
                asset,
                f"{asset.context} references {asset.name}; "
                f"catalog status: {asset.spec.reference if asset.spec else 'removed/legacy draft'}",
                "Pre-FIPS 203 Kyber drafts and experimental OpenSSH ML-DSA vendor-suffixed keys "
                "were removed in OpenSSH 10.6 and must be regenerated; keeping them causes "
                "interoperability failure or silent fallback to classical algorithms.",
                f"Replace {asset.name} with {asset.spec.replacement if asset.spec else 'ML-KEM-768 / ssh-mldsa44-ed25519'} "
                "and regenerate keys created with experimental implementations.",
                references=("OpenSSH 10.6 release notes", "NIST FIPS 203", "NIST IR 8547 (October 2026)"),
            )
        )
    return findings


def _r010_warnweakcrypto_disabled(inputs: tuple[ParsedInput, ...], policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    for asset in _all_assets(inputs):
        if asset.context != "ssh.warnweakcrypto":
            continue
        if asset.metadata.get("value", "").strip().lower() in {"no", "off", "false", "0"}:
            findings.append(
                _finding(
                    "PQC010",
                    "OpenSSH non-post-quantum warning explicitly disabled",
                    Severity.MEDIUM,
                    asset,
                    f"{asset.location} sets WarnWeakCrypto {asset.metadata.get('value')}",
                    "OpenSSH 10.1+/10.6 logs a warning whenever a non-post-quantum key agreement "
                    "is negotiated; disabling it removes the primary operational signal of "
                    "quantum-vulnerable sessions.",
                    "Set WarnWeakCrypto yes and monitor sshd logs for non-PQ KEX warnings.",
                    references=("OpenSSH 10.1/10.6 release notes",),
                )
            )
    return findings


def _r011_ssh_cbc_cipher(inputs: tuple[ParsedInput, ...], policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    for asset in _all_assets(inputs):
        if asset.kind != AssetKind.CIPHER or not asset.context.startswith("ssh."):
            continue
        lowered = asset.name.lower()
        if "cbc" in lowered or "3des" in lowered or "rc4" in lowered or lowered == "none":
            findings.append(
                _finding(
                    "PQC011",
                    "Insecure SSH block-cipher mode or null cipher enabled",
                    Severity.HIGH,
                    asset,
                    f"{asset.context} enables {asset.name}",
                    "SSH CBC has a documented ciphertext-manipulation weakness (CWE-327/328); "
                    "3DES and null ciphers provide inadequate or absent confidentiality.",
                    "Restrict Ciphers to chacha20-poly1305@openssh.com,aes256-gcm@openssh.com.",
                    references=("CWE-327", "CWE-328", "NIST IR 8547 (October 2026)"),
                )
            )
    return findings


def _r012_classical_signature_policy(inputs: tuple[ParsedInput, ...], policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    if not policy.require_pq_sig:
        return findings
    targets = {"ssh.hostkeyalgorithms", "ssh.pubkeyacceptedalgorithms", "ssh.casignaturealgorithms"}
    for (source, context), group in _group_by_context(_all_assets(inputs)).items():
        if context not in targets or not group:
            continue
        if any(is_hybrid_signature(a.name) or is_pq_or_hybrid(a.spec) for a in group):
            continue
        anchor = group[0]
        findings.append(
            _finding(
                "PQC012",
                "Classical-only SSH signature / host-key policy",
                Severity.HIGH,
                anchor,
                f"{source} {context} allows only "
                f"{', '.join(sorted({a.name for a in group}))}",
                "Without a hybrid post-quantum signature algorithm such as ssh-mldsa44-ed25519 "
                "(OpenSSH 10.6+), host identities and CA-signed credentials become forgeable "
                "by a quantum adversary, enabling trust-now-verify-later impersonation.",
                "Add ssh-mldsa44-ed25519 to HostKeyAlgorithms, PubkeyAcceptedAlgorithms and "
                "CASignatureAlgorithms, and generate hybrid host/user keys with ssh-keygen -t mldsa44-ed25519.",
                references=("OpenSSH 10.6 release notes", "NIST IR 8547 (October 2026)"),
            )
        )
    return findings


def _r013_cert_classical_signature(inputs: tuple[ParsedInput, ...], policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    for asset in _all_assets(inputs):
        if asset.kind != AssetKind.SIGNATURE or not asset.context.startswith("x509."):
            continue
        if asset.spec is not None and asset.spec.status == QuantumStatus.CLASSICAL:
            not_after = asset.metadata.get("not_after", "unknown")
            findings.append(
                _finding(
                    "PQC013",
                    "X.509 certificate signed with quantum-vulnerable algorithm",
                    Severity.HIGH,
                    asset,
                    f"{asset.location} certificate signed with {asset.name} "
                    f"(OID {asset.metadata.get('signature_oid')}, notAfter={not_after})",
                    "A quantum-capable forger can produce colliding or forged signatures on "
                    "archived certificates and transcripts; NIST IR 8547 disallows classical "
                    "signature algorithms after 2035 (2031 for federal high-value assets).",
                    "Re-issue certificates under an ML-DSA-65/87 or SLH-DSA issuing CA and "
                    "publish a quantum-safe trust anchor before the applicable deadline.",
                    references=("NIST IR 8547 (October 2026)", "RFC 9881", "RFC 9909"),
                )
            )
    return findings


def _r014_cert_weak_key(inputs: tuple[ParsedInput, ...], policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    for asset in _all_assets(inputs):
        if asset.kind != AssetKind.CERTIFICATE:
            continue
        bits = int(asset.metadata.get("key_bits", "0"))
        family = asset.metadata.get("key_family", "")
        too_small = (family in {"RSA", "DSA"} and bits < 2048) or (
            family == "ECDSA" and bits < 224
        )
        if not too_small:
            continue
        findings.append(
            _finding(
                "PQC014",
                "X.509 certificate uses an under-strength public key",
                Severity.CRITICAL,
                asset,
                f"{asset.location} subject={asset.metadata.get('subject')} "
                f"key={asset.name} ({bits} bits)",
                "RSA/DSA keys below 2048 bits or ECDSA curves below P-224 are below the "
                "112-bit classical security floor and are already practically attackable.",
                "Replace with ML-DSA-65/87 (or at minimum RSA-3072/ECDSA P-256 as an interim "
                "transitional step) and revoke the weak certificate.",
                references=("NIST SP 800-131A", "NIST IR 8547 (October 2026)"),
            )
        )
    return findings


def _r015_cert_validity_crosses_deadline(inputs: tuple[ParsedInput, ...], policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    for asset in _all_assets(inputs):
        if asset.kind != AssetKind.CERTIFICATE or is_pq_or_hybrid(asset.spec):
            continue
        raw = asset.metadata.get("not_after")
        if raw is None:
            continue
        not_after = date.fromisoformat(raw)
        if not_after <= policy.signature_deadline:
            continue
        findings.append(
            _finding(
                "PQC015",
                "Classical certificate validity extends past the post-quantum deadline",
                Severity.HIGH,
                asset,
                f"{asset.location} {asset.name} valid until {raw}; "
                f"policy signature deadline {policy.signature_deadline.isoformat()} "
                f"(profile={policy.profile})",
                "A classical key/certificate that remains valid beyond the migration deadline "
                "continues to anchor quantum-vulnerable authentication after the disallowance date.",
                "Shorten certificate lifetimes to expire before the transition deadline and "
                "migrate the chain to ML-DSA / SLH-DSA trust anchors.",
                references=("NIST IR 8547 (October 2026)", "EO 14412 / OMB M-26-15", "NSA CNSA 2.0"),
            )
        )
    return findings


def _r016_cbom_missing_properties(inputs: tuple[ParsedInput, ...], policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    for asset in _all_assets(inputs):
        if asset.name != "__CBOM_MISSING_CRYPTO_PROPERTIES__":
            continue
        findings.append(
            _finding(
                "PQC016",
                "CBOM cryptographic asset lacks required cryptoProperties",
                Severity.HIGH,
                asset,
                f"{asset.location} component '{asset.metadata.get('component')}' "
                f"(bom-ref={asset.metadata.get('bom-ref')}) has no cryptoProperties object",
                "CycloneDX cryptographic-asset components without cryptoProperties leave the "
                "algorithm, OID, primitive and quantum-safety posture invisible to automated "
                "PQC discovery and inventory tooling.",
                "Add cryptoProperties with algorithm.name, algorithm.oid and primitive to every "
                "cryptographic-asset component in the CBOM.",
                references=("CycloneDX 1.6 CBOM specification", "CSA SecID PQC discovery"),
            )
        )
    return findings


def _r017_cbom_unknown_algorithm(inputs: tuple[ParsedInput, ...], policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    for asset in _all_assets(inputs):
        if not asset.context.startswith("cbom.") or asset.name.startswith("__CBOM_"):
            continue
        if asset.spec is not None:
            continue
        findings.append(
            _finding(
                "PQC017",
                "Unclassified algorithm in cryptographic bill of materials",
                Severity.MEDIUM,
                asset,
                f"{asset.location} component '{asset.metadata.get('component')}' "
                f"algorithm='{asset.name}' oid='{asset.metadata.get('oid')}' not in authoritative catalog",
                "An unrecognized algorithm name or missing standardized OID prevents deterministic "
                "quantum-vulnerability classification and blocks migration tracking.",
                "Use a NIST CSOR / IANA registered algorithm name and OID (e.g. "
                "ML-KEM-768 with 2.16.840.1.101.3.4.4.2).",
                references=("NIST CSOR", "NIST IR 8547 (October 2026)"),
            )
        )
    return findings


def _r018_cbom_no_pq(inputs: tuple[ParsedInput, ...], policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    for parsed in inputs:
        if parsed.fmt != "cbom":
            continue
        crypto_assets = [
            asset for asset in parsed.assets
            if asset.context.startswith("cbom.") and not asset.name.startswith("__CBOM_")
        ]
        if not crypto_assets:
            continue
        if any(is_pq_or_hybrid(a.spec) for a in crypto_assets):
            continue
        anchor = crypto_assets[0]
        findings.append(
            _finding(
                "PQC018",
                "Cryptographic inventory contains no quantum-safe algorithms",
                Severity.HIGH,
                anchor,
                f"{parsed.source} declares {len(crypto_assets)} cryptographic component(s) "
                "with zero FIPS 203/204/205 or hybrid algorithms",
                "The organization's cryptographic bill of materials demonstrates no crypto-agility "
                "or post-quantum adoption, leaving all inventoried key establishment and "
                "signature paths exposed to harvest-now-decrypt-later adversaries.",
                "Prioritize a CBOM-driven migration plan: hybrid ML-KEM for key establishment, "
                "ML-DSA/SLH-DSA for signatures, and re-export CycloneDX CBOM with updated assets.",
                references=("NIST IR 8547 (October 2026)", "NSA CNSA 2.0"),
            )
        )
    return findings


def _r019_cbom_invalid_format(inputs: tuple[ParsedInput, ...], policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    for asset in _all_assets(inputs):
        if asset.name != "__CBOM_INVALID_FORMAT__":
            continue
        findings.append(
            _finding(
                "PQC019",
                "Invalid or unsupported CycloneDX CBOM header",
                Severity.MEDIUM,
                asset,
                f"{asset.location} bomFormat={asset.metadata.get('bomFormat')} "
                f"specVersion={asset.metadata.get('specVersion')}",
                "CBOM discovery requires CycloneDX 1.5 or 1.6 bomFormat with cryptographic-asset "
                "component types; unparseable headers silently drop from PQC inventories.",
                "Emit a conformant CycloneDX 1.5/1.6 CBOM with bomFormat='CycloneDX'.",
                references=("CycloneDX 1.6 specification",),
            )
        )
    return findings


def _r020_grover_symmetric_margin(inputs: tuple[ParsedInput, ...], policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    for asset in _all_assets(inputs):
        if asset.kind != AssetKind.CIPHER or asset.spec is None:
            continue
        if asset.spec.classical_bits != 128:
            continue
        if policy.profile != "cnsa2" and policy.lifetime_years < 10:
            continue
        findings.append(
            _finding(
                "PQC020",
                "128-bit symmetric cipher below CNSA 2.0 quantum-era margin",
                Severity.MEDIUM,
                asset,
                f"{asset.context} uses {asset.name} (128-bit key); "
                f"profile={policy.profile}, lifetime={policy.lifetime_years} years",
                "Grover's algorithm reduces the effective brute-force work for 128-bit symmetric "
                "keys to roughly 64 bits; CNSA 2.0 mandates AES-256 / SHA-384 for sensitive data "
                "with long confidentiality lifetimes.",
                "Prefer TLS_AES_256_GCM_SHA384, aes256-gcm@openssh.com or "
                "chacha20-poly1305@openssh.com for long-lived confidential traffic.",
                references=("NSA CNSA 2.0", "NIST IR 8547 (October 2026)"),
            )
        )
    return findings


def _r021_deprecation_window(inputs: tuple[ParsedInput, ...], policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    year = policy.as_of.year
    for asset in _all_assets(inputs):
        spec = asset.spec
        if spec is None or spec.disallowed_after is None:
            continue
        if year > spec.disallowed_after:
            severity, phase = Severity.HIGH, "disallowed"
        elif spec.deprecated_after is not None and year > spec.deprecated_after:
            severity, phase = Severity.MEDIUM, "deprecated"
        else:
            continue
        findings.append(
            _finding(
                "PQC021",
                f"Algorithm past NIST IR 8547 {phase} milestone",
                severity,
                asset,
                f"{asset.location} uses {asset.name} in {year}; "
                f"deprecated after {spec.deprecated_after}, disallowed after {spec.disallowed_after}",
                "Evaluation date falls inside or beyond the NIST IR 8547 transition window for "
                "quantum-vulnerable public-key algorithms; continued use requires an approved "
                "risk exception and a documented retirement date.",
                f"Replace {asset.name} with {spec.replacement}.",
                references=("NIST IR 8547 (October 2026)",),
            )
        )
    return findings


def _r022_wildcard_override(inputs: tuple[ParsedInput, ...], policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    for asset in _all_assets(inputs):
        if asset.name in {"ANY", "ALL", "+"} and (
            asset.context.startswith("ssh.") or asset.context.startswith("tls.")
        ):
            findings.append(
                _finding(
                    "PQC022",
                    "Algorithm wildcard defeats post-quantum allowlist",
                    Severity.HIGH,
                    asset,
                    f"{asset.context} contains wildcard '{asset.name}'",
                    "Wildcards or bare '+' expansion in algorithm directives re-enable all "
                    "compiled-in classical and legacy algorithms, overriding explicit PQC policy.",
                    "Enumerate an explicit closed allowlist containing only vetted hybrid "
                    "post-quantum algorithms.",
                    cwe="CWE-757",
                    references=("NIST IR 8547 (October 2026)",),
                )
            )
    return findings


def _r023_classical_tls_cipher(inputs: tuple[ParsedInput, ...], policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()
    for asset in _all_assets(inputs):
        if asset.kind != AssetKind.CIPHER or not asset.context.startswith("tls."):
            continue
        if asset.spec is None or asset.spec.status != QuantumStatus.CLASSICAL:
            continue
        key = (asset.source, asset.context, asset.name)
        if key in seen:
            continue
        seen.add(key)
        findings.append(
            _finding(
                "PQC023",
                "Classical-only TLS cipher suite with reduced Grover margin",
                Severity.MEDIUM,
                asset,
                f"{asset.context} permits {asset.name} ({asset.spec.classical_bits}-bit key)",
                "Although symmetric primitives are not broken by Shor's algorithm, 128-bit "
                "ciphers halve their security margin under Grover's algorithm and fall below "
                "CNSA 2.0 recommendations for long-lived traffic.",
                "Prefer TLS_AES_256_GCM_SHA384 or TLS_CHACHA20_POLY1305_SHA256.",
                references=("NSA CNSA 2.0", "RFC 8446"),
            )
        )
    return findings


RULES: tuple[RuleFn, ...] = (
    _r001_hndl_classical_kex,
    _r002_hybrid_downgrade,
    _r003_no_pq_kex,
    _r004_tls_legacy_protocol,
    _r005_tls_weak_cipher,
    _r006_classical_only_groups,
    _r007_ssh_broken_kex,
    _r008_ssh_broken_signature,
    _r009_obsolete_pq_draft,
    _r010_warnweakcrypto_disabled,
    _r011_ssh_cbc_cipher,
    _r012_classical_signature_policy,
    _r013_cert_classical_signature,
    _r014_cert_weak_key,
    _r015_cert_validity_crosses_deadline,
    _r016_cbom_missing_properties,
    _r017_cbom_unknown_algorithm,
    _r018_cbom_no_pq,
    _r019_cbom_invalid_format,
    _r020_grover_symmetric_margin,
    _r021_deprecation_window,
    _r022_wildcard_override,
    _r023_classical_tls_cipher,
)


def evaluate(inputs: tuple[ParsedInput, ...], policy: Policy) -> tuple[Finding, ...]:
    """Run every deterministic rule over parsed inputs and return sorted findings."""
    findings: list[Finding] = []
    for rule in RULES:
        findings.extend(rule(inputs, policy))
    return tuple(sorted(findings, key=lambda item: item.sort_key()))


def analyze(
    inputs: tuple[ParsedInput, ...],
    policy: Policy | None = None,
) -> AnalysisReport:
    """Evaluate parsed inputs under a policy and return a complete deterministic report."""
    active = policy or Policy(as_of=date(2026, 12, 29))
    assets = tuple(asset for parsed in inputs for asset in parsed.assets)
    findings = evaluate(inputs, active)
    return AnalysisReport(
        policy=active,
        inputs=tuple(parsed.source for parsed in inputs),
        assets=assets,
        findings=findings,
    )
