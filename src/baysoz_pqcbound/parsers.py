"""Artifact parsers for SSH, TLS, X.509 PEM and CycloneDX CBOM, by Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtensionOID

from .catalog import (
    TOKEN_SPLIT,
    canonical_name,
    classify_cipher_suite,
    lookup,
    split_algorithm_list,
)
from .models import AlgorithmSpec, Asset, AssetKind, QuantumStatus

COMMENT_RE = re.compile(r"#.*$")
KV_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_.\-]*)\s*(?:[=]\s*|\s+)(.+?)\s*$")
PEM_BLOCK_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.DOTALL
)

SSH_ALGORITHM_DIRECTIVES: dict[str, AssetKind] = {
    "kexalgorithms": AssetKind.KEX,
    "hostkeyalgorithms": AssetKind.SIGNATURE,
    "pubkeyacceptedalgorithms": AssetKind.SIGNATURE,
    "casignaturealgorithms": AssetKind.SIGNATURE,
    "ciphers": AssetKind.CIPHER,
    "macs": AssetKind.MAC,
}

TLS_PROTOCOL_DIRECTIVES: frozenset[str] = frozenset(
    {
        "ssl_protocols", "sslprotocol", "ssl-default-bind-options",
        "minprotocol", "maxprotocol", "tls_protocol_version_min",
        "tls_protocol_version_max", "protocols",
    }
)
TLS_CIPHER_DIRECTIVES: frozenset[str] = frozenset(
    {
        "ssl_ciphers", "sslciphersuite", "ssl-default-bind-ciphers",
        "ssl-default-bind-ciphersuites", "ciphersuites", "ciphersuite",
        "ciphers", "ssl_conf_command",
    }
)
TLS_CURVE_DIRECTIVES: frozenset[str] = frozenset(
    {
        "ssl_ecdh_curve", "sslellipticcurve", "ssl-default-bind-curves",
        "curves", "tls_curves", "ecdh_curves",
    }
)


class ParseError(ValueError):
    """Raised when an input artifact is structurally invalid."""


@dataclass(frozen=True)
class ParsedInput:
    """Normalized output of parsing one artifact."""

    source: str
    fmt: str
    assets: tuple[Asset, ...]
    flags: dict[str, str] = field(default_factory=dict)
    metadata: dict[str, str] = field(default_factory=dict)


def _iter_lines(text: str) -> list[tuple[int, str]]:
    return [(index, line) for index, line in enumerate(text.splitlines(), start=1)]


def _spec_for_token(token: str, kind: AssetKind) -> AlgorithmSpec | None:
    if kind == AssetKind.CIPHER and token.startswith("TLS_"):
        return classify_cipher_suite(token)
    return lookup(token)


def _algorithm_assets(
    text: str,
    source: str,
    directive: str,
    values: str,
    kind: AssetKind,
    line: int,
) -> list[Asset]:
    assets: list[Asset] = []
    for raw in TOKEN_SPLIT.split(values.strip()):
        token = raw.strip().strip(";,()[]\"'")
        if not token or token.startswith("-"):
            continue
        metadata: dict[str, str] = {"directive": directive}
        if token.startswith("+"):
            metadata["modifier"] = "append"
            token = token[1:]
        elif token.startswith("^"):
            metadata["modifier"] = "prepend"
            token = token[1:]
        if not token:
            continue
        spec = _spec_for_token(token, kind)
        allowed_primitives = {
            AssetKind.KEX: {"kex", "kem"},
            AssetKind.SIGNATURE: {"signature"},
            AssetKind.CIPHER: {"cipher"},
            AssetKind.MAC: {"mac"},
            AssetKind.PROTOCOL: {"protocol"},
        }.get(kind)
        if spec is not None and allowed_primitives and spec.primitive not in allowed_primitives:
            continue
        assets.append(
            Asset(
                source=source,
                line=line,
                context=directive,
                kind=kind,
                name=token,
                normalized=spec.name if spec else canonical_name(token),
                spec=spec,
                metadata=metadata,
            )
        )
    return assets


def parse_ssh_config(text: str, source: str = "<ssh_config>") -> ParsedInput:
    """Parse OpenSSH sshd_config / ssh_config directives into crypto assets."""
    assets: list[Asset] = []
    flags: dict[str, str] = {}
    for line_no, raw in _iter_lines(text):
        line = COMMENT_RE.sub("", raw).strip()
        if not line:
            continue
        match = KV_RE.match(line)
        if match is None:
            continue
        key, value = match.group(1).lower(), match.group(2).strip().rstrip(";")
        if key in SSH_ALGORITHM_DIRECTIVES:
            assets.extend(
                _algorithm_assets(text, source, f"ssh.{key}", value, SSH_ALGORITHM_DIRECTIVES[key], line_no)
            )
        elif key in {"warnweakcrypto", "requiredrsasize", "hostkey", "pubkeyauthentication"}:
            flags[key] = value
            assets.append(
                Asset(
                    source=source,
                    line=line_no,
                    context=f"ssh.{key}",
                    kind=AssetKind.CONFIG_FLAG,
                    name=key,
                    normalized=key,
                    spec=None,
                    metadata={"value": value},
                )
            )
    return ParsedInput(source=source, fmt="ssh_config", assets=tuple(assets), flags=flags)


def parse_tls_config(text: str, source: str = "<tls_config>") -> ParsedInput:
    """Parse nginx, Apache, HAProxy, Caddy or OpenSSL TLS crypto settings."""
    assets: list[Asset] = []
    flags: dict[str, str] = {}
    for line_no, raw in _iter_lines(text):
        line = COMMENT_RE.sub("", raw).strip().rstrip(";")
        if not line:
            continue
        match = KV_RE.match(line)
        if match is None:
            continue
        key, value = match.group(1).lower(), match.group(2).strip().rstrip(";")
        if key in TLS_PROTOCOL_DIRECTIVES:
            tokens = re.findall(r"[A-Za-z0-9_.+()\-]+", value)
            for token in tokens:
                upper = token.upper()
                if upper.startswith(("TLS", "SSL")) or upper in {"ALL", "NO_SSLV2", "NO_SSLV3", "NO_TLSV1", "NO_TLSV1_1", "NO_TLSV1_2"}:
                    if upper.startswith("NO_"):
                        flags[f"{key}.{upper}"] = "disabled"
                        continue
                    if upper == "ALL":
                        continue
                    canonical = canonical_name(token)
                    spec = lookup(canonical)
                    if spec is not None:
                        assets.append(
                            Asset(
                                source=source, line=line_no, context=f"tls.{key}",
                                kind=AssetKind.PROTOCOL, name=token,
                                normalized=spec.name, spec=spec,
                                metadata={"directive": key},
                            )
                        )
        elif key in TLS_CIPHER_DIRECTIVES:
            is_groups = key == "ssl_conf_command" and value.split()[0].lower() == "groups" if value.split() else False
            if is_groups:
                context = "tls.ssl_conf_command.groups"
                kind = AssetKind.KEX
                tokens = split_algorithm_list(" ".join(value.split()[1:]))
            elif key == "ssl_conf_command" and value.split()[0].lower() == "ciphersuites" if value.split() else False:
                context = "tls.ssl_conf_command.ciphersuites"
                kind = AssetKind.CIPHER
                tokens = split_algorithm_list(" ".join(value.split()[1:]))
            else:
                context = f"tls.{key}"
                kind = AssetKind.CIPHER
                tokens = split_algorithm_list(value)
            for token in tokens:
                if kind == AssetKind.KEX:
                    spec = lookup(token)
                else:
                    spec = _spec_for_token(token, kind)
                if spec is None and kind == AssetKind.CIPHER and ":" in token:
                    continue
                assets.append(
                    Asset(
                        source=source, line=line_no, context=context,
                        kind=kind, name=token,
                        normalized=spec.name if spec else canonical_name(token),
                        spec=spec, metadata={"directive": key},
                    )
                )
        elif key in TLS_CURVE_DIRECTIVES:
            for token in split_algorithm_list(value):
                spec = lookup(token)
                assets.append(
                    Asset(
                        source=source, line=line_no, context=f"tls.{key}",
                        kind=AssetKind.KEX, name=token,
                        normalized=spec.name if spec else canonical_name(token),
                        spec=spec, metadata={"directive": key},
                    )
                )
        elif key in {"ssl_prefer_server_ciphers", "ssl_session_tickets", "ssl_stapling"}:
            flags[key] = value
            assets.append(
                Asset(
                    source=source, line=line_no, context=f"tls.{key}",
                    kind=AssetKind.CONFIG_FLAG, name=key, normalized=key,
                    spec=None, metadata={"value": value},
                )
            )
    return ParsedInput(source=source, fmt="tls_config", assets=tuple(assets), flags=flags)


def _describe_public_key(public_key: Any, key_oid: str) -> tuple[str, int, str]:
    if isinstance(public_key, rsa.RSAPublicKey):
        return "RSA", public_key.key_size, f"RSA-{public_key.key_size}"
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        bits = public_key.curve.key_size
        return "ECDSA", bits, f"ECDSA-{public_key.curve.name}"
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return "EdDSA", 256, "Ed25519"
    if isinstance(public_key, ed448.Ed448PublicKey):
        return "EdDSA", 456, "Ed448"
    if type(public_key).__name__ == "DSAPublicKey":
        return "DSA", public_key.key_size, f"DSA-{public_key.key_size}"
    oid_spec = lookup(key_oid)
    if oid_spec is not None:
        return oid_spec.family, oid_spec.classical_bits, oid_spec.name
    name = type(public_key).__name__
    return name, 256, name


def parse_x509_pem(text: str, source: str = "<certificate.pem>") -> ParsedInput:
    """Parse PEM-encoded X.509 certificates with cryptography and emit crypto assets."""
    blocks = PEM_BLOCK_RE.findall(text)
    if not blocks:
        raise ParseError(f"no PEM CERTIFICATE blocks found in {source}")
    assets: list[Asset] = []
    metadata_out: dict[str, str] = {"certificates": str(len(blocks))}
    for index, block in enumerate(blocks, start=1):
        try:
            cert = x509.load_pem_x509_certificate(block.encode("ascii"))
        except ValueError as exc:
            raise ParseError(f"invalid X.509 certificate #{index} in {source}: {exc}") from exc
        line_no = text[: text.find(block)].count("\n") + 1 if block in text else 1
        oid = cert.signature_algorithm_oid.dotted_string
        sig_name = canonical_name(oid)
        sig_spec = lookup(sig_name)
        hash_name = cert.signature_hash_algorithm.name.upper().replace(" ", "-") if cert.signature_hash_algorithm else "NONE"
        key_oid = cert.public_key_algorithm_oid.dotted_string
        family, key_bits, key_label = _describe_public_key(cert.public_key(), key_oid)
        key_spec = lookup(key_label) or lookup(family)
        try:
            basic = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
            is_ca = basic.ca
        except x509.ExtensionNotFound:
            is_ca = False
        meta = {
            "certificate_index": str(index),
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "serial_number": format(cert.serial_number, "x"),
            "not_before": cert.not_valid_before_utc.date().isoformat(),
            "not_after": cert.not_valid_after_utc.date().isoformat(),
            "signature_oid": oid,
            "signature_hash": hash_name,
            "public_key": key_label,
            "key_family": family,
            "key_bits": str(key_bits),
            "is_ca": str(is_ca).lower(),
        }
        metadata_out[f"certificate_{index}"] = key_label
        assets.append(
            Asset(
                source=source, line=line_no,
                context=f"x509.certificate[{index}].signatureAlgorithm",
                kind=AssetKind.SIGNATURE, name=sig_name,
                normalized=sig_spec.name if sig_spec else sig_name,
                spec=sig_spec, metadata=meta,
            )
        )
        assets.append(
            Asset(
                source=source, line=line_no,
                context=f"x509.certificate[{index}].subjectPublicKeyInfo",
                kind=AssetKind.CERTIFICATE, name=key_label,
                normalized=key_spec.name if key_spec else key_label,
                spec=key_spec, metadata=meta,
            )
        )
    return ParsedInput(source=source, fmt="x509_pem", assets=tuple(assets), metadata=metadata_out)


def _line_of(text: str, needle: str, default: int = 1) -> int:
    position = text.find(f'"{needle}"')
    if position < 0:
        position = text.find(needle)
    if position < 0:
        return default
    return text[:position].count("\n") + 1


def _extract_crypto_properties(props: dict[str, Any]) -> tuple[str, str, str]:
    algorithm = props.get("algorithm") or {}
    if not isinstance(algorithm, dict):
        algorithm = {}
    oid = str(algorithm.get("oid") or "")
    name = str(algorithm.get("name") or OID_TO_NAME.get(oid, oid))
    primitive = str(algorithm.get("primitive") or props.get("cryptoPropertiesType") or "unknown")
    return name, oid, primitive


OID_TO_NAME: dict[str, str] = {
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.10045.2.1": "ECDSA",
    "1.3.101.112": "EdDSA",
}


def parse_cbom_json(text: str, source: str = "<cbom.json>") -> ParsedInput:
    """Parse a CycloneDX 1.5/1.6 Cryptographic Bill of Materials document."""
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ParseError(f"invalid JSON in {source}: {exc}") from exc
    if not isinstance(doc, dict):
        raise ParseError(f"CBOM root must be a JSON object in {source}")
    assets: list[Asset] = []
    flags: dict[str, str] = {}
    metadata: dict[str, str] = {}
    bom_format = str(doc.get("bomFormat", ""))
    spec_version = str(doc.get("specVersion", ""))
    metadata["bomFormat"] = bom_format
    metadata["specVersion"] = spec_version
    if bom_format != "CycloneDX" or spec_version not in {"1.5", "1.6"}:
        flags["invalid_bom_format"] = f"{bom_format}/{spec_version}"
        assets.append(
            Asset(
                source=source, line=1, context="cbom.header",
                kind=AssetKind.CONFIG_FLAG, name="__CBOM_INVALID_FORMAT__",
                normalized="__CBOM_INVALID_FORMAT__", spec=None,
                metadata={"bomFormat": bom_format, "specVersion": spec_version},
            )
        )
    components = doc.get("components")
    if not isinstance(components, list):
        raise ParseError(f"CBOM components must be a JSON array in {source}")
    metadata["component_count"] = str(len(components))
    for index, component in enumerate(components, start=1):
        if not isinstance(component, dict):
            continue
        comp_name = str(component.get("name") or f"component-{index}")
        comp_type = str(component.get("type") or "")
        bom_ref = str(component.get("bom-ref") or comp_name)
        line_no = _line_of(text, comp_name)
        props = component.get("cryptoProperties")
        is_crypto_asset = comp_type == "cryptographic-asset"
        if not isinstance(props, dict):
            if is_crypto_asset:
                assets.append(
                    Asset(
                        source=source, line=line_no,
                        context=f"cbom.components[{index}].cryptoProperties",
                        kind=AssetKind.CONFIG_FLAG, name="__CBOM_MISSING_CRYPTO_PROPERTIES__",
                        normalized="__CBOM_MISSING_CRYPTO_PROPERTIES__", spec=None,
                        metadata={"component": comp_name, "bom-ref": bom_ref, "type": comp_type},
                    )
                )
            continue
        alg_name, oid, primitive = _extract_crypto_properties(props)
        canonical = canonical_name(alg_name) or canonical_name(oid)
        spec = lookup(oid) or lookup(canonical)
        kind = {
            "key-exchange": AssetKind.KEX,
            "key-encapsulation": AssetKind.KEM,
            "signature": AssetKind.SIGNATURE,
            "block-cipher": AssetKind.CIPHER,
            "stream-cipher": AssetKind.CIPHER,
            "aeade": AssetKind.CIPHER,
            "mac": AssetKind.MAC,
        }.get(primitive, AssetKind.CBOM_COMPONENT)
        assets.append(
            Asset(
                source=source, line=line_no,
                context=f"cbom.components[{index}].cryptoProperties.algorithm",
                kind=kind, name=alg_name or oid or comp_name,
                normalized=spec.name if spec else canonical,
                spec=spec,
                metadata={
                    "component": comp_name,
                    "bom-ref": bom_ref,
                    "oid": oid,
                    "primitive": primitive,
                    "assuranceLevel": str(props.get("assuranceLevel", "")),
                    "cryptoPropertiesType": str(props.get("cryptoPropertiesType", "")),
                },
            )
        )
    return ParsedInput(source=source, fmt="cbom", assets=tuple(assets), flags=flags, metadata=metadata)


def detect_format(path: str | Path, text: str) -> str:
    """Detect artifact format from filename markers and content signatures."""
    name = Path(path).name.lower()
    if "-----BEGIN CERTIFICATE-----" in text or name.endswith((".pem", ".crt", ".cer", ".der")):
        return "x509_pem"
    stripped = text.lstrip()
    if stripped.startswith("{") and '"bomFormat"' in text:
        return "cbom"
    if name in {"sshd_config", "ssh_config"} or "kexalgorithms" in text.lower() or "hostkeyalgorithms" in text.lower():
        return "ssh_config"
    return "tls_config"


def parse_artifact(text: str, source: str = "<input>", fmt: str | None = None) -> ParsedInput:
    """Dispatch and parse an artifact using explicit or auto-detected format."""
    chosen = fmt or detect_format(source, text)
    if chosen == "ssh_config":
        return parse_ssh_config(text, source)
    if chosen == "x509_pem":
        return parse_x509_pem(text, source)
    if chosen == "cbom":
        return parse_cbom_json(text, source)
    if chosen == "tls_config":
        return parse_tls_config(text, source)
    raise ParseError(f"unsupported format: {chosen}")


__all__ = [
    "ParseError",
    "ParsedInput",
    "detect_format",
    "parse_artifact",
    "parse_cbom_json",
    "parse_ssh_config",
    "parse_tls_config",
    "parse_x509_pem",
    "QuantumStatus",
]
