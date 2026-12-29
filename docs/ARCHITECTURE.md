# Architecture — baysoz-pqcbound

**Baysöz Labs** <baysozlabs@proton.me>

## 1. System shape

```
                        +---------------------------+
                        |   CLI / Python library    |
                        |   cli.py, __init__.py     |
                        +-------------+-------------+
                                      |
              +-----------------------+-----------------------+
              |                       |                       |
     +--------v--------+    +---------v---------+    +--------v--------+
     | parsers.py      |    | catalog.py        |    | witnesses.py    |
     | SSH / TLS /     |--->| AlgorithmSpec     |    | fixtures.py     |
     | X.509 / CBOM    |    | OIDs, deadlines   |    | corpus+verifier |
     +--------+--------+    +---------+---------+    +--------+--------+
              |                       |                       |
              +-----------+-----------+                       |
                          |                                   |
                 +--------v---------+                         |
                 | engine.py        |<------------------------+
                 | 23 pure rules    |
                 +--------+--------+
                          |
          +---------------+---------------+
          |               |               |
   +------v------+ +------v------+ +------v------+
   | report.py   | | JSON output | | SARIF 2.1.0  |
   | text        | | (to_dict)   | | CI gate      |
   +-------------+ +-------------+ +-------------+
```

All modules are pure, synchronous and offline. The only cryptographic work is X.509 decoding
in `cryptography` and SHA-256 witness digest computation in `hashlib`. No sockets, no
subprocesses, no dynamic code evaluation, no local model inference.

## 2. Data contracts

- `AlgorithmSpec`: canonical name, family, primitive (`kex`, `kem`, `signature`, `cipher`,
  `mac`, `protocol`, `hash`), `QuantumStatus`, classical bit strength, CWE, replacement,
  normative reference, `deprecated_after`, `disallowed_after`, `obsolete`.
- `Asset`: exactly one occurrence of an algorithm in a document, with `source`, `line`,
  `context` (e.g. `ssh.KexAlgorithms`, `tls.ssl_conf_command.groups`,
  `x509.certificate[1].signatureAlgorithm`, `cbom.components[2].cryptoProperties.algorithm`),
  `kind`, raw `name`, canonical `normalized` name, resolved `spec`, and `metadata`.
- `Policy`: `as_of`, `lifetime_years`, `profile` (`general`, `federal_hva`, `cnsa2`),
  derived `horizon`, `kex_deadline`, `signature_deadline`.
- `Finding`: deterministic rule ID, severity, asset, evidence string, threat rationale,
  concrete remediation, CWE and references.
- `AnalysisReport`: policy, inputs, inventory, sorted findings, counts, canonical `to_dict()`.

## 3. Parser design

| Parser | Mechanism | Fidelity |
| --- | --- | --- |
| `parse_ssh_config` | comment stripping, `Key Value` / `Key=Value` scanner, OpenSSH `+`/`-`/`^` list modifier handling | preserves line numbers, directive context and modifiers |
| `parse_tls_config` | nginx/Apache/HAProxy/Caddy/OpenSSL directive scanner, `ssl_conf_command Groups/Ciphersuites` specialisation, TLS cipher-suite token classification | maps CBC/3DES/RC4/NULL/SHA-1/MD5/128-bit suites to catalog specs |
| `parse_x509_pem` | `x509.load_pem_x509_certificate`, ASN.1 signature & public-key OIDs, real RSA/EC key sizes, validity dates, BasicConstraints CA flag | emits distinct signature and subjectPublicKeyInfo assets |
| `parse_cbom_json` | CycloneDX 1.5/1.6 header validation, `cryptoProperties.algorithm` name/OID/primitive resolution, nearest-line location for each component | flags missing `cryptoProperties`, unknown algorithms and invalid headers instead of silently skipping |

`detect_format` uses filename/content signatures; callers can pin `--format` via the Python API.

## 4. Rule engine invariants

Every rule is a pure function `(tuple[ParsedInput, ...], Policy) -> list[Finding]`. Rules never
mutate inputs, never depend on wall-clock time or dictionary iteration order, and are sorted by
`(-severity.rank, rule_id, source, line)` before rendering.

Key algebraic checks:

- **Downgrade algebra (`PQC002`):** per `(source, context)`, if the algorithm set contains
  both a vetted hybrid KEX and a classical or broken KEX, the configuration has an active
  downgrade path (CRITICAL).
- **HNDL exposure (`PQC001`, `PQC003`):** classical-only KEX whose confidentiality horizon
  reaches the IR 8547 transition window; or a declared KEX/curve set with zero PQ algorithms.
- **Deadline arithmetic (`PQC015`, `PQC021`):** certificate `not_after` compared with
  policy-derived `signature_deadline` (2035 general, 2031 federal high-value / CNSA 2.0);
  algorithm `deprecated_after` / `disallowed_after` compared with `policy.as_of.year`.
- **Certificate strength (`PQC013`, `PQC014`, `PQC008`):** real key size (< 2048 RSA/DSA,
  < 224 ECDSA), quantum-vulnerable signature OID, SHA-1/MD5 broken signature OID.
- **CBOM completeness (`PQC016`–`PQC019`):** missing `cryptoProperties`, unclassified OIDs,
  zero quantum-safe assets, invalid CycloneDX headers.
- **Symmetric quantum margin (`PQC020`, `PQC023`):** 128-bit ciphers under CNSA 2.0 or
  long-lifetime profiles.

## 5. Adversarial witness subsystem

`witnesses.py` holds 16 pairs of a clean baseline artifact and a concrete adversarial
mutation, each with an exact expected rule-ID set and a SHA-256 integrity digest over
`(witness_id, fmt, baseline, adversarial)`. `verify_witnesses()` parses and evaluates both
sides live and requires:

1. digest integrity match,
2. baseline findings == expected baseline (empty),
3. adversarial findings == expected adversarial,
4. at least one rule introduced by the mutation.

`--self-test` runs this corpus; `--emit-witnesses` writes both artifacts plus `manifest.json`
for reuse in external red-team exercises.

## 6. Output contracts

- `text`: human-readable audit listing attribution, policy, inventory count, severities and
  per-finding evidence/remediation.
- `json`: full `AnalysisReport.to_dict()` with inventory, findings, policy and counts.
- `sarif`: SARIF 2.1.0 with `$schema`, `version`, driver metadata including
  `organization = "Baysöz Labs <baysozlabs@proton.me>"`, rule catalogue, physical
  `artifactLocation`/`startLine`, severity-mapped `level` (`error`/`warning`/`note`), CWE
  tags and policy properties.

Exit status: `0` pass, `1` threshold met or witness failure, `2` parse/IO/policy error.
Default `--fail-on high` makes CI fail on high/critical findings.

— **Baysöz Labs** <baysozlabs@proton.me>
