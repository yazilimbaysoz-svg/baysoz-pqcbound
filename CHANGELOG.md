# Changelog

**Baysöz Labs** <baysozlabs@proton.me>

## 1.0.0 — 2026-12-29

### Added
- Initial release of `baysoz-pqcbound` offline post-quantum crypto-agility and
  downgrade-resistance oracle.
- Authoritative catalog for FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA, hybrid
  TLS/SSH key agreement, legacy/draft algorithms, CSOR OIDs and NIST IR 8547 deadlines.
- Parsers for OpenSSH `sshd_config`, TLS server configurations, PEM X.509 certificates
  and CycloneDX 1.5/1.6 CBOM JSON.
- 23 deterministic rules (`PQC001`–`PQC023`) covering HNDL, downgrade algebra, weak KEX,
  broken cryptography, signature/certificate deadlines, CBOM completeness and symmetric
  quantum margin.
- 16 baseline-vs-adversarial differential witnesses with SHA-256 integrity digests and
  `--self-test` / `--emit-witnesses` CLI switches.
- Text, JSON and SARIF 2.1.0 report renderers with `--fail-on` CI threshold gates and
  `--profile general|federal_hva|cnsa2`.
- Full pytest suite, ruff (`E,F,W,S,B`) and semgrep (`p/default`) CI gates.

— **Baysöz Labs** <baysozlabs@proton.me>
