# Market Research — Post-Quantum Crypto-Agility & Downgrade Oracle

**Baysöz Labs** <baysozlabs@proton.me> · Research baseline: 29 December 2026

## 1. Ecosystem signals mined from live GitHub

Live `gh search repos` and `gh search issues` queries (2026-12-29) surfaced a concentrated,
high-urgency migration wave that existing offline security tooling does not cover:

| Signal | Source | Engineering implication |
| --- | --- | --- |
| NIST **IR 8547 final** published 27 Oct 2026 | `nist.gov/publications/transition-post-quantum-cryptography-standards`, CSA `Post-Quantum-Cryptography-Guidance` | All quantum-vulnerable public-key cryptography deprecated after **2030**, disallowed after **2035** at *every* key size; earlier federal high-value deadlines: hybrid key establishment by **31 Dec 2030**, PQ signatures by **31 Dec 2031** (EO 14412, OMB M-26-15). |
| `PQC discovery: catalogue of prompts, agent skills and scanners that find cryptography needing post-quantum migration` | CSA `SecID` open issue | Ecosystem explicitly lacks deterministic PQC discovery/inventory scanners. |
| `Add IronKEM (public HTTPS TLS evidence and CycloneDX CBOM export)` | `CycloneDX/tool-center` open issue | TLS posture is converging on **CycloneDX CBOM** as the machine-readable interchange format. |
| `feat(crypto): add cryptographic inventory and post-quantum migration readiness` | `MOKOOLI/aegischain`, `BreachSAFE/qureddy`, `jessestarkey/Kestrel` | Teams are building ad-hoc inventories and CNSA 2.0 readiness trackers instead of using a shared oracle. |
| `refuse non-PQC clients in the TLS handshake when a block rule asks for it` | `sentinez/sentinez#685` | Enforcement of "no classical fallback" is becoming an operational red-team requirement. |
| `No common Kex algorithm with servers that only allow sntrup761x25519-sha512` | `t8y2/dbx` open issue | Hybrid KEX allowlist drift causes production outages and silent downgrades. |
| `macOS: support generating ML-DSA passkeys`, `Rebase openssh to 10.6+ for ssh-mldsa44-ed25519` | `ardia-browser/ardia`, `amazon-linux-2027` | PQ signatures are entering endpoint and OS distributions in late 2026. |
| `The Single Sign-On Multi-Factor portal ... Post-Quantum Cryptography Ready` (30k stars) | `authelia/authelia` | High-star adoption of PQC readiness as a product differentiator. |
| `quantum-safe` agent skill (338 stars), `pqcutils` (142 stars), `quantum-notary` (287 stars) | `gh search repos "post-quantum cryptography"` | Tooling exists for key generation, scanning live servers and SBOM signing, but **not** for offline policy/downgrade verification of configs, certificates and CBOMs with adversarial proof. |

## 2. Non-redundancy against the 100-repository Baysöz Labs portfolio

`existing-repos.json` contains 100 prior offline conformance oracles. The nearest neighbours were
audited to avoid trivial duplication:

- `baysoz-sopslattice` covers **SOPS `.sops.yaml`** creation rules, Shamir quorum and age
  recipient drift, including age PQC migration only for SOPS files. It does not parse SSH,
  TLS, X.509 or CycloneDX CBOMs and has no KEX downgrade algebra.
- `baysoz-jwtcanon` covers **JWT/JWS/JWKS** conformance and token red-team abuse. It does not
  evaluate transport key agreement, certificate validity deadlines or CBOM inventories.
- `baysoz-svidbound`, `baysoz-attestproof`, `baysoz-vexverdict`, `vexalign` cover SPIFFE,
  OCI/Sigstore attestations and SBOM/VEX exploitability. None performs cryptographic-agility
  or NIST IR 8547 transition-deadline evaluation.
- `baysoz-h1desync`, `baysoz-cspgate`, `baysoz-hostcanon` cover HTTP framing and web trust
  boundaries, not post-quantum negotiation integrity.

**Gap:** no portfolio asset answers *"given our SSH/TLS configs, X.509 chain and CycloneDX CBOM,
can an adversary downgrade our hybrid post-quantum negotiation or harvest traffic that stays
confidential past the 2030/2035 NIST deadlines, and can we prove it with a concrete witness?"*
`baysoz-pqcbound` fills exactly that gap.

## 3. Threat model and why offline deterministic analysis wins

1. **Harvest-now-decrypt-later (HNDL):** an adversary records SSH/TLS ciphertext today and
   decrypts it once a cryptographically relevant quantum computer runs Shor's algorithm. Any
   classical-only KEX protecting data with a confidentiality horizon reaching the 2030–2035
   transition window is a live exposure, not a future one.
2. **Active negotiation downgrade:** hybrid post-quantum schemes (`mlkem768x25519-sha256`,
   `X25519MLKEM768`, `sntrup761x25519-sha512`) are deployed as *OR-lists*. Appending a single
   classical algorithm to `KexAlgorithms`, `ssl_conf_command Groups` or `curves` re-enables
   classical-only negotiation while dashboards still report "PQC enabled".
3. **Pre-standard algorithm rot:** `X25519Kyber768Draft00`, `SecP256r1Kyber768Draft00` and
   `ssh-mldsa44-ed25519@openssh.com` were removed or superseded by FIPS 203 / OpenSSH 10.6;
   pinned experimental identifiers cause outages or fallback.
4. **Inventory blindness:** CycloneDX `cryptographic-asset` components missing
   `cryptoProperties` (algorithm name, OID, primitive) are invisible to PQC discovery, so
   migration plans silently miss dependencies.
5. **Symmetric margin compression:** Grover halves 128-bit symmetric security; CNSA 2.0
   requires AES-256 / SHA-384 for sensitive long-lived traffic.

Because target configurations, private certificates and CBOMs are sensitive, analysis must be
**strictly offline**: no sockets, no external oracles, no local LLMs, and deterministic output
suitable for SARIF 2.1.0 CI enforcement.

## 4. Standards grounding

- **NIST FIPS 203** — ML-KEM-512/768/1024, CSOR OIDs `2.16.840.1.101.3.4.4.1`–`.3`, RFC 9935.
- **NIST FIPS 204** — ML-DSA-44/65/87, OIDs `2.16.840.1.101.3.4.3.17`–`.19`, RFC 9881.
- **NIST FIPS 205** — SLH-DSA (12 parameter sets), OIDs `.20`–`.31`, RFC 9909.
- **NIST IR 8547 (final, 27 Oct 2026)** — deprecation after 2030, disallowance after 2035.
- **EO 14412 / OMB M-26-15** — 31 Dec 2030 KEM, 31 Dec 2031 signatures for high-value assets.
- **NSA CNSA 2.0** — ML-KEM-1024, ML-DSA-87, SLH-DSA-256, AES-256, SHA-384.
- **RFC 9370; OpenSSH 9.0 / 10.0 / 10.6 release notes** — `sntrup761x25519-sha512`,
  `mlkem768x25519-sha256`, `ssh-mldsa44-ed25519`, `WarnWeakCrypto`.
- **RFC 8996 / 7568 / 6176, RFC 8446** — legacy protocol deprecation and TLS 1.3 hybrid groups.
- **CycloneDX 1.5/1.6 CBOM; CSA SecID PQC discovery** — machine-readable crypto inventory.

## 5. Positioning

`baysoz-pqcbound` is a production Python 3.13+ CLI and importable library with 23 deterministic
rules, 16 live-verified adversarial witnesses, real ASN.1 certificate parsing via `cryptography`,
and text/JSON/SARIF 2.1.0 outputs. It targets appsec-redteam engineers, PKI operators and
platform teams preparing for the 2030/2031/2035 quantum transition.

— **Baysöz Labs** <baysozlabs@proton.me>
