# baysoz-pqcbound

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-pqcbound/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-pqcbound/actions/workflows/ci.yml)
![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-blue.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)
![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-orange.svg)
![Offline](https://img.shields.io/badge/network-offline-red.svg)
![Baysöz Labs](https://img.shields.io/badge/by-Bays%C3%B6z_Labs-black.svg)

**Offline post-quantum crypto-agility, CBOM inventory and downgrade-resistance oracle for SSH, TLS 1.3 and X.509 with deterministic adversarial witnesses and SARIF 2.1.0 CI gates.**

Developed by **Baysöz Labs** (`baysozlabs@proton.me`).

---

## Why this exists

NIST finalized **IR 8547** on 27 October 2026: all quantum-vulnerable public-key cryptography is deprecated after 2030 and disallowed after 2035, with earlier federal high-value deadlines (key establishment by 31 December 2030, signatures by 31 December 2031 under EO 14412 / OMB M-26-15). OpenSSH 10.0 made hybrid `mlkem768x25519-sha256` the default KEX and OpenSSH 10.6 enabled hybrid `ssh-mldsa44-ed25519` signatures while adding `WarnWeakCrypto` to `sshd`. Yet configuration drift, classical-only fallback lists, obsolete Kyber drafts and incomplete CycloneDX CBOMs silently defeat those defaults.

`baysoz-pqcbound` performs **offline, deterministic** cryptographic posture analysis over real artifacts before deployment, forging concrete adversarial witnesses that prove each detected weakness is exploitable rather than theoretical. It never opens a network socket, never invokes a local LLM, and never executes target configurations.

## Installation

Requires Python 3.13+ and `uv`.

```bash
uv venv
uv pip install -e .
uv run baysoz-pqcbound --help
```

## Supported inputs

| Format | Auto-detection | Parsed constructs |
| --- | --- | --- |
| OpenSSH `sshd_config` / `ssh_config` | filename or `KexAlgorithms` / `HostKeyAlgorithms` | `KexAlgorithms`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, `CASignatureAlgorithms`, `Ciphers`, `MACs`, `WarnWeakCrypto`, `RequiredRSASize` |
| TLS server config (nginx, Apache, HAProxy, Caddy, OpenSSL) | fallback | `ssl_protocols`, `SSLProtocol`, `MinProtocol`, `ssl_ciphers`, `SSLCipherSuite`, `CipherString`, `ssl_conf_command Groups/Ciphersuites`, `ssl_ecdh_curve`, `curves` |
| X.509 PEM certificates | `-----BEGIN CERTIFICATE-----` / `.pem` | real ASN.1 parse via `cryptography`: signature OID, public-key OID, key size, validity window, CA flag |
| CycloneDX 1.5/1.6 CBOM | `"bomFormat"` | `cryptoProperties.algorithm` name/OID/primitive, missing `cryptoProperties`, unknown algorithms, PQ coverage |

## Architecture

```
artifacts (SSH / TLS / X.509 PEM / CBOM)
  -> parsers.py        normalized Asset inventory (source:line, context, AlgorithmSpec)
  -> catalog.py        FIPS 203/204/205, NIST CSOR OIDs, IR 8547 deadlines, CWE mappings
  -> engine.py         23 deterministic rules (HNDL, downgrade, draft, cert, CBOM, Grover)
  -> report.py         text / JSON / SARIF 2.1.0
  -> witnesses.py      16 baseline-vs-adversarial differential witnesses + live verifier
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/MARKET_RESEARCH.md](docs/MARKET_RESEARCH.md).

## Real CLI output

```console
$ uv run baysoz-pqcbound --version
baysoz-pqcbound 1.0.0 — Baysöz Labs <baysozlabs@proton.me>

$ uv run baysoz-pqcbound --self-test
baysoz-pqcbound 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
Adversarial witness self-test: 16/16 UNANIMOUS PASS

[PASS] W001 Hybrid KEX downgraded to classical-only fallback (sha256:99685297368c1e2a)
       baseline=clean -> adversarial=PQC001,PQC002
[PASS] W002 SSH KEX replaced by SHA-1 Diffie-Hellman group1 (sha256:1171aa4c5a7d5dc7)
       baseline=clean -> adversarial=PQC003,PQC007,PQC010
...
Attribution: Baysöz Labs <baysozlabs@proton.me>

$ uv run baysoz-pqcbound /etc/ssh/sshd_config --format sarif --output pqcbound.sarif --profile federal_hva
```

### Example finding

```console
[01] CRITICAL PQC002 — Active downgrade path in hybrid post-quantum key-exchange negotiation
     location : sshd_config:3 (ssh.KexAlgorithms)
     algorithm: curve25519-sha256
     evidence : sshd_config ssh.KexAlgorithms offers hybrid [mlkem768x25519-sha256]
                together with classical-only [curve25519-sha256]
     remediate: Remove all classical-only KEX/groups from this directive so only vetted hybrid
                post-quantum methods remain; prefer mlkem768x25519-sha256 or X25519MLKEM768.
```

## Rule families (23 rules)

- **HNDL & downgrade** (`PQC001`–`PQC003`, `PQC022`): classical-only KEX across confidentiality horizon, active hybrid-to-classical fallback, missing PQ KEX, wildcard overrides.
- **Transport & negotiation** (`PQC004`–`PQC011`, `PQC023`): SSLv3/TLS 1.0/1.1/1.2, CBC/3DES/RC4 suites, classical-only groups, SHA-1 DH, broken SSH signatures, obsolete Kyber/ML-DSA drafts, `WarnWeakCrypto no`.
- **Identity & X.509** (`PQC012`–`PQC015`): classical-only SSH signature policy, quantum-vulnerable certificate signatures, weak RSA/DSA/ECDSA keys, validity crossing NIST IR 8547 deadlines.
- **CBOM & symmetric margin** (`PQC016`–`PQC020`): missing `cryptoProperties`, unclassified algorithms, zero quantum-safe assets, invalid headers, Grover 128-bit symmetric margin.

## Adversarial witness verification

```bash
uv run baysoz-pqcbound --self-test --format json
uv run baysoz-pqcbound --emit-witnesses /tmp/pqcbound-witnesses
```

Each witness is a concrete clean artifact and an adversarial mutation with an exact expected rule set and SHA-256 integrity digest. `--self-test` re-parses and re-evaluates both sides live; a single mismatch fails the run with exit code 1.

## CI gate

```yaml
- run: uv run baysoz-pqcbound configs/ --format sarif --output pqcbound.sarif --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: pqcbound.sarif
```

## Security

See [SECURITY.md](SECURITY.md). Report vulnerabilities to **Baysöz Labs** at `baysozlabs@proton.me`.

## License

MIT — Copyright (c) 2026 **Baysöz Labs** <baysozlabs@proton.me>. See [LICENSE](LICENSE).
