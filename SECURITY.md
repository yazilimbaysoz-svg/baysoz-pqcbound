# Security Policy — baysoz-pqcbound

**Baysöz Labs** <baysozlabs@proton.me> · Version 1.0.0

## Scope
`baysoz-pqcbound` is an offline defensive/red-team assessment tool for post-quantum
crypto-agility, CBOM inventory and downgrade resistance. It reads local files or stdin and
never opens network sockets, invokes subprocesses, evaluates untrusted code or loads local
LLM models.

## Operating assumptions
- Run against copies of production configuration, certificates and CycloneDX CBOMs in an
  isolated analysis environment.
- Input artifacts may be adversarial; parsers are defensive and raise `ParseError` on
  malformed headers, invalid PEM or invalid JSON rather than crashing or silently skipping.
- JSON output is generated with `json.dumps(..., sort_keys=True, indent=2)`; no `eval`,
  `pickle`, `yaml.load`, `shell=True` or unsafe deserialisation is used.
- Regex patterns are linear-time and bounded to single lines; there are no nested
  quantifiers or ReDoS patterns.
- Certificate parsing delegates ASN.1 decoding to `cryptography`, avoiding custom ASN.1
  parsers.
- Witness corpus digests use SHA-256 for integrity binding, not for cryptographic signing.

## Reporting a vulnerability
Report security issues privately to **Baysöz Labs** <baysozlabs@proton.me>. Include:
- affected version and command line,
- minimal adversarial input reproducing the issue,
- expected versus observed behavior,
- impact and suggested remediation.

Do not open public issues for exploitable bugs. We aim to acknowledge within 72 hours and
release a patched version before public disclosure.

## Supported versions
| Version | Supported |
| --- | --- |
| 1.0.x | Yes |

## Supply-chain posture
- Runtime dependency: `cryptography>=44.0` (pure installed wheel, audited upstream).
- Development/CI: `uv`, `pytest`, `ruff`, `semgrep` (`p/default`).
- No telemetry, no hidden network calls, no optional model downloads.

— **Baysöz Labs** <baysozlabs@proton.me>
