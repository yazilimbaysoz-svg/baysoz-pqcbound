# Plan — baysoz-pqcbound 1.0.0

**Baysöz Labs** <baysozlabs@proton.me>

## Phase 1 — Research and differentiation (complete)
- Audit `/home/runner/work/_temp/existing-repos.json` (100 Baysöz Labs offline oracles).
- Mine live `gh search repos` / `gh search issues` for 2026 post-quantum migration signals.
- Ground rules in NIST IR 8547 final (27 Oct 2026), FIPS 203/204/205, EO 14412,
  OMB M-26-15, NSA CNSA 2.0, RFC 9370, OpenSSH 10.6 and CycloneDX CBOM.
- Confirm zero overlap with `baysoz-sopslattice` and `baysoz-jwtcanon`.

## Phase 2 — Core implementation (complete)
- `models.py`: immutable data contracts and policy/deadline constants.
- `catalog.py`: authoritative OID/name/alias catalog for classical, hybrid, PQ and
  obsolete/draft algorithms; authoritative transition deadlines.
- `parsers.py`: SSH config, TLS config, X.509 PEM and CycloneDX CBOM parsers.
- `engine.py`: 23 deterministic rules `PQC001`–`PQC023`.
- `fixtures.py` + `witnesses.py`: 16 live-verified baseline/adversarial witness pairs.
- `report.py` + `cli.py`: text, JSON, SARIF 2.1.0 rendering and CI exit-code policy.

## Phase 3 — Enterprise packaging and documentation (in progress)
- `pyproject.toml`, `README.md`, `LICENSE`, `.gitignore`, `.github/workflows/ci.yml`.
- `docs/MARKET_RESEARCH.md`, `docs/ARCHITECTURE.md`, `SECURITY.md`, `CHANGELOG.md`, `PLAN.md`.
- Explicit Baysöz Labs <baysozlabs@proton.me> attribution in every public artifact.

## Phase 4 — Verification and quality gates
- `uv venv && uv pip install -e . && uv pip install pytest`.
- `uv run pytest -q` covering parsers, catalog, all 23 rules, witnesses, CLI and SARIF.
- `ruff check --select E,F,W,S,B .` and `semgrep --config p/default --error .`.
- Iterate until zero findings.

## Phase 5 — Supreme Grand Jury Tribunal
- Execute `--self-test --format json` and `--emit-witnesses` on the installed binary.
- Run live adversarial CLI invocations across all four formats, including malformed inputs,
  expired certificates, HNDL horizons, downgrade prefixes and CBOM failures.
- Require UNANIMOUS PASS across 16 witnesses and Tribunal exhibits before release.

## Phase 6 — Release and showcase registration
- `gh repo create yazilimbaysoz-svg/baysoz-pqcbound --public --source=. --remote=origin --push`
  with crisp description and topics.
- Write strictly valid JSON to
  `/home/runner/work/yazilimbaysoz-svg/yazilimbaysoz-svg/.factory-result.json`.

— **Baysöz Labs** <baysozlabs@proton.me>
