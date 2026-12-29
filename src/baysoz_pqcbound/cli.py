"""Command-line interface for baysoz-pqcbound, by Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import date
from pathlib import Path
from typing import Sequence

from .engine import analyze
from .models import ATTRIBUTION, PROJECT_NAME, AnalysisReport, Policy, Severity, __version__
from .parsers import ParseError, ParsedInput, parse_artifact
from .report import render_json, render_sarif, render_text
from .witnesses import verify_witnesses, witness_corpus, write_witness_corpus

ALLOWED_SUFFIXES = frozenset({".conf", ".cfg", ".pem", ".crt", ".cer", ".json", ".ini", ".txt"})
ALLOWED_NAMES = frozenset({"sshd_config", "ssh_config"})


def _version_text() -> str:
    return f"{PROJECT_NAME} {__version__} — {ATTRIBUTION}"


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser with explicit Baysöz Labs attribution."""
    parser = argparse.ArgumentParser(
        prog=PROJECT_NAME,
        description=(
            "Offline post-quantum crypto-agility, CBOM inventory and downgrade-resistance "
            "oracle for SSH, TLS 1.3 and X.509 with adversarial witnesses and SARIF 2.1.0 CI gates."
        ),
        epilog=f"Developed by {ATTRIBUTION}. All analysis is strictly offline.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=_version_text(),
        help="show version and Baysöz Labs attribution and exit",
    )
    parser.add_argument("paths", nargs="*", metavar="PATH", help="artifact file or directory")
    parser.add_argument(
        "--format", choices=("text", "json", "sarif"), default="text",
        help="output format (default: text)",
    )
    parser.add_argument("--output", metavar="FILE", help="write the rendered report to FILE")
    parser.add_argument(
        "--as-of", type=date.fromisoformat, default=date.today(), metavar="YYYY-MM-DD",
        help="evaluation date for NIST IR 8547 transition milestones (default: today)",
    )
    parser.add_argument(
        "--lifetime-years", type=int, default=10, metavar="YEARS",
        help="confidentiality lifetime for harvest-now-decrypt-later analysis (default: 10)",
    )
    parser.add_argument(
        "--profile", choices=("general", "federal_hva", "cnsa2"), default="general",
        help="migration deadline profile (default: general)",
    )
    parser.add_argument(
        "--fail-on", choices=("critical", "high", "medium", "low", "info", "any", "never"),
        default="high", help="exit 1 when a finding at or above this severity exists (default: high)",
    )
    parser.add_argument(
        "--self-test", action="store_true",
        help="run the deterministic adversarial witness corpus against the live engine",
    )
    parser.add_argument(
        "--emit-witnesses", metavar="DIR",
        help="write baseline/adversarial witness artifacts and manifest.json to DIR",
    )
    return parser


def collect_paths(raw_paths: Sequence[str]) -> list[Path]:
    """Expand file and directory arguments into a deterministic sorted file list."""
    collected: set[Path] = set()
    for item in raw_paths:
        path = Path(item)
        if path.is_file():
            collected.add(path.resolve())
        elif path.is_dir():
            for candidate in path.rglob("*"):
                if not candidate.is_file() or any(part.startswith(".") for part in candidate.parts):
                    continue
                if candidate.name in ALLOWED_NAMES or candidate.suffix.lower() in ALLOWED_SUFFIXES:
                    collected.add(candidate.resolve())
        else:
            raise ParseError(f"artifact not found: {item}")
    return sorted(collected)


def parse_paths(paths: Sequence[str]) -> tuple[ParsedInput, ...]:
    """Read and parse every selected artifact."""
    parsed: list[ParsedInput] = []
    for path in collect_paths(paths):
        text = path.read_text(encoding="utf-8")
        parsed.append(parse_artifact(text, str(path)))
    return tuple(parsed)


def _render_self_test(fmt: str, policy: Policy) -> tuple[str, bool]:
    verdicts = verify_witnesses(policy)
    passed = all(verdict.passed for verdict in verdicts)
    if fmt == "json":
        payload = {
            "tool": PROJECT_NAME,
            "version": __version__,
            "attribution": ATTRIBUTION,
            "passed": passed,
            "total": len(verdicts),
            "verified": sum(1 for verdict in verdicts if verdict.passed),
            "verdicts": [verdict.to_dict() for verdict in verdicts],
        }
        return json.dumps(payload, indent=2, ensure_ascii=False) + "\n", passed
    if fmt == "sarif":
        inputs = tuple(
            parse_artifact(witness.adversarial, f"{witness.witness_id}.{witness.fmt}", witness.fmt)
            for witness in witness_corpus()
        )
        return render_sarif(analyze(inputs, policy)), passed
    status = (
        f"Adversarial witness self-test: {sum(1 for v in verdicts if v.passed)}/{len(verdicts)} UNANIMOUS PASS"
        if passed
        else "Adversarial witness self-test: FAILED"
    )
    lines = [_version_text(), status, ""]
    for verdict in verdicts:
        status = "PASS" if verdict.passed else "FAIL"
        lines.append(
            f"[{status}] {verdict.witness_id} {verdict.title} "
            f"(sha256:{verdict.digest[:16]})"
        )
        lines.append(
            f"       baseline={','.join(verdict.baseline_rules) or 'clean'} -> "
            f"adversarial={','.join(verdict.adversarial_rules) or 'clean'}"
        )
    lines.extend(["", f"Attribution: {ATTRIBUTION}"])
    return "\n".join(lines) + "\n", passed


def _threshold_reached(report: AnalysisReport, fail_on: str) -> bool:
    if fail_on == "never":
        return False
    if fail_on == "any":
        return len(report.findings) > 0
    threshold = Severity(fail_on)
    return any(finding.severity.rank >= threshold.rank for finding in report.findings)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a POSIX exit status."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        policy = Policy(
            as_of=args.as_of,
            lifetime_years=args.lifetime_years,
            profile=args.profile,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    rendered: str | None = None
    failed_witness = False
    if args.emit_witnesses:
        written = write_witness_corpus(args.emit_witnesses)
        print(
            f"Emitted {len(written)} witness artifact(s) to {args.emit_witnesses} — {ATTRIBUTION}",
            file=sys.stderr,
        )
    if args.self_test:
        rendered, witness_ok = _render_self_test(args.format, policy)
        failed_witness = not witness_ok
    if args.paths or not args.self_test:
        try:
            inputs = parse_paths(args.paths)
        except (ParseError, OSError, UnicodeDecodeError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        report = analyze(inputs, policy)
        if args.format == "json":
            rendered = render_json(report)
        elif args.format == "sarif":
            rendered = render_sarif(report)
        else:
            rendered = render_text(report)
        threshold_hit = _threshold_reached(report, args.fail_on)
    else:
        threshold_hit = False

    if rendered is None:
        parser.print_help()
        return 0
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    if failed_witness or threshold_hit:
        return 1
    return 0
