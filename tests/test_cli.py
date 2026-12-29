"""CLI integration tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from baysoz_pqcbound.cli import build_parser, collect_paths, main
from baysoz_pqcbound.models import ATTRIBUTION
from baysoz_pqcbound.witnesses import SSH_SAFE


def check(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def test_help_and_version_attribute_baysöz_labs(capsys: pytest.CaptureFixture[str]) -> None:
    parser = build_parser()
    check(ATTRIBUTION in parser.format_help(), "--help missing attribution")
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    check(exc.value.code == 0, "--version exit code wrong")
    check(ATTRIBUTION in capsys.readouterr().out, "--version missing attribution")


def test_self_test_json_and_text(capsys: pytest.CaptureFixture[str]) -> None:
    check(main(["--self-test", "--format", "json"]) == 0, "JSON self-test failed")
    payload = json.loads(capsys.readouterr().out)
    check(payload["passed"] is True, "payload passed flag false")
    check(payload["verified"] == 16 and payload["total"] == 16, "witness count wrong")
    check(payload["attribution"] == ATTRIBUTION, "payload attribution wrong")
    check(main(["--self-test"]) == 0, "text self-test failed")
    check("16/16 UNANIMOUS PASS" in capsys.readouterr().out, "text summary wrong")


def test_cli_adversarial_ssh_and_threshold(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "sshd_config"
    bad.write_text(
        SSH_SAFE.replace(
            "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512",
            "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256",
        ),
        encoding="utf-8",
    )
    out = tmp_path / "report.sarif"
    code = main([str(bad), "--format", "sarif", "--output", str(out), "--fail-on", "high"])
    check(code == 1, "downgrade should fail high threshold")
    sarif = json.loads(out.read_text(encoding="utf-8"))
    rule_ids = {result["ruleId"] for result in sarif["runs"][0]["results"]}
    check("PQC002" in rule_ids, "active downgrade rule missing")
    check(main([str(bad), "--fail-on", "never"]) == 0, "fail-on never ignored")
    capsys.readouterr()
    check(main([str(bad), "--format", "json", "--fail-on", "never"]) == 0, "JSON run failed")
    check(ATTRIBUTION in json.loads(capsys.readouterr().out)["attribution"], "bad attribution")


def test_emit_witnesses_and_missing_path(tmp_path: Path) -> None:
    target = tmp_path / "corpus"
    check(main(["--emit-witnesses", str(target), "--self-test", "--format", "json"]) == 0,
          "emit-witnesses failed")
    files = sorted(p.name for p in target.iterdir())
    check("manifest.json" in files and len(files) >= 33, "witness corpus incomplete")
    check(main([str(tmp_path / "nonexistent.conf")]) == 2, "missing path should exit 2")
    from baysoz_pqcbound.parsers import ParseError

    with pytest.raises(ParseError):
        collect_paths([str(tmp_path / "missing-file")])
