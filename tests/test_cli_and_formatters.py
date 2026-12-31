"""Tests for CLI subcommands, exit codes, and table/JSON/SARIF formatters."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from rulesmd_lint import __version__
from rulesmd_lint.cli import main

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_cli_version_and_rules(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["version"]) == 0
    assert capsys.readouterr().out.strip() == f"rulesmd-lint {__version__}"

    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert f"rulesmd-lint {__version__}" in capsys.readouterr().out

    assert main(["rules"]) == 0
    rules_table = capsys.readouterr().out
    for rid in (
        "RMD001",
        "RMD002",
        "RMD003",
        "RMD004",
        "RMD005",
        "RMD006",
        "RMD007",
        "RMD008",
        "RMD009",
        "RMD010",
        "RMD011",
    ):
        assert rid in rules_table

    assert main(["rules", "--format", "json"]) == 0
    rules_data = json.loads(capsys.readouterr().out)
    assert rules_data["schema_version"] == "1.0"
    assert len(rules_data["rules"]) == 11


def test_cli_clean_example_all_formats(capsys: pytest.CaptureFixture[str]) -> None:
    clean_root = str(REPO_ROOT / "examples" / "clean_repo")

    assert main(["check", "--root", clean_root]) == 0
    table_out = capsys.readouterr().out
    assert "PASS:" in table_out
    assert "AGENTS.md" in table_out

    assert main(["check", "--root", clean_root, "--format", "json"]) == 0
    json_data = json.loads(capsys.readouterr().out)
    assert json_data["schema_version"] == "1.0"
    assert json_data["status"] == "PASS"
    assert json_data["exit_code"] == 0
    assert json_data["summary"]["errors"] == 0
    assert json_data["summary"]["warnings"] == 0

    assert main(["check", "--root", clean_root, "--format", "sarif"]) == 0
    sarif_data = json.loads(capsys.readouterr().out)
    assert sarif_data["version"] == "2.1.0"
    assert sarif_data["runs"][0]["results"] == []


def test_cli_broken_example_all_formats_and_redaction(capsys: pytest.CaptureFixture[str]) -> None:
    broken_root = str(REPO_ROOT / "examples" / "broken_repo")

    assert main(["check", "--root", broken_root]) == 1
    table_out = capsys.readouterr().out
    assert "FAIL:" in table_out
    assert "[REDACTED]" in table_out
    assert "FAKE_EXAMPLE_TOKEN_0000000000" not in table_out
    assert "devuser" not in table_out

    assert main(["check", "--root", broken_root, "--format", "json"]) == 1
    raw_json = capsys.readouterr().out
    assert "FAKE_EXAMPLE_TOKEN_0000000000" not in raw_json
    assert "devuser" not in raw_json
    data = json.loads(raw_json)
    assert data["status"] == "FAIL"
    rule_ids = {f["rule_id"] for f in data["findings"]}
    assert {"RMD001", "RMD003", "RMD004", "RMD005", "RMD006", "RMD007"}.issubset(rule_ids)

    assert main(["check", "--root", broken_root, "--format", "sarif"]) == 1
    raw_sarif = capsys.readouterr().out
    assert "FAKE_EXAMPLE_TOKEN_0000000000" not in raw_sarif
    assert "devuser" not in raw_sarif
    sarif = json.loads(raw_sarif)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 11
    assert len(sarif["runs"][0]["results"]) >= 6


def test_cli_strict_and_disable_flags(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "AGENTS.md").write_bytes(b"\xef\xbb\xbf# Rules\n- Always use uv.\n")

    assert main(["check", "--root", str(tmp_path)]) == 0
    assert "PASS:" in capsys.readouterr().out

    assert main(["check", "--root", str(tmp_path), "--strict"]) == 1
    assert "FAIL (strict):" in capsys.readouterr().out

    assert main(["check", "--root", str(tmp_path), "--strict", "--disable", "RMD006"]) == 0
    assert "PASS:" in capsys.readouterr().out

    assert (
        main(
            [
                "check",
                "--root",
                str(tmp_path),
                "--file",
                "AGENTS.md",
                "--disable",
                "RMD005,RMD006",
            ]
        )
        == 0
    )
    capsys.readouterr()


@pytest.mark.parametrize(("example", "exit_code"), [("clean_repo", 0), ("broken_repo", 1)])
def test_summary_only_matches_footer(
    example: str, exit_code: int, capsys: pytest.CaptureFixture[str]
) -> None:
    args = ["check", "--root", str(REPO_ROOT / "examples" / example)]
    assert main(args) == exit_code
    footer = capsys.readouterr().out.splitlines()[-1]
    assert main([*args, "--summary-only"]) == exit_code
    output = capsys.readouterr()
    assert output.out == footer + "\n"
    assert not output.err
    assert "FAKE_EXAMPLE_TOKEN_0000000000" not in output.out
    assert "devuser" not in output.out


def test_summary_only_strict_warning(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "AGENTS.md").write_bytes(b"\xef\xbb\xbf# Rules\n- Always use uv.\n")
    args = ["check", "--root", str(tmp_path), "--summary-only", "--format", "table"]
    assert main(args) == 0
    assert capsys.readouterr().out.startswith("PASS: 1 file checked")
    assert main([*args, "--strict"]) == 1
    summary = capsys.readouterr().out
    assert summary.startswith("FAIL (strict): 1 file checked")
    assert summary.endswith("0 error(s), 1 warning(s).\n")


def test_summary_only_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    args = ["check", "--root", str(tmp_path), "--summary-only"]
    assert main(args) == 2
    output = capsys.readouterr()
    assert not output.out
    assert "ERROR:" in output.err
    for fmt in ("json", "sarif"):
        assert main([*args, "--format", fmt]) == 2
        assert "--summary-only" in capsys.readouterr().err


def test_cli_operational_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 2
    capsys.readouterr()

    assert main(["check", "--root", str(tmp_path)]) == 2
    assert "ERROR:" in capsys.readouterr().err

    assert main(["check", "--root", str(tmp_path / "missing")]) == 2
    assert "ERROR:" in capsys.readouterr().err

    assert main(["check", "--root", str(tmp_path), "--max-tokens", "0"]) == 2
    assert "--max-tokens" in capsys.readouterr().err

    assert main(["check", "--root", str(tmp_path), "--max-lines", "0"]) == 2
    assert "--max-lines" in capsys.readouterr().err

    assert main(["check", "--root", str(tmp_path), "--disable", "RMD999"]) == 2
    assert "Unknown rule ID" in capsys.readouterr().err


def test_module_entrypoint_execution() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "rulesmd_lint", "version"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert proc.returncode == 0
    assert proc.stdout.strip() == f"rulesmd-lint {__version__}"
