"""Automated secret & local user-path redaction canary tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from rulesmd_lint.cli import main
from rulesmd_lint.redactor import REDACTED, is_sensitive_key, redact_path, redact_text

CANARY = "CANARY_SECRET_DO_NOT_LEAK_99"
WIN_USER = "canaryuser_win"
MAC_USER = "canaryuser_mac"
LIN_USER = "canaryuser_lin"


def test_redactor_scrubs_all_sensitive_key_families_and_paths() -> None:
    samples = [
        f"API_KEY={CANARY}",
        f"ACCESS_TOKEN={CANARY}",
        f"CLIENT_SECRET={CANARY}",
        f"DB_PASSWORD={CANARY}",
        f"AUTH_HEADER={CANARY}",
        f"CLOUD_CREDENTIAL={CANARY}",
        f"Authorization: Bearer {CANARY}",
        f"PRIVATE_SIGNING={CANARY}",
        f"DATABASE_DSN=postgres://svc:{CANARY}@db.internal/app",
        f"SLACK_WEBHOOK=https://hooks.example.com/{CANARY}",
        f"SESSION_COOKIE={CANARY}",
        f'{{"api_token": "{CANARY}"}}',
        f"--api-key {CANARY}",
        rf"C:\Users\{WIN_USER}\workspace\AGENTS.md",
        f"C:/Users/{WIN_USER}/workspace/AGENTS.md",
        f"/Users/{MAC_USER}/workspace/AGENTS.md",
        f"/home/{LIN_USER}/workspace/AGENTS.md",
    ]
    for sample in samples:
        cleaned = redact_text(sample)
        assert CANARY not in cleaned, f"Canary leaked in: {cleaned}"
        assert WIN_USER not in cleaned
        assert MAC_USER not in cleaned
        assert LIN_USER not in cleaned
        assert REDACTED in cleaned

    assert redact_path("") == ""
    assert redact_text("") == ""
    assert is_sensitive_key("max_tokens") is False
    assert is_sensitive_key("API_SECRET") is True


@pytest.mark.parametrize("fmt", ["table", "json", "sarif"])
def test_cli_canary_never_leaks_across_output_formats(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    fmt: str,
) -> None:
    (tmp_path / "AGENTS.md").write_text(
        "\n".join(
            [
                "# Canary Repo",
                f"Broken link: [secret](docs/token={CANARY}.md)",
                f"API_KEY={CANARY}",
                f"ACCESS_TOKEN={CANARY}",
                f"APP_SECRET={CANARY}",
                f"DB_PASS={CANARY}",
                f"AUTH_TOKEN={CANARY}",
                f"AWS_CREDENTIAL={CANARY}",
                f"Authorization: Bearer {CANARY}",
                f"PRIVATE_KEY_VAL={CANARY}",
                f"DATABASE_DSN=postgres://admin:{CANARY}@db.example.com/prod",
                f"WEBHOOK_URL=https://hooks.example.com/{CANARY}",
                f"SESSION_COOKIE={CANARY}",
                rf"Windows path: C:\Users\{WIN_USER}\secret\notes.md",
                f"macOS path: /Users/{MAC_USER}/secret/notes.md",
                f"Linux path: /home/{LIN_USER}/secret/notes.md",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    rc = main(["check", "--root", str(tmp_path), "--format", fmt])
    captured = capsys.readouterr()
    combined = captured.out + captured.err

    assert rc == 1
    assert CANARY not in combined
    assert WIN_USER not in combined
    assert MAC_USER not in combined
    assert LIN_USER not in combined
    assert REDACTED in combined


def test_cli_stderr_redacts_canary_and_user_paths(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc_root = main(["check", "--root", rf"C:\Users\{WIN_USER}\missing_repo"])
    err_root = capsys.readouterr().err
    assert rc_root == 2
    assert WIN_USER not in err_root
    assert REDACTED in err_root

    rc_rule = main(["check", "--disable", f"TOKEN={CANARY}"])
    err_rule = capsys.readouterr().err
    assert rc_rule == 2
    assert CANARY not in err_rule
    assert REDACTED in err_rule
