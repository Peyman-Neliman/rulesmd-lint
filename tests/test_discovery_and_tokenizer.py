"""Tests for strictly scoped file discovery, BOM-safe loading, and token estimation."""

from __future__ import annotations

from pathlib import Path

import pytest

from rulesmd_lint import discovery
from rulesmd_lint.discovery import discover_rule_files, format_root_label
from rulesmd_lint.models import OperationalError
from rulesmd_lint.tokenizer import estimate_tokens


def test_discover_all_standard_agent_files(tmp_path: Path) -> None:
    (tmp_path / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
    (tmp_path / "CLAUDE.md").write_text("# Claude\n", encoding="utf-8")
    (tmp_path / "CODEX.md").write_text("# Codex\n", encoding="utf-8")
    (tmp_path / "GEMINI.md").write_text("# Gemini\n", encoding="utf-8")
    (tmp_path / ".cursorrules").write_text("Use pytest.\n", encoding="utf-8")
    (tmp_path / ".windsurfrules").write_text("Use uv.\n", encoding="utf-8")
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github" / "copilot-instructions.md").write_text("# Copilot\n", encoding="utf-8")
    cursor_rules = tmp_path / ".cursor" / "rules"
    cursor_rules.mkdir(parents=True)
    (cursor_rules / "style.mdc").write_text("# Style\n", encoding="utf-8")
    (cursor_rules / "ignored.txt").write_text("not mdc\n", encoding="utf-8")

    root_resolved, loaded = discover_rule_files(tmp_path)
    assert root_resolved == tmp_path.resolve()
    paths = [f.display_path for f in loaded]
    assert paths == [
        ".cursor/rules/style.mdc",
        ".cursorrules",
        ".github/copilot-instructions.md",
        ".windsurfrules",
        "AGENTS.md",
        "CLAUDE.md",
        "CODEX.md",
        "GEMINI.md",
    ]


def test_discovery_never_walks_above_target_root(tmp_path: Path) -> None:
    (tmp_path / "AGENTS.md").write_text("# Parent repo rules\n", encoding="utf-8")
    nested = tmp_path / "subrepo"
    nested.mkdir()
    (nested / "CLAUDE.md").write_text("# Nested rules\n", encoding="utf-8")

    _, loaded = discover_rule_files(nested)
    assert [f.display_path for f in loaded] == ["CLAUDE.md"]


def test_discovery_empty_root_raises_operational_error(tmp_path: Path) -> None:
    with pytest.raises(OperationalError, match="No coding-agent rule files found"):
        discover_rule_files(tmp_path)


def test_discovery_missing_or_file_root_raises(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist"
    with pytest.raises(OperationalError, match="not found"):
        discover_rule_files(missing)

    regular = tmp_path / "file.md"
    regular.write_text("# hi\n", encoding="utf-8")
    with pytest.raises(OperationalError, match="not a directory"):
        discover_rule_files(regular)


def test_discovery_explicit_files_and_deduplication(tmp_path: Path) -> None:
    agents = tmp_path / "AGENTS.md"
    agents.write_text("# Agents\n", encoding="utf-8")
    extra_dir = tmp_path / "docs"
    extra_dir.mkdir()

    _, loaded = discover_rule_files(
        tmp_path,
        explicit_files=[Path("AGENTS.md"), agents],
    )
    assert len(loaded) == 1
    assert loaded[0].display_path == "AGENTS.md"

    with pytest.raises(OperationalError, match="Rule file not found"):
        discover_rule_files(tmp_path, explicit_files=[Path("MISSING.md")])

    with pytest.raises(OperationalError, match="not a file"):
        discover_rule_files(tmp_path, explicit_files=[Path("docs")])


def test_discovery_explicit_file_outside_root(tmp_path: Path) -> None:
    root_a = tmp_path / "repo_a"
    root_b = tmp_path / "repo_b"
    root_a.mkdir()
    root_b.mkdir()
    outside = root_b / "AGENTS.md"
    outside.write_text("# Outside\n", encoding="utf-8")

    _, loaded = discover_rule_files(root_a, explicit_files=[outside])
    assert len(loaded) == 1
    assert loaded[0].resolved_path == outside.resolve()


def test_bom_crlf_empty_and_size_limit_handling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bom_file = tmp_path / "AGENTS.md"
    bom_file.write_bytes(b"\xef\xbb\xbf# Title\r\nLine two\r\n")
    empty_file = tmp_path / "CLAUDE.md"
    empty_file.write_text("   \n\t\n", encoding="utf-8")

    _, loaded = discover_rule_files(tmp_path)
    by_name = {f.display_path: f for f in loaded}
    assert by_name["AGENTS.md"].has_bom is True
    assert by_name["AGENTS.md"].line_count == 2
    assert by_name["AGENTS.md"].lines == ("# Title", "Line two")
    assert by_name["AGENTS.md"].is_empty is False
    assert by_name["CLAUDE.md"].is_empty is True

    monkeypatch.setattr(discovery, "MAX_FILE_BYTES", 5)
    with pytest.raises(OperationalError, match="exceeds 5 MiB"):
        discover_rule_files(tmp_path)


def test_format_root_label_redacts_home_paths() -> None:
    assert format_root_label(Path("examples/clean_repo")) == "examples/clean_repo"
    redacted = format_root_label(Path(r"C:\Users\alice\projects\demo"))
    assert "alice" not in redacted
    assert "[REDACTED]" in redacted


def test_tokenizer_deterministic_and_unicode_safe() -> None:
    assert estimate_tokens("") == 0
    assert estimate_tokens("hello world") >= 2
    long_ident = estimate_tokens("supercalifragilisticexpialidociousIdentifier")
    assert long_ident >= 5
    nums = estimate_tokens("1234567890")
    assert nums == 4
    spaces = estimate_tokens("        ")
    assert spaces == 2
    utf8 = estimate_tokens("日本語のルール 🚀")
    assert utf8 >= 5
    assert estimate_tokens("same input") == estimate_tokens("same input")
