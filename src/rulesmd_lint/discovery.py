"""Strictly scoped read-only discovery and BOM-safe loading for coding-agent rule files."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from rulesmd_lint.models import LoadedRuleFile, OperationalError
from rulesmd_lint.redactor import redact_path
from rulesmd_lint.tokenizer import estimate_tokens

MAX_FILE_BYTES = 5 * 1024 * 1024  # 5 MiB safety cap per rule file

STANDARD_RULE_PATHS: tuple[str, ...] = (
    "AGENTS.md",
    "CLAUDE.md",
    "CODEX.md",
    "GEMINI.md",
    ".cursorrules",
    ".windsurfrules",
    ".github/copilot-instructions.md",
)


def _load_rule_file(display_path: str, resolved_path: Path) -> LoadedRuleFile:
    """Load a single rule file safely (read-only, bounded size, UTF-8 BOM safe)."""
    try:
        size = resolved_path.stat().st_size
    except OSError as exc:
        raise OperationalError(
            f"Cannot read rule file '{redact_path(display_path)}': {redact_path(str(exc))}"
        ) from exc

    if size > MAX_FILE_BYTES:
        raise OperationalError(
            f"Rule file '{redact_path(display_path)}' exceeds 5 MiB size limit ({size:,} bytes)."
        )

    try:
        raw = resolved_path.read_bytes()
    except OSError as exc:
        raise OperationalError(
            f"Cannot read rule file '{redact_path(display_path)}': {redact_path(str(exc))}"
        ) from exc

    has_bom = raw.startswith(b"\xef\xbb\xbf")
    encoding_issue = ""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = raw.decode("utf-16", errors="replace")
        encoding_issue = "utf-16"
    else:
        text = raw.decode("utf-8-sig", errors="replace")
        if "\x00" in text:
            encoding_issue = "nul-bytes"
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = tuple(normalized.splitlines())
    is_empty = normalized.strip() == ""

    return LoadedRuleFile(
        display_path=redact_path(display_path),
        resolved_path=resolved_path,
        content=normalized,
        lines=lines,
        line_count=len(lines),
        char_count=len(normalized),
        byte_count=len(raw),
        estimated_tokens=estimate_tokens(normalized),
        has_bom=has_bom,
        is_empty=is_empty,
        encoding_issue=encoding_issue,
    )


def format_root_label(root: Path) -> str:
    """Create a privacy-safe display label for the checked repository root."""
    raw = str(root).replace("\\", "/")
    return redact_path(raw) if raw else "."


def discover_rule_files(
    root: Path,
    explicit_files: Sequence[Path] | None = None,
) -> tuple[Path, list[LoadedRuleFile]]:
    """Discover and load coding-agent rule files strictly scoped to `root`.

    Never walks outside `root` or into user home directories; symlinks resolving
    outside `root` are ignored during auto-discovery.
    """
    if not root.exists():
        raise OperationalError(f"Repository root directory not found: {redact_path(str(root))}")
    if not root.is_dir():
        raise OperationalError(f"Repository root is not a directory: {redact_path(str(root))}")

    root_resolved = root.resolve()
    targets: list[tuple[str, Path]] = []
    seen_resolved: set[Path] = set()

    if explicit_files:
        for raw_fp in explicit_files:
            if raw_fp.is_absolute():
                candidate = raw_fp
            elif (root / raw_fp).exists():
                candidate = root / raw_fp
            else:
                candidate = raw_fp

            if not candidate.exists():
                raise OperationalError(f"Rule file not found: {redact_path(str(raw_fp))}")
            if not candidate.is_file():
                raise OperationalError(f"Target path is not a file: {redact_path(str(raw_fp))}")

            resolved = candidate.resolve()
            if resolved in seen_resolved:
                continue
            seen_resolved.add(resolved)

            if resolved.is_relative_to(root_resolved):
                display = resolved.relative_to(root_resolved).as_posix()
            else:
                display = redact_path(str(raw_fp).replace("\\", "/"))
            targets.append((display, resolved))
    else:
        for rel in STANDARD_RULE_PATHS:
            candidate = root_resolved / rel
            if not candidate.is_file():
                continue
            resolved = candidate.resolve()
            if not resolved.is_relative_to(root_resolved):
                continue
            if resolved in seen_resolved:
                continue
            seen_resolved.add(resolved)
            targets.append((resolved.relative_to(root_resolved).as_posix(), resolved))

        cursor_rules_dir = root_resolved / ".cursor" / "rules"
        if cursor_rules_dir.is_dir():
            cursor_resolved = cursor_rules_dir.resolve()
            if cursor_resolved.is_relative_to(root_resolved):
                for mdc in sorted(cursor_resolved.rglob("*.mdc")):
                    if not mdc.is_file():
                        continue
                    resolved = mdc.resolve()
                    if not resolved.is_relative_to(root_resolved):
                        continue
                    if resolved in seen_resolved:
                        continue
                    seen_resolved.add(resolved)
                    targets.append((resolved.relative_to(root_resolved).as_posix(), resolved))

        targets.sort(key=lambda item: item[0].lower())

        if not targets:
            raise OperationalError(
                f"No coding-agent rule files found under '{format_root_label(root)}'. "
                "Expected AGENTS.md, CLAUDE.md, CODEX.md, GEMINI.md, .cursorrules, "
                ".cursor/rules/*.mdc, .github/copilot-instructions.md, or .windsurfrules."
            )

    loaded = [_load_rule_file(display, resolved) for display, resolved in targets]
    return root_resolved, loaded
