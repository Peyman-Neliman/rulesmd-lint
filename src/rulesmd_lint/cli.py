"""Command-line interface for rulesmd-lint."""

from __future__ import annotations

import argparse
import contextlib
import sys
from collections.abc import Sequence
from pathlib import Path

from rulesmd_lint import __version__
from rulesmd_lint.analyzer import lint_repository
from rulesmd_lint.formatters import (
    render_json,
    render_rules_json,
    render_rules_table,
    render_sarif,
    render_table,
)
from rulesmd_lint.models import ExitCode, LintOptions, OperationalError
from rulesmd_lint.redactor import redact_text
from rulesmd_lint.rules import RULES, RULES_BY_ID


def configure_utf8_streams() -> None:
    """Ensure stdout/stderr emit UTF-8 cleanly on Windows cp1252 consoles."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            with contextlib.suppress(OSError):
                reconfigure(encoding="utf-8", errors="replace")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rulesmd-lint",
        description=(
            "Read-only linter for repository coding-agent rule files "
            "(AGENTS.md, CLAUDE.md, .cursorrules, copilot-instructions.md) "
            "checking token budgets, broken local links, and directive conflicts."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"rulesmd-lint {__version__}",
    )

    subparsers = parser.add_subparsers(dest="subcommand")

    # check subcommand
    check_p = subparsers.add_parser(
        "check",
        help="Lint coding-agent rule files in a repository (strictly read-only).",
    )
    check_p.add_argument(
        "--root",
        type=Path,
        default=Path("."),
        metavar="DIR",
        help="Repository root directory to scan (default: current directory).",
    )
    check_p.add_argument(
        "--file",
        dest="files",
        action="append",
        nargs="+",
        default=[],
        metavar="FILE",
        help="Explicit rule file path(s) to check instead of auto-discovery (may be repeated).",
    )
    check_p.add_argument(
        "--max-tokens",
        type=int,
        default=2500,
        metavar="N",
        help="Maximum recommended estimated tokens per rule file (default: 2500).",
    )
    check_p.add_argument(
        "--max-lines",
        type=int,
        default=300,
        metavar="N",
        help="Maximum recommended line count per rule file (default: 300).",
    )
    check_p.add_argument(
        "--format",
        choices=("table", "json", "sarif"),
        default="table",
        help="Output format (default: table).",
    )
    check_p.add_argument(
        "--strict",
        action="store_true",
        help="Promote RMD002 budget warnings to errors and exit 1 on any warning.",
    )
    check_p.add_argument(
        "--disable",
        action="append",
        nargs="+",
        default=[],
        metavar="RULE",
        help="Disable one or more rule IDs such as RMD002 RMD005 (may be repeated).",
    )

    # rules subcommand
    rules_p = subparsers.add_parser(
        "rules",
        help="List all built-in diagnostic rules (RMD001-RMD007).",
    )
    rules_p.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="Output format (default: table).",
    )

    # version subcommand
    subparsers.add_parser("version", help="Print the installed rulesmd-lint version.")

    return parser


def _parse_options(args: argparse.Namespace) -> LintOptions:
    if args.max_tokens < 1:
        raise OperationalError(f"--max-tokens must be a positive integer (got {args.max_tokens}).")
    if args.max_lines < 1:
        raise OperationalError(f"--max-lines must be a positive integer (got {args.max_lines}).")

    disabled: set[str] = set()
    for group in args.disable:
        for raw_item in group:
            for part in raw_item.split(","):
                rid = part.strip().upper()
                if not rid:
                    continue
                if rid not in RULES_BY_ID:
                    raise OperationalError(
                        f"Unknown rule ID '{redact_text(rid)}'. "
                        "Run 'rulesmd-lint rules' for valid IDs."
                    )
                disabled.add(rid)

    return LintOptions(
        max_tokens=args.max_tokens,
        max_lines=args.max_lines,
        strict=bool(args.strict),
        disabled_rules=frozenset(disabled),
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Main CLI entrypoint returning ExitCode integer."""
    configure_utf8_streams()
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.subcommand is None:
        parser.print_help()
        return int(ExitCode.OPERATIONAL_ERROR)

    if args.subcommand == "version":
        print(f"rulesmd-lint {__version__}")
        return int(ExitCode.CLEAN)

    if args.subcommand == "rules":
        if args.format == "json":
            print(render_rules_json(RULES))
        else:
            print(render_rules_table(RULES))
        return int(ExitCode.CLEAN)

    if args.subcommand == "check":
        try:
            options = _parse_options(args)
            flat_files = [Path(item) for group in args.files for item in group]
            report = lint_repository(
                args.root,
                explicit_files=flat_files if flat_files else None,
                options=options,
            )
        except OperationalError as exc:
            print(f"ERROR: {redact_text(str(exc))}", file=sys.stderr)
            return int(ExitCode.OPERATIONAL_ERROR)

        if args.format == "json":
            print(render_json(report))
        elif args.format == "sarif":
            print(render_sarif(report))
        else:
            print(render_table(report))
        return int(report.exit_code)

    print(f"ERROR: Unknown subcommand '{redact_text(str(args.subcommand))}'.", file=sys.stderr)
    return int(ExitCode.OPERATIONAL_ERROR)
