"""Built-in diagnostic rule registry (RMD001-RMD007)."""

from __future__ import annotations

from rulesmd_lint.models import RuleSpec, Severity

_DOCS_BASE = "https://github.com/Peyman-Neliman/rulesmd-lint#diagnostic-rules"

RULES: tuple[RuleSpec, ...] = (
    RuleSpec(
        rule_id="RMD001",
        title="Broken local file reference",
        default_severity=Severity.ERROR,
        category="links",
        summary=(
            "A Markdown link or inline local path reference points to a file or directory "
            "that does not exist within the repository root."
        ),
        remediation=(
            "Fix or remove the broken relative path so coding agents never read nonexistent files."
        ),
        help_uri=f"{_DOCS_BASE}#rmd001",
    ),
    RuleSpec(
        rule_id="RMD002",
        title="Rule file exceeds line or token budget",
        default_severity=Severity.WARNING,
        category="budget",
        summary=(
            "Instruction file exceeds the recommended --max-tokens or --max-lines budget "
            "(promoted to ERROR under --strict)."
        ),
        remediation=(
            "Trim verbose prose and link out to focused docs so rule files stay within budget."
        ),
        help_uri=f"{_DOCS_BASE}#rmd002",
    ),
    RuleSpec(
        rule_id="RMD003",
        title="Hardcoded secret or local user home path leaked",
        default_severity=Severity.ERROR,
        category="security",
        summary=(
            "Plaintext credentials, API tokens, private key headers, or absolute local machine "
            "user paths (C:\\Users\\<name>\\, /Users/<name>/, /home/<name>/) appear in rule files."
        ),
        remediation=(
            "Replace hardcoded secrets with environment variable placeholders and use "
            "repository-relative paths instead of user home paths."
        ),
        help_uri=f"{_DOCS_BASE}#rmd003",
    ),
    RuleSpec(
        rule_id="RMD004",
        title="Structural directive conflict across or within rule files",
        default_severity=Severity.WARNING,
        category="conflict",
        summary=(
            "Conflicting mandatory directives (package manager, indentation, test runner, "
            "quote, or semicolon rules) were found within or across agent rule files."
        ),
        remediation=(
            "Align directives across AGENTS.md, CLAUDE.md, .cursorrules, and related files "
            "so agents receive one unambiguous instruction."
        ),
        help_uri=f"{_DOCS_BASE}#rmd004",
    ),
    RuleSpec(
        rule_id="RMD005",
        title="Duplicate Markdown headings or near-duplicate instruction blocks",
        default_severity=Severity.WARNING,
        category="drift",
        summary=(
            "Identical Markdown headings or near-duplicate instruction paragraphs appear "
            "multiple times within or across agent rule files, creating config drift risk."
        ),
        remediation=(
            "Consolidate shared instructions into a single source of truth and link to it "
            "from secondary agent files."
        ),
        help_uri=f"{_DOCS_BASE}#rmd005",
    ),
    RuleSpec(
        rule_id="RMD006",
        title="Empty rule file, UTF-8 BOM prefix, or unclosed code fence",
        default_severity=Severity.WARNING,
        category="hygiene",
        summary=(
            "Rule file is empty, begins with a UTF-8 BOM (EF BB BF), or leaves a fenced "
            "code block unclosed, which can corrupt prompt framing."
        ),
        remediation=(
            "Populate or remove empty files, save as UTF-8 without BOM, and close all "
            "fenced code blocks cleanly."
        ),
        help_uri=f"{_DOCS_BASE}#rmd006",
    ),
    RuleSpec(
        rule_id="RMD007",
        title="Unsafe prompt or command directive pattern",
        default_severity=Severity.ERROR,
        category="safety",
        summary=(
            "Rule file advises dangerous commands such as piping remote scripts to a shell "
            "(curl | bash), bypassing git hooks (--no-verify), destructive root deletion "
            "(rm -rf /), or disabling TLS verification."
        ),
        remediation=(
            "Remove unsafe command directives or replace them with verified, least-privilege "
            "commands that preserve TLS and git-hook checks."
        ),
        help_uri=f"{_DOCS_BASE}#rmd007",
    ),
)

RULES_BY_ID: dict[str, RuleSpec] = {r.rule_id: r for r in RULES}
