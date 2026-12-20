"""Core immutable data models and exit codes for rulesmd-lint."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum
from pathlib import Path


class Severity(str, Enum):
    """Diagnostic finding severity."""

    ERROR = "error"
    WARNING = "warning"
    INFO = "info"


class ExitCode(IntEnum):
    """CLI exit codes."""

    CLEAN = 0
    FINDINGS = 1
    OPERATIONAL_ERROR = 2


class OperationalError(Exception):
    """Raised on operational errors (missing root/file, no rule files, invalid flags)."""


@dataclass(frozen=True)
class RuleSpec:
    """Metadata describing a built-in diagnostic rule (RMD001-RMD007)."""

    rule_id: str
    title: str
    default_severity: Severity
    category: str
    summary: str
    remediation: str
    help_uri: str


@dataclass(frozen=True)
class LintOptions:
    """Validated user thresholds and execution options."""

    max_tokens: int = 2500
    max_lines: int = 300
    strict: bool = False
    disabled_rules: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True)
class LoadedRuleFile:
    """A discovered agent rule file loaded safely in read-only mode."""

    display_path: str
    resolved_path: Path
    content: str
    lines: tuple[str, ...]
    line_count: int
    char_count: int
    byte_count: int
    estimated_tokens: int
    has_bom: bool
    is_empty: bool
    encoding_issue: str = ""  # "", "utf-16" or "nul-bytes"


@dataclass(frozen=True)
class FileSummary:
    """Per-file metrics and pass/warn/fail status for output rendering."""

    path: str
    line_count: int
    estimated_tokens: int
    byte_count: int
    char_count: int
    has_bom: bool
    is_empty: bool
    error_count: int
    warning_count: int
    status: str


@dataclass(frozen=True)
class Finding:
    """Single deterministic diagnostic finding (all strings pre-redacted)."""

    rule_id: str
    severity: Severity
    path: str
    line: int
    message: str
    remediation: str
    evidence: str = ""


@dataclass(frozen=True)
class LintReport:
    """Complete deterministic lint report across all checked rule files."""

    tool_version: str
    root_label: str
    estimator: str
    options: LintOptions
    files: tuple[FileSummary, ...]
    findings: tuple[Finding, ...]
    exit_code: ExitCode

    @property
    def total_tokens(self) -> int:
        return sum(f.estimated_tokens for f in self.files)

    @property
    def total_lines(self) -> int:
        return sum(f.line_count for f in self.files)

    @property
    def total_bytes(self) -> int:
        return sum(f.byte_count for f in self.files)

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity is Severity.ERROR)

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity is Severity.WARNING)

    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.severity is Severity.INFO)

    @property
    def status_label(self) -> str:
        if self.exit_code is ExitCode.CLEAN:
            return "PASS"
        return "FAIL"
