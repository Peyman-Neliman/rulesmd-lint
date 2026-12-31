"""Output formatters for rulesmd-lint: ASCII table, JSON, and SARIF 2.1.0."""

from __future__ import annotations

import json
from typing import Any

from rulesmd_lint.models import LintReport, RuleSpec, Severity
from rulesmd_lint.rules import RULES

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_INFO_URI = "https://github.com/Peyman-Neliman/rulesmd-lint"


def _sarif_level(severity: Severity) -> str:
    if severity is Severity.ERROR:
        return "error"
    if severity is Severity.WARNING:
        return "warning"
    return "note"


def render_table(report: LintReport) -> str:
    """Render a deterministic ASCII terminal table."""
    lines: list[str] = [
        f"rulesmd-lint v{report.tool_version} | root={report.root_label} | "
        f"files={len(report.files)} | lines={report.total_lines:,} | "
        f"tokens={report.total_tokens:,} "
        f"(budget: {report.options.max_tokens:,} tok / {report.options.max_lines:,} lines)"
    ]

    path_w = max(len("PATH"), len("TOTAL"), *(len(f.path) for f in report.files))
    kind_w = max(len("KIND"), *(len(f.kind) for f in report.files))
    lin_w = max(len("LINES"), len(f"{report.total_lines:,}"))
    tok_w = max(len("TOKENS"), len(f"{report.total_tokens:,}"))
    byt_w = max(len("BYTES"), len(f"{report.total_bytes:,}"))
    err_w = max(len("ERRORS"), len(str(report.error_count)))
    wrn_w = max(len("WARNINGS"), len(str(report.warning_count)))

    header = (
        f"{'PATH':<{path_w}}  {'KIND':<{kind_w}}  {'LINES':>{lin_w}}  {'TOKENS':>{tok_w}}  "
        f"{'BYTES':>{byt_w}}  {'ERRORS':>{err_w}}  {'WARNINGS':>{wrn_w}}  STATUS"
    )
    sep = "-" * max(len(header), 78)
    lines.append(sep)
    lines.append(header)
    lines.append(sep)

    for f in report.files:
        lines.append(
            f"{f.path:<{path_w}}  {f.kind:<{kind_w}}  {f.line_count:>{lin_w},}  "
            f"{f.estimated_tokens:>{tok_w},}  {f.byte_count:>{byt_w},}  "
            f"{f.error_count:>{err_w}}  {f.warning_count:>{wrn_w}}  {f.status}"
        )

    lines.append(sep)
    lines.append(
        f"{'TOTAL':<{path_w}}  {'':<{kind_w}}  {report.total_lines:>{lin_w},}  "
        f"{report.total_tokens:>{tok_w},}  {report.total_bytes:>{byt_w},}  "
        f"{report.error_count:>{err_w}}  {report.warning_count:>{wrn_w}}  {report.status_label}"
    )

    if report.findings:
        lines.append("")
        sev_w = max(len("SEVERITY"), *(len(f.severity.value.upper()) for f in report.findings))
        rule_w = max(len("RULE"), *(len(f.rule_id) for f in report.findings))
        locs = [f"{f.path}:{f.line}" for f in report.findings]
        loc_w = max(len("LOCATION"), *(len(loc) for loc in locs))

        f_header = f"{'SEVERITY':<{sev_w}}  {'RULE':<{rule_w}}  {'LOCATION':<{loc_w}}  MESSAGE"
        max_len = max(
            len(f_header),
            *(sev_w + 2 + rule_w + 2 + loc_w + 2 + len(f.message) for f in report.findings),
        )
        f_sep = "-" * min(112, max(max_len, 78))
        lines.append(f_header)
        lines.append(f_sep)
        for finding, loc in zip(report.findings, locs, strict=True):
            lines.append(
                f"{finding.severity.value.upper():<{sev_w}}  {finding.rule_id:<{rule_w}}  "
                f"{loc:<{loc_w}}  {finding.message}"
            )
        lines.append(f_sep)

    lines.append(render_summary(report))
    return "\n".join(lines)


def render_summary(report: LintReport) -> str:
    """Render the table footer without paths or individual findings."""
    file_word = "file" if len(report.files) == 1 else "files"
    mode = " (strict)" if report.options.strict and report.exit_code != 0 else ""
    separator = ";" if report.status_label == "PASS" else " |"
    return (
        f"{report.status_label}{mode}: {len(report.files)} {file_word} checked "
        f"({report.total_tokens:,} est. tokens, {report.total_lines:,} lines){separator} "
        f"{report.error_count} error(s), {report.warning_count} warning(s)."
    )


def render_json(report: LintReport) -> str:
    """Render deterministic schema-versioned JSON output."""
    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "tool": "rulesmd-lint",
        "tool_version": report.tool_version,
        "estimator": report.estimator,
        "root": report.root_label,
        "status": report.status_label,
        "exit_code": int(report.exit_code),
        "strict": report.options.strict,
        "options": {
            "max_tokens": report.options.max_tokens,
            "max_lines": report.options.max_lines,
            "disabled_rules": sorted(report.options.disabled_rules),
            "discover_global": report.options.discover_global,
            "skill_discovery": report.options.skill_discovery,
        },
        "discovery": {
            "skill_files": report.discovery.skill_files,
            "plugin_roots": report.discovery.plugin_roots,
            "skipped_links": report.discovery.skipped_links,
            "skipped_network_links": report.discovery.skipped_network_links,
            "truncated": report.discovery.truncated,
        },
        "summary": {
            "files_checked": len(report.files),
            "total_lines": report.total_lines,
            "total_tokens": report.total_tokens,
            "total_bytes": report.total_bytes,
            "errors": report.error_count,
            "warnings": report.warning_count,
            "infos": report.info_count,
        },
        "files": [
            {
                "path": f.path,
                "kind": f.kind,
                "lines": f.line_count,
                "estimated_tokens": f.estimated_tokens,
                "bytes": f.byte_count,
                "chars": f.char_count,
                "has_bom": f.has_bom,
                "is_empty": f.is_empty,
                "is_global": f.is_global,
                "errors": f.error_count,
                "warnings": f.warning_count,
                "status": f.status,
            }
            for f in report.files
        ],
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity.value,
                "path": f.path,
                "line": f.line,
                "message": f.message,
                "remediation": f.remediation,
                "evidence": f.evidence,
            }
            for f in report.findings
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_sarif(report: LintReport) -> str:
    """Render SARIF 2.1.0 output compatible with GitHub Code Scanning."""
    sarif_rules = [
        {
            "id": r.rule_id,
            "name": "".join(word.capitalize() for word in r.title.replace("-", " ").split()),
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.summary},
            "help": {"text": r.remediation},
            "helpUri": r.help_uri,
            "defaultConfiguration": {"level": _sarif_level(r.default_severity)},
            "properties": {"tags": ["coding-agent", "rulesmd", r.category]},
        }
        for r in RULES
    ]

    results: list[dict[str, Any]] = []
    for f in report.findings:
        props: dict[str, Any] = {"remediation": f.remediation}
        if f.evidence:
            props["evidence"] = f.evidence
            if f.rule_id == "RMD011" and ":" in f.evidence:
                props["category"] = f.evidence.split(":", 1)[0]

        results.append(
            {
                "ruleId": f.rule_id,
                "level": _sarif_level(f.severity),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.path.replace("\\", "/")},
                            "region": {"startLine": f.line},
                        }
                    }
                ],
                "properties": props,
            }
        )

    sarif_doc: dict[str, Any] = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "rulesmd-lint",
                        "version": report.tool_version,
                        "informationUri": TOOL_INFO_URI,
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2, ensure_ascii=False)


def render_rules_table(rules: tuple[RuleSpec, ...] = RULES) -> str:
    """Render all built-in RMD001-RMD011 diagnostic rules as a readable table."""
    id_w = max(len("RULE"), *(len(r.rule_id) for r in rules))
    sev_w = max(len("SEVERITY"), *(len(r.default_severity.value.upper()) for r in rules))
    cat_w = max(len("CATEGORY"), *(len(r.category) for r in rules))

    header = f"{'RULE':<{id_w}}  {'SEVERITY':<{sev_w}}  {'CATEGORY':<{cat_w}}  TITLE"
    sep = "-" * max(len(header) + 46, 78)
    lines = [header, sep]
    for r in rules:
        lines.append(
            f"{r.rule_id:<{id_w}}  {r.default_severity.value.upper():<{sev_w}}  "
            f"{r.category:<{cat_w}}  {r.title}"
        )
    return "\n".join(lines)


def render_rules_json(rules: tuple[RuleSpec, ...] = RULES) -> str:
    """Render all built-in RMD001-RMD011 diagnostic rules as JSON."""
    payload = {
        "schema_version": "1.0",
        "tool": "rulesmd-lint",
        "rules": [
            {
                "rule_id": r.rule_id,
                "title": r.title,
                "default_severity": r.default_severity.value,
                "category": r.category,
                "summary": r.summary,
                "remediation": r.remediation,
                "help_uri": r.help_uri,
            }
            for r in rules
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)
