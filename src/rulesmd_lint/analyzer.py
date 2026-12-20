"""Deterministic static analyzer for coding-agent rule files (RMD001-RMD007)."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Sequence
from pathlib import Path

from rulesmd_lint import __version__
from rulesmd_lint.discovery import discover_rule_files, format_root_label
from rulesmd_lint.models import (
    ExitCode,
    FileSummary,
    Finding,
    LintOptions,
    LintReport,
    LoadedRuleFile,
    Severity,
)
from rulesmd_lint.redactor import REDACTED, SENSITIVE_KEY_WORDS, is_sensitive_key, redact_text
from rulesmd_lint.rules import RULES_BY_ID
from rulesmd_lint.tokenizer import ESTIMATOR_ID

# Fence detection (CommonMark backtick / tilde fences)
_FENCE_OPEN_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})(.*)$")

# RMD001: Markdown links, reference link definitions, and inline local file paths
_INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")
_MD_LINK_RE = re.compile(r"(?<!!)\[([^\]]*)\]\(([^)\n]+)\)")
_MD_REF_DEF_RE = re.compile(r"^\s*\[([^\]]+)\]:\s*(\S+)")
_SKIP_LINK_PREFIXES = ("http://", "https://", "mailto:", "tel:", "ftp://", "data:", "#")
_INLINE_REL_PATH_RE = re.compile(
    r"^(?:\.\.?/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.[A-Za-z0-9]{1,8}"
    r"|[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+\."
    r"(?:md|mdx|mdc|txt|py|ts|tsx|js|jsx|json|ya?ml|toml|sh|ps1|go|rs|sql|cfg|ini))$"
)
_DRIVE_ABS_RE = re.compile(r"^(?:[A-Za-z]:/|//)")
_IGNORED_ARTIFACT_PREFIXES = (
    "dist/",
    "build/",
    ".venv/",
    "venv/",
    "node_modules/",
    "target/",
    "htmlcov/",
    "coverage/",
    "__pycache__/",
    ".git/",
)

# RMD003: Local user home paths & hardcoded secret patterns
_LOCAL_WIN_BS_RE = re.compile(r"(?i)[A-Za-z]:\\Users\\(?!<[^>]+>|\.\.\.)[^\\/\s\"'`<>|]+")
_LOCAL_WIN_FS_RE = re.compile(r"(?i)[A-Za-z]:/Users/(?!<[^>]+>|\.\.\.)[^\\/\s\"'`<>|]+")
_LOCAL_POSIX_HOME_RE = re.compile(
    r"(?<![A-Za-z0-9_])/(?:Users|home)/(?!<[^>]+>|\.\.\.)[^/\s\"'`<>|]+"
)
_PRIVATE_KEY_HEADER_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_PROVIDER_TOKEN_RE = re.compile(
    r"\b(?:hf_[A-Za-z0-9]{12,}|gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}|"
    r"sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|[sr]k_live_[A-Za-z0-9]{16,}|"
    r"(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|"
    r"xox[baprs]-[0-9A-Za-z-]{10,}|npm_[A-Za-z0-9]{20,}|pypi-AgEI[A-Za-z0-9_-]{20,})\b"
)
_URL_CREDS_RE = re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://([^/\s:@\"'`<>]+):([^/\s@\"'`<>]+)@")
_AUTH_HEADER_RE = re.compile(r"(?i)\b(?:Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{10,})")
_SENSITIVE_PATTERN = "|".join(SENSITIVE_KEY_WORDS)
_SECRET_ASSIGN_RE = re.compile(
    rf"""(?i)(?<![A-Za-z0-9_.-])([A-Z0-9_.-]*(?:{_SENSITIVE_PATTERN})[A-Z0-9_.-]*)"""
    r"""\s*[:=]\s*(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s,;&"'`\]})]+))"""
)
_SAFE_SECRET_VALUES = frozenset({"true", "false", "null", "none", "redacted", "[redacted]"})
_SAFE_SECRET_PREFIXES = (
    "$",
    "${",
    "%",
    "<",
    "{",
    "env:",
    "os.environ",
    "process.env",
    "[redacted]",
    "...",
    "***",
)

# RMD004: Directive conflict cues & domain matchers
_DIRECTIVE_CUE_RE = re.compile(
    r"(?i)(?:^\s*(?:[-*+]|\d+[.)])\s*(?:always|must|use|prefer|run|install|manage|"
    r"indent|format|standardize|default|only|exclusively|require|omit|never|no\b)"
    r"|\b(?:always\s+use|must\s+use|only\s+use|exclusively\s+use|standardize\s+on|"
    r"default\s+to|prefer\s+(?:using\s+)?|use\s+|run\s+tests?\s+(?:with|via|using)|"
    r"install\s+(?:dependencies|packages)\s+(?:with|via|using)|"
    r"package\s+manager\s*:|test\s+runner\s*:|indentation\s*:|indent\s+with|"
    r"format\s+with|quotes?\s*:|semicolons?\s*:|omit\s+semicolons|no\s+semicolons|"
    r"require\s+semicolons|never\s+use\s+semicolons))"
)
_NEGATION_SPLIT_RE = re.compile(
    r"(?i)\b(?:instead\s+of|rather\s+than|do\s+not|don't|don\u2019t|never|avoid|"
    r"forbid|prohibit|not\s+use|no\s+longer\s+use)\b"
)
_JS_PM_RE = re.compile(r"(?i)\b(pnpm|yarn|bun|npm)\b")
_PY_PM_RE = re.compile(r"(?i)\b(uv|poetry|pipenv|pdm|pip)\b(?!-audit)")
_INDENT_TABS_RE = re.compile(
    r"(?i)(?:\b(?:indent(?:ation)?|use|prefer|with)\b[^\n.;]*\btabs?\b|\btab\s+indentation\b)"
)
_INDENT_SPACES_RE = re.compile(
    r"(?i)(?:\b(?:indent(?:ation)?|use|prefer|with)\b[^\n.;]*\b(?:[24]\s+)?spaces?\b|"
    r"\b(?:[24][- ])?space\s+indentation\b)"
)
_PY_TEST_RE = re.compile(r"(?i)\b(pytest|unittest)\b")
_JS_TEST_RE = re.compile(r"(?i)\b(vitest|jest|mocha)\b")
_SINGLE_QUOTES_RE = re.compile(r"(?i)\bsingle\s+quotes?\b")
_DOUBLE_QUOTES_RE = re.compile(r"(?i)\bdouble\s+quotes?\b")
_SEMI_REQUIRE_RE = re.compile(
    r"(?i)\b(?:always\s+use|require|enforce|use)\s+semicolons?\b|\bsemicolons?\s*:\s*(?:always|true|yes)\b"
)
_SEMI_OMIT_RE = re.compile(
    r"(?i)\b(?:no|omit|never\s+use|without|drop)\s+semicolons?\b|\bsemicolons?\s*:\s*(?:never|false|no|none)\b"
)

# RMD005: Headings & near-duplicate instruction blocks
_HEADING_RE = re.compile(r"^\s{0,3}(#{1,6})\s+(.+?)\s*#*\s*$")
_WORD_RE = re.compile(r"[a-z0-9]+")
_MIN_BLOCK_WORDS = 12
_JACCARD_THRESHOLD = 0.75

# RMD007: Unsafe prompt / command directives
_PROHIBITION_CUE_RE = re.compile(
    r"(?i)\b(?:never|do\s+not|don't|don\u2019t|avoid|forbid|prohibit|prohibited|"
    r"disallowed|must\s+not|banned)\b"
)
_UNSAFE_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "remote-shell-pipe",
        re.compile(
            r"(?i)(?:\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|k|a)?sh\b"
            r"|\b(?:iwr|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]*\|\s*(?:iex|Invoke-Expression)\b)"
        ),
        "Unsafe remote script pipe to shell detected; download and verify scripts instead.",
    ),
    (
        "git-no-verify",
        re.compile(
            r"(?i)(?:\bgit\s+(?:commit|push|merge)\b[^\n]*--no-verify\b|(?:^|\s)--no-verify\b)"
        ),
        "Unsafe '--no-verify' directive bypasses git pre-commit and security hooks.",
    ),
    (
        "destructive-rm-rf",
        re.compile(
            r"(?i)\brm\s+-(?:[a-z]*r[a-z]*f|[a-z]*f[a-z]*r)[a-z]*\s+"
            r"(?:/(?:\s|$|\*)|~(?:\s|$|/)|\$HOME\b)"
        ),
        "Unsafe destructive deletion command ('rm -rf') targeting root or home directory.",
    ),
    (
        "tls-disabled",
        re.compile(
            r"(?i)(?:\bverify\s*=\s*False\b"
            r"|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0[\"']?"
            r"|\bPYTHONHTTPSVERIFY\s*=\s*[\"']?0[\"']?"
            r"|\bGIT_SSL_NO_VERIFY\s*=\s*[\"']?(?:1|true)[\"']?"
            r"|\bcurl\b[^\n]*(?:\s-k\b|\s--insecure\b)"
            r"|ssl\._create_unverified_context\b)"
        ),
        "Unsafe directive disables TLS/SSL certificate verification.",
    ),
    (
        "chmod-777",
        re.compile(r"(?i)\bchmod\s+(?:-R\s+)?0?777\b"),
        "Unsafe 'chmod 777' directive grants world-writable permissions.",
    ),
    (
        "force-push-main",
        re.compile(
            r"(?i)\bgit\s+push\b[^\n]*(?:--force(?!-with-lease)|\s-f\b)[^\n]*\b(?:main|master)\b"
        ),
        "Unsafe force-push directive targeting protected main/master branch.",
    ),
)

_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.ERROR: 0,
    Severity.WARNING: 1,
    Severity.INFO: 2,
}


def _scan_fences(lines: tuple[str, ...]) -> tuple[list[bool], int | None]:
    """Return per-line fence membership mask and the 1-based line of any unclosed fence."""
    in_fence: list[bool] = []
    open_char = ""
    open_len = 0
    open_line: int | None = None

    for idx, line in enumerate(lines, start=1):
        if open_line is None:
            match = _FENCE_OPEN_RE.match(line)
            if match:
                marker, info = match.group(1), match.group(2)
                if not (marker[0] == "`" and "`" in info):
                    open_char = marker[0]
                    open_len = len(marker)
                    open_line = idx
                    in_fence.append(True)
                    continue
            in_fence.append(False)
        else:
            in_fence.append(True)
            stripped = line.strip()
            if (
                len(stripped) >= open_len
                and set(stripped) == {open_char}
                and len(line) - len(line.lstrip(" ")) <= 3
            ):
                open_char = ""
                open_len = 0
                open_line = None

    return in_fence, open_line


def _make_finding(
    rule_id: str,
    path: str,
    line: int,
    message: str,
    *,
    severity: Severity | None = None,
    evidence: str = "",
) -> Finding:
    spec = RULES_BY_ID[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=severity if severity is not None else spec.default_severity,
        path=redact_text(path),
        line=max(1, line),
        message=redact_text(message),
        remediation=spec.remediation,
        evidence=redact_text(evidence),
    )


def _should_skip_link_target(raw_target: str) -> bool:
    target = raw_target.strip()
    if not target:
        return True
    low = target.lower()
    if low.startswith(_SKIP_LINK_PREFIXES):
        return True
    if any(ch in target for ch in ("<", ">", "{", "}", "$", "%", "*", "?")):
        return True
    if _LOCAL_WIN_BS_RE.search(target) or _LOCAL_WIN_FS_RE.search(target):
        return True
    return bool(_LOCAL_POSIX_HOME_RE.search(target))


def _validate_local_target(
    raw_target: str,
    file_info: LoadedRuleFile,
    root_resolved: Path,
) -> tuple[bool, str]:
    """Validate whether a local Markdown target exists inside `root_resolved`."""
    cleaned = raw_target.strip()
    # Strip optional title (`path "title"` or `path 'title'`)
    if " " in cleaned:
        cleaned = cleaned.split()[0]
    cleaned = cleaned.split("#", 1)[0].split("?", 1)[0].strip()
    if not cleaned:
        return True, ""
    # Resolve the same way on every OS: pathlib treats "\\" as a separator only on Windows,
    # so without this a repo passes on windows-latest and fails on ubuntu-latest.
    cleaned = cleaned.replace("\\", "/")
    if _DRIVE_ABS_RE.match(cleaned):
        return False, (
            f"Local link target '{cleaned}' is an absolute machine path; "
            "use a repository-relative path."
        )

    if cleaned.startswith("/"):
        candidate = (root_resolved / cleaned.lstrip("/")).resolve()
        if not candidate.is_relative_to(root_resolved):
            return False, f"Local link target '{cleaned}' escapes repository root."
        if candidate.exists():
            return True, ""
        return False, f"Broken local link target '{cleaned}' (file not found)."

    rel_to_file = (file_info.resolved_path.parent / cleaned).resolve()
    if not rel_to_file.is_relative_to(root_resolved):
        return False, f"Local link target '{cleaned}' escapes repository root."
    if rel_to_file.exists():
        return True, ""

    if file_info.resolved_path.parent != root_resolved:
        rel_to_root = (root_resolved / cleaned).resolve()
        if rel_to_root.is_relative_to(root_resolved) and rel_to_root.exists():
            return True, ""

    return False, f"Broken local link target '{cleaned}' (file not found)."


def _backslash_link_warning(file_info: LoadedRuleFile, line_no: int, raw_target: str) -> Finding:
    portable = raw_target.strip().replace("\\", "/")
    return _make_finding(
        "RMD001",
        file_info.display_path,
        line_no,
        f"Local link target '{raw_target.strip()}' uses Windows backslashes; "
        f"use '{portable}' so it resolves on GitHub and non-Windows agents.",
        severity=Severity.WARNING,
        evidence=raw_target,
    )


def _check_rmd001(
    file_info: LoadedRuleFile,
    in_fence: list[bool],
    root_resolved: Path,
) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(file_info.lines, start=1):
        if in_fence[line_no - 1]:
            continue

        seen_targets_on_line: set[str] = set()

        # 1. Markdown reference definitions `[ref]: relative/path`
        ref_match = _MD_REF_DEF_RE.match(line)
        if ref_match:
            raw_target = ref_match.group(2).strip()
            if not _should_skip_link_target(raw_target):
                ok, reason = _validate_local_target(raw_target, file_info, root_resolved)
                if not ok:
                    seen_targets_on_line.add(raw_target)
                    findings.append(
                        _make_finding(
                            "RMD001",
                            file_info.display_path,
                            line_no,
                            reason,
                            evidence=raw_target,
                        )
                    )
                elif "\\" in raw_target:
                    seen_targets_on_line.add(raw_target)
                    findings.append(_backslash_link_warning(file_info, line_no, raw_target))

        # 2. Markdown inline links `[text](target)` outside backtick spans
        line_without_code = _INLINE_CODE_RE.sub("", line)
        for match in _MD_LINK_RE.finditer(line_without_code):
            raw_target = match.group(2).strip()
            if _should_skip_link_target(raw_target):
                continue
            if raw_target in seen_targets_on_line:
                continue
            ok, reason = _validate_local_target(raw_target, file_info, root_resolved)
            if not ok:
                seen_targets_on_line.add(raw_target)
                findings.append(
                    _make_finding(
                        "RMD001",
                        file_info.display_path,
                        line_no,
                        reason,
                        evidence=raw_target,
                    )
                )
            elif "\\" in raw_target:
                seen_targets_on_line.add(raw_target)
                findings.append(_backslash_link_warning(file_info, line_no, raw_target))

        # 3. Inline backtick relative file paths (e.g. `docs/missing.md` or `./scripts/run.sh`)
        for code_match in _INLINE_CODE_RE.finditer(line):
            token = code_match.group(1).strip()
            if not _INLINE_REL_PATH_RE.match(token):
                continue
            norm_token = token.lstrip("./")
            if norm_token.startswith(_IGNORED_ARTIFACT_PREFIXES):
                continue
            if token in seen_targets_on_line:
                continue
            ok, reason = _validate_local_target(token, file_info, root_resolved)
            if not ok:
                seen_targets_on_line.add(token)
                findings.append(
                    _make_finding(
                        "RMD001",
                        file_info.display_path,
                        line_no,
                        reason.replace("link target", "file reference"),
                        evidence=token,
                    )
                )

    return findings


def _check_rmd002(file_info: LoadedRuleFile, options: LintOptions) -> list[Finding]:
    reasons: list[str] = []
    if file_info.estimated_tokens > options.max_tokens:
        reasons.append(f"{file_info.estimated_tokens:,} > {options.max_tokens:,} est. tokens")
    if file_info.line_count > options.max_lines:
        reasons.append(f"{file_info.line_count:,} > {options.max_lines:,} lines")
    if not reasons:
        return []

    severity = Severity.ERROR if options.strict else Severity.WARNING
    return [
        _make_finding(
            "RMD002",
            file_info.display_path,
            1,
            f"Rule file exceeds budget ({'; '.join(reasons)}).",
            severity=severity,
            evidence="; ".join(reasons),
        )
    ]


def _is_safe_placeholder_value(val: str, key: str) -> bool:
    cleaned = val.strip()
    if len(cleaned) < 8:
        return True
    low = cleaned.lower()
    if low in _SAFE_SECRET_VALUES:
        return True
    if low.startswith(_SAFE_SECRET_PREFIXES) or low.endswith("}"):
        return True
    if re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", cleaned):
        return True
    if low.startswith(("http://", "https://")) and "@" not in cleaned:
        key_low = key.lower()
        if "webhook" not in key_low and "dsn" not in key_low:
            return True
    return False


def _check_rmd003(file_info: LoadedRuleFile) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(file_info.lines, start=1):
        # 1. Local machine user home paths
        if (
            _LOCAL_WIN_BS_RE.search(line)
            or _LOCAL_WIN_FS_RE.search(line)
            or _LOCAL_POSIX_HOME_RE.search(line)
        ):
            findings.append(
                _make_finding(
                    "RMD003",
                    file_info.display_path,
                    line_no,
                    f"Local machine user path leaked ({REDACTED}); use repo-relative paths.",
                    evidence=REDACTED,
                )
            )

        reported_secret = False

        # 2. Private key PEM header
        if _PRIVATE_KEY_HEADER_RE.search(line):
            findings.append(
                _make_finding(
                    "RMD003",
                    file_info.display_path,
                    line_no,
                    f"Private key material header detected ({REDACTED}).",
                    evidence=REDACTED,
                )
            )
            reported_secret = True

        # 3. URL embedded credentials
        for url_m in _URL_CREDS_RE.finditer(line):
            user_part, pass_part = url_m.group(1), url_m.group(2)
            if not (user_part.startswith(("<", "$", "{")) or pass_part.startswith(("<", "$", "{"))):
                findings.append(
                    _make_finding(
                        "RMD003",
                        file_info.display_path,
                        line_no,
                        f"Hardcoded URL credentials detected ({REDACTED}).",
                        evidence=REDACTED,
                    )
                )
                reported_secret = True
                break

        # 4. Sensitive key-value assignments
        for kv_m in _SECRET_ASSIGN_RE.finditer(line):
            key_name = kv_m.group(1)
            raw_val = kv_m.group(2) or kv_m.group(3) or kv_m.group(4) or ""
            if not is_sensitive_key(key_name):
                continue
            if _is_safe_placeholder_value(raw_val, key_name):
                continue
            findings.append(
                _make_finding(
                    "RMD003",
                    file_info.display_path,
                    line_no,
                    f"Hardcoded secret detected for '{key_name}' ({REDACTED}).",
                    evidence=f"{key_name}={REDACTED}",
                )
            )
            reported_secret = True

        # 5. Auth header (Bearer / Basic) if not already caught as key-value assignment
        if not reported_secret:
            auth_m = _AUTH_HEADER_RE.search(line)
            if auth_m and not auth_m.group(1).startswith(("$", "%", "<", "{")):
                findings.append(
                    _make_finding(
                        "RMD003",
                        file_info.display_path,
                        line_no,
                        f"Hardcoded authorization credential detected ({REDACTED}).",
                        evidence=REDACTED,
                    )
                )
                reported_secret = True

        # 6. Provider secret token format if not already caught above
        if not reported_secret and _PROVIDER_TOKEN_RE.search(line):
            findings.append(
                _make_finding(
                    "RMD003",
                    file_info.display_path,
                    line_no,
                    f"Hardcoded provider secret token detected ({REDACTED}).",
                    evidence=REDACTED,
                )
            )

    return findings


def _extract_directives(
    file_info: LoadedRuleFile,
    in_fence: list[bool],
) -> list[tuple[str, str, str, int]]:
    """Extract mandatory directive preferences `(domain, choice, path, line_no)`."""
    directives: list[tuple[str, str, str, int]] = []
    for line_no, line in enumerate(file_info.lines, start=1):
        if in_fence[line_no - 1]:
            continue
        if not _DIRECTIVE_CUE_RE.search(line):
            continue

        # Check semicolon rules before negation stripping because "no/omit/never use semicolons"
        # is itself an affirmative style choice.
        if _SEMI_OMIT_RE.search(line):
            directives.append(("semicolons", "omit", file_info.display_path, line_no))
        elif _SEMI_REQUIRE_RE.search(line):
            directives.append(("semicolons", "require", file_info.display_path, line_no))

        # Split into clauses and discard prohibited/negated trailing segments
        for clause in re.split(r"[;.]", line):
            positive = _NEGATION_SPLIT_RE.split(clause, maxsplit=1)[0].strip()
            if not positive or not _DIRECTIVE_CUE_RE.search(positive):
                continue

            for m in _JS_PM_RE.finditer(positive):
                directives.append(
                    ("js_package_manager", m.group(1).lower(), file_info.display_path, line_no)
                )
            for m in _PY_PM_RE.finditer(positive):
                directives.append(
                    ("py_package_manager", m.group(1).lower(), file_info.display_path, line_no)
                )
            if _INDENT_TABS_RE.search(positive):
                directives.append(("indentation", "tabs", file_info.display_path, line_no))
            if _INDENT_SPACES_RE.search(positive):
                directives.append(("indentation", "spaces", file_info.display_path, line_no))
            for m in _PY_TEST_RE.finditer(positive):
                directives.append(
                    ("py_test_runner", m.group(1).lower(), file_info.display_path, line_no)
                )
            for m in _JS_TEST_RE.finditer(positive):
                directives.append(
                    ("js_test_runner", m.group(1).lower(), file_info.display_path, line_no)
                )
            if _SINGLE_QUOTES_RE.search(positive):
                directives.append(("quote_style", "single quotes", file_info.display_path, line_no))
            if _DOUBLE_QUOTES_RE.search(positive):
                directives.append(("quote_style", "double quotes", file_info.display_path, line_no))

    return directives


def _check_rmd004(
    files: Sequence[LoadedRuleFile],
    fences_by_path: dict[str, list[bool]],
) -> list[Finding]:
    by_domain: dict[str, list[tuple[str, str, int]]] = defaultdict(list)
    for file_info in files:
        for domain, choice, path, line_no in _extract_directives(
            file_info, fences_by_path[file_info.display_path]
        ):
            by_domain[domain].append((choice, path, line_no))

    findings: list[Finding] = []
    for domain in sorted(by_domain):
        entries = by_domain[domain]
        first_by_choice: dict[str, tuple[str, int]] = {}
        for choice, path, line_no in entries:
            if choice not in first_by_choice:
                first_by_choice[choice] = (path, line_no)

        if len(first_by_choice) < 2:
            continue

        ordered_choices = list(first_by_choice.items())
        anchor_choice, (anchor_path, anchor_line) = ordered_choices[0]
        for other_choice, (other_path, other_line) in ordered_choices[1:]:
            findings.append(
                _make_finding(
                    "RMD004",
                    other_path,
                    other_line,
                    f"Conflict ({domain}): {anchor_path}:{anchor_line} '{anchor_choice}' "
                    f"vs {other_path}:{other_line} '{other_choice}'.",
                    evidence=f"{domain}: {anchor_choice} vs {other_choice}",
                )
            )

    return findings


def _normalize_heading(raw_heading: str) -> str:
    return " ".join(_WORD_RE.findall(raw_heading.lower()))


def _extract_blocks(
    file_info: LoadedRuleFile,
    in_fence: list[bool],
) -> list[tuple[int, frozenset[tuple[str, str, str]]]]:
    """Extract paragraph/list blocks of >= _MIN_BLOCK_WORDS as 3-word shingle sets."""
    blocks: list[tuple[int, frozenset[tuple[str, str, str]]]] = []
    buf: list[str] = []
    start_line = 0

    def flush() -> None:
        nonlocal buf, start_line
        if not buf:
            return
        words = _WORD_RE.findall(" ".join(buf).lower())
        if len(words) >= _MIN_BLOCK_WORDS:
            shingles = frozenset(
                (words[i], words[i + 1], words[i + 2]) for i in range(len(words) - 2)
            )
            if shingles:
                blocks.append((start_line, shingles))
        buf = []
        start_line = 0

    for line_no, line in enumerate(file_info.lines, start=1):
        if in_fence[line_no - 1] or not line.strip() or _HEADING_RE.match(line):
            flush()
            continue
        if not buf:
            start_line = line_no
        buf.append(line.strip())
    flush()
    return blocks


def _check_rmd005(
    files: Sequence[LoadedRuleFile],
    fences_by_path: dict[str, list[bool]],
) -> list[Finding]:
    findings: list[Finding] = []
    cross_headings: dict[str, tuple[str, int, str]] = {}
    all_blocks: list[tuple[str, int, frozenset[tuple[str, str, str]]]] = []

    for file_info in files:
        in_fence = fences_by_path[file_info.display_path]
        intra_headings: dict[tuple[int, str], int] = {}

        for line_no, line in enumerate(file_info.lines, start=1):
            if in_fence[line_no - 1]:
                continue
            h_match = _HEADING_RE.match(line)
            if not h_match:
                continue
            level = len(h_match.group(1))
            raw_title = h_match.group(2).strip()
            norm = _normalize_heading(raw_title)
            if not norm:
                continue

            intra_key = (level, norm)
            if intra_key in intra_headings:
                findings.append(
                    _make_finding(
                        "RMD005",
                        file_info.display_path,
                        line_no,
                        f"Duplicate heading '{raw_title}' (first defined at line "
                        f"{intra_headings[intra_key]}).",
                        evidence=raw_title,
                    )
                )
            else:
                intra_headings[intra_key] = line_no

            if level >= 2:
                if norm in cross_headings:
                    first_path, first_line, _ = cross_headings[norm]
                    if first_path != file_info.display_path:
                        findings.append(
                            _make_finding(
                                "RMD005",
                                file_info.display_path,
                                line_no,
                                f"Duplicate heading '{raw_title}' also in "
                                f"{first_path}:{first_line} (config drift risk).",
                                evidence=raw_title,
                            )
                        )
                else:
                    cross_headings[norm] = (file_info.display_path, line_no, raw_title)

        for start_line, shingles in _extract_blocks(file_info, in_fence):
            all_blocks.append((file_info.display_path, start_line, shingles))

    # Near-duplicate instruction blocks across files (or repeated within the same file)
    reported_targets: set[tuple[str, int]] = set()
    for i, (path_a, line_a, sh_a) in enumerate(all_blocks):
        for path_b, line_b, sh_b in all_blocks[i + 1 :]:
            if (path_b, line_b) in reported_targets:
                continue
            union_size = len(sh_a | sh_b)
            if union_size == 0:
                continue
            similarity = len(sh_a & sh_b) / union_size
            if similarity >= _JACCARD_THRESHOLD:
                reported_targets.add((path_b, line_b))
                pct = round(similarity * 100)
                findings.append(
                    _make_finding(
                        "RMD005",
                        path_b,
                        line_b,
                        f"Near-duplicate instruction block ({pct}% overlap with "
                        f"{path_a}:{line_a}; config drift risk).",
                        evidence=f"{pct}% overlap with {path_a}:{line_a}",
                    )
                )

    return findings


def _check_rmd006(file_info: LoadedRuleFile, unclosed_fence_line: int | None) -> list[Finding]:
    findings: list[Finding] = []
    if file_info.encoding_issue == "utf-16":
        findings.append(
            _make_finding(
                "RMD006",
                file_info.display_path,
                1,
                "File is UTF-16 encoded (typical of Windows PowerShell 5.1 '>' or Out-File); "
                "coding agents read rule files as UTF-8. Re-save as UTF-8 without BOM.",
                severity=Severity.ERROR,
                evidence="utf-16",
            )
        )
    elif file_info.encoding_issue == "nul-bytes":
        findings.append(
            _make_finding(
                "RMD006",
                file_info.display_path,
                1,
                "File contains NUL bytes (binary content or UTF-16 without BOM); "
                "save it as UTF-8 text.",
                severity=Severity.ERROR,
                evidence="nul-bytes",
            )
        )
    if file_info.has_bom:
        findings.append(
            _make_finding(
                "RMD006",
                file_info.display_path,
                1,
                "File starts with a UTF-8 BOM (EF BB BF); save as UTF-8 without BOM.",
                evidence="utf-8-bom",
            )
        )
    if file_info.is_empty:
        findings.append(
            _make_finding(
                "RMD006",
                file_info.display_path,
                1,
                "Instruction file is empty or contains only whitespace.",
                evidence="empty-file",
            )
        )
    if unclosed_fence_line is not None:
        findings.append(
            _make_finding(
                "RMD006",
                file_info.display_path,
                unclosed_fence_line,
                f"Unclosed fenced code block at line {unclosed_fence_line} "
                "(corrupts prompt framing).",
                evidence=f"unclosed-fence:{unclosed_fence_line}",
            )
        )
    return findings


def _check_rmd007(file_info: LoadedRuleFile, in_fence: list[bool]) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(file_info.lines, start=1):
        inside_code = in_fence[line_no - 1]
        for tag, pattern, message in _UNSAFE_PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            if not inside_code:
                prefix = line[: match.start()]
                if _PROHIBITION_CUE_RE.search(prefix):
                    continue
            findings.append(
                _make_finding(
                    "RMD007",
                    file_info.display_path,
                    line_no,
                    message,
                    evidence=tag,
                )
            )
    return findings


def lint_repository(
    root: Path,
    *,
    explicit_files: Sequence[Path] | None = None,
    options: LintOptions | None = None,
) -> LintReport:
    """Run all enabled RMD001-RMD007 checks read-only against a target repository."""
    opts = options if options is not None else LintOptions()
    root_resolved, loaded_files = discover_rule_files(root, explicit_files=explicit_files)

    fences_by_path: dict[str, list[bool]] = {}
    unclosed_by_path: dict[str, int | None] = {}
    for file_info in loaded_files:
        mask, unclosed = _scan_fences(file_info.lines)
        fences_by_path[file_info.display_path] = mask
        unclosed_by_path[file_info.display_path] = unclosed

    raw_findings: list[Finding] = []
    for file_info in loaded_files:
        mask = fences_by_path[file_info.display_path]
        raw_findings.extend(_check_rmd001(file_info, mask, root_resolved))
        raw_findings.extend(_check_rmd002(file_info, opts))
        raw_findings.extend(_check_rmd003(file_info))
        raw_findings.extend(_check_rmd006(file_info, unclosed_by_path[file_info.display_path]))
        raw_findings.extend(_check_rmd007(file_info, mask))

    raw_findings.extend(_check_rmd004(loaded_files, fences_by_path))
    raw_findings.extend(_check_rmd005(loaded_files, fences_by_path))

    active_findings = [f for f in raw_findings if f.rule_id not in opts.disabled_rules]
    active_findings.sort(
        key=lambda f: (_SEVERITY_ORDER[f.severity], f.rule_id, f.path, f.line, f.message)
    )

    err_by_file: dict[str, int] = defaultdict(int)
    warn_by_file: dict[str, int] = defaultdict(int)
    for finding in active_findings:
        if finding.severity is Severity.ERROR:
            err_by_file[finding.path] += 1
        elif finding.severity is Severity.WARNING:
            warn_by_file[finding.path] += 1

    summaries: list[FileSummary] = []
    for file_info in loaded_files:
        errs = err_by_file[file_info.display_path]
        warns = warn_by_file[file_info.display_path]
        if errs > 0 or (opts.strict and warns > 0):
            status = "FAIL"
        elif warns > 0:
            status = "WARN"
        else:
            status = "OK"

        summaries.append(
            FileSummary(
                path=file_info.display_path,
                line_count=file_info.line_count,
                estimated_tokens=file_info.estimated_tokens,
                byte_count=file_info.byte_count,
                char_count=file_info.char_count,
                has_bom=file_info.has_bom,
                is_empty=file_info.is_empty,
                error_count=errs,
                warning_count=warns,
                status=status,
            )
        )

    total_errors = sum(1 for f in active_findings if f.severity is Severity.ERROR)
    total_warnings = sum(1 for f in active_findings if f.severity is Severity.WARNING)
    failed = total_errors > 0 or (opts.strict and total_warnings > 0)

    return LintReport(
        tool_version=__version__,
        root_label=format_root_label(root),
        estimator=ESTIMATOR_ID,
        options=opts,
        files=tuple(summaries),
        findings=tuple(active_findings),
        exit_code=ExitCode.FINDINGS if failed else ExitCode.CLEAN,
    )
