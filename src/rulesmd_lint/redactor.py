"""Privacy path redaction and secret scrubbing utilities."""

from __future__ import annotations

import re

REDACTED = "[REDACTED]"

SENSITIVE_KEY_WORDS: tuple[str, ...] = (
    "KEY",
    "TOKEN",
    "SECRET",
    "PASS",
    "AUTH",
    "CREDENTIAL",
    "BEARER",
    "PRIVATE",
    "DSN",
    "WEBHOOK",
    "COOKIE",
)

# Benign configuration / metric names that contain sensitive substrings
# (e.g. "tokens", "max_tokens", "pass_rate") and are NOT secrets.
BENIGN_KEY_NAMES: frozenset[str] = frozenset(
    {
        "tokens",
        "max_tokens",
        "max-tokens",
        "total_tokens",
        "estimated_tokens",
        "token_budget",
        "token-budget",
        "token_limit",
        "token-limit",
        "token_count",
        "token-count",
        "auth_mode",
        "auth_type",
        "auth_enabled",
        "pass_rate",
        "pass_count",
        "pass_threshold",
        "primary_key",
        "foreign_key",
        "sort_key",
        "key_name",
        "key_count",
        "hotkey",
        "shortcut_key",
    }
)

_SENSITIVE_KEY_PATTERN = "|".join(SENSITIVE_KEY_WORDS)
_SENSITIVE_KEY_RE = re.compile(rf"(?i)(?:{_SENSITIVE_KEY_PATTERN})")

# Local user home paths (Windows backslash, Windows forward slash, macOS /Users, Linux /home)
_WIN_USER_PATH_RE = re.compile(r"(?i)[A-Za-z]:\\Users\\[^\\/\s\"'`<>|]+")
_WIN_USER_FWD_RE = re.compile(r"(?i)[A-Za-z]:/Users/[^\\/\s\"'`<>|]+")
_POSIX_HOME_RE = re.compile(r"(?<![A-Za-z0-9_])/(?:home|Users)/[^/\s\"'`<>|]+")

# Secret patterns scrubbed from any output text
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_URL_CREDS_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)([^/\s:@\"'`<>]+:[^/\s@\"'`<>]+)@")
_AUTH_SCHEME_RE = re.compile(r"(?i)\b(Bearer|Basic|Token)\s+(\[REDACTED\]|[^\s\"',;\]}`]+)")
_JSON_SECRET_KV_RE = re.compile(
    rf"""(?i)("([^"]*(?:{_SENSITIVE_KEY_PATTERN})[^"]*)"\s*:\s*")([^"]*)(")"""
)
_SECRET_KV_RE = re.compile(
    rf"(?i)(--?[A-Z0-9_.-]*(?:{_SENSITIVE_KEY_PATTERN})[A-Z0-9_.-]*"
    rf"|\b[A-Z0-9_.-]*(?:{_SENSITIVE_KEY_PATTERN})[A-Z0-9_.-]*)"
    r"""\s*([:=])\s*(\[REDACTED\]|"[^"]*"|'[^']*'|[^\s,;&"'`\]}]+)"""
)
_CLI_SECRET_FLAG_RE = re.compile(
    rf"(?i)(--?[A-Za-z0-9_-]*(?:{_SENSITIVE_KEY_PATTERN})[A-Za-z0-9_-]*)"
    r"""\s+(\[REDACTED\]|[^\s"';,`]+)"""
)
_PROVIDER_TOKEN_RE = re.compile(
    r"\b(?:hf_[A-Za-z0-9]{12,}|gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}|"
    r"sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|[sr]k_live_[A-Za-z0-9]{16,}|"
    r"(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|"
    r"xox[baprs]-[0-9A-Za-z-]{10,}|npm_[A-Za-z0-9]{20,}|pypi-AgEI[A-Za-z0-9_-]{20,})\b"
)


def is_sensitive_key(key: str) -> bool:
    """Return True if a key or flag name indicates a secret credential."""
    cleaned = key.strip().lstrip("-").lower()
    if cleaned in BENIGN_KEY_NAMES:
        return False
    return bool(_SENSITIVE_KEY_RE.search(cleaned))


def redact_path(path_text: str) -> str:
    """Replace absolute Windows/POSIX user home prefixes with [REDACTED]."""
    if not path_text:
        return path_text
    out = _WIN_USER_PATH_RE.sub(REDACTED, path_text)
    out = _WIN_USER_FWD_RE.sub(REDACTED, out)
    out = _POSIX_HOME_RE.sub(REDACTED, out)
    return out


def _replace_json_kv(match: re.Match[str]) -> str:
    key = match.group(2)
    if not is_sensitive_key(key):
        return match.group(0)
    return f"{match.group(1)}{REDACTED}{match.group(4)}"


def _replace_secret_kv(match: re.Match[str]) -> str:
    key = match.group(1)
    if not is_sensitive_key(key):
        return match.group(0)
    return f"{key}{match.group(2)}{REDACTED}"


def _replace_cli_flag(match: re.Match[str]) -> str:
    flag = match.group(1)
    if not is_sensitive_key(flag):
        return match.group(0)
    return f"{flag} {REDACTED}"


def redact_text(text: str) -> str:
    """Scrub user home paths and sensitive secret tokens from output messages."""
    if not text:
        return text
    out = redact_path(text)
    out = _PRIVATE_KEY_RE.sub(REDACTED, out)
    out = _URL_CREDS_RE.sub(lambda m: f"{m.group(1)}{REDACTED}@", out)
    out = _AUTH_SCHEME_RE.sub(lambda m: f"{m.group(1)} {REDACTED}", out)
    out = _JSON_SECRET_KV_RE.sub(_replace_json_kv, out)
    out = _SECRET_KV_RE.sub(_replace_secret_kv, out)
    out = _CLI_SECRET_FLAG_RE.sub(_replace_cli_flag, out)
    out = _PROVIDER_TOKEN_RE.sub(REDACTED, out)
    return out
