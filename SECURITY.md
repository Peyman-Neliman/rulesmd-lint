# Security Policy

## Threat Model & Safety Guarantees

`rulesmd-lint` is designed as an offline, strictly read-only linter for coding-agent rule files:

1. **Zero Network Calls:** `rulesmd-lint` never contacts external URLs, never downloads tokenizers, and never phones home.
2. **Zero Filesystem Writes:** `rulesmd-lint` never modifies, creates, or deletes files in the target repository.
3. **Zero Command Execution:** Never spawns subprocesses and never executes shell snippets or code blocks found inside Markdown rule files.
4. **Strict Repository Scoping:** Auto-discovery is strictly bounded to the target `--root` directory (symlinks resolving outside `--root` are rejected) and never walks into user home directories.
5. **Secret & Home-Path Redaction:** Hardcoded secrets (`KEY`, `TOKEN`, `SECRET`, `PASS`, `AUTH`, `CREDENTIAL`, `BEARER`, `PRIVATE`, `DSN`, `WEBHOOK`, `COOKIE`), provider tokens, private key headers, URL credentials, and local machine user home paths (`C:\Users\<name>\`, `/Users/<name>/`, `/home/<name>/`) are redacted as `[REDACTED]` across `table`, `json`, `sarif`, and `stderr` outputs, enforced by automated canary tests.
6. **Bounded File Reads & Zero Runtime Dependencies:** Individual file reads are capped at 5 MiB; Python standard library only.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please report security issues privately via GitHub Private Vulnerability Reporting:
`https://github.com/Peyman-Neliman/rulesmd-lint/security/advisories/new`
