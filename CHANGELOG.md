# Changelog

All notable changes to **rulesmd-lint** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-20

### Fixed
- `RMD001` resolves backslash link targets (`docs\guide.md`) identically on Windows and Linux and warns that they are not portable; previously the same repo passed on `windows-latest` and failed on `ubuntu-latest`.
- `RMD001` reports absolute machine paths (`C:\...`, `\\server\share`) as errors on every OS.
- `RMD006` reports UTF-16 (PowerShell 5.1 `>` / `Out-File`) and NUL-byte rule files as errors; previously they were decoded as garbage and passed.

## [0.1.0] - 2026-12-20

### Added
- Initial zero-dependency (`stdlib`-only) CLI for linting coding-agent rule files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `CODEX.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.github/copilot-instructions.md`, `.windsurfrules`).
- Seven deterministic diagnostic rules (`RMD001`–`RMD007`): broken local file references, token/line budget checks, hardcoded secret & local user path detection with `[REDACTED]` scrubbing, cross-file/intra-file structural directive conflicts, duplicate headings & near-duplicate instruction blocks, empty/BOM/unclosed fenced code blocks, and unsafe command/prompt directive patterns.
- CLI subcommands `check`, `rules`, and `version` (`--version`) with `table`, `json` (`schema_version: "1.0"`), and GitHub Code Scanning `sarif` (2.1.0) formatters.
- Strict `--root` scoping (no traversal outside target directory), UTF-8 BOM-safe parsing, Windows UTF-8 stdout/stderr guards, and automated secret redaction canary tests.
