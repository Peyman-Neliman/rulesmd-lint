# Synthetic Examples

This directory contains self-contained synthetic repositories for testing and demonstrating `rulesmd-lint` offline with zero real credentials or user data:

- [`clean_repo/`](clean_repo/) — Valid `AGENTS.md` linking to [`docs/style.md`](clean_repo/docs/style.md) with consistent tooling directives and safe environment-variable placeholders (exits `0`).
- [`broken_repo/`](broken_repo/) — Synthetic multi-file repo (`AGENTS.md` + `CLAUDE.md`) demonstrating:
  - `RMD001` broken local Markdown link (`docs/architecture.md`)
  - `RMD003` hardcoded synthetic token (`FAKE_EXAMPLE_TOKEN_0000000000`, redacted as `[REDACTED]`) and leaked Windows user path (`C:\Users\devuser\...`, redacted as `[REDACTED]`)
  - `RMD004` cross-file package-manager directive conflict (`pnpm` vs `npm`)
  - `RMD005` duplicate headings across `AGENTS.md` and `CLAUDE.md`
  - `RMD006` unclosed fenced code block
  - `RMD007` unsafe `curl ... | bash` directive
- [`demo.gif`](demo.gif) — 10-second live terminal capture running `rulesmd-lint check` on both example repositories.

## Try Locally

```powershell
rulesmd-lint check --root examples/clean_repo
rulesmd-lint check --root examples/broken_repo
rulesmd-lint check --root examples/broken_repo --format sarif
```
