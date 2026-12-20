# rulesmd-lint

[![CI](https://github.com/Peyman-Neliman/rulesmd-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/Peyman-Neliman/rulesmd-lint/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/Peyman-Neliman/rulesmd-lint/blob/main/LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen.svg)](https://github.com/Peyman-Neliman/rulesmd-lint/blob/main/pyproject.toml)

**Read-only linter for repository coding-agent rule files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `copilot-instructions.md`) checking token budgets, broken local links, and directive conflicts.**

![rulesmd-lint terminal demo](https://raw.githubusercontent.com/Peyman-Neliman/rulesmd-lint/main/examples/demo.gif)

---

## Why rulesmd-lint?

Modern repositories routinely accumulate multiple coding-agent instruction files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `CODEX.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.github/copilot-instructions.md`, `.windsurfrules`) that get injected into every agent session:

- **Context bloat:** Oversized instruction files waste prompt tokens and degrade agent recall on the rules that matter.
- **Stale links & broken framing:** Deleted local doc links (`docs/architecture.md`) or unclosed ```` ``` ```` code fences cause agents to hallucinate or misread instructions.
- **Cross-file drift & conflicts:** `AGENTS.md` mandates `pnpm` while `CLAUDE.md` still mandates `npm`, or copied sections drift silently across files.
- **Accidental leaks & unsafe commands:** Developers paste local paths (`C:\Users\<name>\...`), API tokens, or dangerous snippets (`curl ... | bash`, `--no-verify`, `verify=False`) into rule files committed to git.

`rulesmd-lint` audits repository coding-agent rule files **100% offline and strictly read-only**—zero network calls, zero runtime dependencies, never executes embedded shell snippets, never walks outside `--root`, and emits crisp terminal tables, schema-versioned JSON, or GitHub Code Scanning SARIF 2.1.0.

---

## Installation

Requires Python `>=3.10` (stdlib only):

```powershell
pip install rulesmd-lint

# Or install directly from a local checkout:
pip install .
```

---

## Quickstart

```powershell
# Auto-discover and check coding-agent rule files in a repository root
rulesmd-lint check --root examples/clean_repo

# Check a multi-file repository for broken links, leaks, conflicts, and unsafe directives
rulesmd-lint check --root examples/broken_repo

# Enforce strict token/line budgets (promotes RMD002 warnings to errors and fails on any warning)
rulesmd-lint check --root . --max-tokens 2000 --max-lines 250 --strict

# Check specific files explicitly or disable individual rules
rulesmd-lint check --file AGENTS.md CLAUDE.md --disable RMD005

# Emit schema-versioned JSON or GitHub Code Scanning SARIF 2.1.0 in CI
rulesmd-lint check --root examples/broken_repo --format json
rulesmd-lint check --root examples/broken_repo --format sarif

# List all built-in diagnostic rules (RMD001-RMD007)
rulesmd-lint rules
```

### Auto-Discovered Rule Files (Strictly Scoped to `--root`)

`rulesmd-lint` auto-discovers standard agent instruction files strictly inside `--root` (and rejects symlinks escaping `--root`):

- `AGENTS.md`, `CLAUDE.md`, `CODEX.md`, `GEMINI.md`
- `.cursorrules`, `.cursor/rules/*.mdc`
- `.github/copilot-instructions.md`
- `.windsurfrules`
- Or pass explicit paths via `--file FILE ...`

### Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Clean — no error findings (warnings allowed unless `--strict`) |
| `1` | Lint failure — one or more `ERROR` findings (or any `WARNING` under `--strict`) |
| `2` | Operational error — missing `--root`/`--file`, no rule files discovered, or invalid flags/rule IDs |

---

## Verified Live CLI Output

All outputs below were captured verbatim from running `rulesmd-lint`.

### 1. Clean Repository (`PASS`, `exit 0`)

```powershell
rulesmd-lint check --root examples/clean_repo
```

<!-- verify-cli: check --root examples/clean_repo -->
```text
rulesmd-lint v0.1.1 | root=examples/clean_repo | files=1 | lines=14 | tokens=152 (budget: 2,500 tok / 300 lines)
------------------------------------------------------------------------------
PATH       LINES  TOKENS  BYTES  ERRORS  WARNINGS  STATUS
------------------------------------------------------------------------------
AGENTS.md     14     152    513       0         0  OK
------------------------------------------------------------------------------
TOTAL         14     152    513       0         0  PASS
PASS: 1 file checked (152 est. tokens, 14 lines); 0 error(s), 0 warning(s).
```

### 2. Multi-File Broken Repository (`FAIL`, `exit 1`)

```powershell
rulesmd-lint check --root examples/broken_repo
```

<!-- verify-cli: check --root examples/broken_repo -->
```text
rulesmd-lint v0.1.1 | root=examples/broken_repo | files=2 | lines=26 | tokens=188 (budget: 2,500 tok / 300 lines)
------------------------------------------------------------------------------
PATH       LINES  TOKENS  BYTES  ERRORS  WARNINGS  STATUS
------------------------------------------------------------------------------
AGENTS.md     17     124    427       3         1  FAIL
CLAUDE.md      9      64    222       1         2  FAIL
------------------------------------------------------------------------------
TOTAL         26     188    649       4         3  FAIL

SEVERITY  RULE    LOCATION      MESSAGE
----------------------------------------------------------------------------------------------------------------
ERROR     RMD001  AGENTS.md:3   Broken local link target 'docs/architecture.md' (file not found).
ERROR     RMD003  AGENTS.md:16  Hardcoded secret detected for 'OPENAI_API_KEY' ([REDACTED]).
ERROR     RMD003  CLAUDE.md:9   Local machine user path leaked ([REDACTED]); use repo-relative paths.
ERROR     RMD007  AGENTS.md:17  Unsafe remote script pipe to shell detected; download and verify scripts instead.
WARNING   RMD004  CLAUDE.md:5   Conflict (js_package_manager): AGENTS.md:7 'pnpm' vs CLAUDE.md:5 'npm'.
WARNING   RMD005  CLAUDE.md:3   Duplicate heading 'Package Management' also in AGENTS.md:5 (config drift risk).
WARNING   RMD006  AGENTS.md:15  Unclosed fenced code block at line 15 (corrupts prompt framing).
----------------------------------------------------------------------------------------------------------------
FAIL: 2 files checked (188 est. tokens, 26 lines) | 4 error(s), 3 warning(s).
```

### 3. Built-In Diagnostic Rules (`rules`)

```powershell
rulesmd-lint rules
```

<!-- verify-cli: rules -->
```text
RULE    SEVERITY  CATEGORY  TITLE
-------------------------------------------------------------------------------
RMD001  ERROR     links     Broken local file reference
RMD002  WARNING   budget    Rule file exceeds line or token budget
RMD003  ERROR     security  Hardcoded secret or local user home path leaked
RMD004  WARNING   conflict  Structural directive conflict across or within rule files
RMD005  WARNING   drift     Duplicate Markdown headings or near-duplicate instruction blocks
RMD006  WARNING   hygiene   Empty rule file, UTF-8 BOM prefix, or unclosed code fence
RMD007  ERROR     safety    Unsafe prompt or command directive pattern
```

---

## Diagnostic Rules

| Rule | Default Severity | Threshold / Behavior | What It Checks |
| :---: | :---: | :--- | :--- |
| `RMD001` | `ERROR` | Repo-scoped resolution | Broken relative Markdown links `[text](path)`, reference links, or inline local file paths (skips `http://`, `https://`, `mailto:`, `#anchor`, `<placeholders>`) |
| `RMD002` | `WARNING` (`ERROR` on `--strict`) | `--max-tokens` (`2500`), `--max-lines` (`300`) | Oversized rule files that waste prompt budget and degrade recall |
| `RMD003` | `ERROR` | Always redacted (`[REDACTED]`) | Hardcoded plaintext secrets, API tokens, private keys, URL credentials, or local machine user home paths (`C:\Users\<name>\`, `/Users/<name>/`, `/home/<name>/`) |
| `RMD004` | `WARNING` | Negation-aware | Conflicting mandatory directives across/within rule files (`npm`/`pnpm`/`yarn`/`bun`, `pip`/`uv`/`poetry`, `tabs`/`spaces`, `pytest`/`unittest`, `vitest`/`jest`, quotes, semicolons) |
| `RMD005` | `WARNING` | Jaccard `>= 75%` | Duplicate Markdown headings or near-duplicate instruction blocks across rule files (config drift risk) |
| `RMD006` | `WARNING` | UTF-8 BOM-safe | Empty rule files, UTF-8 BOM prefixes (`EF BB BF`), or unclosed fenced code blocks (```` ``` ```` / `~~~`) |
| `RMD007` | `ERROR` | Prohibition-aware | Unsafe command directives (`curl ... \| bash`, `--no-verify`, `rm -rf /`, `verify=False`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `chmod 777`, force-push to `main`) |

---

## Security & Privacy Guarantees

- **Strictly offline & read-only:** Never makes network calls, never writes or modifies files, never executes shell snippets inside Markdown, and never walks outside `--root`.
- **Automatic redaction (`[REDACTED]`):** Secret patterns (`KEY`, `TOKEN`, `SECRET`, `PASS`, `AUTH`, `CREDENTIAL`, `BEARER`, `PRIVATE`, `DSN`, `WEBHOOK`, `COOKIE`), provider tokens, URL credentials, PEM headers, and local user home paths are scrubbed across `table`, `json`, `sarif`, and `stderr` outputs, enforced by automated canary tests. See [`SECURITY.md`](SECURITY.md).

---

## Roadmap to `v1.0.0`

- **`v0.1.0`:** Core `check`, `rules`, and `version` CLI; auto-discovery of 8 coding-agent rule formats; deterministic `RMD001`–`RMD007`; `table`/`json`/`sarif` outputs; zero runtime dependencies.
- **`v0.2.0`:** Optional `.rulesmd-lint.toml` project config for custom budgets, per-file rule overrides, and monorepo sub-package discovery.
- **`v0.5.0`:** YAML frontmatter schema validation for `.cursor/rules/*.mdc` (`globs`, `alwaysApply`, `description`) and cross-file include verification.
- **`v1.0.0`:** Stabilized `schema_version: "1.0"` JSON contract and long-term SemVer guarantee.

---

## License

[MIT](LICENSE) © 2026 Peyman-Neliman
