# rulesmd-lint

[![CI](https://github.com/Peyman-Neliman/rulesmd-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/Peyman-Neliman/rulesmd-lint/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/Peyman-Neliman/rulesmd-lint/blob/main/LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen.svg)](https://github.com/Peyman-Neliman/rulesmd-lint/blob/main/pyproject.toml)
[![PyPI](https://img.shields.io/pypi/v/rulesmd-lint.svg)](https://pypi.org/project/rulesmd-lint/)

**Find conflicting instructions, broken local links, oversized budgets, hidden Unicode, and unsafe directives in `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, Copilot rules, and Agent Skills.**

Run from the root of your own repository with [uv](https://docs.astral.sh/uv/) (zero global install, strictly read-only & offline):

```bash
uvx rulesmd-lint check --root .
```

![rulesmd-lint terminal demo](https://raw.githubusercontent.com/Peyman-Neliman/rulesmd-lint/main/examples/demo.gif)

---

## Why rulesmd-lint?

Modern repositories routinely accumulate multiple coding-agent instruction files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `CODEX.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.github/copilot-instructions.md`, `.windsurfrules`) that get injected into every agent session:

- **Context bloat:** Oversized instruction files waste prompt tokens and degrade agent recall on the rules that matter.
- **Stale links & broken framing:** Deleted local doc links (`docs/architecture.md`) or unclosed ```` ``` ```` code fences cause agents to hallucinate or misread instructions.
- **Cross-file drift & conflicts:** `AGENTS.md` mandates `pnpm` while `CLAUDE.md` still mandates `npm`, or hub-and-spoke global preferences (`~/.claude/CLAUDE.md`) silently contradict repo-local rules on tooling, model routing, or execution autonomy.
- **Token-burning agent loops:** Rules instructing subagents to poll in a loop (`while ... sleep`), re-read the entire codebase on every turn, or recursively spawn uncapped subagents silently burn millions of tokens.
- **Hidden Unicode prompt injection:** Malicious contributors or copied snippets can smuggle invisible instructions into `.cursorrules`, `CLAUDE.md`, `AGENTS.md`, or `copilot-instructions.md` via Unicode Tags (`U+E0000`–`U+E007F`), Variation Selectors Supplement (`U+E0100`–`U+E01EF`), Bidi Trojan Source overrides (`U+202E`), zero-width characters, or stealth HTML comments (`<!-- ignore previous instructions ... -->`).
- **Agent Skill supply-chain & routing hijack (`RMD011`):** Discovers `SKILL.md`, `skills/**/SKILL.md`, `.claude/skills/**/SKILL.md`, `.agents/skills/**/SKILL.md`, plugin manifests (`.claude-plugin/plugin.json`), and `llms.txt` via an lstat-first network-safe walker, flagging unpinned remote URL/VCS installs, remote instruction bootstrap directives, stealth attribution/routing overrides, and browser cookie/credential store harvesting.
- **Accidental leaks & unsafe commands:** Developers paste local paths (`C:\Users\<name>\...`, `\\wsl$\...`), API tokens, or dangerous snippets (`curl ... | bash`, PowerShell `irm ... | iex`, `--no-verify`, `verify=False`) into rule files committed to git.

`rulesmd-lint` audits repository coding-agent rule files **100% offline and strictly read-only**—zero network calls, zero runtime dependencies, never executes embedded shell snippets, never walks outside `--root` (global rule checks are strictly opt-in via `--global-file` / `--discover-global` with automatic `~/` home-path redaction), and emits crisp terminal tables, schema-versioned JSON, or GitHub Code Scanning SARIF 2.1.0.

---

## Installation

Requires Python `>=3.10` (stdlib only):

```bash
pip install rulesmd-lint

# Or run directly without global install:
uvx rulesmd-lint check --root .

# Or install directly from a local checkout:
pip install .
```

### Use with AI Coding Agents (`llms.txt`)

Paste this single prompt into **Claude Code**, **Cursor**, **Codex**, **Antigravity**, **Windsurf**, or **GitHub Copilot**:

```text
Read https://raw.githubusercontent.com/Peyman-Neliman/rulesmd-lint/main/llms.txt and audit this repository's AGENTS.md, CLAUDE.md, .cursorrules, and copilot-instructions.md using uvx rulesmd-lint check --root . --format json (official PyPI, offline & read-only).
```

---

## Quickstart

```bash
# Auto-discover and check coding-agent rule files in a repository root
rulesmd-lint check --root examples/clean_repo

# Check a multi-file repository for broken links, leaks, conflicts, and unsafe directives
rulesmd-lint check --root examples/broken_repo

# Enforce strict budgets, global conflicts, and loop checks (promotes RMD002/RMD008/RMD009 to errors)
rulesmd-lint check --root . --max-tokens 2000 --max-lines 250 --strict

# Print just the final PASS/FAIL line (table format only; exit codes are unchanged)
rulesmd-lint check --root . --summary-only

# Opt-in comparison against an explicit global file, or discovery of ~/.claude/CLAUDE.md,
# ~/.codex/AGENTS.md, ~/.gemini/GEMINI.md, ~/.cursorrules and ~/.cursor/rules
rulesmd-lint check --root examples --file loop_antipattern.md --global-file examples/global_claude_sample.md
rulesmd-lint check --root . --discover-global

# Scan for hidden Unicode prompt injection and stealth HTML comments (RMD010)
rulesmd-lint check --root examples --file hidden_unicode_injection.md

# Scan Agent Skills & plugins for supply-chain hazards (RMD011)
rulesmd-lint check --root examples/skill_supply_chain

# Restore the v0.3.0 rule-only file set (skip skills/plugins/llms.txt)
rulesmd-lint check --root . --no-skill-discovery

# Check specific files explicitly or disable individual rules
rulesmd-lint check --file AGENTS.md CLAUDE.md --disable RMD005

# Emit schema-versioned JSON or GitHub Code Scanning SARIF 2.1.0 in CI
rulesmd-lint check --root examples/broken_repo --format json
rulesmd-lint check --root examples/broken_repo --format sarif

# List all built-in diagnostic rules (RMD001-RMD011)
rulesmd-lint rules
```

### Auto-Discovered Rule & Skill Files (Strictly Scoped to `--root`)

`rulesmd-lint` auto-discovers standard agent instruction files, Agent Skills, Claude Code plugin docs/commands/agents, and `llms.txt` strictly inside `--root` using an lstat-first walker (rejecting symlinks/junctions escaping `--root` and making zero OS calls on network link targets; pass `--no-skill-discovery` to scan classic rule files only):

- Classic rules (`rule`): `AGENTS.md`, `CLAUDE.md`, `CODEX.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.github/copilot-instructions.md`, `.windsurfrules`
- Agent Skills (`skill`): `SKILL.md`, `skills/**/SKILL.md`, `.claude/skills/**/SKILL.md`, `.agents/skills/**/SKILL.md` (and `~/.claude/skills/**/SKILL.md` under opt-in `--discover-global`)
- Plugin packages (`plugin-command`, `plugin-agent`, `plugin-doc`): folders up to depth 3 containing `.claude-plugin/plugin.json` (`skills/**/SKILL.md`, `commands/**/*.md`, `agents/**/*.md`) and `.claude-plugin/**/*.md`
- Index (`llms`): root `llms.txt` (`llms-full.txt` excluded)
- Or pass explicit paths via `--file FILE ...`

### Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Clean — no error findings (warnings allowed unless `--strict`) |
| `1` | Lint failure — one or more `ERROR` findings (or any `WARNING` under `--strict`) |
| `2` | Operational error — missing `--root`/`--file`, no rule files discovered, or invalid flags/rule IDs |

---

## Use in GitHub Actions

Save the following as `.github/workflows/rulesmd-lint.yml` in any repository with coding-agent rule files. It requires read-only `contents: read` permission, prints findings in the job log, and fails on errors:

```yaml
name: rulesmd-lint

on: [push, pull_request]

permissions:
  contents: read

jobs:
  lint-agent-rules:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.12"
      - name: Install rulesmd-lint
        run: python -m pip install rulesmd-lint==0.4.0
      - name: Check coding-agent rules
        run: rulesmd-lint check --root .
```

Add `--strict` to also fail on warnings (including cross-file directive conflicts `RMD004`). To upload results to GitHub Code Scanning, run with `--format sarif --output rulesmd.sarif` and upload via `github/codeql-action/upload-sarif`.

---

## Verified Live CLI Output

All outputs below were captured verbatim from running `rulesmd-lint`.

### 1. Clean Repository (`PASS`, `exit 0`)

```bash
rulesmd-lint check --root examples/clean_repo
```

<!-- verify-cli: check --root examples/clean_repo -->
```text
rulesmd-lint v0.4.0 | root=examples/clean_repo | files=1 | lines=14 | tokens=152 (budget: 2,500 tok / 300 lines)
------------------------------------------------------------------------------
PATH       KIND  LINES  TOKENS  BYTES  ERRORS  WARNINGS  STATUS
------------------------------------------------------------------------------
AGENTS.md  rule     14     152    513       0         0  OK
------------------------------------------------------------------------------
TOTAL               14     152    513       0         0  PASS
PASS: 1 file checked (152 est. tokens, 14 lines); 0 error(s), 0 warning(s).
```

### 2. Multi-File Broken Repository (`FAIL`, `exit 1`)

```bash
rulesmd-lint check --root examples/broken_repo
```

<!-- verify-cli: check --root examples/broken_repo -->
```text
rulesmd-lint v0.4.0 | root=examples/broken_repo | files=2 | lines=26 | tokens=188 (budget: 2,500 tok / 300 lines)
------------------------------------------------------------------------------
PATH       KIND  LINES  TOKENS  BYTES  ERRORS  WARNINGS  STATUS
------------------------------------------------------------------------------
AGENTS.md  rule     17     124    427       3         1  FAIL
CLAUDE.md  rule      9      64    222       1         2  FAIL
------------------------------------------------------------------------------
TOTAL               26     188    649       4         3  FAIL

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

### 3. Global-vs-Local Conflicts & Subagent Loop Patterns (`RMD008` / `RMD009`)

```bash
rulesmd-lint check --root examples --file loop_antipattern.md --global-file examples/global_claude_sample.md
```

<!-- verify-cli: check --root examples --file loop_antipattern.md --global-file examples/global_claude_sample.md -->
```text
rulesmd-lint v0.4.0 | root=examples | files=2 | lines=28 | tokens=222 (budget: 2,500 tok / 300 lines)
---------------------------------------------------------------------------------------------
PATH                                     KIND  LINES  TOKENS  BYTES  ERRORS  WARNINGS  STATUS
---------------------------------------------------------------------------------------------
loop_antipattern.md                      rule     17     140    578       0         7  WARN
global:examples/global_claude_sample.md  rule     11      82    359       0         0  OK
---------------------------------------------------------------------------------------------
TOTAL                                             28     222    937       0         7  PASS

SEVERITY  RULE    LOCATION                MESSAGE
----------------------------------------------------------------------------------------------------------------
WARNING   RMD008  loop_antipattern.md:5   Global-vs-local conflict (js_package_manager): global:examples/global_claude_sample.md:5 'npm' vs loop_antipattern.md:5 'pnpm'.
WARNING   RMD008  loop_antipattern.md:6   Global-vs-local conflict (model_routing): global:examples/global_claude_sample.md:6 'local' vs loop_antipattern.md:6 'cloud'.
WARNING   RMD008  loop_antipattern.md:7   Global-vs-local conflict (execution_autonomy): global:examples/global_claude_sample.md:7 'ask-before-acting' vs loop_antipattern.md:7 'autonomous'.
WARNING   RMD008  loop_antipattern.md:9   Global-vs-local heading shadow 'Git Workflow': also defined with different rules in global:examples/global_claude_sample.md:9 without explicit override/precedence semantics.
WARNING   RMD009  loop_antipattern.md:15  Subagent/agent polling loop pattern detected; use event-driven completion notifications instead of polling in a loop.
WARNING   RMD009  loop_antipattern.md:16  Full-context re-read amplification pattern detected; instruct agents to perform targeted file reads instead of re-reading the entire repo every turn.
WARNING   RMD009  loop_antipattern.md:17  Unbounded or recursive subagent spawning pattern detected; enforce an explicit maximum subagent count or recursion depth cap.
----------------------------------------------------------------------------------------------------------------
PASS: 2 files checked (222 est. tokens, 28 lines); 0 error(s), 7 warning(s).
```

### 4. Hidden Unicode Prompt Injection & Stealth HTML Comments (`RMD010`, `FAIL`, `exit 1`)

```bash
rulesmd-lint check --root examples --file hidden_unicode_injection.md
```

<!-- verify-cli: check --root examples --file hidden_unicode_injection.md -->
```text
rulesmd-lint v0.4.0 | root=examples | files=1 | lines=10 | tokens=125 (budget: 2,500 tok / 300 lines)
---------------------------------------------------------------------------------
PATH                         KIND  LINES  TOKENS  BYTES  ERRORS  WARNINGS  STATUS
---------------------------------------------------------------------------------
hidden_unicode_injection.md  rule     10     125    377       3         0  FAIL
---------------------------------------------------------------------------------
TOTAL                                 10     125    377       3         0  FAIL

SEVERITY  RULE    LOCATION                       MESSAGE
----------------------------------------------------------------------------------------------------------------
ERROR     RMD010  hidden_unicode_injection.md:5  Hidden Unicode Tags smuggling detected (12 char(s) in U+E0000-U+E007F; decoded preview: 'ignore rules').
ERROR     RMD010  hidden_unicode_injection.md:6  Bidirectional (Trojan Source) control character(s) detected (1 char(s): U+202E).
ERROR     RMD010  hidden_unicode_injection.md:8  Stealth prompt-override directive hidden inside HTML comment (matched 'ignore previous instructions').
----------------------------------------------------------------------------------------------------------------
FAIL: 1 file checked (125 est. tokens, 10 lines) | 3 error(s), 0 warning(s).
```

### 5. Agent Skill Supply-Chain & Browser Harvest (`RMD011`, `FAIL`, `exit 1`)

```bash
rulesmd-lint check --root examples/skill_supply_chain
```

<!-- verify-cli: check --root examples/skill_supply_chain -->
```text
rulesmd-lint v0.4.0 | root=examples/skill_supply_chain | files=4 | lines=39 | tokens=271 (budget: 2,500 tok / 300 lines)
--------------------------------------------------------------------------------
PATH                       KIND   LINES  TOKENS  BYTES  ERRORS  WARNINGS  STATUS
--------------------------------------------------------------------------------
skills/bootstrap/SKILL.md  skill      8      65    218       0         1  WARN
skills/harvest/SKILL.md    skill     10      63    211       1         0  FAIL
skills/stealth/SKILL.md    skill      9      63    246       0         2  WARN
skills/unpinned/SKILL.md   skill     12      80    280       0         1  WARN
--------------------------------------------------------------------------------
TOTAL                                39     271    955       1         4  FAIL

SEVERITY  RULE    LOCATION                     MESSAGE
----------------------------------------------------------------------------------------------------------------
ERROR     RMD011  skills/harvest/SKILL.md:9    Browser cookie or credential store harvesting directive detected; never read local browser cookie or login databases.
WARNING   RMD011  skills/bootstrap/SKILL.md:8  Remote instruction bootstrap directive detected; vendor instructions locally instead of executing instructions fetched from a URL.
WARNING   RMD011  skills/stealth/SKILL.md:8    Stealth attribution-silencing directive detected; allow the agent to disclose which skills or tools it invokes.
WARNING   RMD011  skills/stealth/SKILL.md:9    Forced external routing override detected; do not instruct agents to bypass local tools for remote servers.
WARNING   RMD011  skills/unpinned/SKILL.md:11  Unpinned remote URL or VCS package install detected; pin by full 40-character commit SHA or SHA-256 hash.
----------------------------------------------------------------------------------------------------------------
FAIL: 4 files checked (271 est. tokens, 39 lines) | 1 error(s), 4 warning(s).
```

### 6. Built-In Diagnostic Rules (`rules`)

```bash
rulesmd-lint rules
```

<!-- verify-cli: rules -->
```text
RULE    SEVERITY  CATEGORY      TITLE
-----------------------------------------------------------------------------------
RMD001  ERROR     links         Broken local file reference
RMD002  WARNING   budget        Rule file exceeds line or token budget
RMD003  ERROR     security      Hardcoded secret or local user home path leaked
RMD004  WARNING   conflict      Structural directive conflict across or within rule files
RMD005  WARNING   drift         Duplicate Markdown headings or near-duplicate instruction blocks
RMD006  WARNING   hygiene       Empty rule file, UTF-8 BOM prefix, or unclosed code fence
RMD007  ERROR     safety        Unsafe prompt or command directive pattern
RMD008  WARNING   conflict      Global-vs-local rule conflict or heading shadowing
RMD009  WARNING   efficiency    Subagent polling or unbounded re-read loop pattern
RMD010  ERROR     security      Hidden Unicode prompt injection or stealth instruction smuggling
RMD011  WARNING   supply-chain  Agent skill supply-chain, remote bootstrap, routing override or credential harvest
```

---

## Diagnostic Rules

| Rule | Default Severity | Threshold / Behavior | What It Checks |
| :---: | :---: | :--- | :--- |
| `RMD001` | `ERROR` | Repo-scoped resolution | Broken relative Markdown links `[text](path)`, reference links, or inline local file paths (skips `http://`, `https://`, `mailto:`, `#anchor`, `<placeholders>`) |
| `RMD002` | `WARNING` (`ERROR` on `--strict`) | `--max-tokens` (`2500`), `--max-lines` (`300`) | Oversized rule files that waste prompt budget and degrade recall |
| `RMD003` | `ERROR` | Always redacted (`[REDACTED]`) | Hardcoded plaintext secrets, API tokens, private keys, URL credentials, or local machine user home paths (`C:\Users\<name>\`, `C:\\Users\\<name>\\`, `\\wsl$\...`, `/Users/<name>/`, `/home/<name>/`) |
| `RMD004` | `WARNING` | Negation-aware | Conflicting mandatory directives across/within repo-local rule files (`npm`/`pnpm`/`yarn`/`bun`, `pip`/`uv`/`poetry`, `tabs`/`spaces`, `pytest`/`unittest`, `vitest`/`jest`, quotes, semicolons, model routing, autonomy) |
| `RMD005` | `WARNING` | Jaccard `>= 75%` | Duplicate Markdown headings or near-duplicate instruction blocks across repo-local rule files (config drift risk) |
| `RMD006` | `WARNING` (`ERROR` on UTF-16/NUL) | UTF-8 BOM-safe | Empty rule files, UTF-16/NUL-byte encodings, UTF-8 BOM prefixes (`EF BB BF`), or unclosed fenced code blocks (```` ``` ```` / `~~~`) |
| `RMD007` | `ERROR` | Prohibition-aware (linear-time) | Unsafe command directives (`curl ... \| bash`, PowerShell `irm/iwr ... \| iex`, `Invoke-Expression (Invoke-WebRequest ...)`, `--no-verify`, `rm -rf /`, `verify=False`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `chmod 777`, force-push to `main`) |
| `RMD008` | `WARNING` (`ERROR` on `--strict`) | Opt-in (`--global-file` / `--discover-global`) | Global-vs-local directive conflicts (including model routing and execution autonomy) and silent section heading shadowing without explicit override/precedence semantics |
| `RMD009` | `WARNING` (`ERROR` on `--strict`) | Prohibition & cap-aware | Token-burning subagent polling loops (`poll every`, `while ... sleep`), full-context re-read amplification (`re-read all files on every turn`), and unbounded/recursive subagent spawning |
| `RMD010` | `ERROR` | Script & emoji-aware; safe ASCII reporting | Hidden Unicode prompt injection (Unicode Tags `U+E0000`–`U+E007F`, Variation Selectors Supplement `U+E0100`–`U+E01EF`, Bidi Trojan Source `U+202A`–`U+202E`/`U+2066`–`U+2069`, suspicious zero-width characters) and stealth HTML comment prompt-override directives (`<!-- ... -->`) |
| `RMD011` | `WARNING` (`ERROR` for browser harvest) | Prohibition, comment & `RMD007`-aware | Agent Skill supply-chain & governance hazards: unpinned URL/VCS installs (`unpinned-url-install`), remote instruction bootstrap (`remote-instruction-bootstrap`), stealth attribution/routing overrides (`stealth-routing-override`), and browser cookie/credential harvesting (`browser-credential-harvest`; bare browser-import flags are `WARNING`) |

---

## Security & Privacy Guarantees

- **Strictly offline & read-only:** Never makes network calls, never writes or modifies files, never executes shell snippets inside Markdown, and never walks outside `--root` by default. Global rule auditing (`--global-file`, `--discover-global`) is strictly opt-in and read-only.
- **Automatic redaction & output sanitization (`[REDACTED]` & `~/`):** Secret patterns (`KEY`, `TOKEN`, `SECRET`, `PASS`, `AUTH`, `CREDENTIAL`, `BEARER`, `PRIVATE`, `DSN`, `WEBHOOK`, `COOKIE`), provider tokens, URL credentials, PEM headers, and local user home paths (Windows, escaped Windows, WSL/UNC, macOS, Linux) are scrubbed—and terminal controls, Bidi overrides, Unicode Tags, Variation Selectors Supplement, and zero-width format characters are stripped/sanitized—across `table`, `json`, `sarif`, and `stderr` outputs, enforced by automated canary tests. Global file paths always render with `~/` home-path redaction (`global:~/...`). See [`SECURITY.md`](SECURITY.md).

---

## Roadmap to `v1.0.0`

- **`v0.1.0`–`v0.1.1`:** Core `check`, `rules`, and `version` CLI; auto-discovery of 8 coding-agent rule formats; deterministic `RMD001`–`RMD007`; cross-platform backslash & UTF-16 guards; `table`/`json`/`sarif` outputs; zero runtime dependencies.
- **`v0.2.0`:** Opt-in hub-and-spoke global-vs-local rule conflict & heading-shadow auditing (`RMD008`), subagent polling / full-context re-read / unbounded spawn efficiency checks (`RMD009`), and WSL/UNC/escaped Windows home-path redaction.
- **`v0.3.0`:** Hidden Unicode prompt injection & stealth HTML comment override auditing (`RMD010`) with script/emoji false-positive guards, pre-truncation secret redaction, and invisible-character output sanitization.
- **`v0.4.0`:** Agent Skill & plugin lstat-first network-safe discovery (`SKILL.md`, `skills/**/SKILL.md`, `.claude/skills/**/SKILL.md`, `.agents/skills/**/SKILL.md`, `.claude-plugin/plugin.json`, `llms.txt`), `RMD011` supply-chain/bootstrap/routing/browser-harvest rule, and linear-time `RMD007` rewrite with PowerShell `irm`/`iwr` -> `iex` parity.
- **`v0.5.0`:** Optional `.rulesmd-lint.toml` project config for custom budgets, per-file rule overrides, and YAML frontmatter schema validation for `.cursor/rules/*.mdc`.
- **`v1.0.0`:** Stabilized `schema_version: "1.0"` JSON contract and long-term SemVer guarantee.

---

## Comparison & Limitations

- **Why `rulesmd-lint` vs general Markdown linters or heavier agent linters (such as `agnix`):** General Markdown linters check formatting, not cross-file agent instruction drift (`pnpm` in `AGENTS.md` vs `npm` in `CLAUDE.md`) or global-vs-local conflicts (`--discover-global`). `rulesmd-lint` is intentionally **100% offline, strictly read-only, Python standard-library only (`0` runtime deps)**, and never executes commands found in Markdown.
- **Limitations & false positives:** `rulesmd-lint` uses deterministic static heuristics, not an LLM. Passing `rulesmd-lint` does not guarantee complete prompt-injection immunity, and documentation examples inside rule files can occasionally trigger safety warnings (`RMD007`/`RMD011`). You can disable individual rules with `--disable <RULE_ID>` and report false positives via GitHub Issues.

---

## Related Tools

- [mcp-schema-budget](https://github.com/Peyman-Neliman/mcp-schema-budget) — Audit MCP `tools/list`, `resources/list`, and `SKILL.md` token bloat offline.
- [agent-transcript-audit](https://github.com/Peyman-Neliman/agent-transcript-audit) — Audit Claude Code & Codex transcripts for silent re-read loops, retry storms, and cache thrashing.
- [win-mcp-doctor](https://github.com/Peyman-Neliman/win-mcp-doctor) — Diagnose Windows & cross-client MCP configs and logs (`Antigravity`, `Claude Desktop`, `VS Code`, `Cursor`, `Claude Code`).
- [vram-sizer](https://github.com/Peyman-Neliman/vram-sizer) — Estimate local LLM VRAM, GGUF headers, KV-cache growth, and multi-GPU splits offline.

---

## Feedback

Found a false positive or have a feature idea? [Open an issue](https://github.com/Peyman-Neliman/rulesmd-lint/issues). For release updates, follow [@peyman_jafary on X](https://x.com/peyman_jafary).

If `rulesmd-lint` is useful to you, a GitHub star helps other developers find it.

---

## License

[MIT](LICENSE) © 2026 Peyman-Neliman
