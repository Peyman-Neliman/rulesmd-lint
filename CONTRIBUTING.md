# Contributing to rulesmd-lint

Thank you for contributing to **rulesmd-lint**!

## Development Setup

Requires Python `>=3.10`. Use an isolated virtual environment:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

## Running Local Verification

```powershell
$env:PYTHONUTF8 = "1"
.venv\Scripts\ruff.exe check src tests
.venv\Scripts\ruff.exe format --check src tests
.venv\Scripts\mypy.exe --strict src tests
.venv\Scripts\pytest.exe --cov=src/rulesmd_lint --cov-report=term-missing --cov-fail-under=90
.venv\Scripts\pip-audit.exe --local --skip-editable
```

## Adding or Extending a Diagnostic Rule

1. Define the rule metadata (`RMD0xx`) in `src/rulesmd_lint/rules.py`.
2. Implement deterministic, read-only analysis in `src/rulesmd_lint/analyzer.py`.
3. Ensure every finding passes through `redact_text()` so secrets and user home paths never leak.
4. Add unit tests (positive, negative, and canary redaction cases) under `tests/`.
5. Keep runtime dependencies at **zero** (Python standard library only).
