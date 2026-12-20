## Summary

- What does this PR change and why?

## Quality & Safety Checklist

- [ ] Zero runtime dependencies preserved (stdlib-only)
- [ ] Read-only, strict `--root` scoping, zero command execution, and secret/home-path redaction preserved
- [ ] `ruff check src tests` and `ruff format --check src tests` pass
- [ ] `mypy --strict src tests` passes
- [ ] `pytest --cov=src/rulesmd_lint --cov-fail-under=90` passes offline
