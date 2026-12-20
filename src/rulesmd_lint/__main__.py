"""Module entrypoint for `python -m rulesmd_lint`."""

from __future__ import annotations

from rulesmd_lint.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
