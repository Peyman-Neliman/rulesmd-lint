"""Deterministic offline BPE-style token estimator for Markdown rule files.

Uses stdlib-only regex pre-tokenization tuned for Markdown prose, headings,
code fences, camelCase/snake_case identifiers, numbers, and UTF-8 text—requiring
zero external tokenizer downloads or network calls.
"""

from __future__ import annotations

import math
import re

ESTIMATOR_ID = "deterministic-bpe-heuristic-v1"

_TOKEN_RE = re.compile(
    r"```[A-Za-z0-9_+-]*|~~~[A-Za-z0-9_+-]*"
    r"|[ _-]?[A-Z]?[a-z]+"
    r"|[ _-]?[A-Z]+(?![a-z])"
    r"|[0-9]+"
    r"|\s+"
    r"|[^\x00-\x7f]+"
    r"|."
)


def estimate_tokens(text: str) -> int:
    """Estimate BPE-style token count for a Markdown rule file deterministically."""
    if not text:
        return 0

    total = 0
    for match in _TOKEN_RE.finditer(text):
        piece = match.group(0)
        first = piece[0]

        if not piece.isascii():
            total += max(1, math.ceil(len(piece.encode("utf-8")) / 1.5))
        elif first.isdigit():
            total += max(1, math.ceil(len(piece) / 3))
        elif piece.isspace():
            total += max(1, math.ceil(len(piece) / 4))
        elif len(piece) <= 9:
            total += 1
        else:
            total += math.ceil(len(piece) / 5)

    return total
