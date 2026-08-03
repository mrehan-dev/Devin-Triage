"""Stable identity for a scanner finding.

Line numbers are deliberately excluded. They drift whenever unrelated code is
added above a finding, and that drift is real, not hypothetical: the B704
finding in ``superset/models/dashboard.py`` sits at line 296 on current master
but was reported at 288 in an earlier scan of the same code.

Normalisation is intentionally shallow -- whitespace and trailing commas only.
Normalising harder (stripping comments, folding identifiers) would start
collapsing genuinely different findings onto one fingerprint, which is a worse
failure than re-filing an issue after a reformat.
"""

from __future__ import annotations

import hashlib
import re

_SPACE_RUNS = re.compile(r"[ \t]+")


def normalize_code(code: str) -> str:
    """Whitespace-normalise a code excerpt for hashing.

    Strips leading/trailing whitespace on every line, collapses internal runs
    of spaces and tabs to a single space, drops trailing commas, and joins
    multi-line excerpts with a single newline.
    """
    lines = []
    for raw_line in code.splitlines():
        line = _SPACE_RUNS.sub(" ", raw_line.strip())
        line = line.rstrip(",").rstrip()
        if line:
            lines.append(line)
    return "\n".join(lines)


def fingerprint(rule_id: str, file_path: str, code: str) -> str:
    """sha256 over rule id, path and normalised code text. No line numbers."""
    payload = "\x00".join((rule_id.strip(), file_path.strip(), normalize_code(code)))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
