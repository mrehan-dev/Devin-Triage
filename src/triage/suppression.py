"""Detecting suppressions the scanner itself refuses to honour.

bandit only respects ``# nosec``. ruff's flake8-bandit rules are the same checks
under ``S`` codes (B704 -> S704, B324 -> S324, ...) and are suppressed with
``# noqa: S704``. bandit ignores those entirely, so every finding a maintainer
already reviewed and suppressed *in the linter the repo actually runs* comes
back on every bandit scan, forever.

On ``mrehan-dev/superset`` that is not a corner case: 119 of the 219 findings
under ``superset/`` carry a ``# noqa: S<same-number>`` on the exact flagged line.
Treating those as prior human decisions is the difference between a 219-item
backlog and a 100-item one (95 unique fingerprints). Counts are for bandit 1.8.6
at the scanned commit; a different bandit version reports a different total.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_NOSEC = re.compile(r"#\s*nosec\b(?P<codes>[^#]*)", re.IGNORECASE)
_NOQA = re.compile(r"#\s*noqa\b\s*:?(?P<codes>[^#]*)", re.IGNORECASE)
_CODE = re.compile(r"\b([A-Z]{1,4})(\d{3})\b")


@dataclass(frozen=True)
class Suppression:
    kind: str  # 'nosec' | 'noqa' | 'none'
    dialect_rule: str | None  # the code that was cited, e.g. 'S704'
    honoured_by_scanner: bool  # whether bandit itself respects it
    ambiguous: bool = False  # bare marker with no rule codes


def aliases_for(rule_id: str) -> set[str]:
    """Equivalent rule ids for the same check in other tools.

    ruff's flake8-bandit ruleset reuses bandit's numbering, so the mapping is
    mechanical rather than a hand-maintained table.
    """
    match = _CODE.fullmatch(rule_id.strip().upper())
    if not match:
        return {rule_id.strip().upper()}
    _, number = match.groups()
    return {f"B{number}", f"S{number}"}


def _cited_codes(text: str) -> set[str]:
    return {f"{prefix}{number}" for prefix, number in _CODE.findall(text.upper())}


def detect(line: str, rule_id: str) -> Suppression:
    """Classify any suppression on a single source line for ``rule_id``."""
    equivalents = aliases_for(rule_id)

    nosec = _NOSEC.search(line)
    if nosec:
        codes = _cited_codes(nosec.group("codes"))
        # A bare `# nosec` suppresses everything on the line.
        if not codes or codes & equivalents:
            return Suppression("nosec", next(iter(codes & equivalents), None), True, not codes)

    noqa = _NOQA.search(line)
    if noqa:
        codes = _cited_codes(noqa.group("codes"))
        matched = codes & equivalents
        if matched:
            return Suppression("noqa", next(iter(matched)), False)
        if not codes:
            # Bare `# noqa` is genuinely ambiguous: it may or may not be aimed
            # at this rule. Flag it rather than guessing either way.
            return Suppression("noqa", None, False, ambiguous=True)

    return Suppression("none", None, False)
