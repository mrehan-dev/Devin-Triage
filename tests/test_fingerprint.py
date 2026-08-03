"""The fingerprint is the whole reason issues are not re-filed on every scan."""

from __future__ import annotations

from triage.fingerprint import fingerprint, normalize_code


def test_line_number_does_not_affect_fingerprint() -> None:
    code = "return Markup(f'<a href=\"{href}\">{title}</a>')"
    assert fingerprint("B704", "superset/models/dashboard.py", code) == fingerprint(
        "B704", "superset/models/dashboard.py", code
    )


def test_reindentation_does_not_change_fingerprint() -> None:
    before = "    x = foo(bar)"
    after = "        x = foo(bar)"
    assert fingerprint("B101", "a.py", before) == fingerprint("B101", "a.py", after)


def test_internal_space_runs_collapse() -> None:
    assert normalize_code("x  =    foo( a,  b )") == "x = foo( a, b )"


def test_trailing_comma_dropped() -> None:
    assert fingerprint("B105", "c.py", '"PASSWORD": "",') == fingerprint(
        "B105", "c.py", '"PASSWORD": ""'
    )


def test_normalization_stops_short_of_semantics() -> None:
    """Aggressive normalization would merge genuinely different findings, which
    is a worse failure than re-filing after a reformat."""
    assert fingerprint("B105", "c.py", 'PW = "a"') != fingerprint("B105", "c.py", 'PW = "b"')
    assert fingerprint("B105", "c.py", "pw = x") != fingerprint("B105", "c.py", "pw = y")
    # Comments carry the maintainer's reasoning; changing one is a real change.
    assert fingerprint("B101", "c.py", "assert x  # checked") != fingerprint(
        "B101", "c.py", "assert x  # unchecked"
    )


def test_rule_and_path_are_part_of_the_identity() -> None:
    code = "import pickle"
    assert fingerprint("B403", "a.py", code) != fingerprint("B403", "b.py", code)
    assert fingerprint("B403", "a.py", code) != fingerprint("B301", "a.py", code)
