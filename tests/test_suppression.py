"""Cross-dialect suppression detection: the reason the backlog never shrinks."""

from __future__ import annotations

from triage import suppression


def test_bandit_and_ruff_codes_are_equivalent() -> None:
    assert suppression.aliases_for("B704") == {"B704", "S704"}


def test_ruff_noqa_of_the_same_rule_counts_as_a_prior_decision() -> None:
    found = suppression.detect("x = md5(y)  # noqa: S324", "B324")
    assert found.kind == "noqa"
    assert found.dialect_rule == "S324"
    # bandit itself ignores this marker, which is exactly the problem.
    assert found.honoured_by_scanner is False


def test_noqa_for_an_unrelated_rule_is_not_a_suppression() -> None:
    assert suppression.detect("import pickle  # noqa: E402", "B403").kind == "none"


def test_multiple_codes_in_one_noqa() -> None:
    assert suppression.detect("x = 1  # noqa: E501, S105", "B105").dialect_rule == "S105"


def test_bare_noqa_is_ambiguous_rather_than_assumed() -> None:
    found = suppression.detect("password = 'x'  # noqa", "B105")
    assert found.kind == "noqa"
    assert found.ambiguous is True


def test_nosec_is_honoured_by_the_scanner() -> None:
    found = suppression.detect("x = eval(y)  # nosec B307", "B307")
    assert found.kind == "nosec"
    assert found.honoured_by_scanner is True


def test_bare_nosec_suppresses_everything_on_the_line() -> None:
    found = suppression.detect("x = eval(y)  # nosec", "B307")
    assert found.kind == "nosec"
    assert found.ambiguous is True


def test_unsuppressed_line() -> None:
    assert suppression.detect("return Markup(f'<a>{x}</a>')", "B704").kind == "none"
