from __future__ import annotations

import copy

import pytest

from triage import routing, validation
from triage.fakes import verdicts_by_fingerprint


@pytest.fixture(scope="module")
def a_valid_result() -> dict:
    specs = verdicts_by_fingerprint()
    for fingerprint, spec in specs.items():
        result = copy.deepcopy(spec["result"])
        if result["verdict"] == "false_positive" and result["confidence"] == "high":
            result["finding_fingerprint"] = fingerprint
            return result
    raise AssertionError("fixture should contain a high-confidence false positive")


@pytest.mark.parametrize(
    ("verdict", "confidence", "action"),
    [
        ("false_positive", "high", routing.AUTO_PR),
        ("false_positive", "medium", routing.COMMENT_ONLY),
        ("false_positive", "low", routing.ESCALATE_HUMAN),
        ("accepted_risk", "high", routing.AUTO_PR),
        ("accepted_risk", "medium", routing.COMMENT_ONLY),
        ("real_fix_needed", "high", routing.AUTO_PR),
        ("real_fix_needed", "medium", routing.AUTO_PR),
        ("real_fix_needed", "low", routing.ESCALATE_HUMAN),
        ("needs_human_review", "high", routing.ESCALATE_HUMAN),
        ("needs_human_review", "low", routing.ESCALATE_HUMAN),
    ],
)
def test_routing_table(verdict: str, confidence: str, action: str) -> None:
    assert routing.route(verdict, confidence).action == action


def test_low_confidence_always_escalates() -> None:
    for verdict in ("false_positive", "accepted_risk", "real_fix_needed", "needs_human_review"):
        assert routing.route(verdict, "low").action == routing.ESCALATE_HUMAN


def test_every_verdict_maps_to_a_label() -> None:
    for verdict in ("false_positive", "accepted_risk", "real_fix_needed", "needs_human_review"):
        assert routing.route(verdict, "high").labels


def test_valid_result_passes(a_valid_result: dict) -> None:
    assert (
        validation.validate(
            a_valid_result, expected_fingerprint=a_valid_result["finding_fingerprint"]
        )
        == []
    )


def test_unknown_verdict_is_rejected(a_valid_result: dict) -> None:
    result = {**a_valid_result, "verdict": "probably_fine"}
    assert validation.schema_errors(result)


def test_fingerprint_mismatch_is_rejected(a_valid_result: dict) -> None:
    errors = validation.validate(a_valid_result, expected_fingerprint="deadbeef")
    assert any("fingerprint" in error for error in errors)


def test_evidence_confined_to_the_flagged_line_is_rejected(a_valid_result: dict) -> None:
    """A verdict supported only by the line the scanner already showed us has
    not traced anything, whatever it claims."""
    result = copy.deepcopy(a_valid_result)
    line = result["analyzed_line"]
    for item in result["evidence"]:
        item["file"] = result["analyzed_file"]
        item["start_line"] = line
        item["end_line"] = line
    assert any("evidence" in error for error in validation.policy_errors(result))


def test_claimed_pr_requires_a_branch(a_valid_result: dict) -> None:
    result = copy.deepcopy(a_valid_result)
    result["action_taken"] = "fix_pr_opened"
    result["pr_branch"] = None
    assert validation.validate(result)


def test_human_review_requires_open_questions(a_valid_result: dict) -> None:
    result = copy.deepcopy(a_valid_result)
    result["verdict"] = "needs_human_review"
    result["action_taken"] = "comment_only"
    result.pop("unresolved_questions", None)
    assert validation.validate(result)


def test_labels_are_not_requested_twice() -> None:
    decision = routing.route("needs_human_review", "low")
    assert decision.labels == [routing.VERDICT_LABELS["needs_human_review"]]


def test_an_analysis_turn_that_acted_is_rejected(a_valid_result: dict) -> None:
    """The phase contract, enforced. Analysis proposes; only an authorised
    follow-up turn is allowed to have opened anything."""
    result = copy.deepcopy(a_valid_result)
    result["action_taken"] = "suppression_pr_opened"
    result["pr_branch"] = "devin/jumped-the-gun"
    errors = validation.policy_errors(result, phase=validation.PHASE_ANALYSIS)
    assert any("analysis phase must not act" in error for error in errors)
    # The same output is exactly what the act phase requires.
    assert validation.policy_errors(result, phase=validation.PHASE_ACT) == []


def test_the_act_turn_must_do_what_was_authorised(a_valid_result: dict) -> None:
    result = copy.deepcopy(a_valid_result)
    result["action_taken"] = "none"
    errors = validation.policy_errors(result, phase=validation.PHASE_ACT)
    assert any("authorised suppression_pr_opened" in error for error in errors)


def test_all_fixture_verdicts_are_schema_valid() -> None:
    """The canned results are the demo. If one drifts from the schema, simulate
    mode would be showing something the real pipeline would reject."""
    for fingerprint, spec in verdicts_by_fingerprint().items():
        result = copy.deepcopy(spec["result"])
        result["finding_fingerprint"] = fingerprint
        assert validation.schema_errors(result) == [], fingerprint
