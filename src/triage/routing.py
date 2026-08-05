"""What happens after a verdict.

The session returns a judgement; this module decides what to do with it. That
split is deliberate: judgement belongs in the agent, policy belongs in
deterministic code you can read, diff and tighten. The rule worth pointing at
is `low confidence overrides any verdict` -- it is the answer to "what stops it
doing something dumb autonomously", and it lives here rather than in a prompt.

For that to be more than a claim, the decision has to happen *before* the
artifact exists. The triage session analyses and proposes; only when `route`
returns AUTO_PR does the orchestrator authorise the session to open the pull
request. A gate applied after the PR is open is commentary, not policy.
"""

from __future__ import annotations

from dataclasses import dataclass

AUTO_PR = "auto_pr"
COMMENT_ONLY = "comment_only"
ESCALATE_HUMAN = "escalate_human"
DISCARD = "discard"

VERDICT_LABELS = {
    "false_positive": "verdict:false-positive",
    "real_fix_needed": "verdict:real-fix-needed",
    "accepted_risk": "verdict:accepted-risk",
    "needs_human_review": "verdict:needs-human-review",
}


@dataclass(frozen=True)
class Decision:
    action: str
    rule: str
    # Whether the session is authorised to open a pull request. Nothing else in
    # the system may create one.
    expect_pr: bool
    labels: list[str]


def route(verdict: str, confidence: str, *, min_confidence_for_pr: str = "high") -> Decision:
    """Map (verdict, confidence) to an action.

    ``min_confidence_for_pr`` is the autonomy knob: raising it to 'high' makes
    the system strictly more conservative without touching the playbook, which
    is a useful thing to be able to demonstrate live.
    """
    labels = [VERDICT_LABELS[verdict]] if verdict in VERDICT_LABELS else []

    if confidence == "low":
        return Decision(
            ESCALATE_HUMAN,
            "low_confidence_override",
            expect_pr=False,
            # dict.fromkeys: a low-confidence needs_human_review would otherwise
            # ask for the same label twice.
            labels=list(dict.fromkeys([*labels, VERDICT_LABELS["needs_human_review"]])),
        )

    if verdict == "needs_human_review":
        return Decision(ESCALATE_HUMAN, "verdict_needs_human", expect_pr=False, labels=labels)

    if verdict == "real_fix_needed":
        return Decision(AUTO_PR, "real_fix_any_confidence", expect_pr=True, labels=labels)

    # false_positive / accepted_risk: only suppress at the configured confidence.
    ranks = {"low": 0, "medium": 1, "high": 2}
    if ranks[confidence] >= ranks[min_confidence_for_pr]:
        return Decision(AUTO_PR, f"{verdict}_at_min_confidence", expect_pr=True, labels=labels)
    return Decision(COMMENT_ONLY, f"{verdict}_below_min_confidence", expect_pr=False, labels=labels)
