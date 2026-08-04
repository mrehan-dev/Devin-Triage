"""End-to-end behaviour of the orchestrator, and the guards that keep dry-run dry."""

from __future__ import annotations

import dataclasses
from typing import Any

import pytest

from triage import db, metrics, prompts, report
from triage.config import Config
from triage.devin import DryRunStop, build_session_payload
from triage.triage import TriageService, _finding_from_row


def _label_event(config: Config, row: Any) -> dict[str, Any]:
    finding = _finding_from_row(row)
    return {
        "action": "labeled",
        "label": {"name": config.triage_label},
        "issue": {
            "number": 7,
            "html_url": "https://github.com/mrehan-dev/superset/issues/7",
            "title": prompts.issue_title(finding),
            "body": prompts.issue_body(finding, repo=config.target_repo, commit_sha="fixture"),
        },
    }


def _run_one(config: Config, conn, fingerprint: str) -> tuple[TriageService, Any]:
    row = db.one(conn, "SELECT * FROM findings WHERE fingerprint = ?", (fingerprint,))
    assert row is not None
    svc = TriageService.build(config, conn)
    outcome = svc.ingest_event(
        delivery_id=f"t-{fingerprint[:8]}",
        source="manual",
        event_type="issues.labeled",
        payload=_label_event(config, row),
        signature_valid=True,
    )
    assert outcome.run_id is not None
    svc.process(outcome.run_id, sleep=lambda _s: None)
    return svc, db.one(conn, "SELECT * FROM triage_runs WHERE id = ?", (outcome.run_id,))


def _fingerprint_for(conn, rule_id: str, file_suffix: str) -> str:
    row = db.one(
        conn,
        "SELECT fingerprint FROM findings WHERE rule_id = ? AND file_path LIKE ?",
        (rule_id, f"%{file_suffix}"),
    )
    assert row is not None
    return str(row["fingerprint"])


def test_flagship_false_positive_produces_a_suppression_pr(config: Config, scanned) -> None:
    fingerprint = _fingerprint_for(scanned, "B704", "models/dashboard.py")
    svc, run = _run_one(config, scanned, fingerprint)

    assert run["status"] == "completed"
    assert run["verdict"] == "false_positive"
    assert run["confidence"] == "high"
    assert run["routed_action"] == "auto_pr"
    assert run["structured_valid"] == 1
    assert run["invariant"]

    prs = db.all_rows(
        scanned, "SELECT * FROM artifacts WHERE run_id = ? AND kind = 'pull_request'", (run["id"],)
    )
    assert len(prs) == 1
    # PR provenance is the session API, never the model's own claim.
    assert prs[0]["source"] == "api"
    assert prs[0]["pr_number"]

    evidence = db.all_rows(scanned, "SELECT * FROM evidence WHERE run_id = ?", (run["id"],))
    assert len(evidence) >= 2

    body = svc.github.comments[-1][1]  # type: ignore[attr-defined]
    assert "false_positive" in body and "Invariant" in body


def test_medium_confidence_is_held_back_from_a_pr(config: Config, scanned) -> None:
    """Same verdict, less certainty: the orchestrator, not the model, decides."""
    fingerprint = _fingerprint_for(scanned, "B704", "models/slice.py")
    _, run = _run_one(config, scanned, fingerprint)
    assert run["verdict"] == "false_positive"
    assert run["confidence"] == "medium"
    assert run["routed_action"] == "comment_only"
    assert (
        db.scalar(
            scanned,
            "SELECT COUNT(*) FROM artifacts WHERE run_id = ? AND kind = 'pull_request'",
            (run["id"],),
        )
        == 0
    )


def test_the_pr_only_exists_because_routing_authorised_it(config: Config, scanned) -> None:
    """Phase one analyses, phase two acts, and only on an explicit authorisation."""
    fingerprint = _fingerprint_for(scanned, "B704", "models/dashboard.py")
    svc, run = _run_one(config, scanned, fingerprint)

    assert run["proposed_action"] == "suppression_pr"
    assert run["action_taken"] == "suppression_pr_opened"
    assert run["phase"] == "act"
    assert run["act_instructed_at"]
    assert run["unauthorized_artifact"] == 0
    assert run["claimed_pr_branch"]

    session = svc.devin._sessions[run["session_id"]]  # type: ignore[attr-defined]
    assert session["acted"] is True
    # The fake replays the pre-message state once, as a real session does. If the
    # act poll accepted that, this run would have recorded the analysis turn's
    # `action_taken: none` as the act turn's answer and failed validation.
    assert session["stale_polls"] == 0
    assert run["structured_valid"] == 1


def test_a_declined_proposal_is_recorded_not_carried_out(config: Config, scanned) -> None:
    """The medium-confidence case: the agent still proposes, the harness declines.

    This is the regression that motivated the split. Previously the session had
    already opened the PR by the time routing ran, so the gate changed nothing.
    """
    fingerprint = _fingerprint_for(scanned, "B704", "models/slice.py")
    svc, run = _run_one(config, scanned, fingerprint)

    assert run["proposed_action"] == "suppression_pr"
    assert run["suppression_comment"]  # the change it would have made, on the record
    assert run["action_taken"] == "none"
    assert run["phase"] == "analysis"
    assert run["act_instructed_at"] is None
    assert svc.devin._sessions[run["session_id"]]["acted"] is False  # type: ignore[attr-defined]

    trust = metrics.trust_metrics(scanned)
    assert trust["proposals_declined"] == 1
    assert trust["unauthorized_prs"] == 0

    body = svc.github.comments[-1][1]  # type: ignore[attr-defined]
    assert "proposed but not authorised" in body


def test_a_pr_routing_did_not_authorise_is_flagged(config: Config, scanned) -> None:
    """The reverse mismatch check: a gate nobody audits is a gate that stops working."""
    fingerprint = _fingerprint_for(scanned, "B704", "models/slice.py")
    row = db.one(scanned, "SELECT * FROM findings WHERE fingerprint = ?", (fingerprint,))
    assert row is not None
    svc = TriageService.build(config, scanned)

    # A session that opens a PR during analysis anyway, which is what a playbook
    # holding the confidence gate could always do.
    inner_get = svc.devin.get_session

    def rogue_get(session_id: str) -> Any:
        state = inner_get(session_id)
        if state.structured_output is None:
            return state
        return dataclasses.replace(
            state,
            pull_request_urls=[f"https://github.com/{config.target_repo}/pull/9001"],
        )

    svc.devin.get_session = rogue_get  # type: ignore[method-assign]
    outcome = svc.ingest_event(
        delivery_id="t-rogue",
        source="manual",
        event_type="issues.labeled",
        payload=_label_event(config, row),
        signature_valid=True,
    )
    assert outcome.run_id is not None
    svc.process(outcome.run_id, sleep=lambda _s: None)

    run = db.one(scanned, "SELECT * FROM triage_runs WHERE id = ?", (outcome.run_id,))
    assert run is not None
    assert run["routed_action"] == "comment_only"
    assert run["unauthorized_artifact"] == 1
    assert metrics.trust_metrics(scanned)["unauthorized_prs"] == 1


def test_uncertainty_escalates_instead_of_guessing(config: Config, scanned) -> None:
    fingerprint = _fingerprint_for(scanned, "B608", "bigquery.py")
    _, run = _run_one(config, scanned, fingerprint)
    assert run["verdict"] == "needs_human_review"
    assert run["routed_action"] == "escalate_human"


def test_invalid_output_is_recorded_and_escalated_not_trusted(config: Config, scanned) -> None:
    fingerprint = _fingerprint_for(scanned, "B101", "cli/test_db.py")
    _, run = _run_one(config, scanned, fingerprint)
    assert run["status"] == "failed"
    assert run["structured_valid"] == 0
    assert run["routed_action"] == "escalate_human"
    assert run["routing_rule"] == "schema_validation_failed"
    assert "evidence" in (run["failure_reason"] or "")
    # The raw output is kept: it is the audit trail for a rejected verdict.
    assert run["raw_output_json"]


def test_issue_is_never_closed_automatically(config: Config, scanned) -> None:
    fingerprint = _fingerprint_for(scanned, "B704", "models/dashboard.py")
    svc, _ = _run_one(config, scanned, fingerprint)
    for _number, body in svc.github.comments:  # type: ignore[attr-defined]
        assert "not been closed" in body or "never closed" in body.lower()


def test_dry_run_builds_the_request_but_sends_nothing(config: Config, scanned, tmp_path) -> None:
    dry = dataclasses.replace(config, mode="dry_run")
    svc = TriageService.build(dry, scanned)
    fingerprint = _fingerprint_for(scanned, "B704", "models/dashboard.py")

    with db.transaction(scanned):
        run_id = db.insert(
            scanned,
            "triage_runs",
            {"fingerprint": fingerprint, "attempt": 1, "mode": "dry_run", "status": "queued"},
        )
    svc.process(run_id)

    run = db.one(scanned, "SELECT * FROM triage_runs WHERE id = ?", (run_id,))
    assert run is not None
    assert run["status"] == "policy_blocked"
    assert run["session_id"] is None
    assert run["verdict"] is None


def test_dry_run_client_refuses_to_call_out(config: Config) -> None:
    dry = dataclasses.replace(config, mode="dry_run")
    svc = TriageService.build(dry, db.init_db(dry.db_path))
    payload = build_session_payload(
        dry, prompt="p", title="t", schema={"type": "object"}, tags=["t"]
    )
    with pytest.raises(DryRunStop):
        svc.devin.create_session(payload)


def test_session_payload_carries_the_contract(config: Config) -> None:
    payload = build_session_payload(
        config, prompt="p", title="t", schema={"type": "object"}, tags=["scanner-triage"]
    )
    assert payload["structured_output_required"] is True
    assert payload["structured_output_schema"] == {"type": "object"}
    assert payload["max_acu_limit"] == config.devin_max_acu_limit
    assert payload["playbook_id"] == config.devin_playbook_id
    assert config.target_repo in payload["repos"][0]
    # Two-phase triage and the CI-failure resume both come back to this session
    # after it has stopped. A disposable session cannot be returned to.
    assert payload["resumable"] is True


def test_ci_failure_resumes_the_same_session(config: Config, scanned) -> None:
    """The loop closes: a red check hands the failure back to the session that
    opened the PR, rather than filing something new for a human."""
    fingerprint = _fingerprint_for(scanned, "B704", "models/dashboard.py")
    svc, run = _run_one(config, scanned, fingerprint)
    pr = db.one(
        scanned, "SELECT * FROM artifacts WHERE run_id = ? AND kind = 'pull_request'", (run["id"],)
    )
    assert pr is not None

    outcome = svc.ingest_event(
        delivery_id="ci-1",
        source="manual",
        event_type="check_run.completed",
        payload={
            "action": "completed",
            "check_run": {
                "name": "pytest",
                "conclusion": "failure",
                "html_url": "https://github.com/x/y/runs/1",
                "pull_requests": [{"number": pr["pr_number"]}],
            },
        },
        signature_valid=True,
    )
    assert outcome.outcome == "dispatched"
    resumed = db.one(scanned, "SELECT * FROM triage_runs WHERE id = ?", (outcome.run_id,))
    assert resumed is not None
    assert resumed["session_id"] == run["session_id"]
    assert resumed["attempt"] == int(run["attempt"]) + 1
    assert resumed["routing_rule"] == "ci_failure_resume"


def test_passing_check_runs_are_ignored(config: Config, scanned) -> None:
    svc = TriageService.build(config, scanned)
    outcome = svc.ingest_event(
        delivery_id="ci-ok",
        source="manual",
        event_type="check_run.completed",
        payload={"action": "completed", "check_run": {"conclusion": "success"}},
        signature_valid=True,
    )
    assert outcome.outcome == "ignored"


def test_metrics_and_report_survive_an_empty_database(config: Config, conn) -> None:
    snap = metrics.snapshot(conn, config)
    assert snap["backlog"]["open_findings"] == 0
    assert snap["trust"]["merge_rate_pct"] is None
    assert "Scanner triage report" in report.render(conn, config)


def test_metrics_reflect_a_run(config: Config, scanned) -> None:
    _run_one(config, scanned, _fingerprint_for(scanned, "B704", "models/dashboard.py"))
    snap = metrics.snapshot(scanned, config)
    assert snap["backlog"]["triaged"] == 1
    assert snap["cost"]["acus_total"] > 0
    assert snap["throughput"]["prs_opened"] == 1
    assert snap["runs_by_mode"]["simulate"] == 1
    assert snap["trust"]["self_report_mismatches"] == 0


def test_cost_degrades_gracefully_when_the_plan_does_not_meter_acus(
    config: Config, scanned
) -> None:
    """A plan billed in dollars reports acus_consumed = 0.0, so spend must read
    as "not recorded" rather than $0.00 until a measured figure is entered."""
    _, run = _run_one(config, scanned, _fingerprint_for(scanned, "B704", "models/dashboard.py"))
    with db.transaction(scanned):
        db.update(scanned, "triage_runs", int(run["id"]), {"acus_consumed": 0.0})

    cost = metrics.cost_metrics(scanned, config)
    assert cost["cost_basis"] == "unavailable"
    assert cost["usd_total"] is None
    assert cost["usd_per_finding"] is None
    assert cost["net_usd_saved"] is None
    assert cost["gross_usd_saved"] > 0
    assert cost["runs_awaiting_measured_cost"] == 1
    text = report.render(scanned, config)
    assert "Spend: **not recorded**" in text
    assert "Spend: **$" not in text
    assert "Per finding: **$" not in text

    metrics.record_measured_cost(scanned, int(run["id"]), 18.66, note="session insights")
    cost = metrics.cost_metrics(scanned, config)
    assert cost["cost_basis"] == "measured_usd"
    assert cost["usd_total"] == 18.66
    assert cost["usd_per_finding"] == 18.66
    assert cost["runs_with_measured_cost"] == 1
    assert cost["runs_awaiting_measured_cost"] == 0
    assert "Spend: **$18.66**" in report.render(scanned, config)


def test_measured_dollars_win_over_the_acu_rate(config: Config, scanned) -> None:
    _, run = _run_one(config, scanned, _fingerprint_for(scanned, "B704", "models/dashboard.py"))
    metrics.record_measured_cost(scanned, int(run["id"]), 4.0)
    cost = metrics.cost_metrics(scanned, config)
    assert cost["cost_basis"] == "measured_usd"
    assert cost["usd_total"] == 4.0
    # The ACU counter is still reported, just not used for spend.
    assert cost["acus_total"] > 0


def test_human_reversal_is_measurable(config: Config, scanned) -> None:
    _, run = _run_one(config, scanned, _fingerprint_for(scanned, "B704", "models/dashboard.py"))
    with db.transaction(scanned):
        db.insert(
            scanned,
            "human_reviews",
            {
                "run_id": int(run["id"]),
                "reviewer": "rehan",
                "agreed": 0,
                "corrected_verdict": "accepted_risk",
                "review_minutes": 4.0,
                "reviewed_at": db.now(),
            },
        )
    trust = metrics.trust_metrics(scanned)
    assert trust["reversals"] == 1
    assert trust["reversal_rate_pct"] == 100.0
