"""The orchestrator: events in, Devin sessions out, verdicts on GitHub."""

from __future__ import annotations

import json
import logging
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import db, prompts, routing, validation
from .config import MODE_DRY_RUN, MODE_LIVE, MODE_SIMULATE, Config
from .devin import (
    DevinClient,
    DryRunDevinClient,
    DryRunStop,
    HttpDevinClient,
    build_session_payload,
)
from .discovery import Finding, git_commit_sha
from .github import (
    DryRunGitHubClient,
    GitHubClient,
    HttpGitHubClient,
    IssueRef,
    pr_number_from_url,
)

log = logging.getLogger(__name__)

ACTIVE_STATUSES = ("queued", "dispatched", "running")


@dataclass(frozen=True)
class EventOutcome:
    outcome: str
    detail: str
    event_id: int
    run_id: int | None = None


class TriageService:
    def __init__(
        self,
        config: Config,
        conn: sqlite3.Connection,
        devin: DevinClient,
        github: GitHubClient,
    ) -> None:
        self.config = config
        self.conn = conn
        self.devin = devin
        self.github = github
        self.schema = validation.load_schema()

    @classmethod
    def build(cls, config: Config, conn: sqlite3.Connection) -> TriageService:
        devin: DevinClient
        github: GitHubClient
        if config.mode == MODE_LIVE:
            devin = HttpDevinClient(config)
            github = HttpGitHubClient(config)
        elif config.mode == MODE_DRY_RUN:
            devin = DryRunDevinClient(config, out_dir=Path("reports/dry_run"))
            github = DryRunGitHubClient(config)
        else:
            from .fakes import FakeDevinClient, FakeGitHubClient

            devin = FakeDevinClient(config)
            github = FakeGitHubClient(config)
        return cls(config, conn, devin, github)

    # -- discovery -------------------------------------------------------

    def file_issue(self, finding_row: sqlite3.Row, *, commit_sha: str) -> IssueRef:
        """File the tracking issue, then label it as a separate call.

        Labelling separately is what makes the pipeline genuinely event-driven:
        `issues.labeled` is the trigger, so the label must be applied as its own
        action rather than bundled into issue creation.
        """
        finding = _finding_from_row(finding_row)
        issue = self.github.create_issue(
            prompts.issue_title(finding),
            prompts.issue_body(finding, repo=self.config.target_repo, commit_sha=commit_sha),
            labels=[],
        )
        with db.transaction(self.conn):
            self.conn.execute(
                "UPDATE findings SET issue_number = ?, issue_url = ?, issue_created_at = ? "
                "WHERE fingerprint = ?",
                (issue.number, issue.url, db.now(), finding.fingerprint),
            )
        self.github.add_labels(issue.number, [self.config.triage_label])
        log.info("filed issue #%s for %s", issue.number, finding.fingerprint[:12])
        return issue

    # -- events ----------------------------------------------------------

    def ingest_event(
        self,
        *,
        delivery_id: str,
        source: str,
        event_type: str,
        payload: dict[str, Any],
        signature_valid: bool | None,
        force: bool = False,
    ) -> EventOutcome:
        """Persist an event, then decide what it means. Persist-first is what
        makes redeliveries harmless and replay free."""
        existing = db.one(self.conn, "SELECT * FROM events WHERE delivery_id = ?", (delivery_id,))
        if existing is not None and not force:
            return EventOutcome(
                "deduped",
                f"delivery {delivery_id} already handled ({existing['outcome']})",
                int(existing["id"]),
            )

        with db.transaction(self.conn):
            event_id = db.insert(
                self.conn,
                "events",
                {
                    "delivery_id": delivery_id,
                    "source": source,
                    "event_type": event_type,
                    "received_at": db.now(),
                    "signature_valid": None if signature_valid is None else int(signature_valid),
                    "payload_json": json.dumps(payload),
                },
            )

        if signature_valid is False:
            return self._finish_event(event_id, "rejected_signature", "HMAC mismatch")

        if event_type == "issues.labeled":
            return self._handle_issue_labeled(event_id, payload, force=force)
        if event_type == "check_run.completed":
            return self._handle_check_run(event_id, payload)
        return self._finish_event(event_id, "ignored", f"no handler for {event_type}")

    def _handle_issue_labeled(
        self, event_id: int, payload: dict[str, Any], *, force: bool
    ) -> EventOutcome:
        label = (payload.get("label") or {}).get("name")
        if label != self.config.triage_label:
            return self._finish_event(event_id, "ignored", f"label {label!r} is not a trigger")

        issue = payload.get("issue") or {}
        fingerprint = prompts.fingerprint_from_issue_body(issue.get("body", ""))
        if not fingerprint:
            return self._finish_event(
                event_id, "ignored", "issue body carries no triage-fingerprint marker"
            )

        finding = db.one(self.conn, "SELECT * FROM findings WHERE fingerprint = ?", (fingerprint,))
        if finding is None:
            return self._finish_event(
                event_id, "error", f"unknown fingerprint {fingerprint[:12]}; run discovery first"
            )

        # Backfill the issue link when the issue was labelled by hand.
        if finding["issue_number"] is None and issue.get("number"):
            with db.transaction(self.conn):
                self.conn.execute(
                    "UPDATE findings SET issue_number = ?, issue_url = ?, issue_created_at = ? "
                    "WHERE fingerprint = ?",
                    (int(issue["number"]), issue.get("html_url"), db.now(), fingerprint),
                )

        if not force:
            active = db.one(
                self.conn,
                "SELECT id, status FROM triage_runs WHERE fingerprint = ? "  # noqa: S608
                f"AND status IN {ACTIVE_STATUSES} ORDER BY attempt DESC LIMIT 1",
                (fingerprint,),
            )
            if active is not None:
                return self._finish_event(
                    event_id,
                    "deduped",
                    f"run {active['id']} is already {active['status']}",
                    fingerprint=fingerprint,
                )
            done = db.one(
                self.conn,
                "SELECT id, verdict FROM triage_runs WHERE fingerprint = ? "
                "AND status = 'completed' "
                "ORDER BY attempt DESC LIMIT 1",
                (fingerprint,),
            )
            if done is not None:
                return self._finish_event(
                    event_id,
                    "deduped",
                    f"already triaged by run {done['id']} ({done['verdict']}); "
                    "pass --force to re-triage",
                    fingerprint=fingerprint,
                )

        with db.transaction(self.conn):
            run_id = db.insert(
                self.conn,
                "triage_runs",
                {
                    "fingerprint": fingerprint,
                    "event_id": event_id,
                    "attempt": db.next_attempt(self.conn, fingerprint),
                    "mode": self.config.mode,
                    "status": "queued",
                },
            )
        return self._finish_event(
            event_id, "dispatched", f"queued run {run_id}", fingerprint=fingerprint, run_id=run_id
        )

    def _handle_check_run(self, event_id: int, payload: dict[str, Any]) -> EventOutcome:
        """CI failed on a PR the automation opened -> hand the failure back to
        the same session. This is the step that closes the loop: the agent is
        inside the cycle that lands the change, not just producing an opinion."""
        check_run = payload.get("check_run") or {}
        if check_run.get("conclusion") not in {"failure", "timed_out", "action_required"}:
            return self._finish_event(
                event_id,
                "ignored",
                f"check conclusion {check_run.get('conclusion')!r} is not a failure",
            )

        pr_numbers: list[int | None] = [
            pr.get("number") for pr in check_run.get("pull_requests") or []
        ]
        run: sqlite3.Row | None = None
        for number in filter(None, pr_numbers):
            run = db.one(
                self.conn,
                "SELECT r.* FROM triage_runs r JOIN artifacts a ON a.run_id = r.id "
                "WHERE a.kind = 'pull_request' AND a.pr_number = ? ORDER BY r.attempt DESC LIMIT 1",
                (int(number),),
            )
            if run is not None:
                break
        if run is None:
            return self._finish_event(
                event_id, "ignored", f"no automation-authored PR matches {pr_numbers}"
            )
        if not run["session_id"]:
            return self._finish_event(
                event_id, "error", f"run {run['id']} has no session to resume"
            )

        message = (
            f"CI failed on your PR ({check_run.get('html_url')}): check "
            f"`{check_run.get('name')}` concluded `{check_run.get('conclusion')}`.\n\n"
            "Read the failing job's logs, determine whether the failure is caused by your "
            "change, and push a fix to the same branch if it is. If the failure is unrelated "
            "to your change, say so explicitly and do not modify unrelated code. Then call "
            "provide_structured_output again with your updated result."
        )
        self.devin.send_message(str(run["session_id"]), message)

        with db.transaction(self.conn):
            resume_id = db.insert(
                self.conn,
                "triage_runs",
                {
                    "fingerprint": run["fingerprint"],
                    "event_id": event_id,
                    "attempt": db.next_attempt(self.conn, str(run["fingerprint"])),
                    "mode": self.config.mode,
                    "session_id": run["session_id"],
                    "session_url": run["session_url"],
                    "playbook_id": run["playbook_id"],
                    "status": "running",
                    "dispatched_at": db.now(),
                    "routing_rule": "ci_failure_resume",
                },
            )
        return self._finish_event(
            event_id,
            "dispatched",
            f"resumed session {run['session_id']} as run {resume_id}",
            fingerprint=str(run["fingerprint"]),
            run_id=resume_id,
        )

    def _finish_event(
        self,
        event_id: int,
        outcome: str,
        detail: str,
        *,
        fingerprint: str | None = None,
        run_id: int | None = None,
    ) -> EventOutcome:
        with db.transaction(self.conn):
            db.update(
                self.conn,
                "events",
                event_id,
                {
                    "handled_at": db.now(),
                    "outcome": outcome,
                    "outcome_detail": detail[:1000],
                    "fingerprint": fingerprint,
                },
            )
        log.info("event %s -> %s: %s", event_id, outcome, detail)
        return EventOutcome(outcome, detail, event_id, run_id)

    # -- triage ----------------------------------------------------------

    def dispatch(self, run_id: int) -> str:
        run = self._run(run_id)
        finding = db.one(
            self.conn, "SELECT * FROM findings WHERE fingerprint = ?", (run["fingerprint"],)
        )
        assert finding is not None
        prompt = prompts.session_prompt(
            _joined_row(finding),
            repo=self.config.target_repo,
            issue_url=finding["issue_url"] or "(not filed)",
        )
        payload = build_session_payload(
            self.config,
            prompt=prompt,
            title=f"Triage {finding['rule_id']} in {finding['file_path']}",
            schema=self.schema,
            tags=["scanner-triage", f"rule:{finding['rule_id']}"],
        )

        try:
            state = self.devin.create_session(payload)
        except DryRunStop as stop:
            with db.transaction(self.conn):
                db.update(
                    self.conn,
                    "triage_runs",
                    run_id,
                    {"status": "policy_blocked", "failure_reason": str(stop)},
                )
            return "dry_run"
        except Exception as exc:  # noqa: BLE001 - recorded, then re-raised
            with db.transaction(self.conn):
                db.update(
                    self.conn,
                    "triage_runs",
                    run_id,
                    {"status": "failed", "failure_reason": f"create_session: {exc}"[:500]},
                )
            raise

        with db.transaction(self.conn):
            db.update(
                self.conn,
                "triage_runs",
                run_id,
                {
                    "session_id": state.session_id,
                    "session_url": state.url,
                    "playbook_id": self.config.devin_playbook_id or None,
                    "devin_mode": self.config.devin_mode,
                    "max_acu_limit": self.config.devin_max_acu_limit,
                    "dispatched_at": db.now(),
                    "session_created_at": state.created_at,
                    "session_status": state.status,
                    "status": "dispatched",
                },
            )
        log.info("run %s -> session %s (%s)", run_id, state.session_id, state.url)
        return state.session_id

    def await_session(
        self,
        run_id: int,
        *,
        sleep: Any = time.sleep,
        phase: str = validation.PHASE_ANALYSIS,
        not_before: int | None = None,
    ) -> Any:
        """Poll to a terminal state. Returns the state, or None on timeout.

        ``not_before`` is the session's ``updated_at`` from just before a message
        was sent. A finished session keeps reporting `finished` with its previous
        structured output for a moment after new input lands, so without this the
        act phase would read the analysis turn's answer back as though it were the
        act turn's, and fail validation.
        """
        run = self._run(run_id)
        session_id = str(run["session_id"])
        deadline = db.now() + self.config.session_timeout_seconds

        while True:
            state = self.devin.get_session(session_id)
            with db.transaction(self.conn):
                db.update(
                    self.conn,
                    "triage_runs",
                    run_id,
                    {
                        "status": "running",
                        "phase": phase,
                        "session_status": state.status,
                        "acus_consumed": state.acus_consumed,
                    },
                )
            if state.is_terminal and (not_before is None or (state.updated_at or 0) > not_before):
                return state
            if db.now() >= deadline:
                with db.transaction(self.conn):
                    db.update(
                        self.conn,
                        "triage_runs",
                        run_id,
                        {
                            "status": "timed_out",
                            "completed_at": db.now(),
                            "failure_reason": (
                                f"no terminal state after {self.config.session_timeout_seconds}s "
                                f"(last status={state.status}/{state.status_detail})"
                            ),
                        },
                    )
                return None
            sleep(self.config.session_poll_interval_seconds)

    def finalize(self, run_id: int, state: Any, *, sleep: Any = time.sleep) -> None:
        """Record the analysis, route it, and only then authorise any change.

        The two phases are the point. Phase one is analysis: the session returns
        a verdict and a *proposal*, and has opened nothing. `routing.route` then
        decides whether that proposal is allowed to touch the repository, and
        only if it is does phase two send the session an authorisation to open
        the pull request it described. Gating after the fact would leave the
        artifact in place and reduce the routing table to a comment.
        """
        run = self._run(run_id)
        fingerprint = str(run["fingerprint"])
        result = state.structured_output

        base: dict[str, Any] = {
            "completed_at": db.now(),
            "session_status": state.status,
            "acus_consumed": state.acus_consumed,
        }

        if not result:
            with db.transaction(self.conn):
                db.update(
                    self.conn,
                    "triage_runs",
                    run_id,
                    {
                        **base,
                        "status": "failed",
                        "structured_valid": 0,
                        "failure_reason": (
                            f"session ended ({state.status}) with no structured output"
                        ),
                    },
                )
            return

        errors = validation.validate(
            result, expected_fingerprint=fingerprint, phase=validation.PHASE_ANALYSIS
        )
        # Invalid output is not discarded: it is recorded and escalated, because
        # "the agent could not answer in the required shape" is itself a result
        # a human needs to see.
        decision = (
            routing.route(result["verdict"], result["confidence"])
            if not errors
            else routing.Decision(
                routing.ESCALATE_HUMAN,
                "schema_validation_failed",
                expect_pr=False,
                labels=[routing.VERDICT_LABELS["needs_human_review"]],
            )
        )

        self._record_result(
            run_id,
            result,
            decision,
            errors,
            base=base,
            phase=validation.PHASE_ANALYSIS,
        )
        # Nothing has been authorised yet, so any PR the API already reports is
        # the gate being bypassed.
        self._record_pull_requests(run_id, state.pull_request_urls, authorized=False)

        if errors:
            log.warning("run %s produced invalid output: %s", run_id, errors)
            self._post_verdict(run_id, result, decision, state, valid=False)
            return

        if decision.expect_pr:
            acted = self._authorize_and_act(run_id, result, decision, sleep=sleep)
            if acted is None:
                return
            state, result = acted

        self._post_verdict(run_id, result, decision, state, valid=True)

    def _record_result(
        self,
        run_id: int,
        result: dict[str, Any],
        decision: routing.Decision,
        errors: list[str],
        *,
        base: dict[str, Any],
        phase: str,
    ) -> None:
        fields: dict[str, Any] = {
            **base,
            "status": "completed" if not errors else "failed",
            "phase": phase,
            "structured_valid": int(not errors),
            "raw_output_json": json.dumps(result),
            "routed_action": decision.action,
            "routing_rule": decision.rule,
        }
        if errors:
            fields["failure_reason"] = "; ".join(errors)[:1000]
        else:
            fields.update(
                {
                    "verdict": result["verdict"],
                    "confidence": result["confidence"],
                    "reachable": result["reachable_from_user_input"],
                    "severity_assessment": result["severity_assessment"],
                    "invariant": result["invariant"],
                    "reasoning": result["reasoning"],
                    "what_would_change_my_mind": result["what_would_change_my_mind"],
                    "proposed_action": result["proposed_action"],
                    "proposed_change": result.get("proposed_change"),
                    "action_taken": result["action_taken"],
                    "suppression_comment": result.get("suppression_comment"),
                    "claimed_pr_branch": result.get("pr_branch"),
                    "analyzed_line": result["analyzed_line"],
                }
            )

        with db.transaction(self.conn):
            db.update(self.conn, "triage_runs", run_id, fields)
            self.conn.execute("DELETE FROM evidence WHERE run_id = ?", (run_id,))
            for ordinal, item in enumerate(result.get("evidence") or []):
                db.insert(
                    self.conn,
                    "evidence",
                    {
                        "run_id": run_id,
                        "ordinal": ordinal,
                        "file": item["file"],
                        "start_line": item["start_line"],
                        "end_line": item["end_line"],
                        "excerpt": item["excerpt"],
                        "why_it_matters": item["why_it_matters"],
                    },
                )

    def _record_pull_requests(self, run_id: int, urls: list[str], *, authorized: bool) -> list[str]:
        """Record PRs the session API reports, and flag any that were not authorised.

        PR URLs come from the session API, which is authoritative; the model's
        own claim is stored separately so the two can be compared. A PR present
        when routing did not authorise one is recorded all the same -- pretending
        it does not exist is how a gate quietly stops working.
        """
        known = {
            str(row["url"])
            for row in db.all_rows(
                self.conn,
                "SELECT url FROM artifacts WHERE run_id = ? AND kind = 'pull_request'",
                (run_id,),
            )
        }
        fresh = [url for url in urls if url not in known]
        if not fresh:
            return []

        with db.transaction(self.conn):
            for url in fresh:
                db.insert(
                    self.conn,
                    "artifacts",
                    {
                        "run_id": run_id,
                        "kind": "pull_request",
                        "url": url,
                        "source": "api",
                        "pr_number": pr_number_from_url(url),
                        "pr_state": "open",
                        "created_at": db.now(),
                        "last_synced_at": db.now(),
                    },
                )
            if not authorized:
                db.update(self.conn, "triage_runs", run_id, {"unauthorized_artifact": 1})
        if not authorized:
            log.error(
                "run %s: %s pull request(s) exist that routing did not authorise: %s",
                run_id,
                len(fresh),
                ", ".join(fresh),
            )
        return fresh

    def _authorize_and_act(
        self,
        run_id: int,
        analysis: dict[str, Any],
        decision: routing.Decision,
        *,
        sleep: Any,
    ) -> tuple[Any, dict[str, Any]] | None:
        """Phase two: tell the session its proposal is approved, and let it act."""
        run = self._run(run_id)
        session_id = str(run["session_id"])
        message = prompts.authorization_message(analysis, routing_rule=decision.rule)
        # Where the session was before it was told to act, so the act poll can
        # tell the new answer from the old one.
        before = self.devin.get_session(session_id).updated_at

        try:
            self.devin.send_message(session_id, message)
        except DryRunStop as stop:
            with db.transaction(self.conn):
                db.update(
                    self.conn,
                    "triage_runs",
                    run_id,
                    {"status": "policy_blocked", "failure_reason": str(stop)},
                )
            return None

        with db.transaction(self.conn):
            db.update(
                self.conn,
                "triage_runs",
                run_id,
                {"phase": validation.PHASE_ACT, "act_instructed_at": db.now(), "status": "running"},
            )
        log.info("run %s: authorised %s in session %s", run_id, decision.rule, session_id)

        state = self.await_session(
            run_id, sleep=sleep, phase=validation.PHASE_ACT, not_before=before
        )
        if state is None:
            return None

        result = state.structured_output or analysis
        errors = validation.validate(
            result,
            expected_fingerprint=str(run["fingerprint"]),
            phase=validation.PHASE_ACT,
        )
        self._record_result(
            run_id,
            result,
            decision,
            errors,
            base={
                "completed_at": db.now(),
                "session_status": state.status,
                "acus_consumed": state.acus_consumed,
            },
            phase=validation.PHASE_ACT,
        )
        self._record_pull_requests(run_id, state.pull_request_urls, authorized=True)
        if errors:
            log.warning("run %s: authorised action did not complete cleanly: %s", run_id, errors)
            self._post_verdict(run_id, result, decision, state, valid=False)
            return None
        return state, result

    def _post_verdict(
        self,
        run_id: int,
        result: dict[str, Any],
        decision: routing.Decision,
        state: Any,
        *,
        valid: bool,
    ) -> None:
        run = self._run(run_id)
        finding = db.one(
            self.conn, "SELECT * FROM findings WHERE fingerprint = ?", (run["fingerprint"],)
        )
        assert finding is not None
        if finding["issue_number"] is None:
            log.info("run %s has no issue to comment on", run_id)
            return

        if valid:
            body = prompts.verdict_comment(
                result,
                action=decision.action,
                routing_rule=decision.rule,
                authorized=decision.expect_pr,
                session_url=str(run["session_url"] or ""),
                pr_urls=state.pull_request_urls,
                acus=float(run["acus_consumed"] or 0.0),
                usd_per_acu=self.config.usd_per_acu,
            )
        else:
            body = (
                "### Automated triage could not produce a valid result\n\n"
                f"The session returned output that failed validation:\n\n"
                f"```\n{run['failure_reason']}\n```\n\n"
                f"Escalated for human review. Session: {run['session_url']}"
            )

        comment_url = self.github.add_comment(int(finding["issue_number"]), body)
        if decision.labels:
            self.github.add_labels(int(finding["issue_number"]), decision.labels)

        with db.transaction(self.conn):
            db.update(self.conn, "triage_runs", run_id, {"comment_posted_at": db.now()})
            db.insert(
                self.conn,
                "artifacts",
                {
                    "run_id": run_id,
                    "kind": "issue_comment",
                    "url": comment_url,
                    "source": "github",
                    "created_at": db.now(),
                },
            )

    def process(self, run_id: int, *, sleep: Any = time.sleep) -> None:
        session_id = self.dispatch(run_id)
        if session_id == "dry_run":
            return
        state = self.await_session(run_id, sleep=sleep)
        if state is None:
            return
        self.finalize(run_id, state, sleep=sleep)

    # -- maintenance -----------------------------------------------------

    def sync_pull_states(self) -> int:
        """Refresh PR state so merge rate reflects reality, not creation time."""
        rows = db.all_rows(
            self.conn,
            "SELECT id, pr_number FROM artifacts "
            "WHERE kind = 'pull_request' AND pr_number IS NOT NULL AND merged_at IS NULL "
            "AND (pr_state IS NULL OR pr_state <> 'merged')",
        )
        for row in rows:
            state = self.github.get_pull(int(row["pr_number"]))
            with db.transaction(self.conn):
                db.update(
                    self.conn,
                    "artifacts",
                    int(row["id"]),
                    {
                        "pr_state": state.state,
                        "merged_at": state.merged_at,
                        "closed_at": state.closed_at,
                        "last_synced_at": db.now(),
                    },
                )
        return len(rows)

    def _run(self, run_id: int) -> sqlite3.Row:
        row = db.one(self.conn, "SELECT * FROM triage_runs WHERE id = ?", (run_id,))
        if row is None:
            raise LookupError(f"no triage_run {run_id}")
        return row


def _finding_from_row(row: sqlite3.Row) -> Finding:
    return Finding(
        fingerprint=row["fingerprint"],
        rule_id=row["rule_id"],
        rule_name=row["rule_name"],
        file_path=row["file_path"],
        code_excerpt=row["code_excerpt"],
        flagged_line_text=row["code_excerpt"].splitlines()[-1] if row["code_excerpt"] else "",
        reported_line=int(row["reported_line"]),
        scanner_severity=row["scanner_severity"],
        scanner_confidence=row["scanner_confidence"],
        cwe=row["cwe"],
        issue_text=_issue_text(row),
        more_info=_more_info(row),
        has_inline_suppression=bool(row["has_inline_suppression"]),
        suppression_kind=str(row["suppression_kind"]),
        suppression_rule=row["suppression_rule"],
        suppression_ambiguous=bool(row["suppression_ambiguous"]),
    )


def _issue_text(row: sqlite3.Row) -> str:
    return f"{row['rule_id']} ({row['rule_name']}) flagged by {row['tool']}."


def _more_info(row: sqlite3.Row) -> str:
    rule = str(row["rule_id"]).lower()
    return f"https://bandit.readthedocs.io/en/latest/plugins/index.html#{rule}"


def _joined_row(finding: sqlite3.Row) -> sqlite3.Row:
    """findings rows already carry every field session_prompt reads."""
    return finding


def repo_commit(repo_root: Path) -> str:
    return git_commit_sha(repo_root)


__all__ = [
    "EventOutcome",
    "TriageService",
    "MODE_LIVE",
    "MODE_SIMULATE",
    "MODE_DRY_RUN",
]
