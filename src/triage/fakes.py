"""In-process fakes for TRIAGE_MODE=simulate.

The point of simulate mode is that a reviewer with no Devin key, no GitHub token
and no network can still watch the full pipeline execute: event in, session
lifecycle, structured output, validation, routing, verdict comment, dashboard.

The fake session results in ``fixtures/simulated_verdicts.json`` were written by
hand against real apache/superset code. They are not Devin output, and anything
they produce is tagged ``mode='simulate'`` in the database so the dashboard and
report can label it as simulated.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from .config import REPO_ROOT, Config
from .devin import SessionState
from .discovery import parse_bandit_report
from .github import REQUIRED_LABELS, IssueRef, PullState

log = logging.getLogger(__name__)

VERDICTS_PATH = REPO_ROOT / "fixtures" / "simulated_verdicts.json"
SCAN_FIXTURE_PATH = REPO_ROOT / "fixtures" / "bandit_scan.json"

# How many polls a simulated session spends "running" before finishing. Two is
# enough to exercise the polling path rather than skipping straight to a result.
POLLS_BEFORE_FINISHED = 2

# Substring of prompts.authorization_message that tells the fake session its
# proposal was approved, mirroring how a real session reads the instruction.
AUTHORIZATION_MARKER = "authorised by the triage routing policy"

_ACTED = {"suppression_pr": "suppression_pr_opened", "fix_pr": "fix_pr_opened"}


def _load_verdicts() -> dict[str, dict[str, Any]]:
    raw = json.loads(VERDICTS_PATH.read_text())
    return {key: value for key, value in raw.items() if not key.startswith("_")}


def verdicts_by_fingerprint() -> dict[str, dict[str, Any]]:
    """Resolve RULE:path:line keys to fingerprints.

    Keying the fixture by location but indexing it by fingerprint means the same
    canned results apply whether the findings came from the committed scan
    fixture or from a real scan of the same code.
    """
    report = json.loads(SCAN_FIXTURE_PATH.read_text())
    # Parsed through the production parser so fingerprints match discovery exactly.
    located = {
        f"{f.rule_id}:{f.file_path}:{f.reported_line}": f.fingerprint
        for f in parse_bandit_report(report, Path())
    }

    resolved: dict[str, dict[str, Any]] = {}
    for key, spec in _load_verdicts().items():
        fp = located.get(key)
        if fp is None:
            log.warning("simulated verdict %s does not match any fixture finding", key)
            continue
        resolved[fp] = spec
    return resolved


class FakeDevinClient:
    """Replays a canned session for a fingerprint found in the prompt."""

    def __init__(self, config: Config) -> None:
        self.config = config
        self.by_fingerprint = verdicts_by_fingerprint()
        self._sessions: dict[str, dict[str, Any]] = {}
        self._counter = 0

    def create_session(self, payload: dict[str, Any]) -> SessionState:
        fingerprint = _fingerprint_from_prompt(payload["prompt"])
        self._counter += 1
        session_id = f"devin-sim-{self._counter:04d}"
        spec = self.by_fingerprint.get(fingerprint or "")
        self._sessions[session_id] = {
            "fingerprint": fingerprint,
            "spec": spec,
            "polls": 0,
            # Simulated sessions are two-phase like real ones: they analyse,
            # and only act once the orchestrator authorises the proposal.
            "acted": False,
            # Polls that still report the pre-message state, as a real session
            # does for a moment after new input lands.
            "stale_polls": 0,
            "updated_at": 1_700_000_000,
        }
        log.info(
            "SIMULATE: session %s for %s (%s)",
            session_id,
            (fingerprint or "unknown")[:12],
            "canned result" if spec else "fallback escalation",
        )
        return SessionState(
            session_id=session_id,
            url=f"https://app.devin.ai/sessions/{session_id}",
            status="running",
            status_detail="working",
            created_at=None,
        )

    def get_session(self, session_id: str) -> SessionState:
        session = self._sessions[session_id]
        session["polls"] += 1
        url = f"https://app.devin.ai/sessions/{session_id}"

        if session["polls"] < POLLS_BEFORE_FINISHED:
            session["updated_at"] += 1
            return SessionState(
                session_id=session_id,
                url=url,
                status="running",
                status_detail="working",
                acus_consumed=0.8 * session["polls"],
                updated_at=session["updated_at"],
            )

        spec = session["spec"]
        if spec is None:
            result = _fallback_result(session["fingerprint"])
            acus = 2.0
        else:
            result = dict(spec["result"])
            acus = float(spec.get("acus", 3.0))
        result["finding_fingerprint"] = session["fingerprint"]

        # An authorised session reports its old answer once more before the new
        # turn shows up. `updated_at` is what distinguishes them, and the
        # orchestrator is expected to wait for it to move.
        if session["stale_polls"]:
            session["stale_polls"] -= 1
            acted = False
        else:
            acted = session["acted"]
            if acted and not session["act_seen"]:
                session["act_seen"] = True
                session["updated_at"] += 1

        pull_requests = []
        if acted:
            result["action_taken"] = _ACTED[str(result.get("proposed_action"))]
            result["pr_branch"] = (spec or {}).get(
                "act_branch", f"devin/triage-{(session['fingerprint'] or 'unknown')[:8]}"
            )
            acus += 0.6
            pr_number = 5000 + int(session_id.rsplit("-", 1)[1])
            pull_requests.append(f"https://github.com/{self.config.target_repo}/pull/{pr_number}")

        return SessionState(
            session_id=session_id,
            url=url,
            status="running",
            status_detail="finished",
            acus_consumed=acus,
            structured_output=result,
            pull_request_urls=pull_requests,
            updated_at=session["updated_at"],
        )

    def send_message(self, session_id: str, message: str) -> None:
        log.info("SIMULATE: message to %s: %s", session_id, message.splitlines()[0])
        session = self._sessions.get(session_id)
        if session is None:
            return
        if AUTHORIZATION_MARKER in message:
            session["acted"] = True
            session["act_seen"] = False
            session["stale_polls"] = 1


def _fingerprint_from_prompt(prompt: str) -> str | None:
    for line in prompt.splitlines():
        if line.strip().startswith("- fingerprint:"):
            return line.split(":", 1)[1].strip()
    return None


def _fallback_result(fingerprint: str | None) -> dict[str, Any]:
    """Unknown finding -> honest escalation rather than an invented verdict."""
    return {
        "finding_fingerprint": fingerprint or "unknown",
        "analyzed_file": "unknown",
        "analyzed_line": 1,
        "verdict": "needs_human_review",
        "confidence": "low",
        "reachable_from_user_input": "unknown",
        "severity_assessment": "informational",
        "invariant": "No canned result exists for this finding in simulate mode.",
        "reasoning": (
            "Simulate mode has no recorded session for this fingerprint, so no verdict "
            "can be claimed. Run with TRIAGE_MODE=live to triage it for real, or add a "
            "canned result to fixtures/simulated_verdicts.json."
        ),
        "what_would_change_my_mind": "A real session, or a canned result added to the fixture.",
        "evidence": [
            {
                "file": "fixtures/simulated_verdicts.json",
                "start_line": 1,
                "end_line": 1,
                "excerpt": "{}",
                "why_it_matters": "No canned session result is available for this fingerprint.",
            },
            {
                "file": "src/triage/fakes.py",
                "start_line": 1,
                "end_line": 1,
                "excerpt": "_fallback_result",
                "why_it_matters": (
                    "Simulate mode escalates unknown findings rather than inventing a verdict."
                ),
            },
        ],
        "existing_suppression_examples": [],
        "proposed_action": "no_code_change",
        "action_taken": "none",
        "pr_branch": None,
        "suppression_comment": None,
        "unresolved_questions": ["No simulated result exists; triage this finding live."],
    }


class FakeGitHubClient:
    """Records issue/comment/label writes in memory and logs them."""

    def __init__(self, config: Config) -> None:
        self.repo = config.target_repo
        self.issues: dict[int, dict[str, Any]] = {}
        self.comments: list[tuple[int, str]] = []
        self._next_number = 100

    def ensure_labels(self) -> list[str]:
        return list(REQUIRED_LABELS)

    def create_issue(self, title: str, body: str, labels: list[str]) -> IssueRef:
        self._next_number += 1
        number = self._next_number
        self.issues[number] = {"title": title, "body": body, "labels": list(labels)}
        log.info("SIMULATE: issue #%s %s", number, title)
        return IssueRef(number=number, url=f"https://github.com/{self.repo}/issues/{number}")

    def add_comment(self, issue_number: int, body: str) -> str:
        self.comments.append((issue_number, body))
        log.info("SIMULATE: comment on #%s (%s chars)", issue_number, len(body))
        return f"https://github.com/{self.repo}/issues/{issue_number}#issuecomment-sim"

    def add_labels(self, issue_number: int, labels: list[str]) -> None:
        self.issues.setdefault(issue_number, {"labels": []})["labels"].extend(labels)
        log.info("SIMULATE: labels %s on #%s", labels, issue_number)

    def get_pull(self, pr_number: int) -> PullState:
        # Simulated PRs stay open; merge rate is only meaningful on live runs.
        return PullState(number=pr_number, state="open", merged_at=None, closed_at=None)
