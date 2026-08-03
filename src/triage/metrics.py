"""The observability layer: "how would an engineering leader know this works?"

Grouped into four blocks, because the blocks answer different questions:

  A. trust      -- is it right? (acceptance and reversal, not accuracy)
  B. throughput -- what did it do?
  C. economics  -- what did it cost, what did it save?
  D. ops        -- is the machine healthy?

Read the honesty note on ``trust_metrics`` before quoting any of block A: with
no blind golden set, none of these measure accuracy. They measure acceptance.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from . import db
from .config import Config

# Latest completed attempt per finding. Counting every attempt would let a
# rerun skew the distribution.
#
# This constant is interpolated into queries below; each such line carries
# `# noqa: S608` (nosec B608) because the interpolated text is this literal and
# never caller input. Dogfooding the thesis: the suppression states the invariant.
LATEST_COMPLETED = """
WITH latest AS (
    SELECT *, ROW_NUMBER() OVER (
               PARTITION BY fingerprint ORDER BY attempt DESC) AS rn
    FROM triage_runs
    WHERE status = 'completed' AND structured_valid = 1
)
SELECT * FROM latest WHERE rn = 1
"""

TRUST_CAVEAT = (
    "Merge rate and reversal rate are acceptance signals, not accuracy measurements: "
    "verdicts are reviewed by the same person who built the system, unblinded, at small "
    "n. Measuring accuracy needs a blind golden set of human-labelled findings."
)


def _pct(numerator: float, denominator: float) -> float | None:
    return None if not denominator else round(100.0 * numerator / denominator, 1)


def backlog_metrics(conn: sqlite3.Connection) -> dict[str, Any]:
    total = db.scalar(conn, "SELECT COUNT(*) FROM findings WHERE resolved_at IS NULL")
    suppressed = db.scalar(
        conn,
        "SELECT COALESCE(SUM(findings_suppressed), 0) FROM scan_runs "
        "WHERE id = (SELECT MAX(id) FROM scan_runs)",
    )
    triaged = db.scalar(
        conn,
        "SELECT COUNT(DISTINCT fingerprint) FROM triage_runs "
        "WHERE status = 'completed' AND structured_valid = 1",
    )
    return {
        "open_findings": total,
        "suppressed_excluded_last_scan": suppressed,
        "triaged": triaged,
        "remaining": max(total - triaged, 0),
        "coverage_pct": _pct(triaged, total),
        "sampled": db.scalar(conn, "SELECT COUNT(*) FROM findings WHERE sampled = 1"),
    }


def verdict_distribution(conn: sqlite3.Connection) -> dict[str, int]:
    rows = db.all_rows(
        conn,
        f"SELECT verdict, COUNT(*) AS n FROM ({LATEST_COMPLETED}) GROUP BY verdict",  # noqa: S608
    )
    return {row["verdict"]: int(row["n"]) for row in rows}


def throughput_metrics(conn: sqlite3.Connection) -> dict[str, Any]:
    completed = db.scalar(conn, f"SELECT COUNT(*) FROM ({LATEST_COMPLETED})")  # noqa: S608
    escalated = db.scalar(
        conn,
        f"SELECT COUNT(*) FROM ({LATEST_COMPLETED}) WHERE routed_action = 'escalate_human'",  # noqa: S608
    )
    return {
        "verdicts": verdict_distribution(conn),
        "prs_opened": db.scalar(conn, "SELECT COUNT(*) FROM artifacts WHERE kind = 'pull_request'"),
        "fix_prs": db.scalar(
            conn,
            f"SELECT COUNT(*) FROM ({LATEST_COMPLETED}) WHERE action_taken = 'fix_pr_opened'",  # noqa: S608
        ),
        "suppression_prs": db.scalar(
            conn,
            f"SELECT COUNT(*) FROM ({LATEST_COMPLETED}) "  # noqa: S608
            "WHERE action_taken = 'suppression_pr_opened'",
        ),
        "comments_posted": db.scalar(
            conn, "SELECT COUNT(*) FROM artifacts WHERE kind = 'issue_comment'"
        ),
        "escalated_to_human": escalated,
        "escalation_rate_pct": _pct(escalated, completed),
    }


def trust_metrics(conn: sqlite3.Connection) -> dict[str, Any]:
    prs = db.scalar(conn, "SELECT COUNT(*) FROM artifacts WHERE kind = 'pull_request'")
    merged = db.scalar(
        conn,
        "SELECT COUNT(*) FROM artifacts WHERE kind = 'pull_request' AND pr_state = 'merged'",
    )
    reviews = db.scalar(conn, "SELECT COUNT(*) FROM human_reviews")
    reversed_ = db.scalar(conn, "SELECT COUNT(*) FROM human_reviews WHERE agreed = 0")

    # A verdict that changes between attempts on identical input is the thing
    # people mean when they say "LLMs are nondeterministic". Measure it.
    stability = db.all_rows(
        conn,
        "SELECT fingerprint, COUNT(DISTINCT verdict) AS distinct_verdicts, COUNT(*) AS attempts "
        "FROM triage_runs WHERE status = 'completed' AND structured_valid = 1 "
        "GROUP BY fingerprint HAVING attempts > 1",
    )
    unstable = [row["fingerprint"] for row in stability if int(row["distinct_verdicts"]) > 1]

    # Claimed a PR but the session API shows none: the model's self-report
    # disagreeing with system state.
    mismatch = db.scalar(
        conn,
        "SELECT COUNT(*) FROM triage_runs r WHERE r.action_taken IN "
        "('fix_pr_opened', 'suppression_pr_opened') AND NOT EXISTS ("
        "SELECT 1 FROM artifacts a WHERE a.run_id = r.id AND a.kind = 'pull_request' "
        "AND a.source = 'api')",
    )
    # The reverse check, and the more important one: a pull request exists on a
    # run the routing policy did not authorise one for. Any number above zero
    # means the gate is decorative, which is exactly the failure that motivated
    # splitting analysis from action.
    unauthorized = db.scalar(
        conn,
        "SELECT COUNT(*) FROM triage_runs r WHERE (r.routed_action IS NULL "
        "OR r.routed_action <> 'auto_pr') AND EXISTS ("
        "SELECT 1 FROM artifacts a WHERE a.run_id = r.id AND a.kind = 'pull_request')",
    )

    # Proposals the policy declined. Not a fault: it is the gate doing its job,
    # and the count is how you tune min_confidence_for_pr against real traffic.
    declined = db.scalar(
        conn,
        f"SELECT COUNT(*) FROM ({LATEST_COMPLETED}) "  # noqa: S608
        "WHERE proposed_action IN ('suppression_pr', 'fix_pr') AND routed_action <> 'auto_pr'",
    )
    return {
        "prs_opened": prs,
        "prs_merged": merged,
        "merge_rate_pct": _pct(merged, prs),
        "human_reviews": reviews,
        "reversals": reversed_,
        "reversal_rate_pct": _pct(reversed_, reviews),
        "reruns_checked": len(stability),
        "unstable_verdicts": len(unstable),
        "self_report_mismatches": mismatch,
        "unauthorized_prs": unauthorized,
        "proposals_declined": declined,
        "caveat": TRUST_CAVEAT,
    }


COST_BASIS_NOTES = {
    "acu": (
        "Spend is ACUs reported by the session API times USD_PER_ACU. Check the rate "
        "against your billing page: it is account-specific."
    ),
    "measured_usd": (
        "This account meters usage in dollars, not ACUs, so the session API reports "
        "acus_consumed = 0.0. Spend below is the per-session figure read off Session "
        "Insights and recorded with `triage cost --run N --usd X` — measured, not derived."
    ),
    "unavailable": (
        "No spend recorded. The session API reports acus_consumed = 0.0 for every run, "
        "which is what accounts metered in dollars rather than ACUs return, so there is "
        "nothing to multiply by USD_PER_ACU. Record the observed per-session cost with "
        "`triage cost --run N --usd X` to populate this section. Showing $0.00 here "
        "would be a reporting artefact, not a free run."
    ),
}


def cost_metrics(conn: sqlite3.Connection, config: Config) -> dict[str, Any]:
    """Cost, on whichever basis the account actually meters.

    ACU-metered accounts get spend derived from ``acus_consumed``. Accounts billed
    in dollars report ``acus_consumed = 0.0`` regardless of the work done, so spend
    comes from the observed ``measured_usd`` figures instead. When neither exists,
    every derived figure is ``None`` — deliberately, because a $0.00 spend card
    reads as "cost is not wired up" (or worse, as a free run).
    """
    acus = float(
        db.scalar(conn, "SELECT COALESCE(SUM(acus_consumed), 0) FROM triage_runs", (), 0.0)
    )
    measured_usd = float(
        db.scalar(conn, "SELECT COALESCE(SUM(measured_usd), 0) FROM triage_runs", (), 0.0)
    )
    runs_measured = int(
        db.scalar(conn, "SELECT COUNT(*) FROM triage_runs WHERE measured_usd IS NOT NULL")
    )
    runs_dispatched = int(
        db.scalar(conn, "SELECT COUNT(*) FROM triage_runs WHERE dispatched_at IS NOT NULL")
    )
    completed = int(db.scalar(conn, f"SELECT COUNT(*) FROM ({LATEST_COMPLETED})"))  # noqa: S608
    merged = int(
        db.scalar(
            conn,
            "SELECT COUNT(*) FROM artifacts WHERE kind = 'pull_request' AND pr_state = 'merged'",
        )
    )

    # Measured dollars win over a rate applied to a counter the plan never fills in.
    if measured_usd > 0:
        basis = "measured_usd"
        spend: float | None = measured_usd
    elif acus > 0:
        basis = "acu"
        spend = acus * config.usd_per_acu
    else:
        basis = "unavailable"
        spend = None

    review_minutes = float(
        db.scalar(conn, "SELECT COALESCE(SUM(review_minutes), 0) FROM human_reviews", (), 0.0)
    )
    baseline_minutes = completed * config.baseline_triage_minutes
    saved_minutes = baseline_minutes - review_minutes
    saved_usd = saved_minutes / 60.0 * config.loaded_eng_cost_per_hour

    return {
        "cost_basis": basis,
        "cost_basis_note": COST_BASIS_NOTES[basis],
        "acus_total": round(acus, 2),
        "usd_total": None if spend is None else round(spend, 2),
        "measured_usd_total": round(measured_usd, 2),
        "runs_with_measured_cost": runs_measured,
        "runs_awaiting_measured_cost": (
            max(runs_dispatched - runs_measured, 0) if basis != "acu" else 0
        ),
        "acus_per_finding": round(acus / completed, 2) if completed and acus else None,
        "usd_per_finding": (
            round(spend / completed, 2) if spend is not None and completed else None
        ),
        "usd_per_merged_pr": round(spend / merged, 2) if spend is not None and merged else None,
        "baseline_minutes_saved": round(saved_minutes, 1),
        # Gross value of the time avoided; net of spend only when spend is known.
        "gross_usd_saved": round(saved_usd, 2),
        "net_usd_saved": None if spend is None else round(saved_usd - spend, 2),
        "assumptions": {
            "usd_per_acu": config.usd_per_acu,
            "baseline_triage_minutes_per_finding": config.baseline_triage_minutes,
            "loaded_eng_cost_per_hour": config.loaded_eng_cost_per_hour,
            "note": (
                "The baseline is an assumption, not a measurement. Savings scale linearly "
                "with it, so state it wherever the savings number is shown."
            ),
        },
    }


def record_measured_cost(
    conn: sqlite3.Connection, run_id: int, usd: float, *, note: str | None = None
) -> None:
    """Record an observed dollar cost for one run, read off Session Insights."""
    if usd < 0:
        raise ValueError("measured cost cannot be negative")
    with db.transaction(conn):
        db.update(conn, "triage_runs", run_id, {"measured_usd": usd, "cost_note": note})


def _percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = min(int(round((pct / 100.0) * (len(ordered) - 1))), len(ordered) - 1)
    return round(ordered[index], 1)


def ops_metrics(conn: sqlite3.Connection) -> dict[str, Any]:
    events = int(
        db.scalar(
            conn, "SELECT COUNT(*) FROM events WHERE outcome IS NOT NULL AND outcome <> 'deduped'"
        )
    )
    dispatched = int(db.scalar(conn, "SELECT COUNT(*) FROM events WHERE outcome = 'dispatched'"))
    runs = int(db.scalar(conn, "SELECT COUNT(*) FROM triage_runs WHERE dispatched_at IS NOT NULL"))
    failed = int(
        db.scalar(conn, "SELECT COUNT(*) FROM triage_runs WHERE status IN ('failed', 'timed_out')")
    )
    returned = int(
        db.scalar(conn, "SELECT COUNT(*) FROM triage_runs WHERE structured_valid IS NOT NULL")
    )
    invalid = int(db.scalar(conn, "SELECT COUNT(*) FROM triage_runs WHERE structured_valid = 0"))

    latencies = [
        float(row["latency"])
        for row in db.all_rows(
            conn,
            "SELECT (r.completed_at - f.issue_created_at) / 60.0 AS latency "
            "FROM triage_runs r JOIN findings f ON f.fingerprint = r.fingerprint "
            "WHERE r.completed_at IS NOT NULL AND f.issue_created_at IS NOT NULL",
        )
        if row["latency"] is not None
    ]

    drift = int(
        db.scalar(
            conn,
            "SELECT COUNT(*) FROM triage_runs r JOIN findings f ON f.fingerprint = r.fingerprint "
            "WHERE r.analyzed_line IS NOT NULL AND r.analyzed_line <> f.reported_line",
        )
    )
    return {
        "events_handled": events,
        "events_dispatched": dispatched,
        "dispatch_rate_pct": _pct(dispatched, events),
        "sessions_dispatched": runs,
        "session_failures": failed,
        "session_failure_rate_pct": _pct(failed, runs),
        "schema_validation_failures": invalid,
        "schema_failure_rate_pct": _pct(invalid, returned),
        "detection_to_verdict_p50_min": _percentile(latencies, 50),
        "detection_to_verdict_p90_min": _percentile(latencies, 90),
        "line_drift_observed": drift,
        "rejected_signatures": db.scalar(
            conn, "SELECT COUNT(*) FROM events WHERE outcome = 'rejected_signature'"
        ),
    }


def snapshot(conn: sqlite3.Connection, config: Config) -> dict[str, Any]:
    simulated = int(db.scalar(conn, "SELECT COUNT(*) FROM triage_runs WHERE mode = 'simulate'"))
    live = int(db.scalar(conn, "SELECT COUNT(*) FROM triage_runs WHERE mode = 'live'"))
    return {
        "generated_at": db.now(),
        "repo": config.target_repo,
        "runs_by_mode": {"simulate": simulated, "live": live},
        "backlog": backlog_metrics(conn),
        "trust": trust_metrics(conn),
        "throughput": throughput_metrics(conn),
        "cost": cost_metrics(conn, config),
        "ops": ops_metrics(conn),
    }


def recent_runs(conn: sqlite3.Connection, limit: int = 50) -> list[dict[str, Any]]:
    rows = db.all_rows(
        conn,
        "SELECT r.id, r.fingerprint, r.attempt, r.mode, r.status, r.verdict, r.confidence, "
        "r.routed_action, r.routing_rule, r.acus_consumed, r.measured_usd, r.session_url, "
        "r.invariant, "
        "r.analyzed_line, r.failure_reason, f.rule_id, f.file_path, f.reported_line, "
        "f.issue_url, f.scanner_severity "
        "FROM triage_runs r JOIN findings f ON f.fingerprint = r.fingerprint "
        "ORDER BY r.id DESC LIMIT ?",
        (limit,),
    )
    out = []
    for row in rows:
        item = dict(row)
        item["pr_urls"] = [
            r["url"]
            for r in db.all_rows(
                conn,
                "SELECT url FROM artifacts WHERE run_id = ? AND kind = 'pull_request'",
                (row["id"],),
            )
        ]
        out.append(item)
    return out
