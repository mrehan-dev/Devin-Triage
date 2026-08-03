"""Markdown report generated from SQLite. Committable, diffable, reviewable."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from typing import Any

from . import metrics
from .config import Config


def _fmt(value: object, suffix: str = "") -> str:
    if value is None:
        return "n/a"
    return f"{value}{suffix}"


def _run_cost(run: dict[str, Any]) -> str:
    """Per-run cost in whichever unit the account reports."""
    if run["measured_usd"] is not None:
        return f"${float(run['measured_usd']):.2f}"
    return f"{float(run['acus_consumed']):.1f} ACU" if run["acus_consumed"] else "—"


def render(conn: sqlite3.Connection, config: Config) -> str:
    snap = metrics.snapshot(conn, config)
    backlog, trust, flow, cost, ops = (
        snap["backlog"],
        snap["trust"],
        snap["throughput"],
        snap["cost"],
        snap["ops"],
    )
    generated = datetime.fromtimestamp(snap["generated_at"], tz=timezone.utc).strftime(
        "%Y-%m-%d %H:%M UTC"
    )
    modes = snap["runs_by_mode"]

    lines = [
        f"# Scanner triage report — `{snap['repo']}`",
        "",
        f"_Generated {generated}. Runs: {modes['live']} live, {modes['simulate']} simulated._",
        "",
    ]

    if modes["simulate"] and not modes["live"]:
        lines += [
            "> **Every run in this report is simulated.** The session results come from "
            "`fixtures/simulated_verdicts.json`, not from Devin. Run with `TRIAGE_MODE=live` "
            "for real verdicts.",
            "",
        ]

    lines += [
        "## Can I trust it?",
        "",
        f"- Pull requests opened: **{trust['prs_opened']}**, merged: **{trust['prs_merged']}** "
        f"({_fmt(trust['merge_rate_pct'], '%')})",
        f"- Human reviews recorded: **{trust['human_reviews']}**, verdicts overturned: "
        f"**{trust['reversals']}** ({_fmt(trust['reversal_rate_pct'], '%')})",
        f"- Findings re-run to check verdict stability: **{trust['reruns_checked']}**, "
        f"of which unstable: **{trust['unstable_verdicts']}**",
        f"- Self-report mismatches (claimed a PR the API does not show): "
        f"**{trust['self_report_mismatches']}**",
        f"- Unauthorised pull requests (a PR exists on a run routing did not authorise): "
        f"**{trust['unauthorized_prs']}** — this is the number that says whether the "
        f"confidence gate is real; anything above zero means it was bypassed",
        f"- Proposals the policy declined to act on: **{trust['proposals_declined']}** "
        f"(analysis posted to the issue, no PR opened)",
        "",
        f"> {trust['caveat']}",
        "",
        "## What did it do?",
        "",
        f"- Open findings: **{backlog['open_findings']}** "
        f"(excluded as already suppressed in the last scan: "
        f"{backlog['suppressed_excluded_last_scan']})",
        f"- Triaged: **{backlog['triaged']}** ({_fmt(backlog['coverage_pct'], '%')} of open), "
        f"remaining: **{backlog['remaining']}**",
        f"- Escalated to a human: **{flow['escalated_to_human']}** "
        f"({_fmt(flow['escalation_rate_pct'], '%')})",
        f"- Pull requests: **{flow['fix_prs']}** fixes, "
        f"**{flow['suppression_prs']}** suppressions; "
        f"issue comments: **{flow['comments_posted']}**",
        "",
        "### Verdict distribution",
        "",
        "| verdict | count |",
        "| --- | --- |",
    ]
    for verdict, count in sorted(flow["verdicts"].items(), key=lambda kv: -kv[1]):
        lines.append(f"| `{verdict}` | {count} |")

    lines += ["", "## What did it cost?", ""]
    if cost["cost_basis"] == "unavailable":
        lines += [
            f"- Spend: **not recorded** "
            f"({cost['runs_awaiting_measured_cost']} dispatched run(s) with no cost figure)",
            f"- Human time avoided: **{cost['baseline_minutes_saved']} min**, "
            f"worth **${cost['gross_usd_saved']}** gross — net of spend cannot be computed yet",
        ]
    else:
        acu_suffix = f" ({cost['acus_total']} ACU)" if cost["cost_basis"] == "acu" else ""
        per_finding_acu = (
            f" ({_fmt(cost['acus_per_finding'])} ACU)" if cost["cost_basis"] == "acu" else ""
        )
        lines += [
            f"- Spend: **${cost['usd_total']}**{acu_suffix}",
            f"- Per finding: **${_fmt(cost['usd_per_finding'])}**{per_finding_acu}",
            "- Per merged pull request: **{}**".format(
                "n/a (nothing merged yet)"
                if cost["usd_per_merged_pr"] is None
                else f"${_fmt(cost['usd_per_merged_pr'])}"
            ),
            f"- Human time avoided: **{cost['baseline_minutes_saved']} min**, "
            f"net of spend: **${cost['net_usd_saved']}**",
        ]
        if cost["cost_basis"] == "measured_usd":
            lines.append(
                f"- Measured on **{cost['runs_with_measured_cost']}** run(s); "
                f"**{cost['runs_awaiting_measured_cost']}** still unpriced"
            )

    rate_note = (
        f"${cost['assumptions']['usd_per_acu']}/ACU, " if cost["cost_basis"] == "acu" else ""
    )
    lines += [
        "",
        f"> {cost['cost_basis_note']}",
        "",
        f"> Assumptions — {rate_note}"
        f"{cost['assumptions']['baseline_triage_minutes_per_finding']} min manual triage per "
        f"finding, ${cost['assumptions']['loaded_eng_cost_per_hour']}/hr loaded cost. "
        f"{cost['assumptions']['note']}",
        "",
        "## Is the machine healthy?",
        "",
        f"- Events handled: **{ops['events_handled']}**, "
        f"dispatched: **{ops['events_dispatched']}** "
        f"({_fmt(ops['dispatch_rate_pct'], '%')}); rejected signatures: "
        f"**{ops['rejected_signatures']}**",
        f"- Sessions dispatched: **{ops['sessions_dispatched']}**, failed or timed out: "
        f"**{ops['session_failures']}** ({_fmt(ops['session_failure_rate_pct'], '%')})",
        f"- Structured output validation failures: **{ops['schema_validation_failures']}** "
        f"({_fmt(ops['schema_failure_rate_pct'], '%')})",
        f"- Detection to verdict: p50 **{_fmt(ops['detection_to_verdict_p50_min'], ' min')}**, "
        f"p90 **{_fmt(ops['detection_to_verdict_p90_min'], ' min')}**",
        f"- Findings whose real line differed from the scanner's reported line: "
        f"**{ops['line_drift_observed']}** (why fingerprints exclude line numbers)",
        "",
        "## Runs",
        "",
        "| run | rule | location | verdict | conf | routed | cost | artifacts |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]

    for run in metrics.recent_runs(conn):
        artifacts = ", ".join(run["pr_urls"]) or (run["issue_url"] or "—")
        verdict = run["verdict"] or f"_{run['status']}_"
        lines.append(
            f"| {run['id']}.{run['attempt']} | `{run['rule_id']}` | "
            f"`{run['file_path']}:{run['reported_line']}` | {verdict} | "
            f"{run['confidence'] or '—'} | {run['routed_action'] or '—'} | "
            f"{_run_cost(run)} | {artifacts} |"
        )

    lines.append("")
    return "\n".join(lines)
