"""Single-file HTML dashboard. No build step, no JS framework, no CDN."""

from __future__ import annotations

from datetime import datetime, timezone
from html import escape
from typing import Any

from .config import Config

_CSS = """
:root { --fg:#1a1d21; --muted:#6b7280; --line:#e5e7eb; --bg:#fff; --accent:#111827; }
* { box-sizing:border-box; }
body { margin:0; padding:32px; background:#f7f8fa; color:var(--fg);
       font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif; }
h1 { font-size:22px; margin:0 0 4px; }
h2 { font-size:13px; text-transform:uppercase; letter-spacing:.06em; color:var(--muted);
     margin:32px 0 12px; }
.sub { color:var(--muted); margin:0 0 24px; }
.banner { background:#fff7ed; border:1px solid #fed7aa; color:#9a3412; padding:12px 14px;
          border-radius:8px; margin-bottom:24px; font-size:14px; }
.cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:12px; }
.card { background:var(--bg); border:1px solid var(--line); border-radius:10px; padding:14px 16px; }
.card .k { color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.05em; }
.card .v { font-size:26px; font-weight:600; margin-top:6px; }
.card .n { color:var(--muted); font-size:12px; margin-top:4px; }
table { width:100%; border-collapse:collapse; background:var(--bg);
        border:1px solid var(--line); border-radius:10px; overflow:hidden; font-size:13px; }
th,td { text-align:left; padding:9px 12px; border-bottom:1px solid var(--line);
        vertical-align:top; }
th { background:#fafbfc; color:var(--muted); font-weight:600; font-size:11px;
     text-transform:uppercase; letter-spacing:.05em; }
tr:last-child td { border-bottom:none; }
code { font:12px ui-monospace,SFMono-Regular,Menlo,monospace; background:#f3f4f6;
       padding:1px 5px; border-radius:4px; }
.pill { display:inline-block; padding:2px 8px; border-radius:99px; font-size:11px;
        font-weight:600; }
.v-false_positive { background:#eff6ff; color:#1d4ed8; }
.v-real_fix_needed { background:#fef2f2; color:#b91c1c; }
.v-accepted_risk { background:#f5f3ff; color:#6d28d9; }
.v-needs_human_review { background:#fffbeb; color:#a16207; }
.v-none { background:#f3f4f6; color:#4b5563; }
.caveat { color:var(--muted); font-size:13px; margin-top:10px; font-style:italic; }
a { color:#1d4ed8; text-decoration:none; }
a:hover { text-decoration:underline; }
.bar { height:8px; border-radius:99px; background:#e5e7eb; overflow:hidden; margin-top:8px; }
.bar > span { display:block; height:100%; background:var(--accent); }
"""


def _card(key: str, value: Any, note: str = "") -> str:
    shown = "n/a" if value is None else value
    return (
        f'<div class="card"><div class="k">{escape(key)}</div>'
        f'<div class="v">{escape(str(shown))}</div>'
        + (f'<div class="n">{escape(note)}</div>' if note else "")
        + "</div>"
    )


def _run_cost(run: dict[str, Any]) -> str:
    """Per-run cost in whichever unit the account reports."""
    if run["measured_usd"] is not None:
        return f"${float(run['measured_usd']):.2f}"
    return f"{float(run['acus_consumed']):.1f} ACU" if run["acus_consumed"] else "—"


def _pill(verdict: str | None) -> str:
    key = verdict or "none"
    return f'<span class="pill v-{escape(key)}">{escape(key.replace("_", " "))}</span>'


def render_dashboard(snap: dict[str, Any], runs: list[dict[str, Any]], config: Config) -> str:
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

    banner = ""
    if modes["simulate"] and not modes["live"]:
        banner = (
            '<div class="banner"><strong>Simulated data.</strong> Every run shown here replays a '
            "canned session result from <code>fixtures/simulated_verdicts.json</code>. No Devin "
            "session was created and nothing was written to GitHub. Set "
            "<code>TRIAGE_MODE=live</code> for real verdicts.</div>"
        )
    elif modes["simulate"] and modes["live"]:
        banner = (
            f'<div class="banner">Mixed data: {modes["live"]} live run(s) and '
            f"{modes['simulate']} simulated run(s). Per-run mode is in the table below.</div>"
        )

    coverage = backlog["coverage_pct"] or 0

    verdict_rows = (
        "".join(
            f"<tr><td>{_pill(verdict)}</td><td>{count}</td></tr>"
            for verdict, count in sorted(flow["verdicts"].items(), key=lambda kv: -kv[1])
        )
        or '<tr><td colspan="2">No completed verdicts yet.</td></tr>'
    )

    run_rows = []
    for run in runs:
        artifacts = (
            " ".join(
                f'<a href="{escape(url)}">PR #{escape(url.rsplit("/", 1)[-1])}</a>'
                for url in run["pr_urls"]
            )
            or "—"
        )
        issue = f'<a href="{escape(run["issue_url"])}">issue</a>' if run.get("issue_url") else "—"
        session = (
            f'<a href="{escape(run["session_url"])}">session</a>' if run.get("session_url") else "—"
        )
        detail = run["invariant"] or run["failure_reason"] or ""
        drift = (
            f" <code>line {run['analyzed_line']} (scanner said {run['reported_line']})</code>"
            if run.get("analyzed_line") and run["analyzed_line"] != run["reported_line"]
            else ""
        )
        run_rows.append(
            "<tr>"
            f'<td>{run["id"]}.{run["attempt"]}<div class="n">{escape(run["mode"])}</div></td>'
            f'<td><code>{escape(run["rule_id"])}</code><div class="n">'
            f"{escape(run['scanner_severity'])}</div></td>"
            f"<td><code>{escape(run['file_path'])}:{run['reported_line']}</code>{drift}"
            f'<div class="n">{escape(detail[:160])}</div></td>'
            f"<td>{_pill(run['verdict'])}"
            f'<div class="n">{escape(run["confidence"] or "")}</div></td>'
            f"<td>{escape(run['routed_action'] or run['status'])}"
            f'<div class="n">{escape(run["routing_rule"] or "")}</div></td>'
            f"<td>{_run_cost(run)}</td>"
            f"<td>{artifacts} · {issue} · {session}</td>"
            "</tr>"
        )
    runs_html = "".join(run_rows) or '<tr><td colspan="7">No runs yet.</td></tr>'

    if cost["cost_basis"] == "acu":
        spend_note = f"{cost['acus_total']} ACU"
        rate_assumption = f"${cost['assumptions']['usd_per_acu']}/ACU,"
    else:
        # An account metered in dollars never fills in acus_consumed, so the ACU
        # rate is not part of the arithmetic and quoting it would be misleading.
        spend_note = (
            f"measured on {cost['runs_with_measured_cost']} run(s), "
            f"{cost['runs_awaiting_measured_cost']} unpriced"
        )
        rate_assumption = ""

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>Scanner triage — {escape(config.target_repo)}</title>
<style>{_CSS}</style></head><body>
<h1>Scanner triage — {escape(config.target_repo)}</h1>
<p class="sub">mode <code>{escape(config.mode)}</code> · generated {escape(generated)} ·
<a href="/report.md">report.md</a> · <a href="/api/metrics">/api/metrics</a></p>
{banner}

<h2>Can I trust it?</h2>
<div class="cards">
{
        _card(
            "PRs merged",
            f"{trust['prs_merged']}/{trust['prs_opened']}",
            f"merge rate {trust['merge_rate_pct']}%"
            if trust["merge_rate_pct"] is not None
            else "no PRs yet",
        )
    }
{
        _card(
            "Verdicts overturned",
            f"{trust['reversals']}/{trust['human_reviews']}",
            "humans labelling devin-verdict-wrong",
        )
    }
{
        _card(
            "Unstable verdicts",
            trust["unstable_verdicts"],
            f"across {trust['reruns_checked']} re-run finding(s)",
        )
    }
{
        _card(
            "Self-report mismatches",
            trust["self_report_mismatches"],
            "claimed a PR the session API does not show",
        )
    }
{
        _card(
            "Unauthorised PRs",
            trust["unauthorized_prs"],
            "PRs on runs routing did not authorise — must be 0",
        )
    }
{
        _card(
            "Proposals declined",
            trust["proposals_declined"],
            "gate held: analysed, commented, no PR",
        )
    }
</div>
<p class="caveat">{escape(trust["caveat"])}</p>

<h2>What did it do?</h2>
<div class="cards">
{
        _card(
            "Backlog triaged",
            f"{backlog['triaged']}/{backlog['open_findings']}",
            f"{backlog['suppressed_excluded_last_scan']} excluded as already suppressed",
        )
    }
{_card("Fix PRs", flow["fix_prs"], "real defects")}
{_card("Suppression PRs", flow["suppression_prs"], "decisions recorded in code")}
{
        _card(
            "Escalated",
            flow["escalated_to_human"],
            f"{flow['escalation_rate_pct']}% of completed runs"
            if flow["escalation_rate_pct"] is not None
            else "",
        )
    }
</div>
<div class="bar"><span style="width:{min(coverage, 100)}%"></span></div>

<h2>Verdicts</h2>
<table><thead><tr><th>verdict</th><th>count</th></tr></thead><tbody>{verdict_rows}</tbody></table>

<h2>What did it cost?</h2>
<div class="cards">
{
        _card(
            "Spend",
            None if cost["usd_total"] is None else f"${cost['usd_total']}",
            spend_note,
        )
    }
{
        _card(
            "Per finding",
            f"${cost['usd_per_finding']}" if cost["usd_per_finding"] is not None else None,
            f"{cost['acus_per_finding']} ACU" if cost["acus_per_finding"] is not None else "",
        )
    }
{
        _card(
            "Per merged PR",
            f"${cost['usd_per_merged_pr']}" if cost["usd_per_merged_pr"] is not None else None,
        )
    }
{
        _card(
            "Net saved",
            None if cost["net_usd_saved"] is None else f"${cost['net_usd_saved']}",
            f"{cost['baseline_minutes_saved']} min of manual triage avoided, "
            f"worth ${cost['gross_usd_saved']} gross",
        )
    }
</div>
<p class="caveat">{escape(cost["cost_basis_note"])}</p>
<p class="caveat">Assumes {rate_assumption}
{cost["assumptions"]["baseline_triage_minutes_per_finding"]} min manual triage per finding,
${cost["assumptions"]["loaded_eng_cost_per_hour"]}/hr loaded cost. The baseline is an assumption,
not a measurement.</p>

<h2>Is the machine healthy?</h2>
<div class="cards">
{
        _card(
            "Events dispatched",
            f"{ops['events_dispatched']}/{ops['events_handled']}",
            f"{ops['rejected_signatures']} rejected signature(s)",
        )
    }
{
        _card(
            "Session failures",
            ops["session_failures"],
            f"{ops['session_failure_rate_pct']}% of {ops['sessions_dispatched']} dispatched"
            if ops["session_failure_rate_pct"] is not None
            else "none dispatched",
        )
    }
{_card("Invalid structured output", ops["schema_validation_failures"], "escalated, not discarded")}
{
        _card(
            "Detection → verdict",
            f"{ops['detection_to_verdict_p50_min']} min",
            f"p90 {ops['detection_to_verdict_p90_min']} min",
        )
    }
{_card("Line drift observed", ops["line_drift_observed"], "why fingerprints exclude line numbers")}
</div>

<h2>Runs</h2>
<table><thead><tr><th>run</th><th>rule</th><th>location / invariant</th><th>verdict</th>
<th>routed</th><th>cost</th><th>artifacts</th></tr></thead>
<tbody>{runs_html}</tbody></table>
</body></html>"""
