"""CLI. Every subcommand is safe by default: nothing writes to GitHub or Devin
unless TRIAGE_MODE=live, and `--dry-run` prints the exact request instead."""

from __future__ import annotations

import argparse
import json
import logging
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

from . import db, discovery, metrics, report, sampling
from .config import MODE_DRY_RUN, MODE_LIVE, MODE_SIMULATE, REPO_ROOT, Config, load_config
from .triage import TriageService

FIXTURE_SCAN = REPO_ROOT / "fixtures" / "bandit_scan.json"
log = logging.getLogger("triage")


def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


def _open(config: Config) -> sqlite3.Connection:
    return db.init_db(config.db_path)


def cmd_scan(config: Config, args: argparse.Namespace) -> int:
    """Discovery loop: scan, fingerprint, dedupe, persist."""
    conn = _open(config)
    started = db.now()
    ran_scanner = not (args.from_fixture or not args.repo)
    if args.from_fixture or not args.repo:
        path = Path(args.from_fixture) if args.from_fixture else FIXTURE_SCAN
        log.info("loading captured bandit report %s", path)
        report_json = json.loads(path.read_text())
        repo_root = Path()
        version, commit = "fixture", report_json.get("commit_sha", "fixture")
    else:
        repo_root = Path(args.repo).resolve()
        log.info("running bandit against %s", repo_root)
        report_json = discovery.run_bandit(repo_root, args.target)
        version, commit = discovery.bandit_version(), discovery.git_commit_sha(repo_root)

    findings = discovery.parse_bandit_report(report_json, repo_root)
    problems = discovery.scan_health_errors(report_json, findings, ran_scanner=ran_scanner)
    for problem in problems:
        log.error("scan health: %s", problem)
    if problems and not args.ignore_scan_health:
        log.error(
            "refusing to record %s finding(s) from an untrustworthy scan; "
            "pass --ignore-scan-health to override",
            len(findings),
        )
        conn.close()
        return 2

    scan_id, new = discovery.record_scan(
        conn,
        findings,
        repo=config.target_repo,
        commit_sha=commit,
        tool_version=version,
        started_at=started,
        exclude_suppressed=not args.include_suppressed,
    )
    with db.transaction(conn):
        db.set_config(conn, "commit_sha", commit)
    suppressed = sum(1 for f in findings if f.has_inline_suppression)
    log.info(
        "scan %s: %s findings, %s already suppressed elsewhere, %s new",
        scan_id,
        len(findings),
        suppressed,
        len(new),
    )
    conn.close()
    return 0


def cmd_sample(config: Config, args: argparse.Namespace) -> int:
    conn = _open(config)
    picked = sampling.stratified_sample(
        conn,
        args.size,
        seed=args.seed,
        stratify_by=args.stratify_by,
        include_suppressed=args.include_suppressed,
    )
    sampling.mark_sampled(conn, picked)
    for fingerprint in picked:
        row = db.one(
            conn,
            "SELECT rule_id, file_path, reported_line FROM findings WHERE fingerprint = ?",
            (fingerprint,),
        )
        assert row is not None
        log.info(
            "sampled %s  %-6s %s:%s",
            fingerprint[:12],
            row["rule_id"],
            row["file_path"],
            row["reported_line"],
        )
    log.info("sampled %s finding(s) with seed %s", len(picked), args.seed)
    conn.close()
    return 0


def cmd_labels(config: Config, _args: argparse.Namespace) -> int:
    conn = _open(config)
    svc = TriageService.build(config, conn)
    created = svc.github.ensure_labels()
    log.info("labels ensured: %s", ", ".join(created))
    conn.close()
    return 0


def cmd_file_issues(config: Config, _args: argparse.Namespace) -> int:
    conn = _open(config)
    svc = TriageService.build(config, conn)
    if config.is_live:
        svc.github.ensure_labels()
    rows = db.all_rows(
        conn,
        "SELECT * FROM findings WHERE sampled = 1 AND issue_number IS NULL "
        "AND resolved_at IS NULL ORDER BY rule_id, file_path",
    )
    if not rows:
        log.info("no sampled findings are missing an issue")
    commit = db.get_config(conn, "commit_sha") or "master"
    for row in rows:
        svc.file_issue(row, commit_sha=commit)
    conn.close()
    return 0


def _synthesize_label_event(config: Config, finding: sqlite3.Row, index: int) -> dict[str, Any]:
    """The payload GitHub would send when the triage label is applied.

    Only the fields the handler reads are populated; the marker in the issue body
    is what carries the fingerprint, exactly as on a real delivery.
    """
    from . import prompts
    from .triage import _finding_from_row

    body = prompts.issue_body(
        _finding_from_row(finding), repo=config.target_repo, commit_sha="fixture"
    )
    number = int(finding["issue_number"] or 900 + index)
    return {
        "action": "labeled",
        "label": {"name": config.triage_label},
        "issue": {
            "number": number,
            "html_url": f"https://github.com/{config.target_repo}/issues/{number}",
            "title": prompts.issue_title(_finding_from_row(finding)),
            "body": body,
        },
        "repository": {"full_name": config.target_repo},
    }


def cmd_simulate(config: Config, args: argparse.Namespace) -> int:
    """End-to-end run with no credentials and no network."""
    if config.mode != MODE_SIMULATE:
        log.error("simulate requires TRIAGE_MODE=simulate (got %s)", config.mode)
        return 2

    conn = _open(config)
    if db.scalar(conn, "SELECT COUNT(*) FROM findings") == 0:
        conn.close()
        log.info("empty database; loading the captured scan fixture first")
        cmd_scan(
            config,
            argparse.Namespace(
                repo=None,
                from_fixture=None,
                target=None,
                include_suppressed=False,
                ignore_scan_health=False,
            ),
        )
        conn = _open(config)

    picked = sampling.stratified_sample(conn, args.size, seed=args.seed)
    sampling.mark_sampled(conn, picked)
    svc = TriageService.build(config, conn)

    for index, fingerprint in enumerate(picked):
        finding = db.one(conn, "SELECT * FROM findings WHERE fingerprint = ?", (fingerprint,))
        assert finding is not None
        if finding["issue_number"] is None:
            svc.file_issue(finding, commit_sha="fixture")
            finding = db.one(conn, "SELECT * FROM findings WHERE fingerprint = ?", (fingerprint,))
            assert finding is not None

        event = _synthesize_label_event(config, finding, index)
        outcome = svc.ingest_event(
            delivery_id=f"sim-{fingerprint[:12]}-{db.now()}-{index}",
            source="simulate",
            event_type="issues.labeled",
            payload=event,
            signature_valid=True,
            force=args.force,
        )
        log.info("event -> %s: %s", outcome.outcome, outcome.detail)
        if outcome.run_id is not None:
            svc.process(outcome.run_id, sleep=lambda _seconds: None)

    _write_report(conn, config)
    conn.close()
    return 0


def cmd_replay(config: Config, args: argparse.Namespace) -> int:
    """Replay a saved webhook payload through the same path as a live delivery."""
    payload = json.loads(Path(args.event).read_text())
    conn = _open(config)
    svc = TriageService.build(config, conn)
    action = payload.get("action")
    event_type = f"{args.event_type}.{action}" if action else args.event_type
    outcome = svc.ingest_event(
        delivery_id=args.delivery_id or f"replay-{db.now()}",
        source="manual",
        event_type=event_type,
        payload=payload,
        signature_valid=True,
        force=args.force,
    )
    log.info("event -> %s: %s", outcome.outcome, outcome.detail)
    if outcome.run_id is not None:
        svc.process(outcome.run_id, sleep=lambda _seconds: None)
        _write_report(conn, config)
    conn.close()
    return 0


def cmd_triage(config: Config, args: argparse.Namespace) -> int:
    """Triage one finding directly, bypassing the event path.

    In dry_run mode this stops immediately before the POST and writes the exact
    request body to reports/dry_run/, which is how you inspect what would be
    sent to Devin without sending it.
    """
    conn = _open(config)
    svc = TriageService.build(config, conn)
    matches = db.all_rows(
        conn,
        "SELECT fingerprint FROM findings WHERE fingerprint LIKE ? ORDER BY fingerprint",
        (f"{args.fingerprint}%",),
    )
    if len(matches) != 1:
        log.error("%s findings match prefix %r; be more specific", len(matches), args.fingerprint)
        conn.close()
        return 2
    fingerprint = str(matches[0]["fingerprint"])

    with db.transaction(conn):
        run_id = db.insert(
            conn,
            "triage_runs",
            {
                "fingerprint": fingerprint,
                "attempt": db.next_attempt(conn, fingerprint),
                "mode": config.mode,
                "status": "queued",
            },
        )
    svc.process(run_id, sleep=time.sleep if config.is_live else (lambda _s: None))
    run = db.one(
        conn, "SELECT status, verdict, routed_action FROM triage_runs WHERE id = ?", (run_id,)
    )
    assert run is not None
    log.info(
        "run %s: status=%s verdict=%s routed=%s",
        run_id,
        run["status"],
        run["verdict"],
        run["routed_action"],
    )
    conn.close()
    return 0


def cmd_review(config: Config, args: argparse.Namespace) -> int:
    """Record a human's agreement or disagreement, so reversal rate is real."""
    conn = _open(config)
    run = db.one(
        conn,
        "SELECT id, fingerprint, verdict FROM triage_runs WHERE id = ?",
        (args.run_id,),
    )
    if run is None:
        log.error("no run %s", args.run_id)
        conn.close()
        return 2
    with db.transaction(conn):
        db.insert(
            conn,
            "human_reviews",
            {
                "run_id": int(run["id"]),
                "reviewer": args.reviewer,
                "agreed": int(args.agreed),
                "corrected_verdict": args.corrected_verdict,
                "review_minutes": args.minutes,
                "notes": args.notes,
                "reviewed_at": db.now(),
            },
        )
    log.info(
        "recorded review of run %s: %s",
        run["id"],
        "agreed" if args.agreed else f"overturned -> {args.corrected_verdict}",
    )
    conn.close()
    return 0


def cmd_cost(config: Config, args: argparse.Namespace) -> int:
    """Record the observed dollar cost of a run.

    Accounts billed in dollars rather than ACUs get ``acus_consumed = 0.0`` from
    the session API, so the only truthful source of per-session cost is the
    figure on the session's insights page. Type it in here instead of deriving
    spend from a counter the plan never populates.
    """
    conn = _open(config)
    selector: int | str
    if args.run is not None:
        where, selector = "id = ?", args.run
    else:
        where, selector = "session_id = ? ORDER BY attempt DESC", args.session
    run = db.one(
        conn,
        f"SELECT id, session_id, session_url FROM triage_runs WHERE {where} LIMIT 1",  # noqa: S608
        (selector,),
    )
    if run is None:
        log.error("no run matching %s", selector)
        conn.close()
        return 2
    try:
        metrics.record_measured_cost(conn, int(run["id"]), args.usd, note=args.note)
    except ValueError as exc:
        log.error("%s", exc)
        conn.close()
        return 2
    log.info("run %s: measured cost $%.2f (%s)", run["id"], args.usd, run["session_url"] or "—")
    _write_report(conn, config)
    conn.close()
    return 0


def cmd_sync_prs(config: Config, _args: argparse.Namespace) -> int:
    conn = _open(config)
    count = TriageService.build(config, conn).sync_pull_states()
    log.info("refreshed %s pull request(s)", count)
    _write_report(conn, config)
    conn.close()
    return 0


def cmd_report(config: Config, args: argparse.Namespace) -> int:
    conn = _open(config)
    if args.json:
        print(json.dumps(metrics.snapshot(conn, config), indent=2))
    else:
        print(_write_report(conn, config))
    conn.close()
    return 0


def _write_report(conn: sqlite3.Connection, config: Config) -> str:
    text = report.render(conn, config)
    out = REPO_ROOT / "reports" / "report.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text)
    log.info("wrote %s", out)
    return text


def cmd_serve(config: Config, args: argparse.Namespace) -> int:
    import uvicorn

    from .app import create_app

    uvicorn.run(create_app(config), host=args.host, port=args.port, log_level="info")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="triage", description=__doc__)
    parser.add_argument("--mode", choices=(MODE_LIVE, MODE_SIMULATE, MODE_DRY_RUN))
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help=f"shorthand for --mode {MODE_DRY_RUN}: build and log requests, send nothing",
    )
    parser.add_argument("-v", "--verbose", action="store_true")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser(
        "scan", help="run bandit (or load a captured report) and persist findings"
    )
    scan.add_argument("--repo", help="path to the checkout to scan; omit to use the fixture")
    scan.add_argument("--from-fixture", help="path to a saved bandit JSON report")
    scan.add_argument("--target", action="append", help="subpath to scan (repeatable)")
    scan.add_argument("--include-suppressed", action="store_true")
    scan.add_argument(
        "--ignore-scan-health",
        action="store_true",
        help="record the scan even if it looks like the scanner under-reported",
    )
    scan.set_defaults(func=cmd_scan)

    sample = sub.add_parser("sample", help="pick a reproducible stratified sample to triage")
    sample.add_argument("--size", type=int, default=15)
    sample.add_argument("--seed", type=int, default=1337)
    sample.add_argument(
        "--stratify-by", default="rule_id", choices=("rule_id", "file_path", "scanner_severity")
    )
    sample.add_argument("--include-suppressed", action="store_true")
    sample.set_defaults(func=cmd_sample)

    labels = sub.add_parser("labels", help="create the labels the pipeline needs (idempotent)")
    labels.set_defaults(func=cmd_labels)

    issues = sub.add_parser("file-issues", help="file one issue per sampled finding, then label it")
    issues.set_defaults(func=cmd_file_issues)

    simulate = sub.add_parser("simulate", help="full pipeline with canned sessions, no credentials")
    simulate.add_argument("--size", type=int, default=12)
    simulate.add_argument("--seed", type=int, default=1337)
    simulate.add_argument("--force", action="store_true", help="re-triage findings already done")
    simulate.set_defaults(func=cmd_simulate)

    replay = sub.add_parser("replay", help="replay a saved webhook payload")
    replay.add_argument("--event", required=True)
    replay.add_argument("--event-type", default="issues")
    replay.add_argument("--delivery-id")
    replay.add_argument("--force", action="store_true")
    replay.set_defaults(func=cmd_replay)

    triage_one = sub.add_parser("triage", help="triage a single finding by fingerprint prefix")
    triage_one.add_argument("fingerprint")
    triage_one.set_defaults(func=cmd_triage)

    review = sub.add_parser("review", help="record a human verdict review")
    review.add_argument("run_id", type=int)
    review.add_argument("--reviewer", required=True)
    agreement = review.add_mutually_exclusive_group(required=True)
    agreement.add_argument("--agreed", dest="agreed", action="store_true")
    agreement.add_argument("--overturned", dest="agreed", action="store_false")
    review.add_argument("--corrected-verdict")
    review.add_argument("--minutes", type=float)
    review.add_argument("--notes")
    review.set_defaults(func=cmd_review)

    cost = sub.add_parser(
        "cost",
        help="record a run's observed dollar cost (for plans metered in dollars, not ACUs)",
    )
    target = cost.add_mutually_exclusive_group(required=True)
    target.add_argument("--run", type=int, help="triage_runs.id")
    target.add_argument("--session", help="Devin session id; uses its latest attempt")
    cost.add_argument(
        "--usd",
        type=float,
        required=True,
        help="total cost of the session, read off its Session Insights page",
    )
    cost.add_argument("--note", help="where the figure came from")
    cost.set_defaults(func=cmd_cost)

    sync = sub.add_parser("sync-prs", help="refresh pull request states so merge rate is current")
    sync.set_defaults(func=cmd_sync_prs)

    rep = sub.add_parser("report", help="write reports/report.md (and print it)")
    rep.add_argument("--json", action="store_true", help="print the metrics snapshot instead")
    rep.set_defaults(func=cmd_report)

    serve = sub.add_parser("serve", help="run the webhook receiver and dashboard")
    serve.add_argument("--host", default="0.0.0.0")  # noqa: S104 - containerised service
    serve.add_argument("--port", type=int, default=8000)
    serve.set_defaults(func=cmd_serve)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    _setup_logging(args.verbose)
    config = load_config(MODE_DRY_RUN if args.dry_run else args.mode)
    if config.is_live:
        config.require_live_credentials()
    log.info("mode=%s repo=%s db=%s", config.mode, config.target_repo, config.db_path)
    return int(args.func(config, args))


if __name__ == "__main__":
    sys.exit(main())
