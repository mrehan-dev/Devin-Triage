from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from triage import db, discovery, sampling


def test_parses_the_captured_scan(scan_report: dict) -> None:
    findings = discovery.parse_bandit_report(scan_report, Path())
    assert len(findings) == len(scan_report["results"])
    assert len({f.fingerprint for f in findings}) == len(findings)


def test_already_suppressed_findings_are_excluded(conn, scan_report: dict) -> None:
    findings = discovery.parse_bandit_report(scan_report, Path())
    suppressed = [f for f in findings if f.has_inline_suppression]
    assert suppressed, "fixture should contain findings already suppressed via ruff noqa"

    scan_id, new = discovery.record_scan(
        conn,
        findings,
        repo="r",
        commit_sha="c",
        tool_version="v",
        started_at=db.now(),
    )
    assert len(new) == len(findings) - len(suppressed)
    row = db.one(conn, "SELECT findings_suppressed FROM scan_runs WHERE id = ?", (scan_id,))
    assert row is not None and row["findings_suppressed"] == len(suppressed)


def test_include_suppressed_keeps_them(conn, scan_report: dict) -> None:
    findings = discovery.parse_bandit_report(scan_report, Path())
    _, new = discovery.record_scan(
        conn,
        findings,
        repo="r",
        commit_sha="c",
        tool_version="v",
        started_at=db.now(),
        exclude_suppressed=False,
    )
    assert len(new) == len(findings)


def test_rescanning_does_not_refile(scanned, scan_report: dict) -> None:
    """Same code, second scan: nothing is new."""
    findings = discovery.parse_bandit_report(scan_report, Path())
    _, new = discovery.record_scan(
        scanned,
        findings,
        repo="r",
        commit_sha="c2",
        tool_version="v",
        started_at=db.now(),
    )
    assert new == []


def test_line_drift_does_not_refile(scanned, scan_report: dict) -> None:
    """Unrelated code added above a finding shifts its line but not its identity."""
    shifted = {
        **scan_report,
        "results": [{**r, "line_number": r["line_number"] + 7} for r in scan_report["results"]],
    }
    for result in shifted["results"]:
        result["code"] = "\n".join(
            f"{int(line.split(' ', 1)[0]) + 7} {line.split(' ', 1)[1]}"
            if line[:1].isdigit()
            else line
            for line in result["code"].splitlines()
            if line.strip()
        )
    findings = discovery.parse_bandit_report(shifted, Path())
    _, new = discovery.record_scan(
        scanned, findings, repo="r", commit_sha="c3", tool_version="v", started_at=db.now()
    )
    assert new == []


def _report_with_files(results: list[dict], file_count: int) -> dict:
    metrics = {f"f{i}.py": {"loc": 1} for i in range(file_count)}
    metrics["_totals"] = {"loc": file_count}
    return {"results": results, "metrics": metrics}


def test_single_rule_across_a_large_tree_is_treated_as_a_broken_scan(scan_report: dict) -> None:
    """The shape of bandit's silent plugin failure: one rule, whole codebase."""
    one_rule = [
        {**r, "test_id": "B101", "test_name": "assert_used"} for r in scan_report["results"]
    ]
    report = _report_with_files(one_rule, 1200)
    findings = discovery.parse_bandit_report(report, Path())
    problems = discovery.scan_health_errors(report, findings, ran_scanner=True)
    assert any("B101" in problem for problem in problems)


def test_a_mixed_scan_is_healthy(scan_report: dict) -> None:
    report = _report_with_files(scan_report["results"], 1200)
    findings = discovery.parse_bandit_report(report, Path())
    assert discovery.scan_health_errors(report, findings, ran_scanner=True) == []


def test_unsupported_interpreter_is_reported(monkeypatch, scan_report: dict) -> None:
    findings = discovery.parse_bandit_report(scan_report, Path())
    monkeypatch.setattr(discovery, "UNSUPPORTED_PYTHON", (3, 0))
    assert discovery.scan_health_errors(scan_report, findings, ran_scanner=True)
    # A report loaded from disk was produced by some other interpreter.
    assert discovery.scan_health_errors(scan_report, findings, ran_scanner=False) == []


def test_bandit_is_invoked_through_the_running_interpreter(monkeypatch, tmp_path: Path) -> None:
    """PATH does not include .venv/bin unless the venv is activated; make never does."""
    captured: dict[str, list[str]] = {}

    class Result:
        returncode = 0
        stdout = '{"results": [], "metrics": {}}'
        stderr = ""

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        return Result()

    monkeypatch.setattr(subprocess, "run", fake_run)
    discovery.run_bandit(tmp_path, ["superset"])
    assert captured["cmd"][:3] == [sys.executable, "-m", "bandit"]
    assert captured["cmd"][-1] == "superset"


def test_sample_is_reproducible(scanned) -> None:
    first = sampling.stratified_sample(scanned, 6, seed=1337)
    second = sampling.stratified_sample(scanned, 6, seed=1337)
    assert first == second
    assert sampling.stratified_sample(scanned, 6, seed=99) != first


def test_sample_over_samples_rare_rules(scanned) -> None:
    """Round-robin across strata: a rule with one finding still gets picked."""
    picked = sampling.stratified_sample(scanned, 6, seed=1337)
    rows = [
        db.one(scanned, "SELECT rule_id FROM findings WHERE fingerprint = ?", (fp,))
        for fp in picked
    ]
    rules = {row["rule_id"] for row in rows if row is not None}
    assert len(rules) >= 4


def test_sample_excludes_suppressed_findings(conn, scan_report: dict) -> None:
    findings = discovery.parse_bandit_report(scan_report, Path())
    discovery.record_scan(
        conn,
        findings,
        repo="r",
        commit_sha="c",
        tool_version="v",
        started_at=db.now(),
        exclude_suppressed=False,
    )
    picked = sampling.stratified_sample(conn, 50, seed=1337)
    for fingerprint in picked:
        row = db.one(
            conn,
            "SELECT has_inline_suppression FROM findings WHERE fingerprint = ?",
            (fingerprint,),
        )
        assert row is not None and row["has_inline_suppression"] == 0
