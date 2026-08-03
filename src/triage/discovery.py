"""Discovery loop: scan -> normalise -> fingerprint -> dedupe -> file issues.

Runs on a schedule (or on demand). Deliberately separate from the triage loop:
different cadence (bulk vs per-item), different failure modes (a crashed scan
must not lose in-flight triages), and different idempotency requirements
(discovery dedupes across runs, triage must be exactly-once per finding).
"""

from __future__ import annotations

import importlib.util
import json
import logging
import re
import sqlite3
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import db, suppression
from .fingerprint import fingerprint, normalize_code

log = logging.getLogger(__name__)

# bandit renders context as "<line_no><spaces><source>"; the prefix must be
# stripped before hashing or line numbers leak back into the fingerprint.
_LINE_PREFIX = re.compile(r"^\d+\s")

# bandit's plugins are loaded through stevedore entry points; on interpreters it
# does not support they can load without registering, so the scan succeeds while
# reporting a fraction of its findings. Anything at or above this version is
# refused rather than trusted.
UNSUPPORTED_PYTHON = (3, 14)

# A scan whose findings all come from one rule across a large tree is the shape
# of that failure, not of a real codebase.
_CONCENTRATION_RATIO = 0.9
_CONCENTRATION_MIN_FILES = 200


class ScanHealthError(RuntimeError):
    """The scan completed but its results are not trustworthy."""


@dataclass(frozen=True)
class Finding:
    fingerprint: str
    rule_id: str
    rule_name: str
    file_path: str
    code_excerpt: str
    flagged_line_text: str
    reported_line: int
    scanner_severity: str
    scanner_confidence: str
    cwe: str | None
    issue_text: str
    more_info: str
    has_inline_suppression: bool
    suppression_kind: str
    suppression_rule: str | None
    suppression_ambiguous: bool


def strip_line_numbers(code: str) -> str:
    return "\n".join(_LINE_PREFIX.sub("", line) for line in code.splitlines())


def _flagged_line(code: str, line_number: int) -> str:
    for line in code.splitlines():
        match = re.match(r"^(\d+)\s", line)
        if match and int(match.group(1)) == line_number:
            return _LINE_PREFIX.sub("", line).strip()
    return strip_line_numbers(code).strip()


def parse_bandit_report(report: dict[str, Any], repo_root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for result in report.get("results", []):
        raw_path = Path(result["filename"])
        try:
            file_path = str(raw_path.resolve().relative_to(repo_root.resolve()))
        except ValueError:
            file_path = str(raw_path)

        code = strip_line_numbers(result.get("code", ""))
        flagged = _flagged_line(result.get("code", ""), int(result["line_number"]))
        cwe_obj = result.get("issue_cwe") or {}
        cwe = f"CWE-{cwe_obj['id']}" if cwe_obj.get("id") else None
        found = suppression.detect(flagged, result["test_id"])

        findings.append(
            Finding(
                fingerprint=fingerprint(result["test_id"], file_path, code),
                rule_id=result["test_id"],
                rule_name=result["test_name"],
                file_path=file_path,
                code_excerpt=normalize_code(code),
                flagged_line_text=flagged,
                reported_line=int(result["line_number"]),
                scanner_severity=result["issue_severity"],
                scanner_confidence=result["issue_confidence"],
                cwe=cwe,
                issue_text=result["issue_text"],
                more_info=result.get("more_info", ""),
                # bandit drops its own `# nosec` findings before we see them, so
                # in practice this detects suppressions bandit refuses to read:
                # `# noqa: S704` and friends from ruff's flake8-bandit rules,
                # which are the same checks under different codes.
                has_inline_suppression=found.kind != "none" and not found.ambiguous,
                suppression_kind=found.kind,
                suppression_rule=found.dialect_rule,
                suppression_ambiguous=found.ambiguous,
            )
        )
    return findings


def run_bandit(repo_root: Path, targets: list[str] | None = None) -> dict[str, Any]:
    """Run bandit over the target repo and return its JSON report.

    Invoked as ``sys.executable -m bandit`` rather than by resolving a ``bandit``
    binary on PATH: the Makefile targets call ``.venv/bin/python`` without
    activating the venv, so PATH lookups miss the bandit installed alongside the
    running interpreter.
    """
    if importlib.util.find_spec("bandit") is None:
        raise RuntimeError(
            f"bandit is not importable from {sys.executable}; pip install -r requirements.txt"
        )
    scan_targets = targets or ["."]
    cmd = [sys.executable, "-m", "bandit", "-r", "-f", "json", "-q", *scan_targets]
    log.info("running: %s (cwd=%s)", " ".join(cmd), repo_root)
    # nosec B603 - fixed argument list, no shell; scan_targets are operator-supplied
    # paths from the CLI, which cannot inject arguments through an argv list.
    proc = subprocess.run(  # noqa: S603
        cmd, cwd=repo_root, capture_output=True, text=True, check=False
    )
    # bandit exits 1 when it finds issues, which is the normal case here.
    if proc.returncode not in (0, 1) or not proc.stdout.strip():
        raise RuntimeError(f"bandit failed (rc={proc.returncode}): {proc.stderr[:2000]}")
    report: dict[str, Any] = json.loads(proc.stdout)
    return report


def bandit_version() -> str:
    # nosec B603 - fixed argv, and the interpreter is this process's own.
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "bandit", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    output = proc.stdout or proc.stderr
    return output.strip().splitlines()[0] if output.strip() else "unknown"


def files_scanned(report: dict[str, Any]) -> int:
    return sum(1 for key in report.get("metrics", {}) if key != "_totals")


def scan_health_errors(
    report: dict[str, Any], findings: list[Finding], *, ran_scanner: bool = True
) -> list[str]:
    """Reasons to distrust a scan that bandit itself reported as successful.

    bandit 1.8.6 on Python 3.14 loads all 36 plugins but only B101 produces
    findings: a three-line file with a hardcoded password, an md5 call and a
    %-formatted SQL string yields nothing, where the same file on 3.12 yields
    B105/B324/B608. Exit code and stderr are clean, so silent under-reporting is
    the failure mode this guards against.

    ``ran_scanner=False`` skips the interpreter check for reports loaded from a
    file, which were produced by some other interpreter than this one.
    """
    problems: list[str] = []
    if ran_scanner and sys.version_info[:2] >= UNSUPPORTED_PYTHON:
        problems.append(
            f"python {sys.version_info.major}.{sys.version_info.minor} is not a supported "
            f"interpreter for bandit here: plugins load but stay silent, so the scan "
            f"under-reports. Rebuild the venv on python 3.12 or 3.13, or use the container."
        )
    scanned = files_scanned(report)
    if findings and scanned >= _CONCENTRATION_MIN_FILES:
        rule, count = Counter(f.rule_id for f in findings).most_common(1)[0]
        if count / len(findings) >= _CONCENTRATION_RATIO:
            problems.append(
                f"{count} of {len(findings)} findings across {scanned} files are {rule}; "
                f"a single rule dominating a tree this size means the other plugins "
                f"reported nothing, which is a broken scan rather than a clean one."
            )
    return problems


def git_commit_sha(repo_root: Path) -> str:
    # nosec B603,B607 - fixed argv, resolved from PATH inside the container image.
    proc = subprocess.run(  # noqa: S603
        ["git", "rev-parse", "HEAD"],  # noqa: S607
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.stdout.strip() or "unknown"


def record_scan(
    conn: sqlite3.Connection,
    findings: list[Finding],
    *,
    repo: str,
    commit_sha: str,
    tool_version: str,
    started_at: int,
    exclude_suppressed: bool = True,
) -> tuple[int, list[str]]:
    """Persist a scan and its findings. Returns (scan_id, new fingerprints).

    Suppressed findings are excluded so the system respects prior human
    decisions -- including decisions recorded in a dialect bandit refuses to
    read. On ``mrehan-dev/superset`` at the scanned commit that is most of the
    backlog: 119 of 219 findings under ``superset/`` sit on a line carrying
    ``# noqa: S<same number>``, a ruff/flake8-bandit suppression of the identical
    check, and bandit re-reports every one of them because it only honours
    ``# nosec``. Those counts are specific to bandit 1.8.6 on that commit; the
    scanner version materially changes them.
    """
    ts = db.now()
    suppressed = 0
    with db.transaction(conn):
        scan_id = db.insert(
            conn,
            "scan_runs",
            {
                "started_at": started_at,
                "finished_at": ts,
                "tool": "bandit",
                "tool_version": tool_version,
                "repo": repo,
                "commit_sha": commit_sha,
                "findings_total": len(findings),
                "findings_new": 0,
                "exit_status": "ok",
            },
        )

        new_fingerprints: list[str] = []
        for finding in findings:
            if exclude_suppressed and finding.has_inline_suppression:
                suppressed += 1
                log.debug(
                    "skipping %s in %s: already suppressed via %s %s",
                    finding.rule_id,
                    finding.file_path,
                    finding.suppression_kind,
                    finding.suppression_rule or "(bare)",
                )
                continue
            existing = db.one(
                conn,
                "SELECT fingerprint FROM findings WHERE fingerprint = ?",
                (finding.fingerprint,),
            )
            if existing:
                conn.execute(
                    "UPDATE findings SET last_seen_at = ?, last_seen_scan_id = ?, "
                    "reported_line = ?, resolved_at = NULL WHERE fingerprint = ?",
                    (ts, scan_id, finding.reported_line, finding.fingerprint),
                )
                continue
            db.insert(
                conn,
                "findings",
                {
                    "fingerprint": finding.fingerprint,
                    "rule_id": finding.rule_id,
                    "rule_name": finding.rule_name,
                    "tool": "bandit",
                    "file_path": finding.file_path,
                    "code_excerpt": finding.code_excerpt,
                    "reported_line": finding.reported_line,
                    "scanner_severity": finding.scanner_severity,
                    "scanner_confidence": finding.scanner_confidence,
                    "cwe": finding.cwe,
                    "has_inline_suppression": int(finding.has_inline_suppression),
                    "suppression_kind": finding.suppression_kind,
                    "suppression_rule": finding.suppression_rule,
                    "suppression_ambiguous": int(finding.suppression_ambiguous),
                    "stratum": finding.rule_id,
                    "first_seen_at": ts,
                    "first_seen_scan_id": scan_id,
                    "last_seen_at": ts,
                    "last_seen_scan_id": scan_id,
                },
            )
            new_fingerprints.append(finding.fingerprint)

        db.update(
            conn,
            "scan_runs",
            scan_id,
            {"findings_new": len(new_fingerprints), "findings_suppressed": suppressed},
        )

        # Anything not seen in this scan is treated as resolved.
        conn.execute(
            "UPDATE findings SET resolved_at = ? "
            "WHERE resolved_at IS NULL AND last_seen_scan_id <> ?",
            (ts, scan_id),
        )

    return scan_id, new_fingerprints
