"""Stratified sampling of the finding backlog.

Hand-picking findings to cover the four verdicts would mean a human doing the
triage and the automation re-deriving a known answer. Sampling randomly and
reporting whatever distribution comes back makes the verdict breakdown an
empirical claim about the repo instead of a curated demo.

Sampling is seeded so a reviewer can reproduce the exact same sample.
"""

from __future__ import annotations

import random
import sqlite3
from collections import defaultdict

from . import db


def stratified_sample(
    conn: sqlite3.Connection,
    size: int,
    *,
    seed: int = 1337,
    stratify_by: str = "rule_id",
    include_suppressed: bool = False,
) -> list[str]:
    """Pick ``size`` fingerprints spread across strata, round-robin.

    Round-robin over strata (rather than proportional allocation) deliberately
    over-samples rare rules: the goal is coverage of scanner *behaviour*, and
    a sample of 20 drawn proportionally from a backlog dominated by one rule
    would tell you almost nothing about the others.
    """
    if stratify_by not in {"rule_id", "file_path", "scanner_severity"}:
        raise ValueError(f"cannot stratify by {stratify_by!r}")

    where = ["resolved_at IS NULL"]
    if not include_suppressed:
        where.append("has_inline_suppression = 0")
    rows = db.all_rows(
        conn,
        # nosec B608 - stratify_by is checked against an allow-list above and the
        # WHERE clauses are literals; no caller string reaches the query.
        f"SELECT fingerprint, {stratify_by} AS stratum FROM findings "  # noqa: S608
        f"WHERE {' AND '.join(where)} ORDER BY fingerprint",
    )

    buckets: dict[str, list[str]] = defaultdict(list)
    for row in rows:
        buckets[row["stratum"]].append(row["fingerprint"])

    # nosec B311 - the PRNG is seeded deliberately so the sample is reproducible;
    # nothing here is a security decision.
    rng = random.Random(seed)  # noqa: S311
    for fingerprints in buckets.values():
        rng.shuffle(fingerprints)

    picked: list[str] = []
    strata = sorted(buckets)
    rng.shuffle(strata)
    while len(picked) < size:
        drew_any = False
        for stratum in strata:
            if not buckets[stratum]:
                continue
            picked.append(buckets[stratum].pop())
            drew_any = True
            if len(picked) >= size:
                break
        if not drew_any:
            break  # backlog exhausted
    return picked


def mark_sampled(conn: sqlite3.Connection, fingerprints: list[str]) -> None:
    with db.transaction(conn):
        conn.executemany(
            "UPDATE findings SET sampled = 1 WHERE fingerprint = ?",
            [(fp,) for fp in fingerprints],
        )
