"""SQLite access. Thin helpers only: the interesting SQL lives in metrics.py."""

from __future__ import annotations

import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

SCHEMA_PATH = Path(__file__).with_name("schema.sql")


def now() -> int:
    return int(time.time())


def connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


# Columns added after the first release. `CREATE TABLE IF NOT EXISTS` will not
# add them to a database that already exists, so do it explicitly.
_ADDED_COLUMNS: tuple[tuple[str, str, str], ...] = (
    ("triage_runs", "measured_usd", "REAL"),
    ("triage_runs", "cost_note", "TEXT"),
    ("triage_runs", "proposed_action", "TEXT"),
    ("triage_runs", "proposed_change", "TEXT"),
    ("triage_runs", "phase", "TEXT"),
    ("triage_runs", "act_instructed_at", "INTEGER"),
    ("triage_runs", "unauthorized_artifact", "INTEGER NOT NULL DEFAULT 0"),
)


def init_db(db_path: Path) -> sqlite3.Connection:
    conn = connect(db_path)
    conn.executescript(SCHEMA_PATH.read_text())
    for table, column, decl in _ADDED_COLUMNS:
        existing = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}  # noqa: S608
        if column not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")  # noqa: S608
    conn.commit()
    return conn


@contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def insert(conn: sqlite3.Connection, table: str, values: dict[str, Any]) -> int:
    cols = ", ".join(values)
    placeholders = ", ".join(f":{c}" for c in values)
    # nosec B608 - table and column names come from literals in this package;
    # every caller-supplied value is passed as a bound parameter.
    cur = conn.execute(f"INSERT INTO {table} ({cols}) VALUES ({placeholders})", values)  # noqa: S608
    return int(cur.lastrowid or 0)


def update(conn: sqlite3.Connection, table: str, row_id: int, values: dict[str, Any]) -> None:
    if not values:
        return
    assignments = ", ".join(f"{c} = :{c}" for c in values)
    # nosec B608 - as above: identifiers are literals, values are bound.
    sql = f"UPDATE {table} SET {assignments} WHERE id = :__id"  # noqa: S608
    conn.execute(sql, {**values, "__id": row_id})


def one(conn: sqlite3.Connection, sql: str, params: Any = ()) -> sqlite3.Row | None:
    row: sqlite3.Row | None = conn.execute(sql, params).fetchone()
    return row


def all_rows(conn: sqlite3.Connection, sql: str, params: Any = ()) -> list[sqlite3.Row]:
    return conn.execute(sql, params).fetchall()


def scalar(conn: sqlite3.Connection, sql: str, params: Any = (), default: Any = 0) -> Any:
    row = conn.execute(sql, params).fetchone()
    if row is None or row[0] is None:
        return default
    return row[0]


def set_config(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        "INSERT INTO config (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value),
    )


def get_config(conn: sqlite3.Connection, key: str, default: str | None = None) -> str | None:
    row = one(conn, "SELECT value FROM config WHERE key = ?", (key,))
    return row["value"] if row else default


def next_attempt(conn: sqlite3.Connection, fingerprint: str) -> int:
    return (
        int(
            scalar(
                conn,
                "SELECT COALESCE(MAX(attempt), 0) FROM triage_runs WHERE fingerprint = ?",
                (fingerprint,),
            )
        )
        + 1
    )
