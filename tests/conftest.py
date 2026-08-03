from __future__ import annotations

import json
from pathlib import Path

import pytest

from triage import db, discovery
from triage.config import REPO_ROOT, Config

FIXTURE_SCAN = REPO_ROOT / "fixtures" / "bandit_scan.json"


@pytest.fixture
def config(tmp_path: Path) -> Config:
    return Config(
        mode="simulate",
        db_path=tmp_path / "triage.db",
        devin_api_key="",
        devin_org_id="org-test",
        devin_api_base="https://api.devin.ai",
        devin_playbook_id="playbook-test",
        devin_max_acu_limit=10,
        devin_mode="normal",
        github_token="",
        target_repo="mrehan-dev/superset",
        github_webhook_secret="s3cret",
        triage_label="devin-triage",
        session_timeout_seconds=60,
        session_poll_interval_seconds=0,
        usd_per_acu=2.25,
        baseline_triage_minutes=15.0,
        loaded_eng_cost_per_hour=150.0,
    )


@pytest.fixture
def conn(config: Config):
    connection = db.init_db(config.db_path)
    yield connection
    connection.close()


@pytest.fixture
def scan_report() -> dict:
    return json.loads(FIXTURE_SCAN.read_text())


@pytest.fixture
def scanned(conn, scan_report):
    """A database populated from the committed scan fixture."""
    findings = discovery.parse_bandit_report(scan_report, Path())
    discovery.record_scan(
        conn,
        findings,
        repo="mrehan-dev/superset",
        commit_sha="fixture",
        tool_version="fixture",
        started_at=db.now(),
    )
    return conn
