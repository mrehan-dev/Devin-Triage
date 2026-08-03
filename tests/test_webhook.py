from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

import pytest
from fastapi.testclient import TestClient

from triage import db, prompts
from triage.app import create_app, verify_signature
from triage.config import Config
from triage.triage import _finding_from_row


def _sign(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


@pytest.fixture
def client(config: Config, scanned) -> TestClient:
    scanned.commit()
    return TestClient(create_app(config))


@pytest.fixture
def label_payload(config: Config, scanned) -> dict[str, Any]:
    row = db.one(scanned, "SELECT * FROM findings ORDER BY fingerprint LIMIT 1")
    assert row is not None
    finding = _finding_from_row(row)
    return {
        "action": "labeled",
        "label": {"name": config.triage_label},
        "issue": {
            "number": 42,
            "html_url": "https://github.com/mrehan-dev/superset/issues/42",
            "title": prompts.issue_title(finding),
            "body": prompts.issue_body(finding, repo=config.target_repo, commit_sha="fixture"),
        },
    }


def _post(client: TestClient, payload: dict, *, secret: str | None, delivery: str) -> Any:
    body = json.dumps(payload).encode()
    headers = {
        "X-GitHub-Event": "issues",
        "X-GitHub-Delivery": delivery,
        "Content-Type": "application/json",
    }
    if secret is not None:
        headers["X-Hub-Signature-256"] = _sign(secret, body)
    return client.post("/webhook", content=body, headers=headers)


def test_signature_helper() -> None:
    body = b'{"a":1}'
    assert verify_signature("s3cret", body, _sign("s3cret", body))
    assert not verify_signature("s3cret", body, _sign("wrong", body))
    assert not verify_signature("s3cret", body, None)
    assert not verify_signature("s3cret", body, "sha1=deadbeef")


def test_wrong_signature_is_rejected(client: TestClient, label_payload: dict) -> None:
    response = _post(client, label_payload, secret="wrong-secret", delivery="d1")
    assert response.status_code == 401
    assert response.json()["outcome"] == "rejected_signature"


def test_missing_signature_is_rejected(client: TestClient, label_payload: dict) -> None:
    assert _post(client, label_payload, secret=None, delivery="d2").status_code == 401


def test_rejected_delivery_is_still_recorded(
    client: TestClient, label_payload: dict, config: Config
) -> None:
    """A forged delivery is evidence, so it is persisted and counted."""
    _post(client, label_payload, secret="wrong", delivery="d3")
    conn = db.connect(config.db_path)
    row = db.one(conn, "SELECT * FROM events WHERE delivery_id = 'd3'")
    assert row is not None
    assert row["signature_valid"] == 0
    assert row["outcome"] == "rejected_signature"
    conn.close()


def test_valid_delivery_dispatches(client: TestClient, label_payload: dict) -> None:
    response = _post(client, label_payload, secret="s3cret", delivery="d4")
    assert response.status_code == 200
    assert response.json()["outcome"] == "dispatched"


def test_redelivery_is_deduped(client: TestClient, label_payload: dict) -> None:
    """GitHub retries deliveries; a retry must not create a second session."""
    _post(client, label_payload, secret="s3cret", delivery="same-id")
    second = _post(client, label_payload, secret="s3cret", delivery="same-id")
    assert second.json()["outcome"] == "deduped"


def test_a_second_label_event_does_not_re_triage(client: TestClient, label_payload: dict) -> None:
    _post(client, label_payload, secret="s3cret", delivery="first")
    second = _post(client, label_payload, secret="s3cret", delivery="second")
    assert second.json()["outcome"] == "deduped"


def test_other_labels_are_ignored(client: TestClient, label_payload: dict) -> None:
    payload = {**label_payload, "label": {"name": "documentation"}}
    assert _post(client, payload, secret="s3cret", delivery="d5").json()["outcome"] == "ignored"


def test_issue_without_the_marker_is_ignored(client: TestClient, label_payload: dict) -> None:
    payload = {**label_payload, "issue": {**label_payload["issue"], "body": "filed by hand"}}
    assert _post(client, payload, secret="s3cret", delivery="d6").json()["outcome"] == "ignored"


def test_unknown_fingerprint_errors_rather_than_guessing(
    client: TestClient, label_payload: dict
) -> None:
    body = label_payload["issue"]["body"].replace(
        prompts.fingerprint_from_issue_body(label_payload["issue"]["body"]) or "", "f" * 64
    )
    payload = {**label_payload, "issue": {**label_payload["issue"], "body": body}}
    assert _post(client, payload, secret="s3cret", delivery="d7").json()["outcome"] == "error"


def test_healthz_and_dashboard_render(client: TestClient) -> None:
    assert client.get("/healthz").status_code == 200
    assert "Scanner triage" in client.get("/").text
    assert client.get("/api/metrics").json()["backlog"]["open_findings"] > 0
    assert "# Scanner triage report" in client.get("/report.md").text
