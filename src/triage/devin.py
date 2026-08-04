"""Devin API client.

Three implementations behind one protocol:

* ``HttpDevinClient``   -- real API calls (TRIAGE_MODE=live)
* ``DryRunDevinClient`` -- builds the exact request body, logs it, never sends
* ``FakeDevinClient``   -- in-process replay from fixtures (TRIAGE_MODE=simulate)

Endpoints used (v3):
    POST /v3/organizations/{org_id}/sessions
    GET  /v3/organizations/{org_id}/sessions/{devin_id}
    POST /v3/organizations/{org_id}/sessions/{devin_id}/messages
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import httpx

from .config import Config

log = logging.getLogger(__name__)

# status values from the API enum
TERMINAL_STATUSES = {"exit", "error", "suspended"}


@dataclass
class SessionState:
    session_id: str
    url: str
    status: str
    status_detail: str | None = None
    acus_consumed: float = 0.0
    structured_output: dict[str, Any] | None = None
    pull_request_urls: list[str] = field(default_factory=list)
    created_at: int | None = None
    updated_at: int | None = None

    @property
    def is_terminal(self) -> bool:
        """Whether the session will do no further work without new input.

        ``status`` alone is not enough: a session that has finished its task
        reports ``status='running'`` with ``status_detail='finished'`` until it
        is actually torn down. Treating only ``exit`` as terminal would mean
        polling long past the point where the answer is available.
        """
        if self.status in TERMINAL_STATUSES:
            return True
        return self.status_detail in {"finished", "waiting_for_user", "waiting_for_approval"}

    @property
    def succeeded(self) -> bool:
        return self.status != "error" and self.structured_output is not None


class DevinClient(Protocol):
    def create_session(self, payload: dict[str, Any]) -> SessionState: ...

    def get_session(self, session_id: str) -> SessionState: ...

    def send_message(self, session_id: str, message: str) -> None: ...


def build_session_payload(
    config: Config,
    *,
    prompt: str,
    title: str,
    schema: dict[str, Any],
    tags: list[str],
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "prompt": prompt,
        "title": title,
        "repos": [f"https://github.com/{config.target_repo}"],
        "structured_output_schema": schema,
        "structured_output_required": True,
        "max_acu_limit": config.devin_max_acu_limit,
        "devin_mode": config.devin_mode,
        "tags": tags,
        # Load-bearing. Triage is two turns in one session: the second only
        # happens if routing authorises the proposal, and the CI-failure resume
        # can arrive hours later. `resumable: false` discards the VM state when
        # the session stops, so both would be reaching for a machine that no
        # longer exists.
        "resumable": True,
    }
    if config.devin_playbook_id:
        payload["playbook_id"] = config.devin_playbook_id
    return payload


def _parse_session(data: dict[str, Any]) -> SessionState:
    return SessionState(
        session_id=data["session_id"],
        url=data.get("url", ""),
        status=data.get("status", "new"),
        status_detail=data.get("status_detail"),
        acus_consumed=float(data.get("acus_consumed") or 0.0),
        structured_output=data.get("structured_output"),
        pull_request_urls=[
            pr["pr_url"] for pr in (data.get("pull_requests") or []) if pr.get("pr_url")
        ],
        created_at=data.get("created_at"),
        updated_at=data.get("updated_at"),
    )


class HttpDevinClient:
    def __init__(self, config: Config) -> None:
        config.require_live_credentials()
        self._org = config.devin_org_id
        self._client = httpx.Client(
            base_url=config.devin_api_base,
            headers={
                "Authorization": f"Bearer {config.devin_api_key}",
                "Content-Type": "application/json",
            },
            timeout=60.0,
        )

    def create_session(self, payload: dict[str, Any]) -> SessionState:
        response = self._client.post(f"/v3/organizations/{self._org}/sessions", json=payload)
        _raise_for_status(response)
        return _parse_session(response.json())

    def get_session(self, session_id: str) -> SessionState:
        response = self._client.get(f"/v3/organizations/{self._org}/sessions/{session_id}")
        _raise_for_status(response)
        return _parse_session(response.json())

    def send_message(self, session_id: str, message: str) -> None:
        response = self._client.post(
            f"/v3/organizations/{self._org}/sessions/{session_id}/messages",
            json={"message": message},
        )
        _raise_for_status(response)

    def close(self) -> None:
        self._client.close()


def _raise_for_status(response: httpx.Response) -> None:
    if response.is_success:
        return
    # The API returns RFC-7807 problem documents; surface the useful part
    # instead of httpx's generic message.
    detail = response.text[:1000]
    try:
        body = response.json()
        detail = body.get("detail") or body.get("title") or detail
    except ValueError:
        pass
    raise RuntimeError(
        f"Devin API {response.request.method} {response.request.url} "
        f"-> {response.status_code}: {detail}"
    )


class DryRunDevinClient:
    """Builds and logs the request that would be sent. Creates no session."""

    def __init__(self, config: Config, out_dir: Path | None = None) -> None:
        self.config = config
        self.out_dir = out_dir
        self.payloads: list[dict[str, Any]] = []

    def create_session(self, payload: dict[str, Any]) -> SessionState:
        self.payloads.append(payload)
        rendered = json.dumps(payload, indent=2)
        log.info(
            "DRY RUN: would POST %s/v3/organizations/%s/sessions\n%s",
            self.config.devin_api_base,
            self.config.devin_org_id or "<DEVIN_ORG_ID>",
            rendered,
        )
        if self.out_dir:
            self.out_dir.mkdir(parents=True, exist_ok=True)
            path = self.out_dir / f"session_payload_{len(self.payloads):02d}.json"
            path.write_text(rendered)
            log.info("DRY RUN: payload written to %s", path)
        raise DryRunStop("dry run: no session created")

    def get_session(self, _session_id: str) -> SessionState:  # pragma: no cover
        raise DryRunStop("dry run: no session to poll")

    def send_message(self, session_id: str, message: str) -> None:
        log.info("DRY RUN: would send message to %s:\n%s", session_id, message)
        raise DryRunStop("dry run: no message sent")


class DryRunStop(RuntimeError):
    """Raised to unwind cleanly out of a dry run."""
