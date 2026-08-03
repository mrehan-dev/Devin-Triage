"""GitHub client: issues, comments, labels, PR state.

Only the handful of calls the automation needs. As with the Devin client there
are live, dry-run and fake implementations so the whole pipeline can run with
no credentials.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

from .config import Config

log = logging.getLogger(__name__)

API_ROOT = "https://api.github.com"

_PR_URL = re.compile(r"github\.com/[^/]+/[^/]+/pull/(\d+)")

# Labels the automation depends on. Created idempotently by `bootstrap-labels`.
REQUIRED_LABELS: dict[str, tuple[str, str]] = {
    "devin-triage": ("1d76db", "Queued for automated triage by the Devin triage loop"),
    "devin-verdict-wrong": ("b60205", "A human overturned the automated verdict"),
    "verdict:false-positive": ("0e8a16", "Automated triage: scanner false positive"),
    "verdict:real-fix-needed": ("d93f0b", "Automated triage: real defect, fix required"),
    "verdict:accepted-risk": ("fbca04", "Automated triage: real but intentional and bounded"),
    "verdict:needs-human-review": ("5319e7", "Automated triage: escalated to a human"),
}


@dataclass(frozen=True)
class IssueRef:
    number: int
    url: str


@dataclass(frozen=True)
class PullState:
    number: int
    state: str  # open | closed | merged
    merged_at: int | None
    closed_at: int | None


class GitHubClient(Protocol):
    def ensure_labels(self) -> list[str]: ...

    def create_issue(self, title: str, body: str, labels: list[str]) -> IssueRef: ...

    def add_comment(self, issue_number: int, body: str) -> str: ...

    def add_labels(self, issue_number: int, labels: list[str]) -> None: ...

    def get_pull(self, pr_number: int) -> PullState: ...


def pr_number_from_url(url: str) -> int | None:
    match = _PR_URL.search(url)
    return int(match.group(1)) if match else None


def _ts(value: str | None) -> int | None:
    if not value:
        return None
    from datetime import datetime

    return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp())


class HttpGitHubClient:
    def __init__(self, config: Config) -> None:
        if not config.github_token:
            raise RuntimeError("GITHUB_TOKEN is required for live GitHub calls")
        self.repo = config.target_repo
        self._client = httpx.Client(
            base_url=API_ROOT,
            headers={
                "Authorization": f"Bearer {config.github_token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
            timeout=30.0,
        )

    def ensure_labels(self) -> list[str]:
        created = []
        for name, (color, description) in REQUIRED_LABELS.items():
            response = self._client.post(
                f"/repos/{self.repo}/labels",
                json={"name": name, "color": color, "description": description},
            )
            if response.status_code == 201:
                created.append(name)
            elif response.status_code != 422:  # 422 == already exists
                _raise(response)
        return created

    def create_issue(self, title: str, body: str, labels: list[str]) -> IssueRef:
        response = self._client.post(
            f"/repos/{self.repo}/issues",
            json={"title": title, "body": body, "labels": labels},
        )
        _raise(response)
        data = response.json()
        return IssueRef(number=int(data["number"]), url=data["html_url"])

    def add_comment(self, issue_number: int, body: str) -> str:
        response = self._client.post(
            f"/repos/{self.repo}/issues/{issue_number}/comments", json={"body": body}
        )
        _raise(response)
        return str(response.json()["html_url"])

    def add_labels(self, issue_number: int, labels: list[str]) -> None:
        response = self._client.post(
            f"/repos/{self.repo}/issues/{issue_number}/labels", json={"labels": labels}
        )
        _raise(response)

    def get_pull(self, pr_number: int) -> PullState:
        response = self._client.get(f"/repos/{self.repo}/pulls/{pr_number}")
        _raise(response)
        data: dict[str, Any] = response.json()
        state = "merged" if data.get("merged_at") else data["state"]
        return PullState(
            number=pr_number,
            state=state,
            merged_at=_ts(data.get("merged_at")),
            closed_at=_ts(data.get("closed_at")),
        )

    def close(self) -> None:
        self._client.close()


def _raise(response: httpx.Response) -> None:
    if response.is_success:
        return
    raise RuntimeError(
        f"GitHub {response.request.method} {response.request.url} "
        f"-> {response.status_code}: {response.text[:500]}"
    )


class DryRunGitHubClient:
    """Logs what it would write. Reads are not supported."""

    def __init__(self, config: Config) -> None:
        self.repo = config.target_repo
        self._next_number = 9000
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def _record(self, action: str, **payload: Any) -> None:
        self.calls.append((action, payload))
        log.info("DRY RUN github.%s repo=%s %s", action, self.repo, payload)

    def ensure_labels(self) -> list[str]:
        self._record("ensure_labels", labels=list(REQUIRED_LABELS))
        return []

    def create_issue(self, title: str, body: str, labels: list[str]) -> IssueRef:
        self._next_number += 1
        self._record("create_issue", title=title, labels=labels, body_chars=len(body))
        return IssueRef(
            number=self._next_number,
            url=f"https://github.com/{self.repo}/issues/{self._next_number}",
        )

    def add_comment(self, issue_number: int, body: str) -> str:
        self._record("add_comment", issue=issue_number, body_chars=len(body))
        return f"https://github.com/{self.repo}/issues/{issue_number}#dry-run"

    def add_labels(self, issue_number: int, labels: list[str]) -> None:
        self._record("add_labels", issue=issue_number, labels=labels)

    def get_pull(self, pr_number: int) -> PullState:
        self._record("get_pull", pr=pr_number)
        return PullState(number=pr_number, state="open", merged_at=None, closed_at=None)
