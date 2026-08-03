"""Runtime configuration, loaded from the environment."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parents[2]

MODE_LIVE = "live"
MODE_SIMULATE = "simulate"
MODE_DRY_RUN = "dry_run"
MODES = (MODE_LIVE, MODE_SIMULATE, MODE_DRY_RUN)


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    return int(raw) if raw else default


def _float(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    return float(raw) if raw else default


@dataclass(frozen=True)
class Config:
    mode: str
    db_path: Path

    devin_api_key: str
    devin_org_id: str
    devin_api_base: str
    devin_playbook_id: str
    devin_max_acu_limit: int
    devin_mode: str

    github_token: str
    target_repo: str
    github_webhook_secret: str

    triage_label: str
    session_timeout_seconds: int
    session_poll_interval_seconds: int

    usd_per_acu: float
    baseline_triage_minutes: float
    loaded_eng_cost_per_hour: float

    @property
    def is_live(self) -> bool:
        return self.mode == MODE_LIVE

    def require_live_credentials(self) -> None:
        """Fail fast with an actionable message rather than a 401 mid-run."""
        missing = [
            name
            for name, value in (
                ("DEVIN_API_KEY", self.devin_api_key),
                ("DEVIN_ORG_ID", self.devin_org_id),
                ("GITHUB_TOKEN", self.github_token),
            )
            if not value
        ]
        if missing:
            raise RuntimeError(
                f"TRIAGE_MODE={self.mode} needs {', '.join(missing)}. "
                "Set them in .env, or use TRIAGE_MODE=simulate to run without credentials."
            )


def load_config(mode_override: str | None = None) -> Config:
    load_dotenv(REPO_ROOT / ".env")
    mode = (mode_override or os.environ.get("TRIAGE_MODE") or MODE_SIMULATE).strip()
    if mode not in MODES:
        raise RuntimeError(f"TRIAGE_MODE must be one of {MODES}, got {mode!r}")

    db_path = Path(os.environ.get("TRIAGE_DB_PATH") or "data/triage.db")
    if not db_path.is_absolute():
        db_path = REPO_ROOT / db_path

    return Config(
        mode=mode,
        db_path=db_path,
        devin_api_key=os.environ.get("DEVIN_API_KEY", "").strip(),
        devin_org_id=os.environ.get("DEVIN_ORG_ID", "").strip(),
        devin_api_base=(os.environ.get("DEVIN_API_BASE") or "https://api.devin.ai").rstrip("/"),
        devin_playbook_id=os.environ.get("DEVIN_PLAYBOOK_ID", "").strip(),
        devin_max_acu_limit=_int("DEVIN_MAX_ACU_LIMIT", 10),
        devin_mode=(os.environ.get("DEVIN_MODE") or "normal").strip(),
        github_token=os.environ.get("GITHUB_TOKEN", "").strip(),
        target_repo=(os.environ.get("TARGET_REPO") or "mrehan-dev/superset").strip(),
        github_webhook_secret=os.environ.get("GITHUB_WEBHOOK_SECRET", "").strip(),
        triage_label=(os.environ.get("TRIAGE_LABEL") or "devin-triage").strip(),
        session_timeout_seconds=_int("SESSION_TIMEOUT_SECONDS", 3600),
        session_poll_interval_seconds=_int("SESSION_POLL_INTERVAL_SECONDS", 20),
        usd_per_acu=_float("USD_PER_ACU", 2.25),
        baseline_triage_minutes=_float("BASELINE_TRIAGE_MINUTES", 15.0),
        loaded_eng_cost_per_hour=_float("LOADED_ENG_COST_PER_HOUR", 150.0),
    )
