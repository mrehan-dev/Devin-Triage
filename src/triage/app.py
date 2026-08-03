"""HTTP surface: the GitHub webhook that triggers triage, plus the dashboard."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
from typing import Any

from fastapi import BackgroundTasks, FastAPI, Header, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

from . import db, metrics, report
from .config import Config, load_config
from .triage import TriageService

log = logging.getLogger(__name__)


def verify_signature(secret: str, body: bytes, header: str | None) -> bool:
    """Constant-time HMAC-SHA256 check over the raw request body."""
    if not header or not header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header)


def create_app(config: Config | None = None) -> FastAPI:
    cfg = config or load_config()
    app = FastAPI(title="Devin scanner triage", version="0.1.0")
    app.state.config = cfg
    db.init_db(cfg.db_path).close()

    def service() -> tuple[TriageService, Any]:
        conn = db.connect(cfg.db_path)
        return TriageService.build(cfg, conn), conn

    @app.get("/healthz", response_class=PlainTextResponse)
    def healthz() -> str:
        return f"ok mode={cfg.mode} repo={cfg.target_repo}"

    @app.post("/webhook")
    async def webhook(
        request: Request,
        background: BackgroundTasks,
        x_github_event: str = Header(default=""),
        x_github_delivery: str = Header(default=""),
        x_hub_signature_256: str | None = Header(default=None),
    ) -> JSONResponse:
        body = await request.body()

        signature_valid: bool | None
        if cfg.github_webhook_secret:
            signature_valid = verify_signature(cfg.github_webhook_secret, body, x_hub_signature_256)
        else:
            # No secret configured: record that the check was not performed
            # rather than recording a pass it did not earn.
            signature_valid = None
            log.warning("GITHUB_WEBHOOK_SECRET is unset; accepting unverified delivery")

        try:
            payload = json.loads(body or b"{}")
        except json.JSONDecodeError:
            return JSONResponse({"outcome": "error", "detail": "body is not JSON"}, status_code=400)

        action = payload.get("action")
        event_type = f"{x_github_event}.{action}" if action else x_github_event
        delivery = x_github_delivery or f"local-{db.now()}"

        svc, conn = service()
        try:
            outcome = svc.ingest_event(
                delivery_id=delivery,
                source="github_webhook",
                event_type=event_type,
                payload=payload,
                signature_valid=signature_valid,
            )
        finally:
            conn.close()

        if outcome.outcome == "rejected_signature":
            return JSONResponse(
                {"outcome": outcome.outcome, "detail": outcome.detail}, status_code=401
            )

        # Answer GitHub inside its delivery timeout; the session takes minutes.
        if outcome.run_id is not None and outcome.detail.startswith("queued"):
            background.add_task(_process, cfg, outcome.run_id)

        return JSONResponse(
            {
                "outcome": outcome.outcome,
                "detail": outcome.detail,
                "event_id": outcome.event_id,
                "run_id": outcome.run_id,
            }
        )

    @app.get("/api/metrics")
    def api_metrics() -> dict[str, Any]:
        conn = db.connect(cfg.db_path)
        try:
            return metrics.snapshot(conn, cfg)
        finally:
            conn.close()

    @app.get("/api/runs")
    def api_runs(limit: int = 50) -> list[dict[str, Any]]:
        conn = db.connect(cfg.db_path)
        try:
            return metrics.recent_runs(conn, limit)
        finally:
            conn.close()

    @app.get("/report.md", response_class=PlainTextResponse)
    def report_md() -> str:
        conn = db.connect(cfg.db_path)
        try:
            return report.render(conn, cfg)
        finally:
            conn.close()

    @app.get("/", response_class=HTMLResponse)
    def dashboard() -> str:
        conn = db.connect(cfg.db_path)
        try:
            from .dashboard import render_dashboard

            return render_dashboard(metrics.snapshot(conn, cfg), metrics.recent_runs(conn), cfg)
        finally:
            conn.close()

    return app


def _process(cfg: Config, run_id: int) -> None:
    conn = db.connect(cfg.db_path)
    try:
        TriageService.build(cfg, conn).process(run_id)
    except Exception:  # noqa: BLE001 - background task must not die silently
        log.exception("run %s failed", run_id)
    finally:
        conn.close()
