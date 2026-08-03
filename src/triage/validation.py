"""Validation of a session's structured output.

Two layers, on purpose:

1. JSON Schema, which the API also enforces before it will accept the output.
2. Orchestrator-side checks for constraints that read badly as schema errors
   (conditional Draft-7 produces error messages a model cannot act on) and for
   one thing a schema cannot express at all: that the evidence actually looks
   somewhere other than the flagged line.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jsonschema import Draft7Validator

SCHEMA_PATH = Path(__file__).resolve().parents[2] / "schemas" / "triage_result.schema.json"


def load_schema() -> dict[str, Any]:
    schema: dict[str, Any] = json.loads(SCHEMA_PATH.read_text())
    return schema


def schema_errors(result: dict[str, Any], schema: dict[str, Any] | None = None) -> list[str]:
    validator = Draft7Validator(schema or load_schema())
    return [
        f"{'/'.join(str(p) for p in error.absolute_path) or '<root>'}: {error.message}"
        for error in sorted(validator.iter_errors(result), key=lambda e: list(e.absolute_path))
    ]


def policy_errors(result: dict[str, Any], *, expected_fingerprint: str | None = None) -> list[str]:
    errors: list[str] = []

    if expected_fingerprint and result.get("finding_fingerprint") != expected_fingerprint:
        errors.append(
            "finding_fingerprint does not match the dispatched finding "
            f"(expected {expected_fingerprint}, got {result.get('finding_fingerprint')})"
        )

    evidence = result.get("evidence") or []
    analyzed_line = result.get("analyzed_line")
    analyzed_file = result.get("analyzed_file")
    # A verdict whose only evidence is the flagged line itself has not traced
    # anything, which is the failure mode this whole design is trying to avoid.
    if evidence and analyzed_line is not None:
        off_line = [
            item
            for item in evidence
            if item.get("file") != analyzed_file
            or not (item.get("start_line", 0) <= analyzed_line <= item.get("end_line", 0))
        ]
        if not off_line:
            errors.append(
                "all evidence points at the flagged line; at least one entry must cite "
                "a definition, caller, import or existing suppression elsewhere"
            )

    if result.get("verdict") == "needs_human_review":
        if not result.get("unresolved_questions"):
            errors.append("needs_human_review requires at least one unresolved_question")
        if result.get("action_taken") != "comment_only":
            errors.append("needs_human_review must not open a PR")

    action = result.get("action_taken")
    if action in {"fix_pr_opened", "suppression_pr_opened"} and not result.get("pr_branch"):
        errors.append(f"{action} requires pr_branch")
    if action == "suppression_pr_opened" and not (result.get("suppression_comment") or "").strip():
        errors.append("suppression_pr_opened requires suppression_comment")

    return errors


def validate(result: dict[str, Any], *, expected_fingerprint: str | None = None) -> list[str]:
    return schema_errors(result) + policy_errors(result, expected_fingerprint=expected_fingerprint)
