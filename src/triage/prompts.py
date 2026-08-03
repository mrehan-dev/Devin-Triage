"""Rendering: GitHub issue bodies, session prompts, verdict comments."""

from __future__ import annotations

import re
import sqlite3
from typing import Any

from .discovery import Finding

FINGERPRINT_MARKER = "triage-fingerprint"
_MARKER_RE = re.compile(rf"<!--\s*{FINGERPRINT_MARKER}:\s*([0-9a-f]{{64}})\s*-->")


def issue_title(finding: Finding) -> str:
    return f"[{finding.rule_id}] {finding.rule_name} in {finding.file_path}"


def issue_body(finding: Finding, *, repo: str, commit_sha: str) -> str:
    """The issue is the queue item. The fingerprint marker makes it addressable."""
    return f"""\
<!-- {FINGERPRINT_MARKER}: {finding.fingerprint} -->
Automated finding from `bandit`. Applying the **devin-triage** label dispatches a
Devin session to triage it.

| | |
|---|---|
| Rule | `{finding.rule_id}` ({finding.rule_name}) |
| Severity / confidence | {finding.scanner_severity} / {finding.scanner_confidence} |
| CWE | {finding.cwe or "n/a"} |
| Location | `{finding.file_path}` around line {finding.reported_line} |
| Commit scanned | `{commit_sha[:12]}` |

**What the scanner says**

> {finding.issue_text}

**Flagged code**

```python
{finding.code_excerpt}
```

Line numbers drift as unrelated code changes above a finding, so this issue is
keyed on a fingerprint of `rule_id + file_path + normalized_code`, not on the
line number. The line above is where it was last seen.

Reference: {finding.more_info}
Repository: `{repo}`
"""


def fingerprint_from_issue_body(body: str) -> str | None:
    match = _MARKER_RE.search(body or "")
    return match.group(1) if match else None


def session_prompt(row: sqlite3.Row, *, repo: str, issue_url: str) -> str:
    """The per-finding prompt. Procedure lives in the playbook, not here.

    Everything in this prompt is data. Duplicating the procedure here would
    mean two places to keep consistent, and inconsistent instructions are the
    main source of inconsistent verdicts.
    """
    return f"""\
Triage one static-analysis finding in `{repo}` following the triage playbook.

Finding metadata:
- fingerprint: {row["fingerprint"]}
- tool: {row["tool"]}
- rule: {row["rule_id"]} ({row["rule_name"]})
- scanner severity / confidence: {row["scanner_severity"]} / {row["scanner_confidence"]}
- CWE: {row["cwe"] or "n/a"}
- file: {row["file_path"]}
- reported line: {row["reported_line"]} (may have drifted; find the real location)
- tracking issue: {issue_url}

Flagged code as captured at scan time:
```python
{row["code_excerpt"]}
```

Return your result via `provide_structured_output` against the supplied schema.
Echo `finding_fingerprint` back exactly as given above.
"""


def _fmt_evidence(evidence: list[dict[str, Any]]) -> str:
    lines = []
    for item in evidence:
        span = (
            f"{item['start_line']}"
            if item["start_line"] == item["end_line"]
            else f"{item['start_line']}-{item['end_line']}"
        )
        lines.append(
            f"<details><summary><code>{item['file']}:{span}</code> — "
            f"{item['why_it_matters']}</summary>\n\n"
            f"```python\n{item['excerpt']}\n```\n\n</details>"
        )
    return "\n".join(lines)


def verdict_comment(
    result: dict[str, Any],
    *,
    action: str,
    routing_rule: str,
    session_url: str,
    pr_urls: list[str],
    acus: float,
    usd_per_acu: float,
) -> str:
    verdict = result["verdict"]
    pr_line = "\n".join(f"- {url}" for url in pr_urls) if pr_urls else "_none_"
    questions = result.get("unresolved_questions") or []
    questions_block = ""
    if questions:
        rendered = "\n".join(f"- {q}" for q in questions)
        questions_block = f"\n**Needs a human to decide**\n\n{rendered}\n"

    return f"""\
### Automated triage: `{verdict}` (confidence: {result["confidence"]})

**Invariant** — the one fact this verdict rests on:
> {result["invariant"]}

**Reasoning**

{result["reasoning"]}

**What would change this verdict**

{result["what_would_change_my_mind"]}

**Evidence**

{_fmt_evidence(result.get("evidence") or [])}
{questions_block}
| | |
|---|---|
| Analysed at | `{result["analyzed_file"]}:{result["analyzed_line"]}` |
| Reachable from user input | {result["reachable_from_user_input"]} |
| Severity (agent's own assessment) | {result["severity_assessment"]} |
| Routed action | `{action}` (rule: `{routing_rule}`) |
| Pull requests | {pr_line} |
| Cost | {acus:.2f} ACU ≈ ${acus * usd_per_acu:.2f} |
| Session | {session_url} |

If this verdict is wrong, apply the **devin-verdict-wrong** label — that is the
signal the reversal-rate metric is built from. This comment is advisory: the
issue is never closed automatically.
"""
