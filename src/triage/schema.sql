-- Schema for the scanner-triage automation.
--
-- Two conventions that the rest of the code depends on:
--   * timestamps are INTEGER unix epoch seconds (matches the Devin API, which
--     returns created_at/updated_at as integers)
--   * triage_runs is an *attempt* table, not a state column on findings, so a
--     finding can be triaged repeatedly (retry, verdict-stability check, or a
--     re-triage after the file changed) without losing history

PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS scan_runs (
    id                 INTEGER PRIMARY KEY,
    started_at         INTEGER NOT NULL,
    finished_at        INTEGER,
    tool               TEXT    NOT NULL DEFAULT 'bandit',
    tool_version       TEXT    NOT NULL,
    repo               TEXT    NOT NULL,
    commit_sha         TEXT    NOT NULL,
    findings_total     INTEGER,
    findings_new       INTEGER,
    findings_suppressed INTEGER,
    exit_status        TEXT CHECK (exit_status IN ('ok', 'failed'))
);

CREATE TABLE IF NOT EXISTS findings (
    fingerprint            TEXT PRIMARY KEY,
    rule_id                TEXT    NOT NULL,
    rule_name              TEXT    NOT NULL,
    tool                   TEXT    NOT NULL DEFAULT 'bandit',
    file_path              TEXT    NOT NULL,
    code_excerpt           TEXT    NOT NULL,
    reported_line          INTEGER NOT NULL,
    scanner_severity       TEXT    NOT NULL CHECK (scanner_severity IN ('LOW', 'MEDIUM', 'HIGH')),
    scanner_confidence     TEXT    NOT NULL CHECK (scanner_confidence IN ('LOW', 'MEDIUM', 'HIGH')),
    cwe                    TEXT,
    -- 'nosec' (bandit's own marker) | 'noqa' (ruff/flake8-bandit, which bandit
    -- ignores) | 'none'. A cited suppression of an equivalent rule counts as a
    -- prior human decision regardless of which tool's dialect recorded it.
    has_inline_suppression INTEGER NOT NULL DEFAULT 0,
    suppression_kind       TEXT    NOT NULL DEFAULT 'none'
                             CHECK (suppression_kind IN ('none', 'nosec', 'noqa')),
    suppression_rule       TEXT,
    suppression_ambiguous  INTEGER NOT NULL DEFAULT 0,
    stratum                TEXT,
    sampled                INTEGER NOT NULL DEFAULT 0,
    first_seen_at          INTEGER NOT NULL,
    first_seen_scan_id     INTEGER NOT NULL REFERENCES scan_runs(id),
    last_seen_at           INTEGER NOT NULL,
    last_seen_scan_id      INTEGER NOT NULL REFERENCES scan_runs(id),
    resolved_at            INTEGER,
    issue_number           INTEGER,
    issue_url              TEXT,
    issue_created_at       INTEGER
);

CREATE INDEX IF NOT EXISTS idx_findings_rule ON findings(rule_id);
CREATE INDEX IF NOT EXISTS idx_findings_sampled ON findings(sampled) WHERE sampled = 1;
CREATE UNIQUE INDEX IF NOT EXISTS idx_findings_issue
    ON findings(issue_number) WHERE issue_number IS NOT NULL;

-- Every inbound event is persisted verbatim before anything else happens.
-- This buys idempotency against GitHub redeliveries (which would otherwise
-- double-dispatch sessions and double-charge) and makes replay free.
CREATE TABLE IF NOT EXISTS events (
    id              INTEGER PRIMARY KEY,
    delivery_id     TEXT    NOT NULL UNIQUE,
    source          TEXT    NOT NULL CHECK (source IN ('github_webhook', 'simulate', 'manual', 'schedule')),
    event_type      TEXT    NOT NULL,
    received_at     INTEGER NOT NULL,
    signature_valid INTEGER,
    payload_json    TEXT    NOT NULL,
    handled_at      INTEGER,
    outcome         TEXT CHECK (outcome IN
                      ('dispatched', 'deduped', 'ignored', 'rejected_signature', 'policy_blocked', 'error')),
    outcome_detail  TEXT,
    fingerprint     TEXT REFERENCES findings(fingerprint)
);

CREATE INDEX IF NOT EXISTS idx_events_fp ON events(fingerprint);

CREATE TABLE IF NOT EXISTS triage_runs (
    id                        INTEGER PRIMARY KEY,
    fingerprint               TEXT    NOT NULL REFERENCES findings(fingerprint),
    event_id                  INTEGER REFERENCES events(id),
    attempt                   INTEGER NOT NULL DEFAULT 1,
    mode                      TEXT    NOT NULL CHECK (mode IN ('live', 'simulate', 'dry_run')),

    -- Not unique: a CI-failure resume creates a new attempt row against the
    -- same session, which is what makes "Devin fixes its own PR" observable.
    session_id                TEXT,
    session_url               TEXT,
    playbook_id               TEXT,
    devin_mode                TEXT,
    max_acu_limit             INTEGER,
    dispatched_at             INTEGER,
    session_created_at        INTEGER,
    completed_at              INTEGER,
    session_status            TEXT,
    acus_consumed             REAL,

    -- Not every plan meters in ACUs. Accounts billed in dollars get
    -- acus_consumed = 0.0 from the session API however much work the session
    -- did, so cost has to come from an observed figure instead: measured_usd is
    -- read off Session Insights and recorded with `triage cost --run N --usd X`.
    measured_usd              REAL,
    cost_note                 TEXT,

    status                    TEXT NOT NULL CHECK (status IN
                                ('queued', 'dispatched', 'running', 'completed',
                                 'failed', 'timed_out', 'policy_blocked')),
    failure_reason            TEXT,

    structured_valid          INTEGER,
    verdict                   TEXT CHECK (verdict IN
                                ('false_positive', 'real_fix_needed', 'accepted_risk', 'needs_human_review')),
    confidence                TEXT CHECK (confidence IN ('low', 'medium', 'high')),
    reachable                 TEXT CHECK (reachable IN ('yes', 'no', 'unknown')),
    severity_assessment       TEXT CHECK (severity_assessment IN
                                ('critical', 'high', 'medium', 'low', 'informational')),
    invariant                 TEXT,
    reasoning                 TEXT,
    what_would_change_my_mind TEXT,
    -- What the analysis session recommended, kept separate from what it was
    -- allowed to do. When routing declines, proposed_action is the record of
    -- the judgement that was not acted on.
    proposed_action           TEXT CHECK (proposed_action IN
                                ('suppression_pr', 'fix_pr', 'no_code_change')),
    proposed_change           TEXT,
    action_taken              TEXT CHECK (action_taken IN
                                ('none', 'fix_pr_opened', 'suppression_pr_opened', 'comment_only')),
    suppression_comment       TEXT,
    claimed_pr_branch         TEXT,
    analyzed_line             INTEGER,
    raw_output_json           TEXT,

    -- The routing decision is made by the orchestrator, never by the model.
    routed_action             TEXT CHECK (routed_action IN
                                ('auto_pr', 'comment_only', 'escalate_human', 'discard')),
    routing_rule              TEXT,

    -- Two-phase execution: 'analysis' until routing authorises the change, then
    -- 'act' for the follow-up turn in the same session.
    phase                     TEXT CHECK (phase IN ('analysis', 'act')),
    act_instructed_at         INTEGER,

    -- A pull request exists that routing did not authorise. Should always be 0;
    -- if it is not, the gate is being bypassed and the dashboard says so.
    unauthorized_artifact     INTEGER NOT NULL DEFAULT 0,

    comment_posted_at         INTEGER,

    UNIQUE (fingerprint, attempt),
    CHECK (status <> 'completed' OR verdict IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS idx_runs_fp ON triage_runs(fingerprint);
CREATE INDEX IF NOT EXISTS idx_runs_session ON triage_runs(session_id);
CREATE INDEX IF NOT EXISTS idx_runs_status ON triage_runs(status);

CREATE TABLE IF NOT EXISTS evidence (
    id             INTEGER PRIMARY KEY,
    run_id         INTEGER NOT NULL REFERENCES triage_runs(id) ON DELETE CASCADE,
    ordinal        INTEGER NOT NULL,
    file           TEXT    NOT NULL,
    start_line     INTEGER NOT NULL,
    end_line       INTEGER NOT NULL,
    excerpt        TEXT    NOT NULL,
    why_it_matters TEXT    NOT NULL,
    UNIQUE (run_id, ordinal)
);

-- source='api' rows come from session.pull_requests and are authoritative.
-- source='model' rows are self-reported only; divergence is a reliability signal.
CREATE TABLE IF NOT EXISTS artifacts (
    id             INTEGER PRIMARY KEY,
    run_id         INTEGER NOT NULL REFERENCES triage_runs(id) ON DELETE CASCADE,
    kind           TEXT    NOT NULL CHECK (kind IN ('pull_request', 'issue_comment')),
    url            TEXT    NOT NULL,
    source         TEXT    NOT NULL CHECK (source IN ('api', 'model', 'github')),
    pr_number      INTEGER,
    pr_state       TEXT,
    created_at     INTEGER NOT NULL,
    merged_at      INTEGER,
    closed_at      INTEGER,
    last_synced_at INTEGER,
    UNIQUE (run_id, kind, url)
);

CREATE TABLE IF NOT EXISTS human_reviews (
    id                INTEGER PRIMARY KEY,
    run_id            INTEGER NOT NULL REFERENCES triage_runs(id) ON DELETE CASCADE,
    reviewed_at       INTEGER NOT NULL,
    reviewer          TEXT,
    agreed            INTEGER NOT NULL,
    corrected_verdict TEXT CHECK (corrected_verdict IN
                        ('false_positive', 'real_fix_needed', 'accepted_risk', 'needs_human_review')),
    review_minutes    REAL,
    notes             TEXT
);

CREATE TABLE IF NOT EXISTS config (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
