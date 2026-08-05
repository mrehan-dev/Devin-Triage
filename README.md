# Scanner triage loop

An event-driven service that hands static-analysis findings to Devin sessions,
one finding per session, and turns each one into a decision with an artifact:
a suppression PR, a fix PR, or an escalation to a human.

Target repository for the demo: [`mrehan-dev/superset`](https://github.com/mrehan-dev/superset)
(a fork of `apache/superset`).

```bash
git clone <this repo> && cd devin-triage-loop
docker compose up --build           # http://localhost:8000 — simulate mode, no credentials
```

## The problem this solves

Bandit reports **219 findings** under `superset/` on
[`mrehan-dev/superset@master`](https://github.com/mrehan-dev/superset). Almost none of
them are new work:

| | |
|---|---|
| Findings Bandit reports | 219 |
| Carrying `# nosec` (the only marker Bandit honours) | **0** |
| Sitting on a line with `# noqa: S<same rule>` — a ruff/flake8-bandit suppression of the *identical* check | **119** |
| Genuinely untriaged | 100 (95 unique fingerprints) |

Every count here is **bandit 1.8.6 on Python 3.12 at this commit**. The scanner version
materially changes the total, so a number without a version attached is not a number
(see [Scanner environment](#scanner-environment)).

Two things follow. First, 54% of the backlog is questions the maintainers already
answered — in the linter the repo actually runs — and Bandit re-reports all of them
every scan because it cannot read that dialect. Second, nothing is ever recorded in
a form Bandit honours, so the backlog cannot shrink: the 100 real questions (95 after
deduping by fingerprint) re-fire forever, and a human pays 10–20 minutes per finding to
re-derive the same answer.

The work being automated is not "fix vulnerabilities". It is **triage**: read the
flagged line, trace where its inputs come from, decide whether the scanner is right,
and record the decision where the scanner will see it next time.

### The finding that shows why this needs a reasoning agent

`superset/models/dashboard.py`, flagged B704 (`markupsafe.Markup` XSS), medium
severity / high confidence:

```python
title = escape(self.dashboard_title or "<empty>")
# ... url_for percent-encodes the user-controlled slug path param; escape
# the result before Markup-marking for HTML attribute defence-in-depth.
href = escape(url_for("Superset.dashboard", dashboard_id_or_slug=self.slug or self.id))
return Markup(f'<a href="{href}">{title}</a>')
```

It is a false positive, but not for the reason the code's shape suggests. `escape()` is
load-bearing for `title`: it prevents attribute breakout. For `href` it is *not* the
safety argument — escaping does nothing to a `javascript:` URL, since that payload
contains no HTML metacharacters. `href` is safe because `url_for()` can only emit a
root-relative, percent-encoded application path, so no scheme can be injected in the
first place; the `escape()` around it is the defence-in-depth the maintainer comment
claims it is, not the control. Getting that right means reading two definitions across
two files and enumerating two different attack shapes — breakout and scheme injection —
separately. That is the unit of work each Devin session does, and it is why "does this
line call escape()?" is not a check a scanner can make.

Also worth noting: an earlier scan of this file reported the finding at line 288; today it
is reported at 296. Nothing about the finding itself changed. Which is why the identity of a finding here
is a fingerprint over `rule_id + file_path + normalized code text`, and **never** the line
number.

## Architecture

Two loops, joined by GitHub. One container.

```
DISCOVERY (occasional)                        TRIAGE (per finding, event-driven)
─────────────────────                         ──────────────────────────────────
bandit -f json                                GitHub webhook: issues.labeled
   │                                             │  HMAC-SHA256 verified, delivery-id deduped
   ├─ normalize + fingerprint (no line no.)      ▼
   ├─ detect suppressions (# nosec AND        POST /v3/organizations/{org}/sessions
   │   # noqa: S### — cross-dialect)             │  playbook_id + structured_output_schema
   ├─ dedupe against SQLite                      │  + max_acu_limit + tags
   ├─ seeded stratified sample                   ▼
   └─ one GitHub issue per finding             poll to terminal state
        └─ then apply `devin-triage` ──────►     │  PHASE 1: analysis only, opens nothing
                                                 ├─ validate structured output (schema + policy)
                                                 ├─ route: verdict × confidence → action
                                                 │      │
                                                 │      └─ authorised? message the same session:
                                                 │         PHASE 2: apply the proposal, open the PR
                                                 ├─ comment + verdict label on the issue
                                                 └─ record PR from the session API
                                                        │
                                                 check_run.completed = failure
                                                        └─ message the same session, resume
```

Everything lands in one SQLite file; the dashboard, `/api/metrics` and `report.md`
are three views of it.

### Decisions worth defending

**The model returns a judgement; the orchestrator decides what happens.** The session
returns `verdict` and `confidence`; a static table in `routing.py` maps the pair to an
action. High-confidence false positive → suppression PR. *Medium*-confidence false
positive → comment only, no PR. Low confidence anything → human. Devin never picks its
own blast radius, and tightening the policy is a one-line diff, not a prompt rewrite.

**Which is why triage runs in two phases.** A gate applied after the session has already
opened the PR is commentary, not policy: the artifact is there either way, and the only
remaining choice is whether to admit it. So phase one is analysis — the session
investigates, returns a verdict and a `proposed_action` (including the exact suppression
line it would add), and creates no branch and no PR. `routing.route` then decides. Only
if it authorises does phase two send a message to that same session telling it to carry
the proposal out. Judgement, including what the patch says, stays with the agent; the
decision to let that judgement touch the repository is the harness's, and it is taken
before anything exists to undo.

The cost is one extra message on the runs that act. What it buys is that
`min_confidence_for_pr` is a real knob — the thing a VP is actually being asked to trust.

Two consequences in the client, both load-bearing: sessions are created with
`resumable: true`, because a session whose VM state is discarded when it stops cannot be
returned to for phase two or for a CI failure hours later; and the act phase waits for
the session's `updated_at` to move past where it was when the authorisation was sent,
since a finished session keeps serving its previous structured output for a moment after
new input lands.

**And the gate is audited in both directions.** A PR the model claims but the API does
not show is a `self_report_mismatch`. A PR that *exists* on a run routing did not
authorise is an `unauthorized_pr` — the reverse check, and the one that catches the gate
quietly being bypassed. Both are on the dashboard; the second should always read zero.

**A false positive produces a PR, not a comment.** The output is a one-line
`# nosec B704 - <invariant>` plus the invariant that makes it true. That is what stops
the finding re-firing next scan — a comment on an issue changes nothing about the next
scan. This is also the only reason the backlog can shrink.

**The automation never closes an issue.** It comments, labels, and opens PRs. A human
merging the PR is the accept signal; a human closing the issue is the accept signal.
Removing work from a queue without a human in the loop is how automation loses trust.

**PR URLs come from the session API, never from the model.** `pull_requests[].pr_url`
on the session object is the record; if the structured output claims a PR the API does
not show, that is counted as a `self_report_mismatch` and surfaced on the dashboard.

**Invalid structured output is escalated, not discarded.** Output is checked against the
JSON Schema *and* against policy: the fingerprint must match the one dispatched, at least
one piece of evidence must point outside the flagged line (a verdict supported only by the
line the scanner already showed you has traced nothing), `needs_human_review` must carry
open questions, PR actions must carry a branch, and an analysis-phase result must report
`action_taken: none` — a session that acted before being authorised fails validation
rather than being quietly accepted. A failure is stored raw, marked
`structured_valid = 0`, and routed to a human.

**The sample is random, not curated.** `sampling.py` takes a seeded stratified sample
across rules. Hand-picking findings that produce a nice spread of verdicts means the
human did the triage; the distribution is only a result if the inputs were not chosen
to produce it.

## Running it

### Simulate (no credentials, no network)

Session results come from `fixtures/simulated_verdicts.json` — hand-written examples in
the real schema, run through the real event path, validation, routing and persistence.
The dashboard and report say so on every screen.

```bash
make venv                # requires python 3.10–3.13; see Scanner environment
make simulate            # 12 findings end to end, writes reports/report.md
make demo                # same, then serves the dashboard on :8000
```

The `make` targets set `PYTHONPATH=src`; if you invoke `python -m triage` directly,
export it first (`export PYTHONPATH=src`).

Or in Docker:

```bash
docker compose up --build          # dashboard on http://localhost:8000
docker compose run --rm triage python -m triage simulate --size 12
```

The container mounts `./data`, so this writes into the same database as a local run —
back it up first if it holds a live run you care about (see Limitations).

Replay a single saved webhook delivery through the same code path a live one takes:

```bash
python -m triage replay --event fixtures/events/issue_labeled_b704_dashboard.json
```

### Dry run (real payloads, nothing sent)

Builds the exact Devin request — prompt, playbook, schema, ACU cap, tags — logs it,
writes it to `reports/dry_run/`, and stops before the POST.

```bash
python -m triage --dry-run triage 47e4fe2a      # fingerprint prefix
cat reports/dry_run/session_payload_01.json
```

### Scanner environment

Bandit's own version and interpreter change the numbers, so the environment is part of
every count this repo prints.

- **Pinned to `bandit==1.8.6`** (`requirements.txt`). The published counts above are that
  version at this commit; another version reports a different total.
- **Python 3.10–3.13 only** (`requires-python = ">=3.10,<3.14"`). On Python 3.14, bandit
  1.8.6 loads all 36 plugins but only `B101` produces findings: a three-line file with a
  hardcoded password, a `hashlib.md5` call and a `%`-formatted SQL string reports nothing
  on 3.14 and `B105`/`B324`/`B608` on 3.12. There is no error, no warning and a normal exit
  code — a real scan came back as 9 findings instead of 219. `triage scan` now refuses to
  record a scan that trips either check (run on an unsupported interpreter, or findings
  concentrated in a single rule across a large tree); `--ignore-scan-health` overrides.
- **The container is the reproducible path.** The `Dockerfile` pins `python:3.11-slim`, so
  `docker compose up` is unaffected by the 3.14 behaviour regardless of the host's Python.
- Bandit is invoked as `sys.executable -m bandit`, so it resolves against the interpreter
  running the pipeline rather than `PATH` — the `make` targets call `.venv/bin/python`
  without activating the venv, and a `PATH` lookup misses the venv's bandit entirely.

### Live

```bash
cp .env.example .env       # fill in DEVIN_API_KEY, DEVIN_ORG_ID, GITHUB_TOKEN, ...
python -m triage labels                        # create the labels (idempotent)
python -m triage scan --repo /path/to/superset  # or: --from-fixture fixtures/bandit_scan.json
python -m triage sample --size 15 --seed 1337
python -m triage file-issues                    # files issues, then labels them
python -m triage serve                          # receives the webhook, dispatches sessions
```

Point a GitHub webhook at `POST /webhook` with a secret matching
`GITHUB_WEBHOOK_SECRET`, subscribed to **Issues** and **Check runs**. Deliveries without
a valid signature are rejected with 401, and recorded — a forged delivery is evidence.

`TRIAGE_MODE` defaults to `simulate`, so no command in this repo can reach GitHub or
Devin unless you set it to `live` explicitly.

### Configuration

All of it is environment variables; see [`.env.example`](.env.example). The ones that
change behaviour rather than just credentials:

| variable | default | meaning |
|---|---|---|
| `TRIAGE_MODE` | `simulate` | `simulate` \| `dry_run` \| `live` |
| `DEVIN_MAX_ACU_LIMIT` | `10` | per-session hard cap |
| `TRIAGE_LABEL` | `devin-triage` | the label that triggers a session |
| `USD_PER_ACU` | `2.25` | **read this off your billing page**; it is account-specific, and ignored entirely on plans that meter in dollars (see below) |
| `BASELINE_TRIAGE_MINUTES` | `15` | assumed manual triage time — an assumption, not a measurement |
| `LOADED_ENG_COST_PER_HOUR` | `150` | used for the savings figure |

## Observability

`GET /` (dashboard), `GET /api/metrics` (JSON), `GET /report.md` (Markdown, also written
to `reports/report.md`). Four questions, in the order a VP of Engineering asks them:

![dashboard](docs/dashboard.png)

**Can I trust it?** PR merge rate, human reversal rate (`triage review --overturned`),
verdict stability across reruns of the same fingerprint, self-report mismatches, and
unauthorised PRs (should be zero) alongside the count of proposals the policy declined.
Stated plainly on the report: *merge and reversal rates are acceptance signals, not
accuracy*. Measuring accuracy needs a blind golden set of human-labelled findings, which
this does not have.

**What did it do?** Backlog size, coverage, verdict distribution, PRs by kind, escalation
rate. The distribution is the headline: on a random sample, what fraction of a scanner
backlog is noise?

**What did it cost?** Spend per finding and per merged pull request, against
`BASELINE_TRIAGE_MINUTES × LOADED_ENG_COST_PER_HOUR`. The baseline is shown next to the
number every time, because the savings scale linearly with it.

Spend comes from whichever unit the account actually meters, and the report says which:

- **ACU-metered accounts** — `acus_consumed` from the session API × `USD_PER_ACU`.
- **Dollar-metered accounts** — the session API returns `acus_consumed = 0.0` no matter how
  much work the session did, so there is nothing to multiply. Read the figure off the
  session's insights page and record it:

  ```bash
  python -m triage cost --run 7 --usd 18.66 --note "session insights"
  python -m triage cost --session devin-abc123 --usd 6.10   # latest attempt of that session
  ```

- **Neither** — the spend cards read *not recorded*, and cost-per-finding, cost-per-merged-PR
  and net-of-spend savings are all `n/a` rather than `0`. A `$0.00` spend card is a reporting
  artefact that reads as either "cost is not wired up" or "the run was free"; both are worse
  than an honest gap. Time avoided is still reported, as a gross figure.

**Is the machine healthy?** Events received vs dispatched, rejected signatures, session
failures, structured-output validation failures, detection-to-verdict latency, and the
count of findings whose real line had drifted from the scanner's.

Every run is auditable down to the invariant it turned on, the routing rule that fired,
and the artifact it produced:

![runs table](docs/dashboard-runs.png)

## Layout

```
src/triage/
  discovery.py     bandit → normalized findings, dedupe, scan bookkeeping
  fingerprint.py   line-independent identity
  suppression.py   cross-dialect (# nosec / # noqa: S###) detection
  sampling.py      seeded stratified sample
  prompts.py       issue body, session prompt, verdict comment
  devin.py         session create/poll/message (+ dry-run client)
  github.py        issues, comments, labels, PR state (+ dry-run client)
  validation.py    JSON Schema + policy checks on structured output
  routing.py       verdict × confidence → action (the policy)
  triage.py        the orchestrator: ingest → dispatch → poll → route → record
  app.py           FastAPI: /webhook (HMAC), dashboard, /api/metrics, /report.md
  metrics.py       the four questions, as SQL
  fakes.py         in-process Devin/GitHub for simulate mode
  schema.sql       SQLite schema
playbooks/triage_static_analysis_finding.md   the procedure the session follows
schemas/triage_result.schema.json             the contract it must return
fixtures/                                     captured scan, canned verdicts, saved event
```

`make check` runs ruff, mypy (strict) and the test suite.

## Limitations

- **No accuracy measurement.** No blind golden set, so only acceptance is reported.
- **Suppression detection is line-scoped.** File-level `# ruff: noqa` and
  `pyproject.toml` per-file ignores are not read, so the suppressed count is a floor.
- **The simulate fixtures are illustrative.** They are written in the real schema and
  pass the real validators, but they are not Devin output.
- **One scanner.** Bandit only; the finding model is generic but nothing else is wired up.
- **Detection-to-verdict is queue time, not processing time.** It measures wall clock from
  the scan that found the finding, so a batch left overnight reports a p50 in the hundreds
  of minutes while the sessions themselves took 5–8 minutes each. Read it as "how long a
  finding sat", and read session cost for how long the work took.
- **`docker compose` shares `./data` with the host.** The container mounts the same SQLite
  file the local runs use, so `docker compose up` (simulate by default) appends simulated
  rows to a database that may hold live ones, and the dashboard then mixes them. Copy
  `data/` first, or point the mount somewhere else, before demoing on top of a live run.
- **Single process, SQLite, background tasks.** Fine for one repo and a demo; a real
  deployment wants a queue and Postgres.
