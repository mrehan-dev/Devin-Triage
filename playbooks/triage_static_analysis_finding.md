Playbook: Triage a static-analysis security finding

## Overview
Determine whether a single static-analysis finding in this repository represents a
real, exploitable defect, and produce a reviewable artifact recording that decision.
The output is a verdict backed by code evidence, plus a pull request when the verdict
implies a code change. A wrong verdict delivered confidently is worse than an honest
`needs_human_review`; correctness and legible reasoning matter more than throughput.

## What's Needed From User
- Finding metadata: tool, rule ID (e.g. `B704`), rule description, severity, confidence
- File path and line number as reported by the scanner
- The repository (already cloned in your workspace)
- The GitHub issue URL tracking this finding

## Procedure
1. Locate the flagged code. Open the file at the reported line. If the reported line
   does not match the rule (line numbers drift between scan and triage), search the
   file for the pattern the rule describes and use the true location. Record the line
   you actually analysed.
2. Read the enclosing function or method in full, plus any comment block directly
   above the flagged line. Maintainer comments frequently record a prior security
   decision and are primary evidence.
3. Identify every value that flows into the flagged expression. For each one,
   determine its origin: a literal, a machine-generated value (framework helper,
   internal ID, enum), or a value that can be influenced by a user or external system.
   State the origin explicitly for each — this classification is the core of the
   triage and every later step depends on it.
4. For each user-influenceable value, trace it backwards to its source. Use
   `grep`/search across the repo to find where it is set, and read the definition of
   any sanitiser, validator, escaper, or encoder it passes through. Do not assume a
   function named `escape`, `clean`, `sanitize`, or `safe_*` does what its name
   suggests — open it, or confirm which library it is imported from, and confirm
   which specific attack it neutralises. A sanitiser that blocks attack A is not
   evidence against attack B.
5. Enumerate the concrete attack shapes the rule is about, and test each one
   separately against the code. For an injection rule, that means at minimum:
   (a) breaking out of the surrounding quoting or context, and (b) supplying a wholly
   malicious value that requires no escapable characters (e.g. a `javascript:` URL, an
   absolute path, a protocol-relative `//host`). A control that stops (a) very often
   does nothing against (b).
6. Determine reachability: identify at least one caller or template that reaches this
   code, and state whether attacker-controlled input can arrive there. If you cannot
   find any caller, say so — that is a finding in itself, not a reason to assume safety.
7. Check whether the repo already has an accepted convention for this rule. Search for
   existing `# nosec`, `# noqa`, or equivalent suppressions of the same rule ID and
   read how they are justified. Match the existing convention rather than inventing one.
8. Choose exactly one verdict using these definitions:
   - `false_positive` — the vulnerable condition cannot occur for any input, on any
     reachable path. You must be able to name the specific invariant that makes it
     impossible.
   - `real_fix_needed` — the vulnerable condition can occur and should be fixed in code.
   - `accepted_risk` — the vulnerable condition can occur, but is intentional and
     bounded (test-only code, dev-only path, requires privileges equivalent to the
     capability being protected). Name the bound.
   - `needs_human_review` — you could not establish the above with the evidence
     available, or the decision requires product/security context you do not have.
     Choose this whenever you are unsure. It is the correct answer surprisingly often
     and is never penalised.
9. Write the governing invariant as a single sentence: the one fact that, if it stopped
   being true, would change your verdict. Example: "`href` is safe because it is
   produced by `url_for`, which always emits a root-relative percent-encoded path, so
   no attacker-supplied scheme can appear." Vague invariants ("the input is escaped")
   are not acceptable — name the function and the property it guarantees.
10. Produce the artifact for your verdict:
    - `false_positive` or `accepted_risk`: create a branch, add an inline suppression
      for the specific rule ID on the flagged line with the invariant as the trailing
      comment, and open a PR. Suppress only that one rule on that one line — never a
      file-level or repo-level suppression. Change no other behaviour.
    - `real_fix_needed`: create a branch, implement the minimal fix, run the repo's
      linters and any tests covering the touched file, and open a PR.
    - `needs_human_review`: no PR. State precisely what a human needs to decide.
11. Write the PR description so a reviewer who has not seen the finding can evaluate it:
    the rule and what it checks, the values that flow in and their origins, the attack
    shapes you tested and why each fails or succeeds, and the invariant.
12. Call `provide_structured_output` with the required schema, matching your PR exactly.
    Every claim in `reasoning` must be supported by an entry in `evidence`.

## Specifications
- Exactly one verdict from the four defined values.
- `evidence` contains at least two entries, of which at least one is outside the flagged
  line — a definition, an import, a caller, or an existing suppression. A verdict
  supported only by the flagged line itself has not traced anything.
- Each evidence entry includes a short verbatim code excerpt, not only line numbers,
  so it survives the file changing.
- `invariant` names a specific function, type, or guarantee. Not a restatement of the verdict.
- A PR exists if and only if the verdict is `false_positive`, `accepted_risk`, or
  `real_fix_needed`.
- Suppressions cite the exact rule ID and carry the invariant as a comment.
- Validation before finishing: re-run the scanner on the changed file and confirm the
  finding is gone (suppression cases) or that no new finding was introduced (fix cases).

## Advice and Pointers
- The scanner's severity is a prior, not a fact. Say so if you disagree with it.
- "There's a comment above it saying it's fine" is evidence, not proof. Verify the
  comment's claim against the code; comments go stale.
- Most false positives in this class arise because the scanner has no dataflow analysis
  and cannot see a sanitiser two lines up. Confirming that specific gap is usually the
  fastest path to a defensible verdict.
- If the finding is in test fixtures, migrations, or example code, say so explicitly —
  it usually implies `accepted_risk`, but state the reasoning rather than assuming it.
- Timebox to roughly 15 minutes of investigation. If you are still uncertain, return
  `needs_human_review` with what you found. A fast honest escalation is a good outcome.

## Forbidden Actions
- Do not close, edit, or relabel the GitHub issue. Comment only.
- Do not add file-level, directory-level, or config-level suppressions, and do not edit
  the scanner's configuration or exclusion lists.
- Do not refactor, reformat, or fix unrelated issues in the file. One finding, one
  minimal diff.
- Do not modify or delete tests to make a fix pass.
- Do not report `false_positive` when the real reason is that you could not determine
  reachability. That is `needs_human_review`.
- Do not report a `confidence` of `high` unless you read the definition of every
  sanitiser in the path and identified at least one caller.
