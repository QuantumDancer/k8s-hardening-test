---
name: delete-comment
description: Triage code comments in this repo and shrink the comment ratchet. Use when the user runs /delete-comment, asks to delete, triage or audit comments, or when `check:comments` fails. Takes an optional path to limit the scope.
---

# Delete comments

Comments in this repo are frozen by a ratchet: `scripts/comment-ratchet.sh` (`mise run check:comments`)
fails when any file has more prose comment lines than `.comment-baseline` allows, or fewer without the
baseline being lowered. This skill shrinks that baseline without breaking the repo's own rules.

Scope: the path given as the argument, else every file listed in `.comment-baseline`.

## 1. Categorise each comment block

A block is a run of consecutive full-line comments. Give each one category:

- **Tautology**: restates what the code already says. Delete.
- **Stale**: names code, files, behaviour or tickets that no longer match. Grep to confirm before
  calling it stale. If only a fragment is stale, delete just the fragment.
- **Excuse**: defends a shortcut the repo could fix ("for now", "TODO", "workaround" for our own
  limitation). Delete it, and draft an issue that carries what the comment said (step 3).
- **Decision Record**: a non-obvious why. Sub-case decides the action:
  - restates an ADR in `docs/adr/` with nothing local: delete;
  - an architecture-level decision no ADR records: move it into a new ADR (step 4), then delete;
  - a line-level why placed before the code it justifies: keep. It stays in the baseline.

## 2. Never delete these

Each is required by a check or a repo rule; the ratchet already exempts them.

- `# Controls:` lines. `CLAUDE.md` and `CODING_STANDARDS.md` require them, and `check:matrix` fails
  when a coverage-matrix Where target loses its token.
- Tool directives: `# shellcheck`, `#trivy:ignore`, `#MISE`, `#USAGE`.
- `Stub, not recorded:` markers and vendor-source citations (`CODING_STANDARDS.md`).

## 3. Excuses become issues

Write the issue as `gh issue create` would take it (title, body: current behaviour, the quoted
comment, why it is a shortcut, acceptance criteria). Follow `docs/agents/issue-tracker.md` and the
Confidentiality section of `CLAUDE.md`: no account IDs, ARNs or domains. Ask before filing.

## 4. Decision records become ADRs

Use the `mattpocock-skills:domain-modeling` skill for the ADR format, number it after the highest
in `docs/adr/`, and add it to the decision index in issue #1 when the change merges.

## 5. Lock the gain in

    mise run comments:update
    mise run check

`comments:update` only lowers counts. Commit with a Conventional Commits message that lists the
counts per category, the issues drafted and the ADRs added. Report in the summary every comment you
kept that the prompt would have removed, and why.
