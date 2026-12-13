---
name: delete-comment
description: Triage code comments in this repo and shrink the comment ratchet. Use when the user runs /delete-comment, asks to delete, triage or audit comments, or when `check:comments` fails. Takes an optional path to limit the scope.
---

# Delete comments

Comments in this repo are frozen by a ratchet: `scripts/comment-ratchet.sh` (`mise run check:comments`)
fails when a file has more prose comment lines than `.comment-baseline` allows, or fewer without the
baseline being lowered. It also fails on a TODO, FIXME or XXX that does not cite an issue as
`TODO(#NNN)`, but only inside a `#`, `//` or `/* */` comment that starts a line or follows
whitespace, and only in the files it scans: shell, bats, OpenTofu/HCL, YAML, TOML, JSON5, jq and
dotfiles. It skips Markdown, JSON, lock files, `test/fixtures/`, `evidence/` and the vendored
Gateway API install, so a TODO in those is not caught.
This skill shrinks the baseline without breaking the repo's own rules.

Scope: the path given as the argument, else every file listed in `.comment-baseline`.

## 1. The keep test

Keep a comment only if, without it, a capable reader would probably undo the decision or run into
the same problem again. Keepers are typically:

- a failure seen on a live run that the code now prevents;
- surprising tool, API or provider behaviour;
- an external constraint (a vendor-fixed name, a version pairing, the repo being public);
- security-relevant reasoning, whose loss would let someone weaken a control unnoticed.

Delete everything else, including:

- rationale for standard settings a reader can look up;
- history and rationale that `git blame` and the commit message already carry;
- section banners and headers that only organise the file;
- descriptions of what the code does.

When a block mixes a keeper sentence with deletable prose, trim it down to the keeper. Grep to
confirm a reference is stale before acting on it.

## 2. Never delete these

Each is required by a check or a repo rule:

- `# Controls:` lines. `CLAUDE.md` and `CODING_STANDARDS.md` require them, and `check:matrix` fails
  when a coverage-matrix Where target loses its token.
- Tool directives: `# shellcheck`, `#trivy:ignore`, `#MISE`, `#USAGE`.
- Usage headers that `--help` output or tests read. Grep the script and `test/` before deleting one.
- `Stub, not recorded:` markers, and the vendor-source citation behind a kept vendor-format comment
  (`CODING_STANDARDS.md`).
- The generated wizard library in `scripts/persona-check.sh`, above its STAGES marker.

## 3. Deferred work: issue first

A TODO, an "until X" or "for now" note, or any other excuse for a shortcut is deferred work.

1. If it already cites an issue, rewrite it as `TODO(#NNN): <short text>` and stop.
2. Otherwise, file the issue first. Follow `docs/agents/issue-tracker.md` and the Confidentiality
   section of `CLAUDE.md` (no account IDs, ARNs or domains), and ask the user before filing. The
   body holds what the comment said, why it is a shortcut, and the acceptance criteria.
3. Then either delete the comment, if the issue carries everything, or rewrite it as
   `TODO(#NNN): <short text>` when the spot in the code needs a pointer. Never leave a bare TODO.

## 4. Multi-file decisions go to an ADR

When a decision spans several files and no ADR in `docs/adr/` records it, move it into a new ADR
rather than deleting it. Use the `mattpocock-skills:domain-modeling` skill for the format, number it
after the highest existing ADR, and list it in the decision index in issue #1 once the change merges.

## 5. Lock the gain in

    mise run comments:update
    mise run check

`comments:update` only lowers counts. Commit with a Conventional Commits message that gives the
counts of deleted, trimmed and kept blocks, the kept ones by reason, and the issues and ADRs added.
