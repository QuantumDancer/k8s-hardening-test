# Comments are held by a ratchet and a keep test

Most of the repo's comments explained the code line by line. Many restated what the code, the
vendor docs or `git log` already say, and a few defended shortcuts that no issue tracked. Two triage
passes cut the full-line prose comments from about 4,200 to under 2,000. `check:comments`
(`scripts/comment-ratchet.sh`) keeps them from growing back.

## The keep test

A comment stays only if, without it, a capable reader would probably undo the decision or run into
the same problem again. In practice that means a failure seen on a live run, surprising tool or
provider behaviour, an external constraint, or security-relevant reasoning. Rationale for standard
settings, history that `git blame` and the commit message carry, section banners and descriptions
of what the code does are deleted. A decision that spans several files and that no ADR records goes
into an ADR, not a comment.

## What the check counts

The check counts full-line `#` and `//` comments in every tracked file except Markdown, JSON, lock
files, `test/fixtures/`, `evidence/` and two vendored manifests, the Gateway API install and
`platform/cert-manager-crds/cert-manager.crds.yaml`. Lines inside heredoc
bodies are not counted. These are exempt because a tool or a rule reads them, each only when it
starts the comment:

- shebangs;
- `# Controls:` (CODING_STANDARDS, and `check:matrix` reads them);
- `# shellcheck <key>=` and `#trivy:ignore:` directives;
- `#MISE` and `#USAGE` task headers;
- `# Stub, not recorded:` markers (CODING_STANDARDS);
- `# TODO(#NNN)` lines.

## How the baseline moves

`.comment-baseline` holds each file's count. The check fails when a file has more than its count
(a new file starts at 0), and also when it has fewer, until `mise run comments:update` writes the
lower number. So a deletion cannot quietly be undone. `comments:update` never raises a count. A
renamed file keeps its count. Raising a count is a hand edit to `.comment-baseline`, which review
sees and judges against the keep test. A vendor-source comment that CODING_STANDARDS asks for is a
legitimate reason to raise it.

## Deferred work is an issue first

A TODO, FIXME or XXX in a comment fails the check unless it cites an issue as `TODO(#NNN)`,
whatever the baseline says. The issue carries the context, and the code carries at most the
one-line pointer. The `/delete-comment` skill (`.claude/skills/delete-comment/`) repeats the triage
under these rules.

## Considered Options

- **A hard ban on comments**: fails on day one, and the repo's rules require some comments
  (`Controls:`, stub markers, source citations).
- **Moving every decision comment into an ADR**: buries the ADR log under line-level notes and
  separates each reason from the code it guards.
- **Counting characters instead of lines**: harder to read in review, and it would reward reflowing
  over deleting.
- **No check, review only**: this is how the comments had grown.
