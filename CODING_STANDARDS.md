# Coding standards

Judgement rules for review. The mechanical ones are checks, not rules: `mise run check` runs them
(shellcheck, zizmor, gitleaks, the control cross-check, the evidence check, the bats tests), and
the Git hooks enforce confidential values and the commit message format. Flag a violation of a
mechanical rule as a missing check, not as a style finding.

## Every file that implements a control cites it

A file that implements a control carries a `# Controls:` comment naming it (or the
`k8s-hardening-test/controls` annotation, for a Kyverno policy), even when another file already
cites the same control. A control is usually implemented across several files: a workflow, its
tool config, the script that applies a setting. Each one must say why it exists, so that deleting
it reads as weakening the control. The cross-check verifies that a cited control exists in the
matrix; only review can tell that a file implements a control without citing it.

## Vendor-specific formats are checked against primary docs

A pattern, schema or example of a vendor format (an AWS ID, ARN or URL shape, an API field, a
config key) is checked against the vendor's documentation or source, never written from memory.
Name the source in a comment or the commit body. A wrong pattern in a guardrail fails quietly: a
scanner that misses a real start URL looks the same as one that catches it.

## A change that departs from an ADR updates the ADR

When code does something an ADR in `docs/adr/` decided against, or decides something the ADR left
open in a way that matters later, the same change amends the ADR or supersedes it with a new one.
Code that quietly diverges from its ADR leaves the record of why things are as they are wrong.
