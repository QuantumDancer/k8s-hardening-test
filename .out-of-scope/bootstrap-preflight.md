# Bootstrap preflight

This project does not have a separate preflight command that checks the owner-side prerequisites
of the account bootstrap (profiles, keyring entry, Identity Center delegation, tfvars files).

## Why this is out of scope

The account bootstrap is set up once and outlives every session, so a command for its
prerequisites would rarely have anything to find. Most of them already stop the run that needs
them, with an error that names the cause or the fix:

- a profile signed into the wrong account fails every plan (ADR 0016);
- a missing state passphrase fails every `tofu` command and prints the `secret-tool store` command;
- a failed Identity Center instance lookup fails the `identity` unit's plan. The delegation itself
  has a manual test in `docs/account-bootstrap.md`, step 7.

What a session needs is checked by `mise run session:status`, which every live phase starts with.
A second status command would repeat both. A prerequisite that matters to each session, or that
fails silently, belongs in `session:status` instead; the alert email subscriptions are one.

Revisit this if the bootstrap has to be built repeatedly, for example in several accounts.

## Prior requests

- #57: "Read-only preflight for the owner-side prerequisites"
