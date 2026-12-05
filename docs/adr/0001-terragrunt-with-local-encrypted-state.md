# Terragrunt with local, encrypted OpenTofu state

The OpenTofu code is orchestrated by Terragrunt (implicit stacks, one `root.hcl`), and its state
is local and untracked rather than in S3, even though this is a public security blueprint. One
person works on one workstation, and nothing runs on AWS between sessions. A remote backend would be
the only AWS resource that outlives a session, and it would need its own bootstrap outside the
dependency graph.

Local state still holds real secrets (deploy keys, cluster CA data), so OpenTofu state and plan
encryption is enforced. The `pbkdf2` key provider derives the key from a passphrase that the
`external` key provider reads from GNOME Keyring. The canonical copy of the passphrase lives in
the owner's password manager. No environment variable or plaintext file holds it, and
start/stop scripts and coding agents read it through the same path. Linux cannot hide the
passphrase from a same-user agent, but that agent already holds live AWS credentials, while the
passphrase only protects a file at rest.

## State location

State is a local backend file under the owner's XDG state directory
(`${XDG_STATE_HOME:-~/.local/state}/k8s-hardening-test/<unit path>/terraform.tfstate`), keyed by
the unit's path relative to `infra/root.hcl`. It is outside the repo so that `git clean` cannot
destroy it, and the path is absolute and independent of the checkout, so a linked worktree (where
coding agents work) sees the same state as the main checkout and never plans to re-create resources
that exist. Encrypted state is still a JSON envelope (`encrypted_data` instead of `resources`).

## Considered Options

- **S3 backend with SSE-KMS and versioning**: the production answer. Rejected for an ephemeral,
  single-person stack; it is named as the production alternative.
- **`aws_kms` key provider**: a customer-managed key that outlives sessions (~$1/month) and exists
  only to protect a laptop file.
- **Passphrase in an environment variable or an unlocked password-manager session**: an unlocked
  Bitwarden session exposes the whole personal vault to any same-user process.
- **Bitwarden Agent Access** (approval per request): an early preview with a draft protocol,
  routed through a relay.
- **age file bound to a YubiKey** (a touch for every decrypt): the only real per-use gate. Adopt
  it once a YubiKey is available, accepting a touch on every agent `plan`.
- **Plain numbered components** (as in `../grafana-cloud-test`): rejected because Terragrunt
  derives apply and destroy order from `dependency` blocks, and learning it carries over to the
  user's workplace.
