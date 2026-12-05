# Terragrunt with local, encrypted OpenTofu state

The OpenTofu code is orchestrated by Terragrunt (implicit stacks, one `root.hcl`), and its state
is local and untracked rather than in S3, even though this is a public security blueprint. One
operator works on one laptop, and nothing runs on AWS between sessions. A remote backend would be
the only AWS resource that outlives a session, and it would need its own bootstrap outside the
dependency graph.

Local state still holds real secrets (deploy keys, cluster CA data), so OpenTofu state and plan
encryption is enforced. The `pbkdf2` key provider derives the key from a passphrase that the
`external` key provider reads from GNOME Keyring. The canonical copy of the passphrase lives in
the operator's password manager. No environment variable or plaintext file holds it, and
start/stop scripts and coding agents read it through the same path. Linux cannot hide the
passphrase from a same-user agent, but that agent already holds live AWS credentials, while the
passphrase only protects a file at rest.

## Considered Options

- **S3 backend with SSE-KMS and versioning**: the production answer. Rejected for an ephemeral,
  single-operator stack; it is named as the production alternative.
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
