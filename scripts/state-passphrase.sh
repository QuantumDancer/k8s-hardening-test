#!/usr/bin/env bash
# The passphrase comes from GNOME Keyring through `secret-tool`, so no environment variable or
# plaintext file ever holds it.
#
# Protocol, read from OpenTofu v1.11.6 (website/docs/language/state/encryption.mdx,
# internal/encryption/keyprovider/external/) and run end to end on the pinned v1.13.10:
#   1. stdout: one header line.
#   2. stdin: tofu sends the stored metadata, `{"external_data":null}` on a first save and
#      `{"external_data":{}}` on a read. Nothing is stored here, so it is drained and ignored.
#   3. stdout: `{"keys":{...},"meta":{...}}`. The docs' example says `key`, but the schema and the
#      decoder (which rejects unknown fields) say `keys`. Values are base64.
# pbkdf2 uses the decoded `encryption_key` bytes as its passphrase, and the decoded
# `decryption_key` when it reads, so both carry the same value. It rejects fewer than 16 bytes.
set -euo pipefail

printf '%s\n' '{"magic":"OpenTofu-External-Key-Provider","version":1}'
cat >/dev/null

# A missing entry makes `secret-tool lookup` exit 1 with no output.
if ! passphrase=$(secret-tool lookup project k8s-hardening-test purpose tofu-state) ||
  [[ -z "$passphrase" ]]; then
  cat >&2 <<'MSG'
state-passphrase: no state passphrase in the keyring. Store it, pasting the passphrase from the
password manager (at least 16 characters), with:

  secret-tool store --label='k8s-hardening-test state' project k8s-hardening-test purpose tofu-state
MSG
  exit 1
fi

key=$(printf '%s' "$passphrase" | base64 --wrap=0)
printf '{"keys":{"encryption_key":"%s","decryption_key":"%s"},"meta":{"external_data":{}}}\n' "$key" "$key"
