#!/usr/bin/env bats
# The state passphrase script, run as OpenTofu's `external` key provider runs it: metadata JSON on
# stdin, protocol JSON on stdout. `secret-tool` is a stub on PATH, so the real keyring is never
# touched. Tests assert the output OpenTofu accepts and the failure a person reads, never how the
# script finds the passphrase.
#
# Protocol source: OpenTofu v1.11.6, website/docs/language/state/encryption.mdx ("external") and
# internal/encryption/keyprovider/external/protocol; the script's output was run end to end
# against the pinned v1.13.10, see the script's header.

bats_require_minimum_version 1.5.0

SCRIPT="$BATS_TEST_DIRNAME/../scripts/state-passphrase.sh"
# 24 characters, above pbkdf2's 16-character minimum. Not a real passphrase.
PASSPHRASE="example-passphrase-0123456"

setup() {
  mkdir -p "$BATS_TEST_TMPDIR/bin"
  export SECRET_TOOL_CALLS="$BATS_TEST_TMPDIR/calls"
  : >"$SECRET_TOOL_CALLS"

  # Real `secret-tool lookup` prints the secret, or exits 1 silently when no entry matches. The
  # stub answers from $STUB_PASSPHRASE and records its arguments.
  cat >"$BATS_TEST_TMPDIR/bin/secret-tool" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$SECRET_TOOL_CALLS"
[[ -n "${STUB_PASSPHRASE:-}" ]] || exit 1
printf '%s' "$STUB_PASSPHRASE"
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/secret-tool"
  PATH="$BATS_TEST_TMPDIR/bin:$PATH"
}

# OpenTofu sends this when there is nothing stored yet, and {"external_data":{}} on decrypt.
run_script() {
  run --separate-stderr bash -c "printf '%s' '$1' | '$SCRIPT'"
}

@test "prints the protocol header as the first line" {
  STUB_PASSPHRASE="$PASSPHRASE" run_script '{"external_data":null}'
  ((status == 0))
  [[ "${lines[0]}" == '{"magic":"OpenTofu-External-Key-Provider","version":1}' ]]
}

@test "hands the passphrase to pbkdf2 as base64, for encrypting and decrypting" {
  STUB_PASSPHRASE="$PASSPHRASE" run_script '{"external_data":{}}'
  ((status == 0))
  [[ "$(jq -r '.keys.encryption_key | @base64d' <<<"${lines[1]}")" == "$PASSPHRASE" ]]
  [[ "$(jq -r '.keys.decryption_key | @base64d' <<<"${lines[1]}")" == "$PASSPHRASE" ]]
  jq -e '.meta | has("external_data")' <<<"${lines[1]}"
}

@test "looks the entry up by its project and purpose attributes" {
  STUB_PASSPHRASE="$PASSPHRASE" run_script '{"external_data":null}'
  [[ "$(<"$SECRET_TOOL_CALLS")" == *"project k8s-hardening-test"*"purpose tofu-state"* ]]
}

@test "a missing entry fails and names the secret-tool store command" {
  STUB_PASSPHRASE="" run_script '{"external_data":null}'
  ((status != 0))
  [[ "$stderr" == *"secret-tool store"* ]]
  [[ "$stderr" == *"project k8s-hardening-test"* ]]
  [[ "$stderr" == *"purpose tofu-state"* ]]
}

@test "a missing entry prints no key on stdout" {
  STUB_PASSPHRASE="" run_script '{"external_data":null}'
  [[ "$output" != *encryption_key* ]]
}
