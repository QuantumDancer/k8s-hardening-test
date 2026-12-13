#!/usr/bin/env bats
# The gitleaks allowlist in .gitleaks.toml. It must pass the `secret-tool store` command line and
# nothing else: a generic API key on any other line, even in the same file, still has to fire.
# The fixture is written at run time so this file holds no key-shaped value for the repo scan.

CONFIG="$BATS_TEST_DIRNAME/../.gitleaks.toml"

setup() {
  # The allowlisted command, assembled so no line of this file is itself the command.
  STORE_LINE="$(printf '%s ' secret-tool store "--label='k8s-hardening-test state'" project k8s-hardening-test purpose)tofu-state"
  mkdir -p "$BATS_TEST_TMPDIR/scan"
  KEY_LINE="api_key = \"$(printf '%s' 'q8Xv2LmZp4' 'R7tNb3KcW9' 'yH5dFs1JgA')\""
}

scan() {
  run gitleaks dir --no-banner --no-color --verbose --redact --config "$CONFIG" "$BATS_TEST_TMPDIR/scan"
}

@test "a key on an ordinary line is still reported" {
  printf '%s\n' "$KEY_LINE" >"$BATS_TEST_TMPDIR/scan/notes.md"
  scan
  [ "$status" -eq 1 ]
  [[ "$output" == *"generic-api-key"* ]]
}

@test "the key is still reported when the secret-tool line sits beside it" {
  printf '%s\n%s\n' "$STORE_LINE" "$KEY_LINE" >"$BATS_TEST_TMPDIR/scan/notes.md"
  scan
  [ "$status" -eq 1 ]
}

@test "a key appended to the secret-tool line is still reported" {
  printf '%s %s\n' "$STORE_LINE" "$KEY_LINE" >"$BATS_TEST_TMPDIR/scan/notes.md"
  scan
  [ "$status" -eq 1 ]
}

@test "a key placed before the secret-tool command on the same line is still reported" {
  printf '%s %s\n' "$KEY_LINE" "$STORE_LINE" >"$BATS_TEST_TMPDIR/scan/notes.md"
  scan
  [ "$status" -eq 1 ]
}

@test "a key inside the label is still reported" {
  printf '%s\n' "${STORE_LINE/state\'/state $KEY_LINE\'}" >"$BATS_TEST_TMPDIR/scan/notes.md"
  scan
  [ "$status" -eq 1 ]
}

@test "the command passes indented and behind a comment marker, as in the real files" {
  printf '  %s\n# %s\n#   %s\n' "$STORE_LINE" "$STORE_LINE" "$STORE_LINE" >"$BATS_TEST_TMPDIR/scan/notes.md"
  scan
  [ "$status" -eq 0 ]
}

@test "the secret-tool store line alone passes" {
  printf '%s\n' "$STORE_LINE" >"$BATS_TEST_TMPDIR/scan/notes.md"
  scan
  [ "$status" -eq 0 ]
}

@test "the Cloudflare token's secret-tool store line passes, and a key appended to it is reported" {
  local line
  line="$(printf '%s ' secret-tool store "--label='k8s-hardening-test cloudflare'" project k8s-hardening-test purpose)cloudflare-api-token"
  printf '%s\n' "$line" >"$BATS_TEST_TMPDIR/scan/notes.md"
  scan
  [ "$status" -eq 0 ]
  printf '%s %s\n' "$line" "$KEY_LINE" >"$BATS_TEST_TMPDIR/scan/notes.md"
  scan
  [ "$status" -eq 1 ]
}
