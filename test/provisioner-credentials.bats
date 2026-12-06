#!/usr/bin/env bats
# scripts/provisioner-credentials.sh, run as the AWS CLI and SDKs run a profile's
# `credential_process`: no arguments, from any directory, JSON expected on stdout. `aws` is a stub on
# PATH that records its arguments and answers `sts assume-role` with credentials expiring at
# $STUB_EXPIRATION, so STS is never called. `$XDG_RUNTIME_DIR` points into the test's directory.
#
# The script reads the sandbox account ID through scripts/confidential-value.sh, which finds the
# confidential values file through the shared Git directory. So each test copies both scripts into
# a throwaway repo that holds a fake values file, and runs the copy from outside that repo. The
# script sources scripts/session-lib.sh for the cache path, so that is copied too.
#
# Output format source: botocore 1.44.4 (the AWS CLI v2.42.5's), credentials.py `ProcessProvider`,
# which requires `Version` 1 and reads `AccessKeyId`, `SecretAccessKey`, `SessionToken` and
# `Expiration`; the AWS CLI's assume-role output gives `Credentials.Expiration` as ISO 8601.

bats_require_minimum_version 1.5.0

# Not an account ID: the confidentiality hooks reject any 12-digit ID, real or not.
FAKE_ACCOUNT_ID="fake-sandbox-id"

setup() {
  repo="$BATS_TEST_TMPDIR/repo"
  git init --quiet "$repo"
  mkdir -p "$repo/scripts"
  cp "$BATS_TEST_DIRNAME/../scripts/provisioner-credentials.sh" \
    "$BATS_TEST_DIRNAME/../scripts/confidential-value.sh" "$BATS_TEST_DIRNAME/../scripts/session-lib.sh" "$repo/scripts/"
  printf 'sandbox-account-id=%s\n' "$FAKE_ACCOUNT_ID" >"$repo/confidential-values"
  SCRIPT="$repo/scripts/provisioner-credentials.sh"

  export XDG_RUNTIME_DIR="$BATS_TEST_TMPDIR/runtime"
  mkdir -p "$XDG_RUNTIME_DIR"
  CACHE="$XDG_RUNTIME_DIR/k8sht-provisioner-credentials.json"

  export AWS_CALLS="$BATS_TEST_TMPDIR/aws-calls"
  : >"$AWS_CALLS"
  STUB_EXPIRATION=$(in_minutes 60)
  export STUB_EXPIRATION

  # The stub answers `sts assume-role` in the AWS CLI's JSON shape, one line per call recorded.
  mkdir -p "$BATS_TEST_TMPDIR/bin"
  cat >"$BATS_TEST_TMPDIR/bin/aws" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$AWS_CALLS"
[[ -z "${STUB_AWS_FAIL:-}" ]] || { echo "Error when retrieving token from sso: Token has expired and refresh failed" >&2; exit 255; }
sleep "${STUB_AWS_DELAY:-0}"
cat <<JSON
{
  "Credentials": {
    "AccessKeyId": "fresh-access-key-id",
    "SecretAccessKey": "fresh-secret",
    "SessionToken": "fresh-token",
    "Expiration": "$STUB_EXPIRATION"
  },
  "AssumedRoleUser": {
    "AssumedRoleId": "AROAEXAMPLEEXAMPLE:apply",
    "Arn": "arn:aws:sts::fake-sandbox-id:assumed-role/k8sht-provisioner/apply"
  }
}
JSON
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/aws"
  PATH="$BATS_TEST_TMPDIR/bin:$PATH"

  # credential_process runs in the caller's directory, which need not be inside the repo.
  cd "$BATS_TEST_TMPDIR" || exit
}

# An ISO 8601 time the given number of minutes from now, as the AWS CLI prints it.
in_minutes() {
  date -u -d "$1 minutes" +%Y-%m-%dT%H:%M:%S+00:00
}

# A cache file as an earlier run would have left it.
write_cache() {
  printf '{"Version":1,"AccessKeyId":"cached-access-key-id","SecretAccessKey":"cached-secret","SessionToken":"cached-token","Expiration":"%s"}\n' \
    "$1" >"$CACHE"
  chmod 600 "$CACHE"
}

assume_calls() {
  grep -c 'sts assume-role' "$AWS_CALLS" || true
}

@test "a missing cache triggers one assumption of the provisioner in the sandbox" {
  run --separate-stderr "$SCRIPT"
  ((status == 0))
  [[ "$(assume_calls)" == 1 ]]
  [[ "$(<"$AWS_CALLS")" == *"--profile k8sht-sandbox"* ]]
  [[ "$(<"$AWS_CALLS")" == *"--role-arn arn:aws:iam::$FAKE_ACCOUNT_ID:role/k8sht-provisioner"* ]]
}

@test "prints credential_process JSON with Version 1 and the credentials' Expiration" {
  run --separate-stderr "$SCRIPT"
  ((status == 0))
  jq -e --arg exp "$STUB_EXPIRATION" '
    .Version == 1 and .AccessKeyId == "fresh-access-key-id" and .SecretAccessKey == "fresh-secret"
    and .SessionToken == "fresh-token" and .Expiration == $exp' <<<"$output"
}

@test "names the session after K8SHT_PROVISIONER_SESSION, and apply by default" {
  run --separate-stderr "$SCRIPT"
  [[ "$(<"$AWS_CALLS")" == *"--role-session-name apply"* ]]

  rm -f "$CACHE"
  : >"$AWS_CALLS"
  K8SHT_PROVISIONER_SESSION=start run --separate-stderr "$SCRIPT"
  ((status == 0))
  [[ "$(<"$AWS_CALLS")" == *"--role-session-name start"* ]]
}

@test "an unexpired cache is reused without calling STS" {
  write_cache "$(in_minutes 40)"
  run --separate-stderr "$SCRIPT"
  ((status == 0))
  [[ "$(assume_calls)" == 0 ]]
  jq -e '.Version == 1 and .AccessKeyId == "cached-access-key-id"' <<<"$output"
}

@test "an expired cache triggers one assumption, and the new credentials replace it" {
  write_cache "$(in_minutes -5)"
  run --separate-stderr "$SCRIPT"
  ((status == 0))
  [[ "$(assume_calls)" == 1 ]]
  jq -e '.AccessKeyId == "fresh-access-key-id"' <<<"$output"
  jq -e '.AccessKeyId == "fresh-access-key-id"' "$CACHE"
}

@test "credentials about to expire count as expired" {
  write_cache "$(in_minutes 3)"
  run --separate-stderr "$SCRIPT"
  [[ "$(assume_calls)" == 1 ]]
}

@test "a second run reuses what the first one cached" {
  run --separate-stderr "$SCRIPT"
  run --separate-stderr "$SCRIPT"
  ((status == 0))
  [[ "$(assume_calls)" == 1 ]]
}

@test "the cache is one file, readable only by its owner" {
  run --separate-stderr "$SCRIPT"
  [[ "$(stat -c %a "$CACHE")" == 600 ]]
  [[ "$(find "$XDG_RUNTIME_DIR" -type f | wc -l)" == 1 ]]
}

@test "two runs at once with no cache make one assumption" {
  STUB_AWS_DELAY=1 "$SCRIPT" >"$BATS_TEST_TMPDIR/first" &
  STUB_AWS_DELAY=1 "$SCRIPT" >"$BATS_TEST_TMPDIR/second"
  wait
  [[ "$(assume_calls)" == 1 ]]
  jq -e '.AccessKeyId == "fresh-access-key-id"' "$BATS_TEST_TMPDIR/first"
  jq -e '.AccessKeyId == "fresh-access-key-id"' "$BATS_TEST_TMPDIR/second"
}

@test "a failed assumption fails, names the SSO login, and caches nothing" {
  STUB_AWS_FAIL=1 run --separate-stderr "$SCRIPT"
  ((status != 0))
  [[ "$stderr" == *"aws sso login --profile k8sht-sandbox"* ]]
  [[ ! -s "$CACHE" ]]
  [[ -z "$output" ]]
}

@test "fails, naming the variable, when XDG_RUNTIME_DIR is unset" {
  XDG_RUNTIME_DIR="" run --separate-stderr "$SCRIPT"
  ((status != 0))
  [[ "$stderr" == *XDG_RUNTIME_DIR* ]]
  [[ "$(assume_calls)" == 0 ]]
}
