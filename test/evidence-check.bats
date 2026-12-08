#!/usr/bin/env bats
# The committed-evidence check (`check:evidence`), pointed at a small fixture repository holding
# one commit, a manifest and a matrix header that name it, and redacted evidence. Tests assert
# only the exit code and the message naming the file and what is wrong.
#
# Why it exists: in increment 2 the redaction step replaced a 12-digit run inside the manifest's
# commit SHA and inside security group IDs, and the damaged evidence was committed. The redaction
# has its own tests (test/redact.bats); this check looks at what was actually committed, whatever
# step damaged it.

CHECK="$BATS_TEST_DIRNAME/../scripts/evidence-check.sh"

setup() {
  export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
  ROOT="$BATS_TEST_TMPDIR/repo"
  git init --quiet --initial-branch=main "$ROOT"
  git -C "$ROOT" -c user.name=Test -c user.email=test@example.test commit --quiet --allow-empty --message "chore: collect"
  SHA=$(git -C "$ROOT" rev-parse HEAD)

  mkdir -p "$ROOT/docs" "$ROOT/evidence/aws"
  printf '{"collectionDate": "2026-12-08", "commit": "%s"}\n' "$SHA" >"$ROOT/evidence/manifest.json"
  cat >"$ROOT/docs/coverage-matrix.md" <<MATRIX
| Field | Value |
| --- | --- |
| Evidence date: | 2026-12-08 |
| Commit SHA: | \`$SHA\` |
MATRIX
  # Placeholders in the positions real evidence holds them: inside an ARN, after a permission set
  # name, before a CIDR suffix.
  cat >"$ROOT/evidence/aws/access.json" <<'JSON'
{"principal": "arn:aws:iam::<sandbox-account-id>:role/AWSReservedSSO_k8sht-it-security_<sso-role-suffix>",
 "cidr": "<workstation-ip>/32"}
JSON
}

@test "intact evidence passes" {
  run "$CHECK" "$ROOT"
  echo "$output"
  ((status == 0))
}

@test "no evidence yet passes" {
  rm -r "$ROOT/evidence"
  run "$CHECK" "$ROOT"
  echo "$output"
  ((status == 0))
}

@test "a placeholder inside a hex ID fails, naming file and line" {
  printf '{"securityGroup": "sg-0a<account-id>3f"}\n' >"$ROOT/evidence/aws/nodeclass.json"
  run "$CHECK" "$ROOT"
  echo "$output"
  ((status != 0))
  [[ "$output" == *"evidence/aws/nodeclass.json:1"* && "$output" == *"<account-id>"* ]]
}

@test "a manifest commit that is not a full SHA fails" {
  # Short, so that only this rule trips: no placeholder for rule 1, and the matrix header is
  # changed to match for rule 3.
  printf '{"commit": "%s"}\n' "${SHA:0:12}" >"$ROOT/evidence/manifest.json"
  sed -i "s/$SHA/${SHA:0:12}/" "$ROOT/docs/coverage-matrix.md"
  run "$CHECK" "$ROOT"
  echo "$output"
  ((status != 0))
  [[ "$output" == *"evidence/manifest.json"* && "$output" == *"not a full commit SHA"* ]]
}

@test "a manifest commit that is not in the history passes, since a squash merge drops it" {
  local other
  # Full length in the fixture's object format, but no commit the fixture holds.
  other=$(printf 'f%.0s' $(seq "${#SHA}"))
  printf '{"commit": "%s"}\n' "$other" >"$ROOT/evidence/manifest.json"
  sed -i "s/$SHA/$other/" "$ROOT/docs/coverage-matrix.md"
  run "$CHECK" "$ROOT"
  echo "$output"
  ((status == 0))
}

@test "a manifest that is not valid JSON fails, naming it" {
  echo '{"commit": ' >"$ROOT/evidence/manifest.json"
  run "$CHECK" "$ROOT"
  echo "$output"
  ((status != 0))
  [[ "$output" == *"check:evidence: evidence/manifest.json"* && "$output" == *"not valid JSON"* ]]
}

@test "a matrix header without a Commit SHA fails while evidence exists" {
  sed -i '/Commit SHA:/d' "$ROOT/docs/coverage-matrix.md"
  run "$CHECK" "$ROOT"
  echo "$output"
  ((status != 0))
  [[ "$output" == *"docs/coverage-matrix.md"* && "$output" == *"no Commit SHA"* ]]
}

@test "a matrix Commit SHA that differs from the manifest's fails" {
  git -C "$ROOT" -c user.name=Test -c user.email=test@example.test commit --quiet --allow-empty --message "chore: later"
  sed -i "s/$SHA/$(git -C "$ROOT" rev-parse HEAD)/" "$ROOT/docs/coverage-matrix.md"
  run "$CHECK" "$ROOT"
  echo "$output"
  ((status != 0))
  [[ "$output" == *"docs/coverage-matrix.md"* && "$output" == *"differs"* ]]
}
