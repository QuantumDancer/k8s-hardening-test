#!/usr/bin/env bats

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
  printf '{"commit": "%s"}\n' "${SHA:0:12}" >"$ROOT/evidence/manifest.json"
  sed -i "s/$SHA/${SHA:0:12}/" "$ROOT/docs/coverage-matrix.md"
  run "$CHECK" "$ROOT"
  echo "$output"
  ((status != 0))
  [[ "$output" == *"evidence/manifest.json"* && "$output" == *"not a full commit SHA"* ]]
}

@test "a manifest commit that is not in the history passes, since a squash merge drops it" {
  local other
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
