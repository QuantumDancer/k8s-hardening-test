#!/usr/bin/env bats
bats_require_minimum_version 1.5.0

SCRIPT="$BATS_TEST_DIRNAME/../scripts/confidential-value.sh"

setup() {
  main="$BATS_TEST_TMPDIR/main"
  git init --quiet "$main"
  git -C "$main" -c user.name=t -c user.email=t@example.com commit --quiet --allow-empty -m init
  git -C "$main" worktree add --quiet "$BATS_TEST_TMPDIR/linked"
  cd "$BATS_TEST_TMPDIR/linked" || exit
}

@test "prints the value of the key from the main worktree's file, run from a linked worktree" {
  printf '# a comment\n\nother=zzz\n  sandbox-account-id = fake-id-one \n' >"$main/confidential-values"
  run "$SCRIPT" sandbox-account-id
  ((status == 0))
  [[ "$output" == "fake-id-one" ]]
}

@test "fails closed, naming the key, when the file is missing" {
  run "$SCRIPT" sandbox-account-id
  ((status != 0))
  [[ "$output" == *"missing"* && "$output" == *"sandbox-account-id"* ]]
}

@test "fails closed, naming the key, when the key is absent" {
  printf 'other=zzz\n' >"$main/confidential-values"
  run "$SCRIPT" shared-services-account-id
  ((status != 0))
  [[ "$output" == *"shared-services-account-id"* && "$output" != *"zzz"* ]]
}

@test "fails closed when the key has no value, and does not fall through to a later line" {
  printf 'sandbox-account-id=\nsandbox-account-id=fake-id-one\n' >"$main/confidential-values"
  run "$SCRIPT" sandbox-account-id
  ((status != 0))
}

@test "does not match a key that only shares a prefix, or a commented-out line" {
  printf '#sandbox-account-id=fake-a\nsandbox-account-id-old=fake-b\n' >"$main/confidential-values"
  run "$SCRIPT" sandbox-account-id
  ((status != 0))
}

@test "--optional prints nothing and succeeds when the key is absent or empty" {
  printf 'other=zzz\nworkstation-ipv6-prefix=\n' >"$main/confidential-values"
  run "$SCRIPT" --optional workstation-ipv6-prefix
  ((status == 0))
  [[ -z "$output" ]]
  run "$SCRIPT" --optional absent-key
  ((status == 0))
  [[ -z "$output" ]]
}

@test "--optional still prints a value that is there, and still fails when the file is missing" {
  printf 'workstation-ipv6-prefix=fake-prefix\n' >"$main/confidential-values"
  run "$SCRIPT" --optional workstation-ipv6-prefix
  ((status == 0))
  [[ "$output" == "fake-prefix" ]]
  rm "$main/confidential-values"
  run "$SCRIPT" --optional workstation-ipv6-prefix
  ((status != 0))
}
