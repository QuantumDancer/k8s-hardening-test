#!/usr/bin/env bats
# The confidentiality hooks in .githooks/, driven exactly as Git drives them: each test makes a
# throwaway repository whose hooks path points at this checkout's hooks, writes a fixture values
# file, and runs a real `git commit`. Tests assert only the commit's outcome and the message that
# names the problem, never how the scanner found it.

# Fixture values. They are fake, and the account IDs and start URLs are spelled in pieces so that
# this file passes its own hooks: the generic patterns would otherwise block committing it.
FAKE_ACCOUNT_ID="1111""2222""3333"
FAKE_DOMAIN="example.test"
FAKE_IP="192.0.2.10"
# Values not in the values file, which only the generic patterns can catch.
UNLISTED_ACCOUNT_ID="5555""6666""7777"
START_URL="https://d-0000000000.awsapps"".com/start"
DUAL_STACK_START_URL="https://ssoins-0000000000000000.portal.eu-central-1.app"".aws"

setup() {
  local hooks_dir
  hooks_dir="$(cd "$BATS_TEST_DIRNAME/../.githooks" && pwd)"

  # Shield the throwaway repository from the developer's own Git configuration (signing, global
  # hooks, templates), so a test sees only the hooks under test.
  export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1

  git init --quiet --initial-branch=main "$BATS_TEST_TMPDIR/repo"
  cd "$BATS_TEST_TMPDIR/repo" || return
  git config user.name "Test Author"
  git config user.email "author@example.test"
  git config core.hooksPath "$hooks_dir"

  cat >confidential-values <<EOF
sandbox-account-id=$FAKE_ACCOUNT_ID
test-domain=$FAKE_DOMAIN
workstation-ip=$FAKE_IP
EOF
}

# Writes $2 to the file $1 and stages it.
stage() {
  printf '%s\n' "$2" >"$1"
  git add "$1"
}

# Asserts that the last `run git commit` was blocked, that its message contains each argument, and
# that it repeats none of the fixture values, so the terminal does not repeat the leak.
assert_blocked_naming() {
  echo "$output"
  ((status != 0))
  local expected
  for expected in "$@"; do
    [[ "$output" == *"$expected"* ]]
  done
  local value
  for value in "$FAKE_ACCOUNT_ID" "$FAKE_DOMAIN" "$FAKE_IP" \
    "$UNLISTED_ACCOUNT_ID" "$START_URL" "$DUAL_STACK_START_URL"; do
    [[ "$output" != *"$value"* ]]
  done
}

@test "a staged literal value blocks the commit" {
  stage notes.md "Grafana answers on grafana.$FAKE_DOMAIN."

  run git commit --quiet --message "docs: add notes"

  assert_blocked_naming "notes.md" "<test-domain>"
}

@test "a literal value in a staged file's path blocks, and the path is not printed" {
  stage "grafana.$FAKE_DOMAIN.md" "Nothing confidential here."

  run git commit --quiet --message "docs: add notes"

  assert_blocked_naming "path of a staged file" "<test-domain>"
}

@test "a literal value in the commit message blocks the commit" {
  stage notes.md "Grafana answers on grafana.<test-domain>."

  run git commit --quiet --message "docs: note the allowed CIDR $FAKE_IP/32"

  assert_blocked_naming "commit message" "<workstation-ip>"
}

@test "placeholders pass, in the staged content and in the message" {
  stage notes.md "Admin role: arn:aws:iam::<sandbox-account-id>:role/admin in account <sandbox-account-id>.
Sign in at https://<identity-center-id>.awsapps.com/start, then open grafana.<test-domain>."

  run git commit --quiet --message "docs: allow <workstation-ip>/32 on the API endpoint"

  echo "$output"
  ((status == 0))
}

@test "a placeholder passes even when a short value occurs inside it" {
  # A value as short as a word of a placeholder's key, such as an account named after its role.
  echo "account-name=sandbox" >>confidential-values
  stage notes.md "Admin role: arn:aws:iam::<sandbox-account-id>:role/admin."

  run git commit --quiet --message "docs: name the role in <sandbox-account-id>"

  echo "$output"
  ((status == 0))
}

@test "a short value next to a placeholder still blocks" {
  echo "account-name=sandbox" >>confidential-values
  stage notes.md "The account <sandbox-account-id> is named sandbox."

  run git commit --quiet --message "docs: add notes"

  assert_blocked_naming "notes.md" "<account-name>"
}

# The generic patterns catch values the owner never listed, such as the management account's ID.

@test "an ARN carrying an account ID blocks, though the values file lacks it" {
  stage policy.json "{\"Principal\": \"arn:aws:iam::$UNLISTED_ACCOUNT_ID:role/OrganizationAccountAccessRole\"}"

  run git commit --quiet --message "feat: add trust policy"

  assert_blocked_naming "policy.json" "ARN with a 12-digit account ID"
}

@test "an Identity Center start URL blocks, in either of its two forms" {
  stage classic.md "Sign in at $START_URL."
  stage dual-stack.md "Sign in at $DUAL_STACK_START_URL."

  run git commit --quiet --message "docs: add sign-in notes"

  assert_blocked_naming "classic.md" "dual-stack.md" "Identity Center start URL"
}

@test "a 12-digit number next to \"account\" blocks, on either side of the word" {
  stage before.json "{\"Account\": \"$UNLISTED_ACCOUNT_ID\"}"
  stage after.md "Billing goes to $UNLISTED_ACCOUNT_ID, the management account."

  run git commit --quiet --message "docs: add account notes"

  assert_blocked_naming "before.json" "after.md" "12-digit number next to \"account\""
}

# A test needs fake account IDs, and a fake one written whole trips the generic patterns like a
# real one. Three implementers in increment 2 each found the repo's way around that only after
# being blocked, so the block names it, where a test fixture is the likely cause.

@test "a pattern block in a test file names the spelled-in-pieces fixture form" {
  mkdir test
  stage test/stub.bats "ROLE=arn:aws:iam::$UNLISTED_ACCOUNT_ID:role/k8sht-provisioner"

  run git commit --quiet --message "test: add stub"

  assert_blocked_naming "test/stub.bats" "ARN with a 12-digit account ID" "spell a fake ID in pieces"
}

@test "a pattern block outside test/ does not suggest a fixture form" {
  stage policy.json "{\"Principal\": \"arn:aws:iam::$UNLISTED_ACCOUNT_ID:role/k8sht-provisioner\"}"

  run git commit --quiet --message "feat: add trust policy"

  assert_blocked_naming "policy.json"
  [[ "$output" != *"in pieces"* ]]
}

@test "a literal value in a test file does not suggest a fixture form" {
  mkdir test
  stage test/stub.bats "DOMAIN=grafana.$FAKE_DOMAIN"

  run git commit --quiet --message "test: add stub"

  assert_blocked_naming "test/stub.bats" "<test-domain>"
  [[ "$output" != *"in pieces"* ]]
}

# A fresh clone has no values file. The hooks then fail closed rather than pass unchecked.

@test "a missing values file blocks every commit" {
  rm confidential-values
  stage notes.md "Nothing confidential here."

  run git commit --quiet --message "docs: add notes"

  assert_blocked_naming "confidential-values is missing"
}

@test "an empty values file blocks every commit" {
  : >confidential-values
  stage notes.md "Nothing confidential here."

  run git commit --quiet --message "docs: add notes"

  assert_blocked_naming "confidential-values is empty"
}

@test "a values file copied from the example but not filled in blocks every commit" {
  cp "$BATS_TEST_DIRNAME/../confidential-values.example" confidential-values
  stage notes.md "Nothing confidential here."

  run git commit --quiet --message "docs: add notes"

  assert_blocked_naming "confidential-values has no value for <sandbox-account-id>"
}

@test "a missing values file blocks even a commit with nothing staged" {
  rm confidential-values

  run git commit --quiet --allow-empty --message "chore: trigger CI"

  assert_blocked_naming "confidential-values is missing"
}

@test "removing a value passes, so a leak can be cleaned up" {
  stage notes.md "Grafana answers on grafana.$FAKE_DOMAIN."
  git commit --quiet --no-verify --message "docs: add notes"
  stage notes.md "Grafana answers on grafana.<test-domain>."

  run git commit --quiet --message "docs: redact the test domain"

  echo "$output"
  ((status == 0))
}

@test "removing a value passes with --verbose, whose diff the message file carries" {
  stage notes.md "Grafana answers on grafana.$FAKE_DOMAIN."
  git commit --quiet --no-verify --message "docs: add notes"
  stage notes.md "Grafana answers on grafana.<test-domain>."

  # The editor writes the subject above the template, as a person would.
  GIT_EDITOR="sed -i '1i docs: redact the test domain'" run git commit --quiet --verbose

  echo "$output"
  ((status == 0))
}

# Agent worktrees are linked worktrees of the owner's clone. The untracked values file exists only
# in the main worktree, and the hooks there must still find it.

# Moves into a linked worktree of the test repository, which has no values file of its own.
enter_linked_worktree() {
  git commit --quiet --allow-empty --message "chore: start the history"
  git worktree add --quiet "$BATS_TEST_TMPDIR/linked"
  cd "$BATS_TEST_TMPDIR/linked" || return
  [[ ! -e confidential-values ]]
}

@test "a clean commit in a linked worktree passes, using the main worktree's values file" {
  enter_linked_worktree
  stage notes.md "Grafana answers on grafana.<test-domain>."

  run git commit --quiet --message "docs: add notes"

  echo "$output"
  ((status == 0))
}

@test "a literal value blocks in a linked worktree too" {
  enter_linked_worktree
  stage notes.md "Grafana answers on grafana.$FAKE_DOMAIN."

  run git commit --quiet --message "docs: add notes"

  assert_blocked_naming "notes.md" "<test-domain>"
}
