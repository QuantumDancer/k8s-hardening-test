#!/usr/bin/env bats
# scripts/redact.sh, the one redaction step every evidence file passes through (ADR 0010). It is a
# filter: raw text in, the same text with each confidential value replaced by its placeholder out.
# The values file is a fixture in the test's directory, so no real value is read.

bats_require_minimum_version 1.5.0

REDACT="$BATS_TEST_DIRNAME/../scripts/redact.sh"

# Fake values. The account IDs are 12 digits, as real ones are, so that the confidentiality scan's
# generic patterns would catch them too; they are spelled in pieces so that this file passes the
# confidentiality hooks, as in confidentiality-hooks.bats.
ACCOUNT="1111""2222""3333"
MANAGEMENT_ACCOUNT="4444""5555""6666"
UNLISTED_ACCOUNT="9999""8888""7777"
IP=203.0.113.7

setup() {
  VALUES="$BATS_TEST_TMPDIR/confidential-values"
  cat >"$VALUES" <<VALUES
# a comment
sandbox-account-id=$ACCOUNT
management-account-id=$MANAGEMENT_ACCOUNT
workstation-ip=$IP
sso-session=Example-SSO
sandbox-account-name=example-sandbox
VALUES
}

@test "a canned output with an account ID, the workstation IP and an ARN comes out with only placeholders" {
  local raw="{
  \"cluster\": {
    \"arn\": \"arn:aws:eks:eu-central-1:$ACCOUNT:cluster/k8sht\",
    \"resourcesVpcConfig\": {\"publicAccessCidrs\": [\"$IP/32\"]},
    \"accountId\": \"$ACCOUNT\",
    \"principalArn\": \"arn:aws:iam::$ACCOUNT:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_k8sht-it-security_0123abcd\",
    \"createdBy\": \"arn:aws:sts::$ACCOUNT:assumed-role/k8sht-provisioner/apply\",
    \"ssoSession\": \"example-sso\"
  }
}"
  run --separate-stderr "$REDACT" "$VALUES" <<<"$raw"
  ((status == 0))
  [[ "$output" == *'"arn:aws:eks:eu-central-1:<sandbox-account-id>:cluster/k8sht"'* ]]
  [[ "$output" == *'"<workstation-ip>/32"'* ]]
  [[ "$output" == *'"accountId": "<sandbox-account-id>"'* ]]
  [[ "$output" == *'"arn:aws:iam::<sandbox-account-id>:role/aws-reserved/'* ]]
  # Matched ignoring case, as the confidentiality hooks match.
  [[ "$output" == *'"ssoSession": "<sso-session>"'* ]]
  [[ "$output" != *"$ACCOUNT"* && "$output" != *"$IP"* && "$output" != *[Ee]xample-[Ss][Ss][Oo]* ]]
}

# Identity Center names each permission set's role `AWSReservedSSO_<permission set>_<suffix>`, the
# suffix 16 hex digits unique to the instance. The permission set name is the repo's own and stays.
@test "an SSO role keeps its permission set name and loses its suffix" {
  local raw="{\"principalArn\": \"arn:aws:iam::$ACCOUNT:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_k8sht-storefront-lead_76425a07ab12cd34\",
 \"username\": \"arn:aws:sts::$ACCOUNT:assumed-role/AWSReservedSSO_k8sht_platform-engineer_0f1e2d3c4b5a6978/{{SessionName}}\"}"
  run --separate-stderr "$REDACT" "$VALUES" <<<"$raw"
  ((status == 0))
  [[ "$output" == *'/AWSReservedSSO_k8sht-storefront-lead_<sso-role-suffix>"'* ]]
  [[ "$output" == *'/AWSReservedSSO_k8sht_platform-engineer_<sso-role-suffix>/{{SessionName}}"'* ]]
  [[ "$output" != *76425a07ab12cd34* && "$output" != *0f1e2d3c4b5a6978* ]]
}

@test "the redacted output passes the confidentiality scan the pre-commit hook runs" {
  local raw="{\"arn\": \"arn:aws:eks:eu-central-1:$ACCOUNT:cluster/k8sht\", \"cidr\": \"$IP/32\"}"
  "$REDACT" "$VALUES" <<<"$raw" >"$BATS_TEST_TMPDIR/redacted"
  "$BATS_TEST_DIRNAME/../scripts/confidentiality-scan.sh" "$VALUES" redacted <"$BATS_TEST_TMPDIR/redacted"
}

@test "text without confidential values passes through unchanged" {
  local raw='{"policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy", "version": "1.37"}'
  run --separate-stderr "$REDACT" "$VALUES" <<<"$raw"
  ((status == 0))
  [[ "$output" == "$raw" ]]
}

@test "an account ID the values file does not list is replaced in an ARN and next to \"account\"" {
  local raw="{\"arn\": \"arn:aws:ecr:eu-central-1:$UNLISTED_ACCOUNT:repository/x\", \"AccountId\": \"$UNLISTED_ACCOUNT\"}"
  run --separate-stderr "$REDACT" "$VALUES" <<<"$raw"
  ((status == 0))
  [[ "$output" == '{"arn": "arn:aws:ecr:eu-central-1:<account-id>:repository/x", "AccountId": "<account-id>"}' ]]
}

# A commit SHA or a resource ID is hex, so a run of 12 digits inside one is not an account ID.
# Redacting it corrupted evidence/manifest.json's `commit` and a security group ID (seen on 2026-12-06).
@test "a 12-digit run inside a hex or alphanumeric string is not an account ID" {
  local raw="{\"commit\": \"ab${UNLISTED_ACCOUNT}cd01\", \"sg\": \"sg-${UNLISTED_ACCOUNT}abcde\", \"eni\": \"eni-0${UNLISTED_ACCOUNT}\"}"
  run --separate-stderr "$REDACT" "$VALUES" <<<"$raw"
  ((status == 0))
  [[ "$output" == "$raw" ]]
}

# `kubectl auth whoami` on EKS prints the session's temporary access key ID (ASIA...) and the
# role's unique ID (AROA...) as extra attributes (seen live on 2026-12-12, #107). Neither is a
# listed value nor a 12-digit number, so the steps above alone left both in the pasted output.
@test "a temporary access key ID and a role unique ID are replaced by placeholders" {
  # Spelled in pieces, as the account IDs are, so that the secret scan does not take them for keys.
  local key="ASIA""ABCDEFGHIJKLMNOP" role_id="AROA""ABCDEFGHIJKLMNOPQ"
  local raw="accessKeyId  $key
principalId   $role_id:test-user"
  run --separate-stderr "$REDACT" "$VALUES" <<<"$raw"
  ((status == 0))
  [[ "$output" == *"accessKeyId  <access-key-id>"* ]]
  [[ "$output" == *"principalId   <role-unique-id>:test-user"* ]]
  [[ "$output" != *"$key"* && "$output" != *"$role_id"* ]]
}

@test "a name that merely contains ASIA or AROA is left alone" {
  local raw='{"name": "ASIAN-markets", "other": "xAROA''ABCDEFGHIJKLMNOPQ"}'
  run --separate-stderr "$REDACT" "$VALUES" <<<"$raw"
  ((status == 0))
  [[ "$output" == "$raw" ]]
}

@test "a value that contains another value is replaced whole" {
  # The account ID is a substring of a longer listed value: the longer one must win.
  printf 'sandbox-account-id=%s\nsso-profile=k8sht-%s-admin\n' "$ACCOUNT" "$ACCOUNT" >"$VALUES"
  run --separate-stderr "$REDACT" "$VALUES" <<<"profile k8sht-$ACCOUNT-admin"
  ((status == 0))
  [[ "$output" == 'profile <sso-profile>' ]]
}

@test "a value with regular expression characters is matched literally" {
  # The dots of an IP must not match any character.
  run --separate-stderr "$REDACT" "$VALUES" <<<"cidr 203x0x113x7/32, ip $IP"
  ((status == 0))
  [[ "$output" == 'cidr 203x0x113x7/32, ip <workstation-ip>' ]]
}

@test "fails closed, printing nothing, when the values file is missing or has an empty value" {
  run --separate-stderr "$REDACT" "$BATS_TEST_TMPDIR/absent" <<<"arn:aws:eks:eu-central-1:$ACCOUNT:cluster/k8sht"
  ((status != 0))
  [[ -z "$output" ]]
  printf 'sandbox-account-id=%s\nworkstation-ip=\n' "$ACCOUNT" >"$VALUES"
  run --separate-stderr "$REDACT" "$VALUES" <<<"arn:aws:eks:eu-central-1:$ACCOUNT:cluster/k8sht"
  ((status != 0))
  [[ -z "$output" ]]
}
