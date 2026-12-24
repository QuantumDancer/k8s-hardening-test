#!/usr/bin/env bats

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
  [[ "$output" == *'"ssoSession": "<sso-session>"'* ]]
  [[ "$output" != *"$ACCOUNT"* && "$output" != *"$IP"* && "$output" != *[Ee]xample-[Ss][Ss][Oo]* ]]
}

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

@test "a 12-digit run inside a hex or alphanumeric string is not an account ID" {
  local raw="{\"commit\": \"ab${UNLISTED_ACCOUNT}cd01\", \"sg\": \"sg-${UNLISTED_ACCOUNT}abcde\", \"eni\": \"eni-0${UNLISTED_ACCOUNT}\"}"
  run --separate-stderr "$REDACT" "$VALUES" <<<"$raw"
  ((status == 0))
  [[ "$output" == "$raw" ]]
}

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

@test "an instance profile unique ID is replaced by a placeholder" {
  local profile_id="AIPA""ABCDEFGHIJKLMNOPQ"
  run --separate-stderr "$REDACT" "$VALUES" <<<"{\"Id\": \"$profile_id\"}"
  ((status == 0))
  [[ "$output" == '{"Id": "<instance-profile-unique-id>"}' ]]
}

@test "an EC2 client token is replaced by a placeholder" {
  run --separate-stderr "$REDACT" "$VALUES" <<<'{"ClientToken": "fleet-example-0", "State": "active"}'
  ((status == 0))
  [[ "$output" == '{"ClientToken": "<client-token>", "State": "active"}' ]]
}

@test "a name that merely contains ASIA or AROA is left alone" {
  local raw='{"name": "ASIAN-markets", "other": "xAROA''ABCDEFGHIJKLMNOPQ"}'
  run --separate-stderr "$REDACT" "$VALUES" <<<"$raw"
  ((status == 0))
  [[ "$output" == "$raw" ]]
}

@test "a value that contains another value is replaced whole" {
  printf 'sandbox-account-id=%s\nsso-profile=k8sht-%s-admin\n' "$ACCOUNT" "$ACCOUNT" >"$VALUES"
  run --separate-stderr "$REDACT" "$VALUES" <<<"profile k8sht-$ACCOUNT-admin"
  ((status == 0))
  [[ "$output" == 'profile <sso-profile>' ]]
}

@test "a value with regular expression characters is matched literally" {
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

@test "each of the six group IDs comes out as the placeholder of its example key" {
  local example="$BATS_TEST_DIRNAME/../confidential-values.example" key id n=0 raw="" want=""
  for key in platform-engineer-group-id it-security-group-id storefront-lead-group-id \
    storefront-developer-group-id payments-lead-group-id payments-developer-group-id; do
    grep -q "^$key=\$" "$example"
    n=$((n + 1))
    id="90670b4d3c-1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c$(printf '%02d' "$n")"
    printf '%s=%s\n' "$key" "$id" >>"$VALUES"
    raw+="\"id\": \"$id\", "
    want+="\"id\": \"<$key>\", "
  done

  run "$REDACT" "$VALUES" <<<"$raw"

  echo "$output"
  ((status == 0))
  [[ "$output" == "$want" ]]
}
