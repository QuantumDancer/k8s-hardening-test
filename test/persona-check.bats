#!/usr/bin/env bats
# scripts/persona-check.sh, the body of `mise run persona-check <persona>` (issue #79), run as the
# owner runs it from the repo root, with its prompts answered by Enter. `aws` and `kubectl` are
# stubs on PATH, so nothing signs in or reaches a cluster. Each test builds a throwaway repo with a
# fake confidential-values file, as evidence.bats does, because the wizard redacts through the file
# the Git hooks read.
#
# Stub, not recorded: the `aws` and `kubectl` answers are hand-written in the shapes of the AWS CLI
# command reference (sts get-caller-identity, eks list-clusters, eks update-kubeconfig) and of
# kubectl's `config view` JSON, `auth whoami` table and `Forbidden` error. No live run of this
# wizard has happened yet, so nothing exists to replay. Capture at the next cluster session, into
# test/fixtures/ (test/fixtures/README.md): each of those calls, and the `AccessDenied` of
# `aws s3 ls`.
#
# The kubeconfig is a JSON file the stubs share (`$KUBECONFIG_JSON`): `kubectl config view --raw -o
# json` prints it, and `aws eks update-kubeconfig` edits it the way the real CLI does, so a test can
# see whether the provisioner's `k8sht` context and user survived.

bats_require_minimum_version 1.5.0

CHECK="$BATS_TEST_DIRNAME/../scripts/persona-check.sh"
SCAN="$BATS_TEST_DIRNAME/../scripts/confidentiality-scan.sh"
# Spelled in pieces so that this file passes the confidentiality hooks (confidentiality-hooks.bats).
ACCOUNT="1111""2222""3333"
PERSONA=k8sht-storefront-lead
# Enough Enter presses for every pause; EOF would do as well.
ENTERS=$'\n\n\n\n\n\n\n\n\n\n'

setup() {
  REPO="$BATS_TEST_TMPDIR/repo"
  mkdir -p "$REPO"
  printf 'sandbox-account-id=%s\nsso-session=Example-SSO\n' "$ACCOUNT" >"$REPO/confidential-values"
  git init --quiet "$REPO"
  cd "$REPO" || exit

  # The provisioner's context and user, as start.sh writes them.
  export KUBECONFIG_JSON="$BATS_TEST_TMPDIR/kubeconfig.json"
  cat >"$KUBECONFIG_JSON" <<JSON
{"contexts": [{"name": "k8sht", "context": {"cluster": "arn:aws:eks:eu-central-1:$ACCOUNT:cluster/k8sht", "user": "k8sht"}}],
 "users": [{"name": "k8sht", "user": {"exec": {"command": "aws", "env": [{"name": "AWS_PROFILE", "value": "k8sht-provisioner"}]}}}]}
JSON
  cp "$KUBECONFIG_JSON" "$BATS_TEST_TMPDIR/kubeconfig.before.json"

  export CALLS="$BATS_TEST_TMPDIR/calls"
  : >"$CALLS"
  mkdir -p "$BATS_TEST_TMPDIR/bin"
  PATH="$BATS_TEST_TMPDIR/bin:$PATH"
  unset K8SHT_PERSONA_PROFILE STUB_NO_PROFILE STUB_ROLE STUB_CLOBBER STUB_S3_OK STUB_PODS_OK

  cat >"$BATS_TEST_TMPDIR/bin/aws" <<'STUB'
#!/usr/bin/env bash
echo "aws $*" >>"$CALLS"
profile= alias= user_alias=
args=("$@")
for i in "${!args[@]}"; do
  case "${args[$i]}" in
    --profile) profile=${args[$((i + 1))]} ;;
    --alias) alias=${args[$((i + 1))]} ;;
    --user-alias) user_alias=${args[$((i + 1))]} ;;
  esac
done
case "$1 $2" in
  "configure get")
    [[ -z "$STUB_NO_PROFILE" ]] || exit 255
    echo example-sso ;;
  "sso login") echo "Browser will not be automatically opened. Open https://device.example.invalid/ and enter ABCD-EFGH." ;;
  "sts get-caller-identity")
    echo "arn:aws:sts::$ACCOUNT:assumed-role/AWSReservedSSO_${STUB_ROLE:-k8sht-storefront-lead}_0123456789abcdef/test-user" ;;
  "eks update-kubeconfig")
    # The real CLI names the user after the cluster ARN without --user-alias, which the provisioner's
    # context shares, so the persona's entry replaces the provisioner's.
    if [[ -n "$STUB_CLOBBER" || -z "$user_alias" ]]; then
      jq --arg p "$profile" '(.users[] | select(.name == "k8sht") | .user.exec.env[0].value) = $p' \
        "$KUBECONFIG_JSON" >"$KUBECONFIG_JSON.new" && mv "$KUBECONFIG_JSON.new" "$KUBECONFIG_JSON"
    fi
    if [[ -n "$alias" ]]; then
      jq --arg a "$alias" --arg u "${user_alias:-$alias}" --arg p "$profile" \
        '.contexts += [{name: $a, context: {cluster: "c", user: $u}}]
         | .users += [{name: $u, user: {exec: {command: "aws", env: [{name: "AWS_PROFILE", value: $p}]}}}]' \
        "$KUBECONFIG_JSON" >"$KUBECONFIG_JSON.new" && mv "$KUBECONFIG_JSON.new" "$KUBECONFIG_JSON"
    fi
    echo "Added new context $alias" ;;
  "eks list-clusters") echo '{"clusters": ["k8sht"]}' ;;
  "s3 ls")
    [[ -n "$STUB_S3_OK" ]] && exit 0
    echo "An error occurred (AccessDenied) when calling the ListBuckets operation: User: arn:aws:sts::$ACCOUNT:assumed-role/x/test-user is not authorized to perform: s3:ListAllMyBuckets" >&2
    exit 254 ;;
  *) echo "aws stub: unexpected call: $*" >&2; exit 99 ;;
esac
STUB
  cat >"$BATS_TEST_TMPDIR/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
echo "kubectl $*" >>"$CALLS"
case "$*" in
  "config view --raw -o json") cat "$KUBECONFIG_JSON" ;;
  "config delete-context "*)
    # A copy of what the persona's checks saw, for the test that the entries were its own.
    cp "$KUBECONFIG_JSON" "$KUBECONFIG_JSON.before-removal"
    jq --arg n "${3}" '.contexts |= map(select(.name != $n))' "$KUBECONFIG_JSON" >"$KUBECONFIG_JSON.new" \
      && mv "$KUBECONFIG_JSON.new" "$KUBECONFIG_JSON"
    echo "deleted context $3 from /home/test/.kube/config" ;;
  "config delete-user "*)
    jq --arg n "${3}" '.users |= map(select(.name != $n))' "$KUBECONFIG_JSON" >"$KUBECONFIG_JSON.new" \
      && mv "$KUBECONFIG_JSON.new" "$KUBECONFIG_JSON"
    echo "deleted user $3 from /home/test/.kube/config" ;;
  *"auth whoami")
    printf 'ATTRIBUTE   VALUE\nUsername    arn:aws:sts::%s:assumed-role/AWSReservedSSO_k8sht-storefront-lead_0123456789abcdef/test-user\nGroups      [k8sht:storefront:lead system:authenticated]\n' "$ACCOUNT" ;;
  *"get pods"*)
    [[ -n "$STUB_PODS_OK" ]] && { echo "No resources found"; exit 0; }
    echo 'Error from server (Forbidden): pods is forbidden: User "test-user" cannot list resource "pods" in API group "" at the cluster scope' >&2
    exit 1 ;;
  *) echo "kubectl stub: unexpected call: $*" >&2; exit 99 ;;
esac
STUB
  chmod +x "$BATS_TEST_TMPDIR"/bin/*
  export ACCOUNT
}

# ── Arguments ────────────────────────────────────────────────────────────────────────────────

@test "an unknown persona is refused with the valid names, before any call" {
  run "$CHECK" k8sht-nobody <<<"$ENTERS"
  [ "$status" -eq 2 ]
  [[ "$output" == *"k8sht-nobody"* ]]
  [[ "$output" == *"k8sht-storefront-lead"* ]]
  [ ! -s "$CALLS" ]
}

@test "no persona is refused" {
  run "$CHECK" <<<"$ENTERS"
  [ "$status" -eq 2 ]
  [ ! -s "$CALLS" ]
}

# ── Stages ───────────────────────────────────────────────────────────────────────────────────

@test "signs in with --no-browser as the persona's own profile and says to use a private window" {
  run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -eq 0 ]
  grep -qxF "aws sso login --profile $PERSONA --no-browser" "$CALLS"
  [[ "$output" == *"private"* ]]
}

@test "K8SHT_PERSONA_PROFILE names another profile for the sign-in" {
  K8SHT_PERSONA_PROFILE=other-profile run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -eq 0 ]
  grep -qxF "aws sso login --profile other-profile --no-browser" "$CALLS"
  grep -qF -- "--alias $PERSONA --user-alias $PERSONA --profile other-profile" "$CALLS"
}

@test "a missing profile stops before the sign-in and points at the bootstrap step" {
  STUB_NO_PROFILE=1 run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -ne 0 ]
  [[ "$output" == *"docs/account-bootstrap.md"* ]]
  run ! grep -q "sso login" "$CALLS"
}

@test "a sign-in that reached another role stops before the kubeconfig is written" {
  STUB_ROLE=AdministratorAccess run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -ne 0 ]
  [[ "$output" == *"private window"* ]]
  run ! grep -q "update-kubeconfig" "$CALLS"
}

@test "writes the persona's own context and user, named by the persona" {
  run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -eq 0 ]
  grep -qxF "aws eks update-kubeconfig --name k8sht --alias $PERSONA --user-alias $PERSONA --profile $PERSONA --region eu-central-1" "$CALLS"
  jq -e --arg p "$PERSONA" '(.contexts[] | select(.name == $p) | .context.user) == $p' "$KUBECONFIG_JSON.before-removal"
}

@test "leaves the k8sht context and user untouched, and every kubectl call uses the persona's context" {
  run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -eq 0 ]
  diff <(jq -S '.contexts[] | select(.name == "k8sht")' "$BATS_TEST_TMPDIR/kubeconfig.before.json") \
    <(jq -S '.contexts[] | select(.name == "k8sht")' "$KUBECONFIG_JSON")
  diff <(jq -S '.users[] | select(.name == "k8sht")' "$BATS_TEST_TMPDIR/kubeconfig.before.json") \
    <(jq -S '.users[] | select(.name == "k8sht")' "$KUBECONFIG_JSON")
  # `config view` and the removal at the end take no --context: they work on the file or by name.
  grep -E "^kubectl" "$CALLS" | grep -vE "config (view|delete-)" >"$BATS_TEST_TMPDIR/kubectl-calls"
  run ! grep -qv -- "--context $PERSONA " "$BATS_TEST_TMPDIR/kubectl-calls"
}

@test "removes the persona's own context and user once the checks finish, and only those" {
  run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -eq 0 ]
  grep -qxF "kubectl config delete-context $PERSONA" "$CALLS"
  grep -qxF "kubectl config delete-user $PERSONA" "$CALLS"
  run ! grep -E "^kubectl config delete-(context|user) k8sht$" "$CALLS"
  # shellcheck disable=SC2016
  run ! jq -e --arg p "$PERSONA" '(.contexts[], .users[]) | select(.name == $p)' "$KUBECONFIG_JSON"
  diff <(jq -S '.contexts[] | select(.name == "k8sht")' "$BATS_TEST_TMPDIR/kubeconfig.before.json") \
    <(jq -S '.contexts[] | select(.name == "k8sht")' "$KUBECONFIG_JSON")
}

@test "removes the persona's context and user even when a check did not match" {
  STUB_PODS_OK=1 run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -eq 1 ]
  grep -qxF "kubectl config delete-context $PERSONA" "$CALLS"
}

@test "fails and names k8sht when the persona's kubeconfig write changed the provisioner's user" {
  STUB_CLOBBER=1 run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -ne 0 ]
  [[ "$output" == *"k8sht"* ]]
  run ! grep -q "auth whoami" "$CALLS"
}

@test "runs whoami and the persona's checks: Forbidden in the cluster, AccessDenied in AWS" {
  run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -eq 0 ]
  grep -qxF "kubectl --context $PERSONA auth whoami" "$CALLS"
  grep -qxF "kubectl --context $PERSONA get pods --all-namespaces" "$CALLS"
  grep -qxF "aws eks list-clusters --profile $PERSONA" "$CALLS"
  grep -qxF "aws s3 ls --profile $PERSONA" "$CALLS"
  [[ "$output" == *"Forbidden"* ]]
  [[ "$output" == *"AccessDenied"* ]]
}

@test "fails when the persona can list pods, which RBAC does not yet allow" {
  STUB_PODS_OK=1 run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -eq 1 ]
  [[ "$output" == *"MISMATCH"* ]]
}

@test "fails when the persona can list buckets, which its permission set does not grant" {
  STUB_S3_OK=1 run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -eq 1 ]
  [[ "$output" == *"MISMATCH"* ]]
}

# ── Output ───────────────────────────────────────────────────────────────────────────────────

@test "prints the transcript redacted, and it passes the confidentiality scan" {
  run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -eq 0 ]
  [[ "$output" == *"<sandbox-account-id>"* ]]
  [[ "$output" == *"AWSReservedSSO_k8sht-storefront-lead_<sso-role-suffix>"* ]]
  [[ "$output" != *"$ACCOUNT"* ]]
  "$SCAN" confidential-values "persona-check output" <<<"$output"
}

@test "prints no transcript when redaction fails" {
  rm confidential-values
  run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -ne 0 ]
  [[ "$output" != *"Username"* ]]
}
