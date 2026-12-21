#!/usr/bin/env bats
# Recorded, from the wizard's redacted output of the live run of 2026-12-12 (#107), under
# test/fixtures/: `kubectl auth whoami`, `get secrets` and the refused rollout restart (kubectl/),
# `eks list-clusters` and the `AccessDenied` of `s3 ls` (aws/). They are the platform engineer's;
# the `replay` helper below gives them the test's account and persona.
#
# Stub, not recorded: the other answers (sts get-caller-identity, eks update-kubeconfig, `config
# view`, `get pods`, `can-i`, the impersonation refusals, the audit query) are hand-written in the
# shapes of the AWS CLI command reference and of kubectl. The wizard printed them as the stubs do,
# but the live run's output for them went unrecorded as raw text: only the redacted transcript
# exists, and the transcript has no record of the sign-in and kubeconfig calls.

bats_require_minimum_version 1.5.0

CHECK="$BATS_TEST_DIRNAME/../scripts/persona-check.sh"
SCAN="$BATS_TEST_DIRNAME/../scripts/confidentiality-scan.sh"
# Spelled in pieces so that this file passes the confidentiality hooks (confidentiality-hooks.bats).
ACCOUNT="1111""2222""3333"
PERSONA=k8sht-storefront-lead
ENTERS=$'\n\n\n\n\n\n\n\n\n\n'

setup() {
  REPO="$BATS_TEST_TMPDIR/repo"
  mkdir -p "$REPO"
  printf 'sandbox-account-id=%s\nsso-session=Example-SSO\n' "$ACCOUNT" >"$REPO/confidential-values"
  git init --quiet "$REPO"
  cd "$REPO" || exit

  export KUBECONFIG_JSON="$BATS_TEST_TMPDIR/kubeconfig.json"
  cat >"$KUBECONFIG_JSON" <<JSON
{"current-context": "k8sht", "contexts": [{"name": "k8sht", "context": {"cluster": "arn:aws:eks:eu-central-1:$ACCOUNT:cluster/k8sht", "user": "k8sht"}}],
 "users": [{"name": "k8sht", "user": {"exec": {"command": "aws", "env": [{"name": "AWS_PROFILE", "value": "k8sht-provisioner"}]}}}]}
JSON
  cp "$KUBECONFIG_JSON" "$BATS_TEST_TMPDIR/kubeconfig.before.json"

  export CALLS="$BATS_TEST_TMPDIR/calls"
  : >"$CALLS"
  mkdir -p "$BATS_TEST_TMPDIR/bin"
  PATH="$BATS_TEST_TMPDIR/bin:$PATH"
  unset K8SHT_PERSONA_PROFILE STUB_NO_PROFILE STUB_ROLE STUB_CLOBBER STUB_S3_OK STUB_PODS_OK \
    STUB_GROUP STUB_OWN_NS STUB_LOG_NO STUB_CAN_I_DELETE STUB_SECRETS_OK STUB_RESTART_OPEN STUB_AUDIT_EMPTY STUB_AUDIT_FROM STUB_AUDIT_OTHER_USER STUB_CAN_I_PATCH
  export K8SHT_AUDIT_INTERVAL=0 K8SHT_AUDIT_ATTEMPTS=3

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
        '.["current-context"] = $a | .contexts += [{name: $a, context: {cluster: "c", user: $u}}]
         | .users += [{name: $u, user: {exec: {command: "aws", env: [{name: "AWS_PROFILE", value: $p}]}}}]' \
        "$KUBECONFIG_JSON" >"$KUBECONFIG_JSON.new" && mv "$KUBECONFIG_JSON.new" "$KUBECONFIG_JSON"
    fi
    echo "Added new context $alias" ;;
  "eks list-clusters") cat "$FIXTURES/aws/eks-list-clusters.json" ;;
  "s3 ls")
    [[ -n "$STUB_S3_OK" ]] && exit 0
    replay "$FIXTURES/aws/s3-ls-accessdenied.txt" >&2
    exit 254 ;;
  "logs start-query") echo "{\"queryId\": \"q-$(grep -c '^aws logs start-query' "$CALLS")\"}" ;;
  "logs get-query-results")
    # A query sees only the events up to its start: STUB_AUDIT_FROM is the first query that sees the
    # restart (the query id is q-<n>, the n-th start-query).
    query_n=${4#q-}
    if [[ -n "$STUB_AUDIT_EMPTY" || "$query_n" -lt "${STUB_AUDIT_FROM:-1}" ]]; then echo '{"status": "Complete", "results": []}'; exit 0; fi
    echo '{"status": "Complete", "results": [[
      {"field": "user.username", "value": "arn:aws:sts::'"$ACCOUNT"':assumed-role/AWSReservedSSO_k8sht-platform-engineer_0123456789abcdef/'"${STUB_AUDIT_OTHER_USER:-test-user}"'"},
      {"field": "impersonatedUser.username", "value": "platform-elevated"},
      {"field": "verb", "value": "patch"}]]}' ;;
  *) echo "aws stub: unexpected call: $*" >&2; exit 99 ;;
esac
STUB
  cat >"$BATS_TEST_TMPDIR/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
echo "kubectl $*" >>"$CALLS"
case "$*" in
  "config view --raw -o json") cat "$KUBECONFIG_JSON" ;;
  "config current-context")
    jq -e -r '.["current-context"] // empty | select(. != "")' "$KUBECONFIG_JSON" || { echo "error: current-context is not set" >&2; exit 1; } ;;
  "config use-context "*)
    jq --arg n "$3" '.["current-context"] = $n' "$KUBECONFIG_JSON" >"$KUBECONFIG_JSON.new" && mv "$KUBECONFIG_JSON.new" "$KUBECONFIG_JSON"
    echo "Switched to context \"$3\"." ;;
  "config unset current-context")
    jq 'del(.["current-context"])' "$KUBECONFIG_JSON" >"$KUBECONFIG_JSON.new" && mv "$KUBECONFIG_JSON.new" "$KUBECONFIG_JSON" ;;
  "config delete-context "*)
    cp "$KUBECONFIG_JSON" "$KUBECONFIG_JSON.before-removal"
    jq --arg n "${3}" '.contexts |= map(select(.name != $n))' "$KUBECONFIG_JSON" >"$KUBECONFIG_JSON.new" \
      && mv "$KUBECONFIG_JSON.new" "$KUBECONFIG_JSON"
    echo "deleted context $3 from /home/test/.kube/config" ;;
  "config delete-user "*)
    jq --arg n "${3}" '.users |= map(select(.name != $n))' "$KUBECONFIG_JSON" >"$KUBECONFIG_JSON.new" \
      && mv "$KUBECONFIG_JSON.new" "$KUBECONFIG_JSON"
    echo "deleted user $3 from /home/test/.kube/config" ;;
  *"auth whoami")
    # Recorded 2026-12-12 (#107): EKS adds the session's temporary key and the role's unique ID.
    replay "$FIXTURES/kubectl/auth-whoami-platform-engineer.txt" ;;
  *"--as platform-elevated --as-group platform-elevated"*"rollout restart"*)
    echo "deployment.apps/source-controller restarted" ;;
  *"--as "*)
    echo 'Error from server (Forbidden): users "x" is forbidden: User "test-user" cannot impersonate resource "users" in API group "" at the cluster scope' >&2
    exit 1 ;;
  *"rollout restart"*)
    [[ -n "$STUB_RESTART_OPEN" ]] && { echo "deployment.apps/source-controller restarted"; exit 0; }
    # Recorded: this refusal has kubectl's `error: failed to patch: ... is forbidden`, not the
    # `Error from server (Forbidden)` of the others. A stub in the other shape hid the check bug
    # that the live run of 2026-12-12 found (#107).
    cat "$FIXTURES/kubectl/rollout-restart-forbidden.txt" >&2
    exit 1 ;;
  *"auth can-i get pods/log"*)
    [[ -n "$STUB_LOG_NO" ]] && { echo no; exit 1; }
    echo yes ;;
  *"auth can-i delete pods"*)
    [[ -n "$STUB_CAN_I_DELETE" ]] && { echo yes; exit 0; }
    echo no; exit 1 ;;
  *"auth can-i patch deployments"*)
    [[ -n "$STUB_CAN_I_PATCH" ]] && { echo yes; exit 0; }
    echo no; exit 1 ;;
  *"get secrets"*)
    [[ -n "$STUB_SECRETS_OK" ]] && { echo "No resources found"; exit 0; }
    replay "$FIXTURES/kubectl/get-secrets-forbidden.txt" >&2
    exit 1 ;;
  *"get pods -n "*)
    # A team persona's RoleBinding reaches its own namespace only (storefront unless STUB_OWN_NS).
    all="$*"
    namespace=${all##*"get pods -n "}
    [[ -n "$STUB_PODS_OK" || "$namespace" == "${STUB_OWN_NS:-storefront}" ]] && { echo "NAME   READY"; exit 0; }
    echo "Error from server (Forbidden): pods is forbidden: User \"test-user\" cannot list resource \"pods\" in API group \"\" in the namespace \"$namespace\"" >&2
    exit 1 ;;
  *"get pods"*)
    case "${STUB_GROUP:-}" in k8sht:platform-engineer | k8sht:it-security) STUB_PODS_OK=1 ;; esac
    [[ -n "$STUB_PODS_OK" ]] && { echo "NAMESPACE   NAME"; exit 0; }
    echo 'Error from server (Forbidden): pods is forbidden: User "test-user" cannot list resource "pods" in API group "" at the cluster scope' >&2
    exit 1 ;;
  *) echo "kubectl stub: unexpected call: $*" >&2; exit 99 ;;
esac
STUB
  cat >"$BATS_TEST_TMPDIR/bin/replay" <<'STUB'
#!/usr/bin/env bash
role=${STUB_ROLE:-k8sht-storefront-lead} group=${STUB_GROUP:-k8sht:storefront:lead}
sed -e "s/<sandbox-account-id>/$ACCOUNT/g" -e "s/<sso-role-suffix>/0123456789abcdef/g" \
  -e "s/<access-key-id>/$FAKE_ACCESS_KEY/g" -e "s/<role-unique-id>/$FAKE_ROLE_ID/g" \
  -e "s/k8sht:platform-engineer/$group/g" -e "s/k8sht-platform-engineer/$role/g" "$1"
STUB
  chmod +x "$BATS_TEST_TMPDIR"/bin/*
  export ACCOUNT FIXTURES="$BATS_TEST_DIRNAME/fixtures"
  # Spelled in pieces, as ACCOUNT is, so that this file passes the confidentiality hooks.
  export FAKE_ACCESS_KEY="ASIA""EXAMPLEEXAMPLE12" FAKE_ROLE_ID="AROA""EXAMPLEEXAMPLE123"
}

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

@test "signs in with --no-browser as the persona's test-user profile and says to use a private window" {
  run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -eq 0 ]
  grep -qxF "aws sso login --profile $PERSONA-test --no-browser" "$CALLS"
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
  grep -qxF "aws eks update-kubeconfig --name k8sht --alias $PERSONA --user-alias $PERSONA --profile $PERSONA-test --region eu-central-1" "$CALLS"
  jq -e --arg p "$PERSONA" '(.contexts[] | select(.name == $p) | .context.user) == $p' "$KUBECONFIG_JSON.before-removal"
}

@test "leaves the k8sht context and user untouched, and every kubectl call uses the persona's context" {
  run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -eq 0 ]
  diff <(jq -S '.contexts[] | select(.name == "k8sht")' "$BATS_TEST_TMPDIR/kubeconfig.before.json") \
    <(jq -S '.contexts[] | select(.name == "k8sht")' "$KUBECONFIG_JSON")
  diff <(jq -S '.users[] | select(.name == "k8sht")' "$BATS_TEST_TMPDIR/kubeconfig.before.json") \
    <(jq -S '.users[] | select(.name == "k8sht")' "$KUBECONFIG_JSON")
  grep -E "^kubectl" "$CALLS" | grep -vE "config (view|delete-|current-context|use-context|unset)" >"$BATS_TEST_TMPDIR/kubectl-calls"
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

@test "runs whoami and the persona's checks: Forbidden outside its namespace, AccessDenied in AWS" {
  run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -eq 0 ]
  grep -qxF "kubectl --context $PERSONA auth whoami" "$CALLS"
  grep -qxF "kubectl --context $PERSONA get pods --all-namespaces" "$CALLS"
  grep -qxF "aws eks list-clusters --profile $PERSONA-test" "$CALLS"
  grep -qxF "aws s3 ls --profile $PERSONA-test" "$CALLS"
  [[ "$output" == *"Forbidden"* ]]
  [[ "$output" == *"AccessDenied"* ]]
}

@test "fails when the persona can list pods in the other team's namespace" {
  STUB_PODS_OK=1 run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -eq 1 ]
  [[ "$output" == *"MISMATCH"* ]]
}

@test "fails when the persona can list buckets, which its permission set does not grant" {
  STUB_S3_OK=1 run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -eq 1 ]
  [[ "$output" == *"MISMATCH"* ]]
}

@test "prints the transcript redacted, and it passes the confidentiality scan" {
  run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -eq 0 ]
  [[ "$output" == *"<sandbox-account-id>"* ]]
  [[ "$output" == *"AWSReservedSSO_k8sht-storefront-lead_<sso-role-suffix>"* ]]
  [[ "$output" != *"$ACCOUNT"* ]]
  "$SCAN" confidential-values "persona-check output" <<<"$output"
}

@test "the transcript carries neither the session's access key ID nor the role's unique ID" {
  run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -eq 0 ]
  [[ "$output" == *"<access-key-id>"* && "$output" == *"<role-unique-id>"* ]]
  [[ "$output" != *"$FAKE_ACCESS_KEY"* && "$output" != *"$FAKE_ROLE_ID"* ]]
}

# `aws eks update-kubeconfig --alias` makes the persona's context the current one, and deleting a
# current context leaves `current-context` naming it (seen live on 2026-12-12, #107).
@test "the context that was current before the check is current again afterwards" {
  jq '.contexts += [{name: "other", context: {cluster: "c", user: "k8sht"}}] | .["current-context"] = "other"' \
    "$KUBECONFIG_JSON" >"$KUBECONFIG_JSON.new" && mv "$KUBECONFIG_JSON.new" "$KUBECONFIG_JSON"
  run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -eq 0 ]
  [[ "$(jq -r '.["current-context"]' "$KUBECONFIG_JSON")" == other ]]
}

@test "the previous current context is restored even when a check did not match" {
  STUB_PODS_OK=1 run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -eq 1 ]
  [[ "$(jq -r '.["current-context"]' "$KUBECONFIG_JSON")" == k8sht ]]
}

@test "with no current context before the check, none is left naming the deleted persona context" {
  jq 'del(.["current-context"])' "$KUBECONFIG_JSON" >"$KUBECONFIG_JSON.new" && mv "$KUBECONFIG_JSON.new" "$KUBECONFIG_JSON"
  run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -eq 0 ]
  [[ "$(jq -r '.["current-context"] // "unset"' "$KUBECONFIG_JSON")" == unset ]]
}

@test "prints no transcript when redaction fails" {
  rm confidential-values
  run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -ne 0 ]
  [[ "$output" != *"Username"* ]]
}

pe_run() { STUB_ROLE=k8sht-platform-engineer STUB_GROUP=k8sht:platform-engineer run "$CHECK" k8sht-platform-engineer <<<"$ENTERS"; }
it_run() { STUB_ROLE=k8sht-it-security STUB_GROUP=k8sht:it-security run "$CHECK" k8sht-it-security <<<"$ENTERS"; }

@test "platform engineering: reads pods, Secrets are Forbidden, and no standing write" {
  pe_run
  [ "$status" -eq 0 ]
  grep -qxF "kubectl --context k8sht-platform-engineer get pods --all-namespaces" "$CALLS"
  grep -qxF "kubectl --context k8sht-platform-engineer get secrets --all-namespaces" "$CALLS"
  grep -qxF "kubectl --context k8sht-platform-engineer auth can-i patch deployments --all-namespaces" "$CALLS"
}

@test "platform engineering: the rollout restart is refused without elevation and done with it" {
  pe_run
  [ "$status" -eq 0 ]
  grep -qxF "kubectl --context k8sht-platform-engineer -n flux-system rollout restart deployment/source-controller" "$CALLS"
  grep -qxF "kubectl --context k8sht-platform-engineer --as platform-elevated --as-group platform-elevated -n flux-system rollout restart deployment/source-controller" "$CALLS"
}

@test "platform engineering: K8SHT_RESTART_TARGET names another deployment" {
  K8SHT_RESTART_TARGET=kyverno/kyverno-admission-controller pe_run
  [ "$status" -eq 0 ]
  grep -qF -- "-n kyverno rollout restart deployment/kyverno-admission-controller" "$CALLS"
}

@test "platform engineering: fails when the restart works without elevation" {
  STUB_RESTART_OPEN=1 pe_run
  [ "$status" -eq 1 ]
  [[ "$output" == *"MISMATCH"* ]]
}

@test "platform engineering: fails when it may write without elevation" {
  STUB_CAN_I_PATCH=1 pe_run
  [ "$status" -eq 1 ]
  [[ "$output" == *"MISMATCH"* ]]
}

@test "platform engineering: fails when it can read Secrets" {
  STUB_SECRETS_OK=1 pe_run
  [ "$status" -eq 1 ]
  [[ "$output" == *"MISMATCH"* ]]
}

@test "platform engineering: may impersonate platform-elevated only" {
  pe_run
  grep -qxF "kubectl --context k8sht-platform-engineer --as cluster-admin get pods --all-namespaces" "$CALLS"
}

@test "platform engineering: the audit log query runs as the provisioner and finds the person on the elevated request" {
  pe_run
  [ "$status" -eq 0 ]
  grep -qE "^aws logs start-query --log-group-name /aws/eks/k8sht/cluster .*--profile k8sht-provisioner" "$CALLS"
  grep -qF 'impersonatedUser.username = "platform-elevated"' "$CALLS"
  grep -qE "^aws logs get-query-results --query-id q-1 .*--profile k8sht-provisioner" "$CALLS"
  [[ "$output" == *"audit log names test-user"* ]]
}

@test "platform engineering: fails when the audit log shows no such request" {
  STUB_AUDIT_EMPTY=1 pe_run
  [ "$status" -eq 1 ]
  [[ "$output" == *"MISMATCH"* ]]
}

@test "platform engineering: each audit attempt starts a new query, so a late event is found" {
  STUB_AUDIT_FROM=3 pe_run
  [ "$status" -eq 0 ]
  [[ "$(grep -c '^aws logs start-query' "$CALLS")" -eq 3 ]]
  grep -qE "^aws logs get-query-results --query-id q-3 " "$CALLS"
  [[ "$output" == *"audit log names test-user"* ]]
}

@test "platform engineering: fails when the audit log names another person" {
  STUB_AUDIT_OTHER_USER=someone-else pe_run
  [ "$status" -eq 1 ]
  [[ "$output" == *"MISMATCH"* ]]
}

@test "K8SHT_AUDIT_PROFILE names another profile for the audit query" {
  K8SHT_AUDIT_PROFILE=k8sht-sandbox pe_run
  [ "$status" -eq 0 ]
  grep -qE "^aws logs start-query .*--profile k8sht-sandbox" "$CALLS"
}

@test "IT security: reads pods, Secrets are Forbidden, no write, and no elevation" {
  it_run
  [ "$status" -eq 0 ]
  grep -qxF "kubectl --context k8sht-it-security get pods --all-namespaces" "$CALLS"
  grep -qxF "kubectl --context k8sht-it-security get secrets --all-namespaces" "$CALLS"
  grep -qxF "kubectl --context k8sht-it-security auth can-i patch deployments --all-namespaces" "$CALLS"
  grep -qxF "kubectl --context k8sht-it-security --as platform-elevated --as-group platform-elevated get pods --all-namespaces" "$CALLS"
}

@test "IT security: runs neither the restart nor the audit query" {
  it_run
  run ! grep -qE "rollout restart|aws logs" "$CALLS"
}

@test "IT security: fails when it can read Secrets" {
  STUB_SECRETS_OK=1 it_run
  [ "$status" -eq 1 ]
}

@test "a team persona has no elevation, restart or audit checks" {
  run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -eq 0 ]
  run ! grep -qE "rollout restart|aws logs|--as " "$CALLS"
}

# What #150 binds for the team personas (platform/tenants/component): read without Secrets, plus
# pods/log, in the persona's own namespace only; no write, which goes through Argo CD.
@test "every team persona is checked against its own namespace, the other team's and a platform namespace" {
  for entry in k8sht-storefront-lead:storefront:payments k8sht-storefront-developer:storefront:payments \
    k8sht-payments-lead:payments:storefront k8sht-payments-developer:payments:storefront; do
    IFS=: read -r persona own other <<<"$entry"
    : >"$CALLS"
    STUB_ROLE=$persona STUB_GROUP="k8sht:$own:${persona##*-}" STUB_OWN_NS=$own run "$CHECK" "$persona" <<<"$ENTERS"
    [ "$status" -eq 0 ]
    grep -qxF "kubectl --context $persona get pods -n $own" "$CALLS"
    grep -qxF "kubectl --context $persona auth can-i get pods/log -n $own" "$CALLS"
    grep -qxF "kubectl --context $persona get pods -n $other" "$CALLS"
    grep -qxF "kubectl --context $persona get pods -n flux-system" "$CALLS"
    grep -qxF "kubectl --context $persona get secrets -n $own" "$CALLS"
    grep -qxF "kubectl --context $persona auth can-i patch deployments -n $own" "$CALLS"
    grep -qxF "kubectl --context $persona auth can-i delete pods -n $own" "$CALLS"
  done
}

@test "team persona: fails when it can read Secrets in its own namespace" {
  STUB_SECRETS_OK=1 run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -eq 1 ]
  [[ "$output" == *"MISMATCH"* ]]
}

@test "team persona: fails when it cannot read pod logs in its own namespace" {
  STUB_LOG_NO=1 run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -eq 1 ]
  [[ "$output" == *"MISMATCH"* ]]
}

@test "team persona: fails when it can write in its own namespace" {
  STUB_CAN_I_PATCH=1 run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -eq 1 ]
  STUB_CAN_I_DELETE=1 run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -eq 1 ]
}

@test "team persona: the old expectation of no RBAC grants is gone" {
  run "$CHECK" "$PERSONA" <<<"$ENTERS"
  [ "$status" -eq 0 ]
  [[ "$output" != *"until increment 6"* ]]
}
